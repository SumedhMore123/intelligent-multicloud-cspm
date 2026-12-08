"""Owns the selected AIML models, retrieval index and optional Gemini client."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

import sklearn

from ..core.config import Settings
from .handoff.intentguard_ml_engine import IntentGuardPredictor
from .handoff.intentguard_rag_engine import IntentGuardRAG, load_jsonl
from .handoff.spidy_llm_config import SpidyLLMSettings
from .handoff.spidy_ml_llm_bridge import (
    GenerationSettings,
    SpidyGenerationClient,
    SpidyMLLLMBridge,
)
from .handoff.spidy_prompt_engine import SpidyPromptBuilder
from .handoff.spidy_rag_llm_bridge import SpidyRAGLLMBridge

logger = logging.getLogger("spidy_backend.aiml")
_ARTIFACTS = (
    "cspm_binary_classifier.joblib",
    "cspm_category_classifier.joblib",
    "contextual_risk_regressor.joblib",
    "iam_misconfiguration_classifier.joblib",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class AIMLRegistry:
    """Loads trusted local assets without substituting predictions or evidence."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.predictor: Any | None = None
        self.rag: Any | None = None
        self.prompt_builder: Any | None = None
        self.ml_bridge: Any | None = None
        self.rag_bridge: Any | None = None
        self.llm_client: Any | None = None
        self.metadata: dict[str, Any] = {}
        self.model_error: str | None = None
        self.rag_error: str | None = None
        self.prompt_error: str | None = None
        self.ml_bridge_error: str | None = None
        self.rag_bridge_error: str | None = None
        self.rag_record_count = 0
        self._initialized = False
        self.loaded_at: float | None = None
        self.artifact_hashes: dict[str, str] = {}
        self.artifact_presence: dict[str, bool] = {}
        model = settings.gemini_model or settings.llm_model or "gemini-3.5-flash-lite"
        self.llm: dict[str, Any] = {
            "status": "unavailable",
            "provider": "gemini",
            "model": model,
            "reason": "missing_api_key",
            "last_success_at": None,
        }

    def initialize(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._initialize_prompt_builder()

        if not self.settings.aiml_enabled:
            self.model_error = "AIML is disabled by configuration."
            self.rag_error = self.model_error
            return

        root = self.settings.resolved_aiml_handoff_root
        model_dir = self.settings.resolved_aiml_model_dir
        kb_path = self.settings.resolved_aiml_knowledge_base_path
        if not root.is_dir() or not self._inside(root, model_dir) or not self._inside(root, kb_path):
            self.model_error = "AIML assets are missing or outside the configured trusted asset directory."
            self.rag_error = self.model_error
            logger.warning("AIML assets failed path validation.")
            self._initialize_llm()
            return

        self._initialize_models(model_dir)
        self._initialize_rag(kb_path)
        self._initialize_llm()
        self._initialize_bridges()
        if self.predictor is not None or self.rag is not None:
            self.loaded_at = time.time()

    def _initialize_prompt_builder(self) -> None:
        try:
            self.prompt_builder = SpidyPromptBuilder()
        except Exception as exc:
            self.prompt_builder = None
            self.prompt_error = "Prompt builder initialization failed."
            logger.warning("AIML prompt builder initialization failed (%s).", type(exc).__name__)

    def _initialize_bridges(self) -> None:
        if self.predictor is not None and self.prompt_builder is not None and self.llm_client is not None:
            try:
                self.ml_bridge = SpidyMLLLMBridge(
                    predictor=self.predictor,
                    llm_client=self.llm_client,
                    prompt_builder=self.prompt_builder,
                )
            except Exception as exc:
                self.ml_bridge_error = "ML-to-LLM bridge initialization failed."
                logger.warning("AIML ML-to-LLM bridge initialization failed (%s).", type(exc).__name__)

        if self.rag is not None and self.prompt_builder is not None and self.llm_client is not None:
            try:
                self.rag_bridge = SpidyRAGLLMBridge(
                    rag_engine=self.rag,
                    llm_client=self.llm_client,
                    predictor=self.predictor,
                    prompt_builder=self.prompt_builder,
                )
            except Exception as exc:
                self.rag_bridge_error = "RAG-to-LLM bridge initialization failed."
                logger.warning("AIML RAG-to-LLM bridge initialization failed (%s).", type(exc).__name__)

    @staticmethod
    def _inside(root: Path, path: Path) -> bool:
        try:
            path.resolve().relative_to(root.resolve())
            return True
        except ValueError:
            return False

    def _initialize_models(self, model_dir: Path) -> None:
        try:
            self.artifact_presence = {
                name: (model_dir / name).is_file()
                for name in _ARTIFACTS
            }
            metadata_path = model_dir / "model_metadata.json"
            self.metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            expected_version = self.metadata.get("sklearn_version")
            if expected_version != sklearn.__version__:
                raise RuntimeError("The installed scikit-learn version does not match model metadata.")
            for name in _ARTIFACTS:
                artifact = model_dir / name
                if not artifact.is_file():
                    raise FileNotFoundError(f"Required model artifact is missing: {name}")
                self.artifact_hashes[name] = _sha256_file(artifact)
            self.predictor = IntentGuardPredictor(model_dir)
            expected_models = {"cspm_binary", "cspm_category", "risk_regressor", "iam_classifier"}
            if set(self.predictor.models) != expected_models:
                raise RuntimeError("The model registry did not load the complete expected model set.")
        except Exception as exc:
            self.predictor = None
            self.model_error = "Model initialization failed; verify the isolated runtime and trusted model assets."
            logger.warning("AIML model initialization failed (%s).", type(exc).__name__)

    def _initialize_rag(self, kb_path: Path) -> None:
        try:
            records = load_jsonl(kb_path)
            self.rag_record_count = len(records)
            if len(records) != 360:
                raise ValueError("The selected remediation knowledge base has an unexpected record count.")
            self.rag = IntentGuardRAG(
                prefer_semantic=False,
                allow_tfidf_fallback=True,
            ).build(records, show_progress=False)
        except Exception as exc:
            self.rag = None
            self.rag_error = "RAG initialization failed; no retrieved evidence is available."
            logger.warning("AIML RAG initialization failed (%s).", type(exc).__name__)

    def _initialize_llm(self) -> None:
        if not self.settings.gemini_api_key:
            return
        if (self.settings.llm_provider or "gemini").lower() != "gemini":
            self.llm["reason"] = "unsupported_provider"
            return
        try:
            llm_settings = SpidyLLMSettings(
                provider="gemini",
                model=self.llm["model"],
                api_key=self.settings.gemini_api_key.get_secret_value(),
                timeout_seconds=float(self.settings.llm_timeout_seconds),
                max_retries=0,
                max_output_tokens=1800,
            )
            self.llm_client = SpidyGenerationClient(
                llm_settings,
                GenerationSettings(max_output_tokens=1800),
            )
            self.llm.update(status="configured_not_verified", reason=None)
        except Exception as exc:
            self.llm["reason"] = "sdk_unavailable_or_invalid_configuration"
            logger.warning("Gemini client initialization failed (%s).", type(exc).__name__)

    def mark_llm_success(self) -> None:
        self.llm.update(status="available", reason=None, last_success_at=time.time())

    def close(self) -> None:
        if self.llm_client is not None:
            self.llm_client.close()
        self.predictor = self.rag = self.prompt_builder = None
        self.ml_bridge = self.rag_bridge = self.llm_client = None

    @property
    def models_available(self) -> bool:
        return self.predictor is not None

    @property
    def rag_available(self) -> bool:
        return self.rag is not None

    @property
    def available(self) -> bool:
        return self.models_available and self.rag_available

    def status(self) -> dict[str, Any]:
        loaded = self.predictor.models if self.predictor is not None else {}
        artifact_models = {
            "cspm_binary_classifier.joblib": "cspm_binary",
            "cspm_category_classifier.joblib": "cspm_category",
            "contextual_risk_regressor.joblib": "risk_regressor",
            "iam_misconfiguration_classifier.joblib": "iam_classifier",
        }
        if self.llm.get("status") == "available":
            llm_component_status = "loaded"
        elif self.llm.get("status") == "configured_not_verified":
            llm_component_status = "not_tested"
        elif self.llm.get("reason") == "missing_api_key":
            llm_component_status = "not_configured"
        else:
            llm_component_status = "unavailable"

        def bridge_status(bridge: Any | None, dependencies_available: bool) -> str:
            if bridge is not None:
                return "loaded"
            if not dependencies_available:
                return "unavailable"
            if self.llm.get("reason") == "missing_api_key":
                return "not_configured"
            return "unavailable"

        return {
            "available": self.available,
            "models_available": self.models_available,
            "models": {name: name in loaded for name in (
                "cspm_binary",
                "cspm_category",
                "risk_regressor",
                "iam_classifier",
            )},
            "model_artifact_hashes": dict(self.artifact_hashes),
            "sklearn_runtime": sklearn.__version__,
            "sklearn_artifact": self.metadata.get("sklearn_version"),
            "model_error": self.model_error,
            "rag_available": self.rag_available,
            "rag": {
                "backend": getattr(self.rag, "backend", None),
                "record_count": len(getattr(self.rag, "records", [])),
                "backend_note": getattr(self.rag, "backend_note", None),
            },
            "rag_error": self.rag_error,
            "llm": dict(self.llm),
            "loaded_at": self.loaded_at,
            "execution_enabled": False,
            "components": {
                "model_loader": {
                    "status": "loaded" if self.models_available else "unavailable",
                    "reason": self.model_error,
                },
                "model_artifacts": {
                    filename: {
                        "status": "loaded" if model_name in loaded else "unavailable",
                        "present": self.artifact_presence.get(filename, False),
                    }
                    for filename, model_name in artifact_models.items()
                },
                "rag_knowledge_base": {
                    "status": "loaded" if self.rag_record_count == 360 else "unavailable",
                    "record_count": self.rag_record_count,
                    "reason": self.rag_error if self.rag_record_count != 360 else None,
                },
                "rag_index": {
                    "status": "loaded" if self.rag_available else "unavailable",
                    "backend": getattr(self.rag, "backend", None),
                    "reason": self.rag_error,
                },
                "prompt_builder": {
                    "status": "loaded" if self.prompt_builder is not None else "unavailable",
                    "reason": self.prompt_error,
                },
                "llm_configuration": {
                    "status": llm_component_status,
                    "provider": self.llm.get("provider"),
                    "reason": self.llm.get("reason"),
                },
                "ml_llm_bridge": {
                    "status": bridge_status(
                        self.ml_bridge,
                        self.models_available and self.prompt_builder is not None,
                    ),
                    "reason": self.ml_bridge_error,
                },
                "rag_llm_bridge": {
                    "status": bridge_status(
                        self.rag_bridge,
                        self.rag_available and self.prompt_builder is not None,
                    ),
                    "reason": self.rag_bridge_error,
                },
            },
        }
