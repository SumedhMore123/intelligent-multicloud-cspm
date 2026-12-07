"""One-process, integrity-aware loader for the preserved AIML handoff."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import sklearn

from ..core.config import Settings

_ARTIFACTS = ("cspm_binary_classifier.joblib", "cspm_category_classifier.joblib", "contextual_risk_regressor.joblib", "iam_misconfiguration_classifier.joblib")


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load approved AIML adapter module: {path.name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AIMLRegistry:
    """Owns loaded model/RAG instances; never fabricates availability."""
    def __init__(self, settings: Settings):
        self.settings = settings
        self.predictor: Any | None = None
        self.rag: Any | None = None
        self.metadata: dict[str, Any] = {}
        self.error: str | None = None
        self.loaded_at: float | None = None
        self.artifact_hashes: dict[str, str] = {}

    def initialize(self) -> None:
        if not self.settings.aiml_enabled:
            return
        try:
            root, model_dir, kb_path = self.settings.resolved_aiml_handoff_root, self.settings.resolved_aiml_model_dir, self.settings.resolved_aiml_knowledge_base_path
            if not root.is_dir() or not model_dir.is_relative_to(root) or not kb_path.is_relative_to(root):
                raise RuntimeError("AIML artifacts must remain inside the configured trusted handoff root.")
            metadata_path = model_dir / "model_metadata.json"
            self.metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            expected_version = self.metadata.get("sklearn_version")
            if expected_version != sklearn.__version__:
                raise RuntimeError(f"Model runtime requires scikit-learn {expected_version}; active version is {sklearn.__version__}.")
            for name in _ARTIFACTS:
                artifact = model_dir / name
                if not artifact.is_file():
                    raise FileNotFoundError(f"Required AIML artifact is missing: {name}")
                self.artifact_hashes[name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
            ml = _load_module("spidy_preserved_ml", root / "intentguard_ml_engine.py")
            rag_module = _load_module("spidy_preserved_rag", root / "intentguard_rag_engine.py")
            self.predictor = ml.IntentGuardPredictor(model_dir)
            # Build once at process startup using the handoff's documented
            # offline TF-IDF fallback; no index is written back to the handoff.
            self.rag = rag_module.IntentGuardRAG(prefer_semantic=False)
            self.rag.build(rag_module.load_jsonl(kb_path), show_progress=False)
            self.loaded_at, self.error = time.time(), None
        except Exception:
            self.predictor = self.rag = None
            self.error = "AIML initialization failed; inspect server logs and trusted artifact configuration."

    def close(self) -> None:
        self.predictor = self.rag = None

    @property
    def available(self) -> bool:
        return self.predictor is not None and self.rag is not None

    def status(self) -> dict[str, Any]:
        return {"available": self.available, "error": self.error, "sklearn_runtime": sklearn.__version__, "sklearn_artifact": self.metadata.get("sklearn_version"), "models": list(self.artifact_hashes), "rag_available": self.rag is not None, "llm": "degraded_not_configured"}
