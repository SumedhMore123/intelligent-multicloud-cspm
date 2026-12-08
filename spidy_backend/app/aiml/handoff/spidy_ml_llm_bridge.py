"""Spidy Part 3.3 - ML Model Integration with the LLM.

Combines the trained IntentGuard ML models with the Part 3.2 prompt builder
and calls a configured Gemini or OpenAI model. This module is advisory only:
it does not connect to cloud accounts or execute remediation.

Required sibling modules:
    intentguard_ml_engine.py
    spidy_prompt_engine.py
    spidy_llm_config.py

The trained models must be extracted to a trained_models/ directory.
"""
from __future__ import annotations

import json
import logging
import os
import random
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from .intentguard_ml_engine import IntentGuardPredictor
from .spidy_prompt_engine import (
    SpidyPromptBuilder,
    parse_json_response,
    sample_valid_response,
)
from .spidy_llm_config import (
    SpidyLLMSettings,
    SpidyConfigError,
    SpidyConnectionError,
)

LOGGER = logging.getLogger("spidy.ml_llm_bridge")


class SpidyBridgeError(RuntimeError):
    """Raised when ML-to-LLM integration cannot safely complete."""

    def __init__(self, message: str, provider_status: int | None = None):
        super().__init__(message)
        self.provider_status = provider_status


@dataclass(frozen=True)
class GenerationSettings:
    """Generation-specific settings; kept separate from the Part 3.1 ping."""
    max_output_tokens: int = 1800
    json_mode: bool = True

    @classmethod
    def from_env(cls) -> "GenerationSettings":
        raw_tokens = os.getenv("SPIDY_GENERATION_MAX_OUTPUT_TOKENS", "1800")
        try:
            tokens = int(raw_tokens)
        except ValueError as exc:
            raise SpidyBridgeError(
                "SPIDY_GENERATION_MAX_OUTPUT_TOKENS must be an integer."
            ) from exc
        if not 256 <= tokens <= 8192:
            raise SpidyBridgeError(
                "SPIDY_GENERATION_MAX_OUTPUT_TOKENS must be between 256 and 8192."
            )
        return cls(max_output_tokens=tokens)


class SpidyGenerationClient:
    """Provider-neutral text generation adapter for Gemini and OpenAI.

    It reuses credentials/provider/model settings from Part 3.1 and exposes
    generate(system_prompt, user_prompt), which the integration bridge needs.
    """

    def __init__(
        self,
        settings: SpidyLLMSettings,
        generation: Optional[GenerationSettings] = None,
    ) -> None:
        settings.validate()
        self.settings = settings
        self.generation = generation or GenerationSettings.from_env()
        self._client: Any = None
        self._gemini_types: Any = None
        self._initialize()

    @classmethod
    def from_env(cls) -> "SpidyGenerationClient":
        return cls(SpidyLLMSettings.from_env(), GenerationSettings.from_env())

    def _initialize(self) -> None:
        if self.settings.provider == "gemini":
            try:
                from google import genai
                from google.genai import types
            except ImportError as exc:
                raise SpidyBridgeError(
                    "Gemini SDK is missing. Install it with: pip install -U google-genai"
                ) from exc
            self._gemini_types = types
            try:
                self._client = genai.Client(
                    api_key=self.settings.api_key,
                    http_options=types.HttpOptions(
                        timeout=int(self.settings.timeout_seconds * 1000)
                    ),
                )
            except Exception as exc:
                raise SpidyBridgeError(
                    f"Could not initialize Gemini client ({type(exc).__name__}). "
                    "Check Part 3.1 configuration."
                ) from None
        elif self.settings.provider == "openai":
            try:
                from openai import OpenAI
            except ImportError as exc:
                raise SpidyBridgeError(
                    "OpenAI SDK is missing. Install it with: pip install -U openai"
                ) from exc
            kwargs: dict[str, Any] = {
                "api_key": self.settings.api_key,
                "timeout": self.settings.timeout_seconds,
                "max_retries": 0,  # bounded retries are implemented below
            }
            if self.settings.openai_base_url:
                kwargs["base_url"] = self.settings.openai_base_url
            try:
                self._client = OpenAI(**kwargs)
            except Exception as exc:
                raise SpidyBridgeError(
                    f"Could not initialize OpenAI client ({type(exc).__name__}). "
                    "Check Part 3.1 configuration."
                ) from None
        else:
            raise SpidyBridgeError("Unsupported LLM provider. Use 'gemini' or 'openai'.")

    @staticmethod
    def _is_retryable(exc: Exception) -> bool:
        status = getattr(exc, "status_code", None)
        if not isinstance(status, int):
            status = getattr(exc, "code", None)
        response = getattr(exc, "response", None)
        if status is None and response is not None:
            status = getattr(response, "status_code", None)
        if status in {408, 409, 429} or (isinstance(status, int) and status >= 500):
            return True
        text = (type(exc).__name__ + " " + str(exc)).lower()
        return any(token in text for token in (
            "timeout", "connection", "temporarily unavailable", "rate limit",
            "429", "503", "504",
        ))

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        """Generate plain text (expected to be JSON) using bounded retries."""
        if not system_prompt.strip() or not user_prompt.strip():
            raise ValueError("system_prompt and user_prompt must both be non-empty.")

        def request() -> str:
            if self.settings.provider == "gemini":
                config_args: dict[str, Any] = {
                    "system_instruction": system_prompt,
                    "max_output_tokens": self.generation.max_output_tokens,
                }
                if self.generation.json_mode:
                    config_args["response_mime_type"] = "application/json"
                if self.settings.temperature is not None:
                    config_args["temperature"] = self.settings.temperature
                response = self._client.models.generate_content(
                    model=self.settings.model,
                    contents=user_prompt,
                    config=self._gemini_types.GenerateContentConfig(**config_args),
                )
                result = getattr(response, "text", None)
            else:
                kwargs: dict[str, Any] = {
                    "model": self.settings.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "max_completion_tokens": self.generation.max_output_tokens,
                }
                if self.generation.json_mode:
                    kwargs["response_format"] = {"type": "json_object"}
                if self.settings.temperature is not None:
                    kwargs["temperature"] = self.settings.temperature
                response = self._client.chat.completions.create(**kwargs)
                result = (
                    response.choices[0].message.content
                    if getattr(response, "choices", None) else None
                )
            if not isinstance(result, str) or not result.strip():
                raise SpidyConnectionError(
                    "The LLM provider returned an empty response. Check model access and output-token limits."
                )
            return result.strip()

        attempts = self.settings.max_retries + 1
        for attempt in range(attempts):
            try:
                return request()
            except Exception as exc:
                retryable = self._is_retryable(exc)
                if not retryable or attempt == attempts - 1:
                    status = getattr(exc, "status_code", None)
                    if not isinstance(status, int):
                        status = getattr(exc, "code", None)
                    status_text = f", HTTP {status}" if isinstance(status, int) else ""
                    LOGGER.error("LLM generation failed (%s%s).", type(exc).__name__, status_text)
                    raise SpidyBridgeError(
                        f"Spidy LLM generation failed ({type(exc).__name__}{status_text}). "
                        "Check API quota, model access, provider configuration and network. "
                        "The API key has not been included in this message.",
                        provider_status=status if isinstance(status, int) else None,
                    ) from None
                delay = self.settings.retry_backoff_seconds * (2 ** attempt)
                delay += random.uniform(0.0, 0.25)
                LOGGER.warning(
                    "Transient LLM provider error; retry %d/%d in %.1fs.",
                    attempt + 1, attempts - 1, delay,
                )
                time.sleep(delay)
        raise SpidyBridgeError("LLM generation stopped unexpectedly.")

    def close(self) -> None:
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            close_fn()


class SpidyMLLLMBridge:
    """Combine ML predictions with Spidy's Part 3.2 prompt and LLM.

    RAG is intentionally not wired here; that is the next step (Part 3.4).
    The caller may provide prior user constraints and conversation history.
    """

    def __init__(
        self,
        predictor: IntentGuardPredictor,
        llm_client: Any,
        prompt_builder: Optional[SpidyPromptBuilder] = None,
    ) -> None:
        if predictor is None or llm_client is None:
            raise ValueError("predictor and llm_client are required.")
        self.predictor = predictor
        self.llm_client = llm_client
        self.prompt_builder = prompt_builder or SpidyPromptBuilder()

    @staticmethod
    def _as_json_safe(value: Any) -> Any:
        return json.loads(json.dumps(value, default=lambda obj: obj.item() if hasattr(obj, "item") else str(obj)))

    def predict_finding(self, finding: Mapping[str, Any]) -> dict[str, Any]:
        """Run the CSPM classifier/category model and risk model only."""
        if not isinstance(finding, Mapping):
            raise TypeError("finding must be a mapping/dictionary.")
        predictions = self.predictor.analyze_cloud_finding(finding)
        return self._as_json_safe(predictions)

    def predict_iam(self, iam_profile: Mapping[str, Any]) -> dict[str, Any]:
        """Run the fourth model on a pre-engineered IAM profile.

        Expected fields are the IAM engineered features. The JSON policy parser
        is deliberately not part of this sub-part; use the prepared IAM CSV row
        or a separately validated feature extractor.
        """
        if not isinstance(iam_profile, Mapping):
            raise TypeError("iam_profile must be a mapping/dictionary.")
        result = self.predictor.predict_iam_profile(iam_profile)
        return self._as_json_safe(result)

    def analyze_finding(
        self,
        user_message: str,
        finding: Mapping[str, Any],
        conversation_history: Optional[Sequence[Mapping[str, str]]] = None,
        user_constraints: Optional[Mapping[str, Any]] = None,
        iam_profile: Optional[Mapping[str, Any]] = None,
        make_llm_call: bool = True,
    ) -> dict[str, Any]:
        """Predict first, then optionally ask Spidy's LLM to explain the evidence.

        The authoritative numeric/model output is returned separately in
        `ml_predictions`; the LLM cannot overwrite those values.
        """
        ml_predictions = self.predict_finding(finding)
        if iam_profile is not None:
            ml_predictions["iam_assessment"] = self.predict_iam(iam_profile)

        if not make_llm_call:
            return {
                "assistant": "Spidy",
                "llm_called": False,
                "ml_predictions": ml_predictions,
                "execution_status": "not_executed",
            }

        prompt_package = self.prompt_builder.build(
            user_message=user_message,
            finding=finding,
            ml_analysis=ml_predictions,
            retrieved_knowledge=[],  # RAG context is added in Part 3.4.
            conversation_history=conversation_history or [],
            user_constraints=user_constraints or {},
        )
        try:
            raw = self.llm_client.generate(
                prompt_package["system_instruction"],
                prompt_package["user_prompt"],
            )
            parsed = parse_json_response(raw)
        except Exception as exc:
            # Preserve the predictions even if the provider call or response
            # validation fails; return a clear, non-successful integration state.
            return {
                "assistant": "Spidy",
                "llm_called": True,
                "llm_success": False,
                "ml_predictions": ml_predictions,
                "error": f"{type(exc).__name__}: LLM response generation or validation failed. Check the notebook logs and provider configuration; credentials are intentionally not echoed.",
                "execution_status": "not_executed",
                "cloud_changes_performed": False,
            }

        return {
            "assistant": "Spidy",
            "llm_called": True,
            "llm_success": True,
            "ml_predictions": ml_predictions,
            "assistant_response": parsed,
            "prompt_metadata": {
                "prompt_version": prompt_package["prompt_version"],
                "context_characters": prompt_package["context_characters"],
                "rag_records_included": 0,
            },
            "execution_status": "not_executed",
            "cloud_changes_performed": False,
        }

    def analyze_iam_profile(
        self,
        user_message: str,
        iam_profile: Mapping[str, Any],
        conversation_history: Optional[Sequence[Mapping[str, str]]] = None,
        user_constraints: Optional[Mapping[str, Any]] = None,
        make_llm_call: bool = True,
    ) -> dict[str, Any]:
        """Use IAM classifier, then request an explanation from Spidy."""
        iam_result = self.predict_iam(iam_profile)
        finding = {
            "provider": "AWS",
            "service": "IAM",
            "resource_type": str(iam_profile.get("entity_type", "IAM identity")),
            "finding_title": "IAM identity policy configuration analysis",
            "finding_description": "Pre-engineered IAM policy profile supplied for advisory classification.",
        }
        ml_context = {
            "project": "IntentGuard AI",
            "iam_assessment": iam_result,
            "execution_allowed": False,
            "notice": "IAM prediction is based on the synthetic AWS IAM benchmark and requires policy review.",
        }
        if not make_llm_call:
            return {
                "assistant": "Spidy",
                "llm_called": False,
                "ml_predictions": ml_context,
                "execution_status": "not_executed",
            }
        prompt_package = self.prompt_builder.build(
            user_message=user_message,
            finding=finding,
            ml_analysis=ml_context,
            retrieved_knowledge=[],
            conversation_history=conversation_history or [],
            user_constraints=user_constraints or {},
        )
        try:
            raw = self.llm_client.generate(prompt_package["system_instruction"], prompt_package["user_prompt"])
            parsed = parse_json_response(raw)
            return {
                "assistant": "Spidy",
                "llm_called": True,
                "llm_success": True,
                "ml_predictions": ml_context,
                "assistant_response": parsed,
                "prompt_metadata": {
                    "prompt_version": prompt_package["prompt_version"],
                    "context_characters": prompt_package["context_characters"],
                    "rag_records_included": 0,
                },
                "execution_status": "not_executed",
                "cloud_changes_performed": False,
            }
        except Exception as exc:
            return {
                "assistant": "Spidy",
                "llm_called": True,
                "llm_success": False,
                "ml_predictions": ml_context,
                "error": f"{type(exc).__name__}: LLM response generation or validation failed. Check the notebook logs and provider configuration; credentials are intentionally not echoed.",
                "execution_status": "not_executed",
                "cloud_changes_performed": False,
            }


class _OfflineFakeLLM:
    """Deterministic test double; does not call Gemini or OpenAI."""
    def generate(self, system_prompt: str, user_prompt: str) -> str:
        return json.dumps(sample_valid_response())


def run_offline_integration_checks(model_dir: str | Path) -> dict[str, Any]:
    """Load real saved models and verify the ML→prompt→JSON response wiring.

    Does not require API credentials, internet access, or cloud permissions.
    """
    predictor = IntentGuardPredictor(model_dir)
    bridge = SpidyMLLLMBridge(predictor, _OfflineFakeLLM())

    sample_finding = {
        "finding_id": "SPIDY-LOCAL-TEST-001",
        "provider": "AWS",
        "service": "EC2 / VPC",
        "resource_type": "Security Group",
        "finding_title": "SSH open to the internet",
        "finding_description": "Inbound TCP port 22 is allowed from 0.0.0.0/0.",
        "observed_pattern": "public SSH ingress",
        "public_access": 1,
        "internet_accessible": 1,
        "encryption_enabled": 1,
        "logging_enabled": 1,
        "mfa_enforced": 1,
        "least_privilege_enforced": 0,
        "sensitive_data_present": 0,
        "production_environment": 0,
        "exploitability_1_to_5": 4,
        "asset_criticality_1_to_5": 3,
        "attack_path_reachable": 0,
        "internet_facing": 1,
        "privilege_level": "standard",
        "data_sensitivity_1_to_5": 2,
        "backup_enabled": 1,
    }
    result = bridge.analyze_finding(
        user_message="Explain this finding and suggest a cautious next step.",
        finding=sample_finding,
        make_llm_call=True,
    )
    assert result["llm_success"] is True
    assert result["assistant"] == "Spidy"
    assert result["ml_predictions"]["classification"]["status"] in {"compliant", "misconfigured"}
    assert result["ml_predictions"]["risk_assessment"]["synthetic_risk_score"] >= 0
    assert result["execution_status"] == "not_executed"
    assert result["cloud_changes_performed"] is False

    # Also verify the IAM classifier with one synthetic, pre-engineered profile.
    # This is a schema smoke test, not a real-world IAM policy assessment.
    iam_row = {
        "entity_type": "role",
        "environment": "dev",
        "num_statements": 2,
        "num_allow": 2,
        "num_deny": 0,
        "has_wildcard_action": 0,
        "has_wildcard_resource": 0,
        "has_full_admin": 0,
        "has_public_principal": 0,
        "has_passrole_wildcard": 0,
        "priv_esc_action_count": 0,
        "has_mfa_condition": 1,
        "has_ip_condition": 1,
        "has_encryption_condition": 1,
        "num_conditions": 3,
        "uses_notaction": 0,
        "total_action_count": 7,
        "cross_account_trust": 0,
        "mfa_enabled": 1,
        "access_key_age_days": 45,
        "is_prod": 0,
    }
    iam_result = bridge.predict_iam(iam_row)
    assert iam_result["status"] in {"compliant", "misconfigured"}

    return {
        "ok": True,
        "assistant": "Spidy",
        "checks_passed": [
            "four trained model files loaded",
            "CSPM binary prediction executed",
            "CSPM category prediction executed",
            "contextual synthetic risk prediction executed",
            "Part 3.2 prompt builder invoked",
            "offline fake LLM response parsed and schema-validated",
            "execution remained disabled",
        ] + (["IAM classifier prediction executed"] if iam_result is not None else []),
        "sample_ml_predictions": result["ml_predictions"],
        "iam_sample_prediction": iam_result,
        "api_call_made": False,
        "cloud_changes_performed": False,
    }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Spidy Part 3.3 offline integration checks")
    parser.add_argument("--model-dir", default="trained_models", help="Directory containing four .joblib model files")
    args = parser.parse_args()
    report = run_offline_integration_checks(args.model_dir)
    print(json.dumps(report, indent=2, default=str))
