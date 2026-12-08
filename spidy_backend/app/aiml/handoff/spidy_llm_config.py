"""Spidy Part 3.1 — secure LLM provider configuration and connection testing.

Supports Gemini Developer API (google-genai) and OpenAI API (openai).
This module only configures a client and sends a short connection-test prompt.
It does not load ML/RAG components or perform cloud actions.
"""
from __future__ import annotations

import logging
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Optional

LOGGER = logging.getLogger("spidy.llm_config")


class SpidyConfigError(ValueError):
    """Raised when local LLM configuration is invalid or incomplete."""


class SpidyProviderError(RuntimeError):
    """Raised when the provider SDK/client cannot be initialized."""


class SpidyConnectionError(RuntimeError):
    """Raised when the provider connection test fails."""


@dataclass(frozen=True)
class SpidyLLMSettings:
    provider: str
    model: str
    api_key: str = field(repr=False)
    timeout_seconds: float = 45.0
    max_retries: int = 2
    retry_backoff_seconds: float = 1.0
    max_output_tokens: int = 64
    # None means use the provider/model default. This avoids sending an
    # unsupported temperature parameter to some reasoning-model families.
    temperature: Optional[float] = None
    openai_base_url: Optional[str] = None

    @classmethod
    def from_env(cls) -> "SpidyLLMSettings":
        """Read validated settings from environment variables; never prompts."""
        provider = os.getenv("SPIDY_LLM_PROVIDER", "gemini").strip().lower()
        if provider not in {"gemini", "openai"}:
            raise SpidyConfigError("SPIDY_LLM_PROVIDER must be either 'gemini' or 'openai'.")

        key_name = "GEMINI_API_KEY" if provider == "gemini" else "OPENAI_API_KEY"
        api_key = os.getenv(key_name, "").strip()
        if not api_key:
            raise SpidyConfigError(
                f"{key_name} is missing. Add it to Colab Secrets or set it as an environment variable."
            )

        default_model = "gemini-3.5-flash-lite" if provider == "gemini" else "gpt-5.5"
        model = os.getenv("SPIDY_LLM_MODEL", default_model).strip()
        if not model:
            raise SpidyConfigError("SPIDY_LLM_MODEL cannot be empty.")

        temperature_raw = os.getenv("SPIDY_TEMPERATURE", "") .strip()
        temperature = None if temperature_raw == "" else _to_float(temperature_raw, "SPIDY_TEMPERATURE")

        settings = cls(
            provider=provider,
            model=model,
            api_key=api_key,
            timeout_seconds=_to_float(os.getenv("SPIDY_TIMEOUT_SECONDS", "45"), "SPIDY_TIMEOUT_SECONDS"),
            max_retries=_to_int(os.getenv("SPIDY_MAX_RETRIES", "2"), "SPIDY_MAX_RETRIES"),
            retry_backoff_seconds=_to_float(os.getenv("SPIDY_RETRY_BACKOFF_SECONDS", "1"), "SPIDY_RETRY_BACKOFF_SECONDS"),
            max_output_tokens=_to_int(os.getenv("SPIDY_MAX_OUTPUT_TOKENS", "64"), "SPIDY_MAX_OUTPUT_TOKENS"),
            temperature=temperature,
            openai_base_url=os.getenv("OPENAI_BASE_URL", "").strip() or None,
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.provider not in {"gemini", "openai"}:
            raise SpidyConfigError("provider must be 'gemini' or 'openai'.")
        if not self.model.strip():
            raise SpidyConfigError("model cannot be empty.")
        if not self.api_key.strip():
            raise SpidyConfigError("API key is empty.")
        if not (5 <= self.timeout_seconds <= 300):
            raise SpidyConfigError("timeout_seconds must be between 5 and 300.")
        if not (0 <= self.max_retries <= 5):
            raise SpidyConfigError("max_retries must be between 0 and 5.")
        if not (0.1 <= self.retry_backoff_seconds <= 30):
            raise SpidyConfigError("retry_backoff_seconds must be between 0.1 and 30.")
        if not (1 <= self.max_output_tokens <= 4096):
            raise SpidyConfigError("max_output_tokens must be between 1 and 4096 for the connection test.")
        if self.temperature is not None and not (0 <= self.temperature <= 2):
            raise SpidyConfigError("temperature must be between 0 and 2, or unset.")
        if self.provider == "gemini" and self.openai_base_url:
            raise SpidyConfigError("OPENAI_BASE_URL is only supported when provider='openai'.")

    def public_summary(self) -> dict[str, Any]:
        """Safe-to-print configuration summary; excludes API key and base URL."""
        return {
            "assistant": "Spidy",
            "provider": self.provider,
            "model": self.model,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "max_output_tokens": self.max_output_tokens,
            "temperature": self.temperature,
            "api_key_configured": bool(self.api_key),
        }


def _to_int(value: str, name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise SpidyConfigError(f"{name} must be an integer.") from exc


def _to_float(value: str, name: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise SpidyConfigError(f"{name} must be a number.") from exc


def load_colab_secret(secret_name: str) -> Optional[str]:
    """Read a secret from Colab's Secrets panel, if running inside Colab.

    Returns None outside Colab or when the secret is not available. It never
    prints the value. In Colab, enable notebook access for the secret first.
    """
    try:
        from google.colab import userdata  # type: ignore
        value = userdata.get(secret_name)
        return value.strip() if isinstance(value, str) and value.strip() else None
    except Exception:
        return None


def set_provider_environment(
    provider: str,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout_seconds: int = 45,
    max_retries: int = 2,
    max_output_tokens: int = 64,
    temperature: Optional[float] = None,
) -> None:
    """Set environment variables used by Spidy and its Part 3 integration.

    api_key is assigned only to the provider-specific environment variable.
    Do not print it or commit a populated .env file to source control.
    """
    provider = provider.strip().lower()
    if provider not in {"gemini", "openai"}:
        raise SpidyConfigError("provider must be either 'gemini' or 'openai'.")
    os.environ["SPIDY_LLM_PROVIDER"] = provider
    if model:
        os.environ["SPIDY_LLM_MODEL"] = model.strip()
    os.environ["SPIDY_TIMEOUT_SECONDS"] = str(timeout_seconds)
    os.environ["SPIDY_MAX_RETRIES"] = str(max_retries)
    os.environ["SPIDY_MAX_OUTPUT_TOKENS"] = str(max_output_tokens)
    if temperature is None:
        os.environ.pop("SPIDY_TEMPERATURE", None)
    else:
        os.environ["SPIDY_TEMPERATURE"] = str(temperature)
    if api_key:
        key_name = "GEMINI_API_KEY" if provider == "gemini" else "OPENAI_API_KEY"
        os.environ[key_name] = api_key.strip()


class SpidyLLMClient:
    """Small provider-neutral client for setup checks and later integration."""

    def __init__(self, settings: SpidyLLMSettings):
        settings.validate()
        self.settings = settings
        self._client: Any = None
        self._types: Any = None
        self._initialize()

    @classmethod
    def from_env(cls) -> "SpidyLLMClient":
        return cls(SpidyLLMSettings.from_env())

    def _initialize(self) -> None:
        if self.settings.provider == "gemini":
            try:
                from google import genai
                from google.genai import types
            except ImportError as exc:
                raise SpidyProviderError(
                    "Gemini SDK is not installed. Run: pip install -U google-genai"
                ) from exc
            self._types = types
            try:
                self._client = genai.Client(
                    api_key=self.settings.api_key,
                    http_options=types.HttpOptions(timeout=int(self.settings.timeout_seconds * 1000)),
                )
            except Exception as exc:
                raise SpidyProviderError(
                    f"Could not initialize Gemini client ({type(exc).__name__}). Check SDK installation and configuration."
                ) from None
        else:
            try:
                from openai import OpenAI
            except ImportError as exc:
                raise SpidyProviderError(
                    "OpenAI SDK is not installed. Run: pip install -U openai"
                ) from exc
            kwargs: dict[str, Any] = {
                "api_key": self.settings.api_key,
                "timeout": self.settings.timeout_seconds,
                # Use our bounded retry policy below, rather than SDK + app retries.
                "max_retries": 0,
            }
            if self.settings.openai_base_url:
                kwargs["base_url"] = self.settings.openai_base_url
            try:
                self._client = OpenAI(**kwargs)
            except Exception as exc:
                raise SpidyProviderError(
                    f"Could not initialize OpenAI client ({type(exc).__name__}). Check SDK installation and configuration."
                ) from None

    @staticmethod
    def _retryable(exc: Exception) -> bool:
        status = getattr(exc, "status_code", None)
        if status is None:
            response = getattr(exc, "response", None)
            status = getattr(response, "status_code", None)
        if status in {408, 409, 429}:
            return True
        if isinstance(status, int) and status >= 500:
            return True
        name = type(exc).__name__.lower()
        message = str(exc).lower()
        retry_tokens = ("timeout", "connection", "temporarily unavailable", "rate limit", "429", "503", "504")
        return any(token in name or token in message for token in retry_tokens)

    def _with_retries(self, operation):
        attempts = self.settings.max_retries + 1
        for attempt in range(attempts):
            try:
                return operation()
            except Exception as exc:
                is_last = attempt >= attempts - 1
                if is_last or not self._retryable(exc):
                    status = getattr(exc, "status_code", None)
                    suffix = f", HTTP {status}" if isinstance(status, int) else ""
                    category = "temporary provider/network issue" if self._retryable(exc) else "provider rejected the request or returned an error"
                    raise SpidyConnectionError(
                        f"Spidy {self.settings.provider} connection test failed: {category} "
                        f"({type(exc).__name__}{suffix}). Verify model access, API quota, key permissions and network."
                    ) from None
                delay = self.settings.retry_backoff_seconds * (2 ** attempt) + random.uniform(0, 0.25)
                LOGGER.warning("Transient %s issue; retry %d/%d after %.1fs.", self.settings.provider, attempt + 1, attempts - 1, delay)
                time.sleep(delay)

    def test_connection(self) -> dict[str, Any]:
        """Make one minimal inference request and return a key-free result."""
        started = time.perf_counter()
        prompt = "Reply with exactly this text and nothing else: SPIDY_API_CONNECTION_OK"

        def request() -> str:
            if self.settings.provider == "gemini":
                config_kwargs: dict[str, Any] = {
                    "max_output_tokens": self.settings.max_output_tokens,
                }
                if self.settings.temperature is not None:
                    config_kwargs["temperature"] = self.settings.temperature
                response = self._client.models.generate_content(
                    model=self.settings.model,
                    contents=prompt,
                    config=self._types.GenerateContentConfig(**config_kwargs),
                )
                text = getattr(response, "text", None)
            else:
                kwargs: dict[str, Any] = {
                    "model": self.settings.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_completion_tokens": self.settings.max_output_tokens,
                }
                if self.settings.temperature is not None:
                    kwargs["temperature"] = self.settings.temperature
                response = self._client.chat.completions.create(**kwargs)
                text = response.choices[0].message.content if response.choices else None
            if not isinstance(text, str) or not text.strip():
                raise SpidyConnectionError("Provider returned an empty response. Check model access or output limits.")
            return text.strip()

        answer = self._with_retries(request)
        elapsed = round(time.perf_counter() - started, 2)
        return {
            "ok": True,
            "assistant": "Spidy",
            "provider": self.settings.provider,
            "model": self.settings.model,
            "latency_seconds": elapsed,
            "response_received": True,
            "probe_match": "SPIDY_API_CONNECTION_OK" in answer,
            "api_key_printed": False,
            "cloud_actions_performed": False,
        }

    def close(self) -> None:
        """Close the underlying SDK client if it exposes close()."""
        close = getattr(self._client, "close", None)
        if callable(close):
            close()


def run_local_config_checks() -> dict[str, Any]:
    """Offline checks for validation behavior; makes no API request."""
    passed = []
    valid = SpidyLLMSettings(
        provider="gemini", model="gemini-3.5-flash-lite", api_key="LOCAL_DUMMY_KEY_FOR_TESTS",
    )
    valid.validate()
    passed.append("valid settings accepted")

    invalid_cases = [
        SpidyLLMSettings(provider="unknown", model="x", api_key="dummy"),
        SpidyLLMSettings(provider="openai", model="", api_key="dummy"),
        SpidyLLMSettings(provider="gemini", model="x", api_key=""),
        SpidyLLMSettings(provider="gemini", model="x", api_key="dummy", timeout_seconds=1),
        SpidyLLMSettings(provider="gemini", model="x", api_key="dummy", max_retries=99),
    ]
    for index, settings in enumerate(invalid_cases, start=1):
        try:
            settings.validate()
        except SpidyConfigError:
            passed.append(f"invalid settings case {index} rejected")
        else:
            raise AssertionError(f"Invalid settings case {index} was not rejected")

    return {"ok": True, "checks_passed": len(passed), "checks": passed, "api_call_made": False}
