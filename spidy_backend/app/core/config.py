"""Validated configuration for the isolated SPIDY API."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from sqlalchemy.engine import URL

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    """Runtime settings. OS environment values take precedence over local config."""

    model_config = SettingsConfigDict(
        env_prefix="SPIDY_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "SPIDY API"
    app_description: str = "Versioned API foundation for the SPIDY CSPM platform."
    environment: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    cors_origins: tuple[str, ...] = (
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    request_timeout_seconds: int = Field(default=30, ge=1, le=300)
    database_url: SecretStr | None = None
    test_database_url: SecretStr | None = None
    db_host: str | None = None
    db_port: int = Field(default=3306, ge=1, le=65535)
    db_name: str | None = None
    db_user: str | None = None
    db_password: SecretStr | None = None
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_timeout: int = Field(default=30, ge=1, le=300)
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    llm_provider: str | None = None
    llm_model: str | None = None
    gemini_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("GEMINI_API_KEY", "SPIDY_GEMINI_API_KEY"),
    )
    gemini_model: str | None = None
    llm_timeout_seconds: int = Field(default=30, ge=5, le=300)
    bridge_secret: SecretStr | None = None
    registration_enabled: bool = False
    aiml_enabled: bool = True
    aiml_handoff_root: Path | None = None
    aiml_model_dir: Path | None = None
    aiml_knowledge_base_path: Path | None = None
    secret_key: SecretStr | None = None
    access_token_ttl_seconds: int = Field(default=3600, ge=300, le=86400)
    docs_enabled: bool | None = None

    @field_validator("api_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        value = value.rstrip("/") or "/"
        if not value.startswith("/") or value == "/":
            raise ValueError("api_prefix must be a non-root path beginning with '/'.")
        return value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(item.strip() for item in value.split(",") if item.strip())
        return value

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        bridge_secret = self.bridge_secret.get_secret_value() if self.bridge_secret else ""
        if bridge_secret and len(bridge_secret) < 32:
            raise ValueError("SPIDY_BRIDGE_SECRET must contain at least 32 characters.")
        if self.environment == "production":
            if self.debug:
                raise ValueError("debug must be false in production.")
            if not self.cors_origins or "*" in self.cors_origins:
                raise ValueError("production requires explicit non-wildcard CORS origins.")
            secret = self.secret_key.get_secret_value() if self.secret_key else ""
            if len(secret) < 32 or secret.lower() in {"change-me", "changeme", "secret"}:
                raise ValueError("production requires a non-default SPIDY_SECRET_KEY of at least 32 characters.")
            if not self.database_configured:
                raise ValueError("production requires a configured database connection.")
        return self

    @property
    def documentation_enabled(self) -> bool:
        return self.environment != "production" if self.docs_enabled is None else self.docs_enabled

    @property
    def resolved_aiml_handoff_root(self) -> Path:
        return (self.aiml_handoff_root or Path(__file__).resolve().parents[1] / "aiml" / "handoff").resolve()

    @property
    def resolved_aiml_model_dir(self) -> Path:
        return (self.aiml_model_dir or self.resolved_aiml_handoff_root / "trained_models").resolve()

    @property
    def resolved_aiml_knowledge_base_path(self) -> Path:
        return (self.aiml_knowledge_base_path or self.resolved_aiml_handoff_root / "data" / "03_remediation_knowledge_base.jsonl").resolve()

    @property
    def database_configured(self) -> bool:
        return self.database_configuration_status == "configured"

    @property
    def database_configuration_status(self) -> str:
        if (
            self.environment == "test"
            and self.test_database_url
            and self.test_database_url.get_secret_value().strip()
        ):
            return "configured"
        if self.database_url and self.database_url.get_secret_value().strip():
            return "configured"
        values = (
            self.db_host,
            self.db_name,
            self.db_user,
            self.db_password.get_secret_value() if self.db_password else None,
        )
        present = tuple(bool(value and value.strip()) for value in values)
        if all(present):
            return "configured"
        if any(present):
            return "misconfigured"
        return "not_configured"

    @property
    def database_dsn(self) -> str | None:
        """Build a MySQL DSN without ever logging or serializing its password."""
        if (
            self.environment == "test"
            and self.test_database_url
            and self.test_database_url.get_secret_value().strip()
        ):
            return self.test_database_url.get_secret_value()
        if self.database_url and self.database_url.get_secret_value().strip():
            return self.database_url.get_secret_value()
        configuration_status = self.database_configuration_status
        if configuration_status == "not_configured":
            return None
        if configuration_status == "misconfigured":
            raise ValueError(
                "SPIDY_DB_HOST, SPIDY_DB_NAME, SPIDY_DB_USER, and SPIDY_DB_PASSWORD "
                "must be configured together."
            )
        return URL.create(
            "mysql+pymysql",
            username=self.db_user,
            password=self.db_password.get_secret_value() if self.db_password else None,
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
            query={"charset": "utf8mb4"},
        ).render_as_string(hide_password=False)


@lru_cache
def get_settings() -> Settings:
    """Return validated settings; environment variables override backend .env values."""
    return Settings(_env_file=BACKEND_ENV_FILE, _env_file_encoding="utf-8")
