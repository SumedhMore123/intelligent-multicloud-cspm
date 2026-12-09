"""Database engine, session lifecycle, and safe readiness support."""

from __future__ import annotations

import logging

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from ..core.config import Settings


logger = logging.getLogger("spidy_backend.database")


class DatabaseManager:
    """Owns one SQLAlchemy engine/session factory for one FastAPI application."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.engine: Engine | None = None
        self.session_factory: sessionmaker[Session] | None = None
        self.last_error: str | None = None

    def initialize(self) -> None:
        try:
            dsn = self.settings.database_dsn
        except ValueError:
            self.engine = None
            self.session_factory = None
            self.last_error = "Database configuration is incomplete."
            logger.warning(
                "Database configuration is incomplete.",
                extra={"event": "database.configuration_invalid"},
            )
            return
        if not dsn:
            self.engine = None
            self.session_factory = None
            self.last_error = "Database is not configured."
            return
        options: dict = {"pool_pre_ping": True, "future": True}
        if dsn.startswith("sqlite"):
            options.update({"connect_args": {"check_same_thread": False}})
            if ":memory:" in dsn:
                options["poolclass"] = StaticPool
        else:
            options.update({
                "pool_size": self.settings.db_pool_size,
                "max_overflow": self.settings.db_max_overflow,
                "pool_timeout": self.settings.db_pool_timeout,
                "connect_args": {"connect_timeout": self.settings.request_timeout_seconds},
            })
        try:
            self.engine = create_engine(dsn, **options)
            self.session_factory = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)
            self.last_error = None
        except (SQLAlchemyError, ValueError, ImportError) as exc:
            # A configuration/driver failure must not disclose a DSN or password in
            # the startup path. Readiness exposes only the generic state.
            self.engine = None
            self.session_factory = None
            self.last_error = "Database initialization failed."
            logger.warning(
                "Database engine initialization failed (%s).",
                type(exc).__name__,
                extra={"event": "database.initialization_failed"},
            )

    def check_connection(self) -> bool:
        if self.engine is None:
            return False
        try:
            with self.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            self.last_error = None
            return True
        except SQLAlchemyError as exc:
            self.last_error = "Database connectivity check failed."
            logger.warning(
                "Database connectivity check failed (%s).",
                type(exc).__name__,
                extra={"event": "database.connectivity_failed"},
            )
            return False

    def dispose(self) -> None:
        if self.engine is not None:
            self.engine.dispose()
        self.engine = None
        self.session_factory = None

    def session(self) -> Session:
        if self.session_factory is None:
            raise RuntimeError("Database is not configured.")
        return self.session_factory()
