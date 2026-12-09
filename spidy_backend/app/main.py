"""Application factory for the isolated SPIDY FastAPI foundation."""

from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from .api.v1.router import router as v1_router
from .core.config import Settings, get_settings
from .core.logging import configure_logging
from .core.request_context import request_id_context
from .db.session import DatabaseManager
from .aiml.registry import AIMLRegistry
from .aiml.scanner_rescan_adapter import CanonicalScannerRescanAdapter
from .middleware import RequestContextMiddleware
from .schemas import ErrorDetail, ErrorResponse

logger = logging.getLogger("spidy_backend")


def _request_id(request: Request) -> str:
    return request_id_context.get() or request.headers.get("X-Request-ID", "unavailable")


def _error(request: Request, status_code: int, code: str, message: str, details=None) -> JSONResponse:
    payload = ErrorResponse(error=ErrorDetail(
        code=code,
        message=message,
        details=details,
        request_id=_request_id(request),
    ))
    return JSONResponse(status_code=status_code, content=payload.model_dump(exclude_none=True))


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the Phase 3 API without importing or changing the legacy backend."""
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_logging(settings.log_level)
        app.state.database.initialize()
        app.state.aiml = AIMLRegistry(settings)
        if settings.aiml_enabled:
            app.state.aiml.initialize()
        logger.info("SPIDY FastAPI foundation starting", extra={"event": "application.starting"})
        try:
            yield
        finally:
            app.state.aiml.close()
            app.state.database.dispose()
            logger.info("SPIDY FastAPI foundation stopping", extra={"event": "application.stopping"})

    app = FastAPI(
        title=settings.app_name,
        description=settings.app_description,
        version=settings.api_version,
        docs_url="/docs" if settings.documentation_enabled else None,
        redoc_url="/redoc" if settings.documentation_enabled else None,
        openapi_url="/openapi.json" if settings.documentation_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.database = DatabaseManager(settings)
    app.state.bridge_nonces = {}
    app.state.bridge_nonce_lock = threading.Lock()
    # No client is supplied here, so this adapter cannot authenticate or call a
    # provider. It reports verification pending for unsupported/unconfigured
    # rescans and is replaceable only by isolated test fixtures.
    app.state.offline_rescan_adapter = CanonicalScannerRescanAdapter()
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"location": list(error["loc"]), "message": error["msg"], "type": error["type"]}
            for error in exc.errors()
        ]
        return _error(request, 422, "validation_error", "Request validation failed.", details)

    @app.exception_handler(SQLAlchemyError)
    async def database_error_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.warning(
            "Database request failed",
            extra={"request_id": _request_id(request), "event": "database.request_failed"},
        )
        return _error(request, 503, "database_unavailable", "Database operation could not be completed.")

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        # Do not attach exception text/tracebacks here: callers can place secrets in
        # malformed input, and operational logs must not become a second secret store.
        logger.error(
            "Unhandled application error",
            extra={"request_id": _request_id(request), "event": "request.failed"},
        )
        return _error(request, 500, "internal_error", "An unexpected server error occurred.")

    @app.get("/", tags=["system"], summary="API service information")
    async def root(request: Request) -> dict[str, str]:
        return {
            "service": settings.app_name,
            "api_prefix": settings.api_prefix,
            "request_id": _request_id(request),
        }

    app.include_router(v1_router, prefix=settings.api_prefix)
    return app


app = create_app()
