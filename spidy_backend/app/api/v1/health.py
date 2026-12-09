"""Foundational health routes with sanitized database readiness checks."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ...core.config import Settings
from ...core.request_context import request_id_context
from ...schemas import ComponentStatus, HealthResponse

router = APIRouter(prefix="/health", tags=["system"])


def _response(request: Request, settings: Settings, components: dict[str, ComponentStatus]) -> HealthResponse:
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.api_version,
        environment=settings.environment,
        components=components,
        request_id=request_id_context.get() or request.headers.get("X-Request-ID", "unavailable"),
    )


def _aiml_component(request: Request) -> ComponentStatus:
    registry = getattr(request.app.state, "aiml", None)
    settings: Settings = request.app.state.settings
    if not settings.aiml_enabled:
        return ComponentStatus(status="disabled", detail="AIML integration is disabled by configuration.")
    if registry is None:
        return ComponentStatus(status="not_initialized", detail="AIML registry is not initialized.")
    status = registry.status()
    if status.get("available"):
        return ComponentStatus(status="ready", detail=None)
    if status.get("models_available") or status.get("rag_available"):
        return ComponentStatus(status="partial", detail="Some AIML components are unavailable.")
    return ComponentStatus(status="unavailable", detail=status.get("model_error") or status.get("rag_error") or "AIML components are unavailable.")


def _database_component(request: Request) -> ComponentStatus:
    settings: Settings = request.app.state.settings
    configuration_status = settings.database_configuration_status
    if configuration_status == "not_configured":
        return ComponentStatus(status="not_configured", detail="Database configuration is missing.")
    if configuration_status == "misconfigured":
        return ComponentStatus(status="misconfigured", detail="Database configuration is incomplete.")
    if request.app.state.database.check_connection():
        return ComponentStatus(status="ready")
    return ComponentStatus(status="unavailable", detail="Connectivity check failed.")


@router.get("", response_model=HealthResponse, summary="Service health")
async def health(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    return _response(request, settings, {
        "application": ComponentStatus(status="ok"),
        "database": _database_component(request),
        "aiml": _aiml_component(request),
    })


@router.get("/live", response_model=HealthResponse, summary="Liveness probe")
async def liveness(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    return _response(request, settings, {"application": ComponentStatus(status="ok")})


@router.get("/ready", response_model=HealthResponse, summary="Readiness probe")
async def readiness(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    database_status = _database_component(request)
    response = _response(request, settings, {
        "application": ComponentStatus(status="ready"),
        "database": database_status,
        "aiml": _aiml_component(request),
    })
    return (
        response
        if database_status.status == "ready"
        else JSONResponse(status_code=503, content=response.model_dump())
    )
