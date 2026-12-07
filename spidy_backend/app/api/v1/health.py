"""Foundational health routes; no cloud, database, or AIML calls occur here."""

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


@router.get("", response_model=HealthResponse, summary="Service health")
async def health(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    database = request.app.state.database
    db_status = "not_initialized" if not settings.database_configured else ("ready" if database.check_connection() else "unavailable")
    return _response(request, settings, {
        "application": ComponentStatus(status="ok"),
        "database": ComponentStatus(status=db_status, detail="Not configured." if db_status == "not_initialized" else None),
        "aiml": ComponentStatus(status="not_initialized", detail="Planned for Phase 5."),
    })


@router.get("/live", response_model=HealthResponse, summary="Liveness probe")
async def liveness(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    return _response(request, settings, {"application": ComponentStatus(status="ok")})


@router.get("/ready", response_model=HealthResponse, summary="Readiness probe")
async def readiness(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    database = request.app.state.database
    if not settings.database_configured:
        return _response(request, settings, {
            "application": ComponentStatus(status="ready"),
            "database": ComponentStatus(status="not_initialized", detail="No database is configured."),
            "aiml": ComponentStatus(status="not_initialized", detail="No models are initialized in Phase 4."),
        })
    connected = database.check_connection()
    response = _response(request, settings, {
        "application": ComponentStatus(status="ready"),
        "database": ComponentStatus(status="ready" if connected else "unavailable", detail=None if connected else "Connectivity check failed."),
        "aiml": ComponentStatus(status="not_initialized", detail="No models are initialized in Phase 4."),
    })
    return response if connected else JSONResponse(status_code=503, content=response.model_dump())
