"""The intentionally small Phase 3 versioned API router."""

from fastapi import APIRouter

from .health import router as health_router
from .aiml import router as aiml_router
from .business import router as business_router

router = APIRouter()
router.include_router(health_router)
router.include_router(aiml_router)
router.include_router(business_router)
