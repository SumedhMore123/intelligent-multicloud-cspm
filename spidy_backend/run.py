"""Documented local entry point: ``python -m spidy_backend.run``."""

from __future__ import annotations

import uvicorn

from .app.core.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "spidy_backend.app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug and settings.environment == "development",
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
