"""Shared FastAPI dependencies for database-backed routes."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield one request-scoped session and always close it after the response."""
    database = request.app.state.database
    try:
        session = database.session()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable.",
        ) from exc

    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
