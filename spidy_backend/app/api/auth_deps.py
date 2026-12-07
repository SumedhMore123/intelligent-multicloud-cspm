"""Authentication dependencies for bearer-authenticated and bridged AIML routes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .deps import get_db
from ..core.security import decode_token
from ..db.models.domain import User

bearer = HTTPBearer(auto_error=False)
_AIML_ROLES = {"Admin", "Security Analyst", "Incident Responder"}


@dataclass(frozen=True)
class AIMLPrincipal:
    owner_key: str
    subject: str
    issuer: str | None
    user_id: str | None
    email: str | None = None
    display_name: str | None = None


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(status_code=401, detail="Authentication required.")
    try:
        payload = decode_token(credentials.credentials, request.app.state.settings)
    except (ValueError, RuntimeError):
        raise HTTPException(status_code=401, detail="Authentication required.") from None
    user = db.get(User, payload["sub"])
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def _bridge_principal(request: Request, body: bytes) -> AIMLPrincipal:
    settings = request.app.state.settings
    secret = settings.bridge_secret.get_secret_value() if settings.bridge_secret else ""
    expected_issuer = (settings.oidc_issuer or "").rstrip("/")
    user_header = request.headers.get("X-SPIDY-Bridge-User", "")
    timestamp = request.headers.get("X-SPIDY-Bridge-Timestamp", "")
    nonce = request.headers.get("X-SPIDY-Bridge-Nonce", "")
    signature = request.headers.get("X-SPIDY-Bridge-Signature", "")
    if not secret or not expected_issuer or not user_header:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if not re.fullmatch(r"\d{10}", timestamp) or abs(int(time.time()) - int(timestamp)) > 60:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,64}", nonce):
        raise HTTPException(status_code=401, detail="Authentication required.")
    try:
        padded = user_header + "=" * (-len(user_header) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Authentication required.") from None
    if (
        not isinstance(claims, dict)
        or set(claims) != {"issuer", "subject", "email", "name"}
        or claims.get("issuer") != expected_issuer
        or not isinstance(claims.get("subject"), str)
        or not claims["subject"]
        or len(claims["subject"]) > 512
        or not isinstance(claims.get("email"), str)
        or len(claims["email"]) > 254
        or not isinstance(claims.get("name"), str)
        or len(claims["name"]) > 200
    ):
        raise HTTPException(status_code=401, detail="Authentication required.")

    canonical = "\n".join((
        timestamp,
        nonce,
        request.method.upper(),
        request.url.path,
        hashlib.sha256(body).hexdigest(),
        user_header,
    )).encode("utf-8")
    expected_signature = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_signature, signature):
        raise HTTPException(status_code=401, detail="Authentication required.")

    now = time.time()
    cache: dict[str, float] = request.app.state.bridge_nonces
    lock: threading.Lock = request.app.state.bridge_nonce_lock
    with lock:
        for used_nonce, expires_at in list(cache.items()):
            if expires_at <= now:
                cache.pop(used_nonce, None)
        if nonce in cache:
            raise HTTPException(status_code=401, detail="Authentication required.")
        cache[nonce] = now + 60

    identity = f"{expected_issuer}\0{claims['subject']}".encode("utf-8")
    owner_key = "oidc:" + hashlib.sha256(identity).hexdigest()
    return AIMLPrincipal(
        owner_key=owner_key,
        subject=claims["subject"],
        issuer=expected_issuer,
        user_id=None,
        email=claims["email"] or None,
        display_name=claims["name"] or None,
    )


async def current_aiml_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> AIMLPrincipal:
    if credentials:
        user = current_user(request, credentials, db)
        if not _AIML_ROLES.intersection(role.name for role in user.roles):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permission.")
        return AIMLPrincipal(
            owner_key=f"user:{user.id}",
            subject=user.subject,
            issuer=user.issuer,
            user_id=user.id,
            email=user.email,
            display_name=user.display_name,
        )
    return _bridge_principal(request, await request.body())


def require_roles(*names: str):
    def dependency(user: User = Depends(current_user)) -> User:
        if not {role.name for role in user.roles}.intersection(names):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permission.")
        return user

    return dependency
