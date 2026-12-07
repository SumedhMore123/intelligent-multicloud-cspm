"""Local-password and signed bearer-token primitives for Phase 6."""
from __future__ import annotations
import base64, hashlib, hmac, json, secrets, time
from ..core.config import Settings
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16); rounds = 600_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}"
def verify_password(password: str, encoded: str | None) -> bool:
    try:
        _, rounds, salt, digest = (encoded or "").split("$"); actual = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.urlsafe_b64decode(salt), int(rounds))
        return hmac.compare_digest(actual, base64.urlsafe_b64decode(digest))
    except (ValueError, TypeError): return False
def _key(settings: Settings) -> bytes:
    if not settings.secret_key: raise RuntimeError("Token signing is not configured.")
    return settings.secret_key.get_secret_value().encode()
def issue_token(user_id: str, settings: Settings) -> str:
    payload = {"sub": user_id, "exp": int(time.time()) + settings.access_token_ttl_seconds, "jti": secrets.token_urlsafe(16)}
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=")
    signature = hmac.new(_key(settings), raw, hashlib.sha256).digest()
    return raw.decode()+"."+base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
def decode_token(token: str, settings: Settings) -> dict:
    try:
        raw, sig = token.split("."); expected=hmac.new(_key(settings), raw.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, base64.urlsafe_b64decode(sig+"="*(-len(sig)%4))): raise ValueError
        data=json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
        if not isinstance(data.get("sub"),str) or data.get("exp",0)<time.time(): raise ValueError
        return data
    except Exception as exc: raise ValueError("Invalid or expired token.") from exc
