from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from .deps import get_db
from ..core.security import decode_token
from ..db.models.domain import User
bearer=HTTPBearer(auto_error=False)
def current_user(request: Request, credentials: HTTPAuthorizationCredentials|None=Depends(bearer), db: Session=Depends(get_db)) -> User:
    if not credentials: raise HTTPException(status_code=401, detail="Authentication required.")
    try: payload=decode_token(credentials.credentials, request.app.state.settings)
    except (ValueError, RuntimeError): raise HTTPException(status_code=401, detail="Authentication required.")
    user=db.get(User,payload["sub"])
    if not user or not user.is_active: raise HTTPException(status_code=401, detail="Authentication required.")
    return user
def require_roles(*names: str):
    def dependency(user: User=Depends(current_user)) -> User:
        if not {r.name for r in user.roles}.intersection(names): raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permission.")
        return user
    return dependency
