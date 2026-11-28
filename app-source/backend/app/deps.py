from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import User, UserSession
from app.security import hash_optional_text, secure_equal_hash, token_hash
from app.settings import get_settings


@dataclass(slots=True)
class AuthContext:
    user: User
    session: UserSession
    csrf_token: str | None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    settings = get_settings()
    session_token = request.cookies.get(settings.session_cookie_name)
    csrf_cookie = request.cookies.get("asm_csrf")
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")
    session = db.scalar(
        select(UserSession)
        .options(joinedload(UserSession.user))
        .where(UserSession.token_hash == token_hash(session_token))
    )
    now = datetime.now(timezone.utc)
    if not session or _aware(session.expires_at) <= now or not session.user.is_active:
        if session:
            db.delete(session)
            db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session expired")
    if _aware(session.last_seen_at) + timedelta(minutes=settings.session_idle_minutes) <= now:
        db.delete(session)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session idle timeout")
    expected_user_agent = session.user_agent_hash
    current_user_agent = hash_optional_text(request.headers.get("user-agent"))
    if expected_user_agent and current_user_agent != expected_user_agent:
        db.delete(session)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session binding changed")
    if (now - _aware(session.last_seen_at)).total_seconds() >= 60:
        session.last_seen_at = now
        db.commit()
    return AuthContext(user=session.user, session=session, csrf_token=csrf_cookie)


def require_csrf(
    auth: AuthContext = Depends(get_auth_context),
    csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthContext:
    if not csrf_header or not auth.csrf_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token required")
    if not hmac.compare_digest(csrf_header, auth.csrf_token) or not secure_equal_hash(csrf_header, auth.session.csrf_hash):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="invalid CSRF token")
    return auth


def require_ready_user(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if auth.user.must_change_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="bootstrap password must be changed before using the application",
        )
    return auth


def require_ready_csrf(auth: AuthContext = Depends(require_csrf)) -> AuthContext:
    if auth.user.must_change_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="bootstrap password must be changed before using the application",
        )
    return auth


def require_admin(auth: AuthContext = Depends(require_ready_user)) -> AuthContext:
    if auth.user.role != "administrator":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="administrator role required")
    return auth


def require_admin_csrf(auth: AuthContext = Depends(require_ready_csrf)) -> AuthContext:
    if auth.user.role != "administrator":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="administrator role required")
    return auth
