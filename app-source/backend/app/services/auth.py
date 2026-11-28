from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.models import LoginAttempt, User, UserSession
from app.security import (
    hash_optional_text,
    hash_password,
    normalize_username,
    password_needs_rehash,
    random_token,
    session_expiry,
    token_hash,
    verify_password,
)
from app.settings import Settings, get_settings


class AuthenticationError(RuntimeError):
    pass


class RateLimitError(AuthenticationError):
    pass


# Keep unknown-user and known-user verification paths computationally similar.
_DUMMY_PASSWORD_HASH = hash_password("Aruba-Manager-Dummy-Verification-Only-2026!")


@dataclass(frozen=True)
class SessionTokens:
    cookie_token: str
    csrf_token: str
    session: UserSession


def client_key(client_ip: str | None, user_agent: str | None) -> str:
    # Rate-limit by network source, not User-Agent.  A hostile client controls
    # the User-Agent header and could otherwise rotate it to evade the
    # per-client failure threshold.  Keep the parameter for call-site/API
    # compatibility; session binding still hashes the User-Agent separately.
    del user_agent
    raw = client_ip or "unknown"
    try:
        normalized = ip_address(raw).compressed
    except ValueError:
        normalized = raw
    return token_hash(f"ip:{normalized}")[:128]


def _recent_failure_counts(db: Session, username: str, key: str, settings: Settings) -> tuple[int, int]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=settings.login_failure_window_minutes)
    # Keep the table bounded even when an attacker rotates usernames and IPs.
    db.execute(delete(LoginAttempt).where(LoginAttempt.created_at < now - timedelta(days=1)))
    client_failures = int(
        db.scalar(
            select(func.count(LoginAttempt.id)).where(
                LoginAttempt.success.is_(False),
                LoginAttempt.created_at >= cutoff,
                LoginAttempt.client_key == key,
            )
        )
        or 0
    )
    username_failures = int(
        db.scalar(
            select(func.count(LoginAttempt.id)).where(
                LoginAttempt.success.is_(False),
                LoginAttempt.created_at >= cutoff,
                LoginAttempt.username == username,
            )
        )
        or 0
    )
    return client_failures, username_failures


def authenticate(
    db: Session,
    *,
    username: str,
    password: str,
    client_ip: str | None,
    user_agent: str | None,
    settings: Settings | None = None,
) -> User:
    cfg = settings or get_settings()
    normalized = normalize_username(username)
    key = client_key(client_ip, user_agent)
    client_failures, username_failures = _recent_failure_counts(db, normalized, key, cfg)
    if (
        client_failures >= cfg.login_max_failures
        or username_failures >= cfg.login_max_failures_per_username
    ):
        raise RateLimitError("too many failed sign-in attempts; try again later")

    user = db.scalar(select(User).where(User.username == normalized))
    candidate_hash = user.password_hash if user else _DUMMY_PASSWORD_HASH
    password_valid = verify_password(candidate_hash, password)
    valid = bool(user and user.is_active and password_valid)
    db.add(LoginAttempt(username=normalized, client_key=key, success=valid))

    if not valid:
        raise AuthenticationError("invalid username or password")

    db.execute(
        delete(LoginAttempt).where(
            or_(LoginAttempt.username == normalized, LoginAttempt.client_key == key)
        )
    )
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.last_login_at = datetime.now(timezone.utc)
    return user


def create_session(
    db: Session,
    *,
    user: User,
    user_agent: str | None,
    settings: Settings | None = None,
) -> SessionTokens:
    cfg = settings or get_settings()
    # Keep abandoned/expired server-side sessions bounded without requiring a
    # separate scheduler in the initial single-node release.
    db.execute(delete(UserSession).where(UserSession.expires_at <= datetime.now(timezone.utc)))
    cookie_token = random_token(32)
    csrf_token = random_token(32)
    session = UserSession(
        user_id=user.id,
        token_hash=token_hash(cookie_token),
        csrf_hash=token_hash(csrf_token),
        expires_at=session_expiry(cfg),
        user_agent_hash=hash_optional_text(user_agent),
    )
    db.add(session)
    db.flush()
    return SessionTokens(cookie_token=cookie_token, csrf_token=csrf_token, session=session)


def revoke_session(db: Session, session: UserSession) -> None:
    db.delete(session)


def purge_expired_sessions(db: Session) -> int:
    result = db.execute(delete(UserSession).where(UserSession.expires_at <= datetime.now(timezone.utc)))
    return int(result.rowcount or 0)
