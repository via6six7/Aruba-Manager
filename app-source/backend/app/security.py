from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from argon2.low_level import Type

from app.settings import Settings, get_settings


password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65_536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.@-]{3,128}$")


def normalize_username(username: str) -> str:
    value = username.strip().lower()
    if not _USERNAME_RE.fullmatch(value):
        raise ValueError("username contains unsupported characters")
    return value


def validate_password(password: str, username: str | None = None) -> None:
    if len(password) < 14:
        raise ValueError("password must be at least 14 characters")
    if len(password) > 256:
        raise ValueError("password is too long")
    classes = sum(
        bool(pattern.search(password))
        for pattern in (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^\w\s]"))
    )
    if classes < 3:
        raise ValueError("password must use at least three character classes")
    if username and username.lower() in password.lower():
        raise ValueError("password must not contain the username")


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def random_token(bytes_count: int = 32) -> str:
    return secrets.token_urlsafe(bytes_count)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def secure_equal_hash(token: str, expected_hash: str) -> bool:
    return hmac.compare_digest(token_hash(token), expected_hash)


def hash_optional_text(value: str | None) -> str | None:
    if not value:
        return None
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def session_expiry(settings: Settings | None = None) -> datetime:
    cfg = settings or get_settings()
    return datetime.now(timezone.utc) + timedelta(minutes=cfg.session_ttl_minutes)


def validate_ap_address(address: str, settings: Settings | None = None) -> str:
    cfg = settings or get_settings()
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError as exc:
        raise ValueError("AP address must be a literal IP address") from exc
    if ip.version != 4:
        raise ValueError("v0.1.4.5 supports IPv4 AP management addresses only")
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError("AP address is not a permitted unicast management address")
    if not any(ip in network for network in cfg.allowed_networks):
        raise ValueError("AP address is outside AP_ALLOWED_CIDRS")
    return str(ip)


def validate_port(port: int) -> int:
    if port < 1 or port > 65535:
        raise ValueError("port must be between 1 and 65535")
    return port
