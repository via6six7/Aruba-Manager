"""Encrypted off-host copies of configuration backups.

Only the worker talks to the off-host target, so the API container never needs outbound reach.

File format (one object per backup)::

    ARUBAMGR-OFFHOST-1\\n
    <backup id>\\n
    <CryptoBox envelope, purpose "offhost-backup-export", bound to the backup id>

The envelope is AES-256-GCM under a key derived from the appliance master key, the same scheme
that protects backups inside the database. The object name carries no access-point identity: the
address, name, and serial number are inside the encrypted payload. Restoring or reading an
off-host copy therefore needs the master key, which has to be backed up separately from the VM.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import posixpath
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.adapters.base import AdapterError
from app.adapters.ssh import (
    _ALLOWED_ENCRYPTION_ALGS,
    _ALLOWED_HOST_KEY_ALGS,
    _ALLOWED_KEX_ALGS,
    _ALLOWED_MAC_ALGS,
    _import_asyncssh,
    pinned_known_hosts,
)
from app.crypto import CryptoBox
from app.models import AccessPoint, BackupPolicy, ConfigBackup, utcnow
from app.services.backup_history import aware, get_policy
from app.settings import get_settings

logger = logging.getLogger("aruba-manager-exports")

MAGIC = b"ARUBAMGR-OFFHOST-1\n"
EXPORT_PURPOSE = "offhost-backup-export"
SECRET_PURPOSE = "export-target-secret"
FORMAT_NAME = "aruba-manager-offhost-backup/1"
# Retry delays after consecutive failures; the last value repeats indefinitely.
RETRY_DELAYS = (timedelta(minutes=5), timedelta(minutes=15), timedelta(hours=1), timedelta(hours=4), timedelta(hours=12))
_TOTAL_TIMEOUT_SECONDS = 90.0
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_PATH_RE = re.compile(r"^[A-Za-z0-9._/@+~-]+$")
_USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_KEY_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}


class TargetError(AdapterError):
    """A problem with the off-host target. Never retried inside a job: the operator needs to see it."""

    code = "export_target_error"
    retryable = False


@dataclass
class TargetConfig:
    kind: str
    settings: dict[str, Any]
    secret: str | None = None


# --------------------------------------------------------------------------------------
# Validation of operator input
# --------------------------------------------------------------------------------------


def validate_host(host: str) -> str:
    host = (host or "").strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            raise ValueError("host must be a hostname or an IPv4 address") from None
        return host.lower()
    if address.version != 4:
        raise ValueError("only IPv4 addresses are supported; use a hostname for IPv6 hosts")
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        raise ValueError("host must not be a loopback, link-local, multicast, or reserved address")
    return str(address)


def _validate_path(value: str, *, absolute_required: bool) -> str:
    value = (value or "").strip()
    if not value or len(value) > 255 or not _PATH_RE.match(value):
        raise ValueError("path may contain only letters, digits and . _ / @ + ~ -")
    parts = value.split("/")
    if ".." in parts:
        raise ValueError("path must not contain '..'")
    if absolute_required and not value.startswith("/"):
        raise ValueError("path must be absolute")
    normalized = posixpath.normpath(value)
    if absolute_required and normalized == "/":
        raise ValueError("path must not be the filesystem root")
    return normalized


def parse_host_key(line: str):
    """Validate an OpenSSH public-key line and return (normalized line, sha256 fingerprint)."""
    asyncssh = _import_asyncssh()
    fields = (line or "").strip().split()
    if len(fields) < 2 or fields[0] not in _KEY_TYPES:
        raise ValueError("host key must be an OpenSSH public key line such as 'ssh-ed25519 AAAA...'")
    normalized = f"{fields[0]} {fields[1]}"
    try:
        key = asyncssh.import_public_key(normalized)
    except Exception as exc:
        raise ValueError("host key could not be parsed") from exc
    return normalized, key.get_fingerprint("sha256")


def validate_export_settings(kind: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Return normalized, non-secret settings for the target, or raise ValueError with a clear message."""
    if kind == "local":
        return {"path": _validate_path(str(raw.get("path") or ""), absolute_required=True)}
    if kind != "sftp":
        raise ValueError("kind must be 'sftp' or 'local'")
    try:
        port = 22 if raw.get("port") in (None, "") else int(raw["port"])
    except (TypeError, ValueError):
        raise ValueError("port must be a number") from None
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    username = str(raw.get("username") or "").strip()
    if not _USER_RE.match(username):
        raise ValueError("username may contain only letters, digits and . _ @ -")
    auth = str(raw.get("auth") or "password")
    if auth not in {"password", "key"}:
        raise ValueError("auth must be 'password' or 'key'")
    host_key_line, fingerprint = parse_host_key(str(raw.get("host_key_line") or ""))
    return {
        "host": validate_host(str(raw.get("host") or "")),
        "port": port,
        "username": username,
        "auth": auth,
        "remote_dir": _validate_path(str(raw.get("remote_dir") or "aruba-manager-backups"), absolute_required=False),
        "host_key_line": host_key_line,
        "host_key_fingerprint": fingerprint,
    }


def validate_export_secret(auth: str, secret: str) -> str:
    secret = (secret or "").strip("\r\n") if auth == "key" else (secret or "")
    if not secret:
        raise ValueError("a password or private key is required")
    if len(secret) > 16384:
        raise ValueError("secret is too long")
    if auth == "key":
        asyncssh = _import_asyncssh()
        try:
            asyncssh.import_private_key(secret)
        except Exception as exc:  # includes "passphrase required"
            raise ValueError("private key could not be read; it must be an unencrypted OpenSSH or PEM key") from exc
    return secret


def load_target(policy: BackupPolicy, box: CryptoBox | None = None) -> TargetConfig:
    if not policy.export_kind:
        raise TargetError("no off-host target is configured")
    secret = None
    if policy.export_secret_encrypted:
        secret = (box or CryptoBox()).decrypt(
            policy.export_secret_encrypted, purpose=SECRET_PURPOSE, object_id="default"
        ).decode("utf-8")
    return TargetConfig(kind=policy.export_kind, settings=dict(policy.export_settings or {}), secret=secret)


def encrypt_target_secret(secret: str, box: CryptoBox | None = None) -> bytes:
    return (box or CryptoBox()).encrypt(secret.encode("utf-8"), purpose=SECRET_PURPOSE, object_id="default")


# --------------------------------------------------------------------------------------
# Export format
# --------------------------------------------------------------------------------------


def export_object_name(backup: ConfigBackup) -> str:
    stamp = aware(backup.created_at).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}_{backup.id}.arubabak"


def build_export_blob(backup: ConfigBackup, ap: AccessPoint, configuration: str, box: CryptoBox | None = None) -> bytes:
    payload = {
        "format": FORMAT_NAME,
        "backup_id": backup.id,
        "created_at": aware(backup.created_at).isoformat(),
        "reason": backup.reason,
        "source_protocol": backup.source_protocol,
        "plaintext_sha256": backup.plaintext_sha256,
        "access_point": {
            "id": ap.id,
            "address": ap.address,
            "name": ap.name,
            "model": ap.model,
            "serial_number": ap.serial_number,
            "firmware_version": ap.firmware_version,
        },
        "configuration": configuration,
    }
    envelope = (box or CryptoBox()).encrypt(
        json.dumps(payload, separators=(",", ":")).encode("utf-8"), purpose=EXPORT_PURPOSE, object_id=backup.id
    )
    return MAGIC + backup.id.encode("ascii") + b"\n" + envelope


def decrypt_export(blob: bytes, box: CryptoBox | None = None) -> dict[str, Any]:
    if not blob.startswith(MAGIC):
        raise ValueError("not an Aruba Manager off-host backup")
    rest = blob[len(MAGIC):]
    backup_id, _, envelope = rest.partition(b"\n")
    payload = json.loads(
        (box or CryptoBox()).decrypt(envelope, purpose=EXPORT_PURPOSE, object_id=backup_id.decode("ascii"))
    )
    if hashlib.sha256(payload["configuration"].encode("utf-8")).hexdigest() != payload["plaintext_sha256"]:
        raise ValueError("off-host backup failed its integrity check")
    return payload


# --------------------------------------------------------------------------------------
# Targets
# --------------------------------------------------------------------------------------


async def _sftp_run(cfg: TargetConfig, name: str, data: bytes, remove_after: bool) -> str:
    asyncssh = _import_asyncssh()
    s, settings = cfg.settings, get_settings()
    kwargs: dict[str, Any] = dict(
        host=s["host"],
        port=int(s["port"]),
        username=s["username"],
        known_hosts=pinned_known_hosts(s["host"], int(s["port"]), s["host_key_line"]),
        agent_path=None,
        config=None,
        connect_timeout=settings.network_connect_timeout_seconds,
        login_timeout=settings.network_command_timeout_seconds,
        keepalive_interval=10,
        keepalive_count_max=2,
        kex_algs=_ALLOWED_KEX_ALGS,
        server_host_key_algs=_ALLOWED_HOST_KEY_ALGS,
        encryption_algs=_ALLOWED_ENCRYPTION_ALGS,
        mac_algs=_ALLOWED_MAC_ALGS,
        compression_algs=["none"],
        gss_kex=False,
        gss_auth=False,
        kbdint_auth=False,
    )
    if s["auth"] == "key":
        kwargs.update(client_keys=[asyncssh.import_private_key(cfg.secret or "")], password_auth=False, public_key_auth=True)
    else:
        kwargs.update(password=cfg.secret or "", client_keys=[], password_auth=True, public_key_auth=False)
    try:
        async with asyncssh.connect(**kwargs) as connection:
            async with connection.start_sftp_client() as sftp:
                remote_dir = s["remote_dir"]
                await sftp.makedirs(remote_dir, exist_ok=True)
                final = posixpath.join(remote_dir, name)
                partial = posixpath.join(remote_dir, f".{name}.part")
                async with sftp.open(partial, "wb") as handle:
                    await handle.write(data)
                if await sftp.exists(final):
                    await sftp.remove(final)
                await sftp.rename(partial, final)
                if remove_after:
                    await sftp.remove(final)
                return f"sftp://{s['host']}:{s['port']}/{final.lstrip('/')}"
    except asyncssh.HostKeyNotVerifiable:
        raise TargetError("the server's SSH host key does not match the pinned key; re-check and re-trust the target") from None
    except asyncssh.PermissionDenied:
        raise TargetError("the server rejected the username or credentials") from None
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        raise TargetError(f"SFTP transfer failed: {type(exc).__name__}: {str(exc)[:200]}") from None


def _local_put(cfg: TargetConfig, name: str, data: bytes, remove_after: bool) -> str:
    base = Path(cfg.settings["path"])
    try:
        base.mkdir(parents=True, exist_ok=True)
        partial, final = base / f".{name}.part", base / name
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(partial, final)
        if remove_after:
            final.unlink()
        return str(final)
    except OSError as exc:
        raise TargetError(
            f"cannot write to {base}: {exc.strerror or type(exc).__name__}. "
            "The worker container is read-only: mount a writable host directory at this path."
        ) from None


def put_object(cfg: TargetConfig, name: str, data: bytes, *, remove_after: bool = False) -> str:
    """Write one object to the target and return where it went. Raises TargetError."""
    if cfg.kind == "local":
        return _local_put(cfg, name, data, remove_after)
    if cfg.kind == "sftp":
        return asyncio.run(asyncio.wait_for(_sftp_run(cfg, name, data, remove_after), _TOTAL_TIMEOUT_SECONDS))
    raise TargetError(f"unsupported target kind {cfg.kind!r}")


def test_target(cfg: TargetConfig) -> str:
    """Write and remove a small object so the operator learns about problems before relying on it."""
    return put_object(cfg, f".aruba-manager-write-test-{uuid.uuid4().hex[:8]}", b"aruba-manager export target test\n", remove_after=True)


# --------------------------------------------------------------------------------------
# Sweep: push pending copies, retry failures with backoff
# --------------------------------------------------------------------------------------


def _delay(attempts: int) -> timedelta:
    return RETRY_DELAYS[min(max(attempts, 1), len(RETRY_DELAYS)) - 1]


def sweep_exports(db: Session, now: datetime | None = None, *, limit: int | None = None, box: CryptoBox | None = None) -> dict[str, int]:
    from app.services.backups import decrypt_backup  # local import: avoid a cycle at import time

    now = aware(now) or utcnow()
    cap = limit if limit is not None else get_settings().scheduler_max_exports_per_tick
    policy = get_policy(db)
    if not (policy.export_enabled and policy.export_kind):
        return {"exported": 0, "failed": 0}
    crypto = box or CryptoBox()
    try:
        cfg = load_target(policy, crypto)
    except Exception as exc:
        policy.export_last_error = f"target configuration unreadable: {type(exc).__name__}"
        db.commit()
        return {"exported": 0, "failed": 0}
    candidates = list(
        db.scalars(
            select(ConfigBackup)
            .where(
                ConfigBackup.export_status.in_(("pending", "failed")),
                or_(ConfigBackup.export_next_attempt_at.is_(None), ConfigBackup.export_next_attempt_at <= now),
            )
            .order_by(ConfigBackup.created_at.asc())
            .limit(cap)
        )
    )
    done = failed = 0
    for backup in candidates:
        try:
            ap = db.get(AccessPoint, backup.access_point_id)
            blob = build_export_blob(backup, ap, decrypt_backup(backup, crypto), crypto)
            backup.export_location = put_object(cfg, export_object_name(backup), blob)
            backup.export_status, backup.exported_at = "exported", now
            backup.export_error, backup.export_next_attempt_at = None, None
            backup.export_attempts += 1
            policy.export_last_success_at, policy.export_last_error = now, None
            done += 1
        except Exception as exc:
            backup.export_attempts += 1
            backup.export_status = "failed"
            backup.export_error = str(exc)[:500] if isinstance(exc, TargetError) else f"unexpected error: {type(exc).__name__}"
            backup.export_next_attempt_at = now + _delay(backup.export_attempts)
            policy.export_last_error = backup.export_error
            failed += 1
            logger.warning("off-host copy of backup %s failed: %s", backup.id, backup.export_error)
            if not isinstance(exc, TargetError):
                logger.exception("unexpected off-host export error")
        db.commit()
    return {"exported": done, "failed": failed}

