from __future__ import annotations

import hashlib
import logging

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import AccessPoint, ConfigBackup, new_id
from app.settings import get_settings

logger = logging.getLogger("aruba-manager-backups")


def create_backup(
    db: Session,
    *,
    ap: AccessPoint,
    configuration: str,
    source_protocol: str,
    reason: str,
    created_by: str | None,
    crypto: CryptoBox | None = None,
) -> ConfigBackup:
    box = crypto or CryptoBox()
    plaintext = configuration.encode("utf-8")
    backup_id = new_id()
    encrypted_payload = box.encrypt(
        plaintext, purpose="configuration-backup", object_id=backup_id
    )
    backup = ConfigBackup(
        id=backup_id,
        access_point_id=ap.id,
        plaintext_sha256=hashlib.sha256(plaintext).hexdigest(),
        plaintext_size=len(plaintext),
        source_protocol=source_protocol,
        reason=reason,
        created_by=created_by,
        payload_encrypted=encrypted_payload,
    )
    db.add(backup)
    db.flush()
    # Change attribution and off-host marking are best effort: a problem in them must never
    # cost the operator the backup itself, so they run in a savepoint and failures are logged.
    try:
        from app.services.backup_history import analyze_new_backup, mark_for_off_host_copy

        with db.begin_nested():
            analyze_new_backup(db, ap=ap, backup=backup, plaintext=configuration, crypto=box)
            mark_for_off_host_copy(db, backup)
    except Exception:
        logger.exception("backup %s was stored but its change analysis failed", backup_id)
    return backup


def decrypt_backup(backup: ConfigBackup, crypto: CryptoBox | None = None) -> str:
    box = crypto or CryptoBox()
    plaintext = box.decrypt(
        backup.payload_encrypted, purpose="configuration-backup", object_id=backup.id
    )
    if hashlib.sha256(plaintext).hexdigest() != backup.plaintext_sha256:
        raise RuntimeError("backup integrity check failed")
    return plaintext.decode("utf-8")


def enforce_retention(db: Session, ap_id: str) -> None:
    keep = get_settings().backup_retention_per_ap
    ids = list(
        db.scalars(
            select(ConfigBackup.id)
            .where(ConfigBackup.access_point_id == ap_id)
            .order_by(ConfigBackup.created_at.desc())
            .offset(keep)
        )
    )
    if ids:
        db.execute(delete(ConfigBackup).where(ConfigBackup.id.in_(ids)))
