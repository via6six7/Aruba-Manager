"""Storing, listing and opening support bundles, and the per-AP diagnostics overview."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import AccessPoint, DiagnosticBundle, Job, new_id, utcnow
from app.services.backup_history import backup_status_rows
from app.services.diagnostics import (
    bundle_state,
    command_summary,
    health_findings,
    pack_bundle,
    unpack_bundle,
    worst_severity,
)
from app.settings import get_settings

PURPOSE = "diagnostic-bundle"
ACTIVE_JOB_STATUSES = ("queued", "running")


def store_bundle(
    db: Session,
    *,
    ap: AccessPoint,
    profile: str,
    protocol: str,
    sections: list[dict],
    created_by: str | None,
    crypto: CryptoBox | None = None,
) -> DiagnosticBundle:
    """Encrypt and save a collection. The caller decides whether anything useful was collected."""
    box = crypto or CryptoBox()
    bundle_id = new_id()
    created = utcnow()
    packed = pack_bundle(
        meta={
            "ap_name": ap.name,
            "ap_address": ap.address,
            "model": ap.model,
            "firmware_version": ap.firmware_version,
            "collected_at": (created if created.tzinfo else created.replace(tzinfo=timezone.utc)).isoformat(timespec="seconds"),
            "profile": profile,
            "protocol": protocol,
        },
        sections=sections,
    )
    encrypted = box.encrypt(packed, purpose=PURPOSE, object_id=bundle_id)
    bundle = DiagnosticBundle(
        id=bundle_id,
        access_point_id=ap.id,
        profile=profile,
        state=bundle_state(sections),
        source_protocol=protocol,
        model=ap.model,
        firmware_version=ap.firmware_version,
        commands=command_summary(sections),
        payload_encrypted=encrypted,
        plaintext_size=sum(int(item.get("bytes") or 0) for item in sections),
        stored_size=len(encrypted),
        payload_sha256=hashlib.sha256(packed).hexdigest(),
        created_by=created_by,
        created_at=created,
    )
    db.add(bundle)
    db.flush()
    return bundle


def load_document(bundle: DiagnosticBundle, crypto: CryptoBox | None = None) -> dict:
    box = crypto or CryptoBox()
    packed = box.decrypt(bundle.payload_encrypted, purpose=PURPOSE, object_id=bundle.id)
    if hashlib.sha256(packed).hexdigest() != bundle.payload_sha256:
        raise ValueError("diagnostic bundle failed its integrity check")
    return unpack_bundle(packed)


def enforce_bundle_retention(db: Session, ap_id: str) -> None:
    keep = get_settings().diagnostic_retention_per_ap
    stale = list(
        db.scalars(
            select(DiagnosticBundle.id)
            .where(DiagnosticBundle.access_point_id == ap_id)
            .order_by(DiagnosticBundle.created_at.desc())
            .offset(keep)
        )
    )
    if stale:
        db.execute(delete(DiagnosticBundle).where(DiagnosticBundle.id.in_(stale)))


def bundle_summary(bundle: DiagnosticBundle) -> dict[str, Any]:
    return {
        "id": bundle.id,
        "access_point_id": bundle.access_point_id,
        "profile": bundle.profile,
        "state": bundle.state,
        "source_protocol": bundle.source_protocol,
        "model": bundle.model,
        "firmware_version": bundle.firmware_version,
        "commands": list(bundle.commands or []),
        "plaintext_size": bundle.plaintext_size,
        "stored_size": bundle.stored_size,
        "created_by": bundle.created_by,
        "created_at": bundle.created_at,
    }


def active_collection(db: Session, ap_id: str) -> Job | None:
    """A diagnostics job for this AP that has not finished (so a second click does not pile onto the AP)."""
    return db.scalar(
        select(Job).where(
            Job.job_type == "diagnostics", Job.access_point_id == ap_id, Job.status.in_(ACTIVE_JOB_STATUSES)
        )
    )


def overview(db: Session, now: datetime | None = None) -> list[dict[str, Any]]:
    """Per access point: health findings, the newest bundle, and any collection in progress."""
    backup_rows = {row["access_point_id"]: row for row in backup_status_rows(db, now)}
    latest: dict[str, DiagnosticBundle] = {}
    for bundle in db.scalars(select(DiagnosticBundle).order_by(DiagnosticBundle.created_at.desc()).limit(5000)):
        latest.setdefault(bundle.access_point_id, bundle)
    running = {
        ap_id: (job_id, status)
        for ap_id, job_id, status in db.execute(
            select(Job.access_point_id, Job.id, Job.status).where(
                Job.job_type == "diagnostics", Job.status.in_(ACTIVE_JOB_STATUSES), Job.access_point_id.is_not(None)
            )
        )
    }
    rows: list[dict[str, Any]] = []
    for ap in db.scalars(select(AccessPoint).order_by(AccessPoint.name, AccessPoint.address)):
        backup = backup_rows.get(ap.id) or {}
        device_data = ap.device_data if isinstance(ap.device_data, dict) else {}
        found = health_findings(
            status=ap.status,
            last_error=ap.last_error,
            last_seen_at=ap.last_seen_at,
            identity=device_data.get("identity"),
            assessment_status=ap.compatibility_status,
            assessment_reason=ap.compatibility_reason,
            backup_enabled=bool(ap.backup_enabled),
            backup_state=backup.get("state"),
            backup_message=backup.get("last_failure_message"),
            has_trusted_protocol=backup.get("state") != "needs_trust",
            now=now,
        )
        newest = latest.get(ap.id)
        rows.append(
            {
                "access_point_id": ap.id,
                "name": ap.name,
                "address": ap.address,
                "model": ap.model,
                "firmware_version": ap.firmware_version,
                "status": ap.status,
                "last_seen_at": ap.last_seen_at,
                "worst": worst_severity(found),
                "findings": [item.as_dict() for item in found],
                "last_bundle": bundle_summary(newest) if newest else None,
                "collecting": (
                    {"job_id": running[ap.id][0], "status": running[ap.id][1]} if ap.id in running else None
                ),
            }
        )
    return rows
