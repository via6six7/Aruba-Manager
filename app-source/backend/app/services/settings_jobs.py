"""Previewing and queueing typed settings changes (see ap_settings for the commands and the worker for the transaction).

The preview works from each AP's newest *stored* backup, so it can say what would be sent without touching the AP; the worker plans
again from a live read, so a configuration that changed in between is never overwritten from stale data.
"""
from __future__ import annotations

import base64
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import AccessPoint, ConfigBackup, Job, new_id
from app.platforms import assess_platform, identity_of
from app.services import ap_settings
from app.services.audit import record_event
from app.services.backups import decrypt_backup
from app.services.jobs import enqueue_job

MAX_TARGETS = 20


class SettingsRequestError(Exception):
    """A request that cannot be queued; ``status`` is the HTTP status to answer with."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def eligibility(ap: AccessPoint) -> dict[str, Any]:
    """Whether settings may be written to this AP, and if not why. Writes use SSH and the same platform gate as SSID deployments."""
    assessment = assess_platform(ap.model, ap.firmware_version, identity=identity_of(ap.device_data))
    ssh_ready = bool(ap.capabilities.get("ssh_reachable") and ap.ssh_trusted_at and ap.ssh_host_key_line)
    if not assessment.write_eligible:
        return {"writable": False, "reason": f"writes to this platform are not enabled ({assessment.compatibility_status}): {assessment.compatibility_reason}"}
    if not ssh_ready:
        return {"writable": False, "reason": "settings are written over SSH, and this AP has no trusted SSH identity (trust it first)"}
    return {"writable": True, "reason": None}


def latest_configuration(db: Session, ap: AccessPoint) -> tuple[str | None, ConfigBackup | None]:
    backup = db.scalar(select(ConfigBackup).where(ConfigBackup.access_point_id == ap.id).order_by(ConfigBackup.created_at.desc()).limit(1))
    if backup is None:
        return None, None
    return decrypt_backup(backup), backup


def current_settings(db: Session, ap: AccessPoint) -> dict[str, Any]:
    configuration, backup = latest_configuration(db, ap)
    if configuration is None:
        raise SettingsRequestError(409, "this access point has no stored backup yet; take a backup first")
    return {
        "access_point": {"id": ap.id, "name": ap.name, "address": ap.address, "model": ap.model, "firmware_version": ap.firmware_version},
        "backup": {"id": backup.id, "created_at": backup.created_at, "reason": backup.reason},
        "eligibility": eligibility(ap),
        "settings": ap_settings.parse_current(configuration),
    }


def _load_targets(db: Session, group: str, ap_ids: list[str], values: dict) -> tuple[list[AccessPoint], dict]:
    if group not in ap_settings.GROUPS:
        raise SettingsRequestError(422, "unknown settings group")
    unique = list(dict.fromkeys(ap_ids))
    if not unique or len(unique) > MAX_TARGETS:
        raise SettingsRequestError(422, f"choose from 1 to {MAX_TARGETS} access points")
    try:
        cleaned = ap_settings.clean(group, values)
    except ap_settings.SettingsError as exc:
        raise SettingsRequestError(422, str(exc)) from None
    if group == "ap" and "name" in cleaned and len(unique) > 1:
        raise SettingsRequestError(422, "an AP name can only be set for one access point at a time (names must differ)")
    aps = []
    for ap_id in unique:
        ap = db.get(AccessPoint, ap_id)
        if ap is None:
            raise SettingsRequestError(404, "an access point in the list no longer exists")
        aps.append(ap)
    return aps, cleaned


def preview(db: Session, group: str, ap_ids: list[str], values: dict) -> dict[str, Any]:
    aps, cleaned = _load_targets(db, group, ap_ids, values)
    rows = []
    for ap in aps:
        row: dict[str, Any] = {"ap_id": ap.id, "ap_name": ap.name, "address": ap.address, "eligibility": eligibility(ap)}
        configuration, backup = latest_configuration(db, ap)
        if configuration is None:
            row.update(changed=None, commands=[], warnings=[], unrestorable=[], note="no stored backup yet; a live read will be used when the change is applied")
        else:
            plan = ap_settings.plan(group, ap_settings.parse_current(configuration, reveal=True), cleaned)
            row.update(changed=plan.changed, commands=plan.shown, warnings=plan.warnings, unrestorable=plan.unrestorable,
                       note=None if plan.changed else "this AP already has these values (as of its newest backup)", based_on_backup=backup.created_at)
        rows.append(row)
    return {"group": group, "targets": rows, "needs_acknowledgement": any(r.get("unrestorable") for r in rows)}


def queue_apply(db: Session, *, group: str, ap_ids: list[str], values: dict, acknowledge: bool, actor: str) -> Job:
    aps, cleaned = _load_targets(db, group, ap_ids, values)
    blocked = [f"{ap.name or ap.address}: {e['reason']}" for ap in aps if not (e := eligibility(ap))["writable"]]
    if blocked:
        raise SettingsRequestError(409, "; ".join(blocked)[:600])
    plans = preview(db, group, [ap.id for ap in aps], values)
    if plans["needs_acknowledgement"] and not acknowledge:
        raise SettingsRequestError(409, "this change removes something that cannot be restored (see the preview); confirm that you understand")
    _refuse_if_busy(db, [ap.id for ap in aps])
    public, secret = ap_settings.secrets_of(group, cleaned)
    job_id = new_id()
    payload: dict[str, Any] = {"mode": "apply", "group": group, "desired": public, "targets": [{"ap_id": ap.id} for ap in aps]}
    if secret and any(secret.values()):
        blob = CryptoBox().encrypt(json.dumps(secret).encode("utf-8"), purpose="settings-secrets", object_id=job_id)
        payload["secrets_enc"] = base64.b64encode(blob).decode("ascii")
    job = Job(id=job_id, job_type="settings_apply", access_point_id=aps[0].id if len(aps) == 1 else None, requested_by=actor, payload=payload)
    db.add(job)
    db.flush()
    record_event(db, action="settings.queued", actor_user_id=actor, object_type="job", object_id=job.id,
                 details={"group": group, "access_points": [ap.id for ap in aps], "values": public})
    return job


def queue_undo(db: Session, *, job_id: str, actor: str) -> Job:
    source = db.get(Job, job_id)
    if source is None or source.job_type != "settings_apply" or (source.payload or {}).get("mode") != "apply":
        raise SettingsRequestError(404, "settings change not found")
    if source.status not in ("succeeded", "failed"):
        raise SettingsRequestError(409, "that change has not finished")
    group = str(source.payload.get("group"))
    targets = [
        {"ap_id": t["ap_id"], "backup_id": t["pre_backup_id"]}
        for t in (source.result or {}).get("targets", [])
        if t.get("status") == "applied" and t.get("pre_backup_id")
    ]
    if not targets:
        raise SettingsRequestError(409, "nothing in that change was applied, so there is nothing to undo")
    for target in targets:
        ap = db.get(AccessPoint, target["ap_id"])
        if ap is None:
            raise SettingsRequestError(409, "an access point of that change no longer exists")
        state = eligibility(ap)
        if not state["writable"]:
            raise SettingsRequestError(409, f"{ap.name or ap.address}: {state['reason']}")
    _refuse_if_busy(db, [t["ap_id"] for t in targets])
    job = enqueue_job(db, job_type="settings_apply", access_point_id=targets[0]["ap_id"] if len(targets) == 1 else None, requested_by=actor,
                      payload={"mode": "undo", "group": group, "undo_of": source.id, "targets": targets})
    record_event(db, action="settings.undo.queued", actor_user_id=actor, object_type="job", object_id=job.id, details={"group": group, "undo_of": source.id})
    return job


def _refuse_if_busy(db: Session, ap_ids: list[str]) -> None:
    wanted = set(ap_ids)
    for job in db.scalars(select(Job).where(Job.job_type == "settings_apply", Job.status.in_(("queued", "running")))):
        busy = {t["ap_id"] if isinstance(t, dict) else t for t in (job.payload or {}).get("targets", [])}
        if busy & wanted:
            raise SettingsRequestError(409, "another settings change for one of these access points is still queued or running")
