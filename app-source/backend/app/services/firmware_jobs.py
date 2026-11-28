"""Previewing and queueing firmware upgrades (the worker does the upgrade; app/fwserver.py serves the image; firmware.py has the rules)."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccessPoint, ConfigBackup, FirmwareImage, Job
from app.platforms import assess_platform, identity_of
from app.services import firmware_library as fwlib
from app.services.audit import record_event
from app.services.firmware import Check, FirmwareError, upgrade_checks
from app.services.jobs import enqueue_job
from app.services.observations import load_observations
from app.services.settings_jobs import eligibility

MAX_TARGETS = 20
UNVALIDATED = Check(
    "unvalidated", "warn",
    "This application has not yet run a firmware upgrade on a real access point (its commands were read from an AP and tested against an imitation). The AP will "
    "download the image, install it and REBOOT; keep a console or physical access in reach for the first one.",
)


class FirmwareRequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def image_out(image: FirmwareImage) -> dict[str, Any]:
    return {"id": image.id, "filename": image.filename, "ap_class": image.ap_class, "version": image.version, "build": image.build, "size_bytes": image.size_bytes,
            "sha256": image.sha256, "notes": image.notes, "uploaded_by": image.uploaded_by, "created_at": image.created_at}


def ap_states(db: Session) -> list[dict[str, Any]]:
    rows = []
    for ap in db.scalars(select(AccessPoint).order_by(AccessPoint.name, AccessPoint.address)):
        reading = load_observations(db, ap.id).get("image")
        rows.append({
            "ap_id": ap.id, "name": ap.name, "address": ap.address, "model": ap.model, "status": ap.status, "firmware_version": ap.firmware_version,
            "eligibility": eligibility(ap),
            "image": None if reading is None else {"read_at": reading["collected_at"], "primary": reading.get("primary"), "backup": reading.get("backup"), "classes": reading.get("classes", [])},
        })
    return rows


def _targets(db: Session, image_id: str, ap_ids: list[str]) -> tuple[FirmwareImage, list[AccessPoint]]:
    image = db.get(FirmwareImage, image_id)
    if image is None:
        raise FirmwareRequestError(404, "firmware image not found")
    unique = list(dict.fromkeys(ap_ids))
    if not unique or len(unique) > MAX_TARGETS:
        raise FirmwareRequestError(422, f"choose from 1 to {MAX_TARGETS} access points")
    aps = []
    for ap_id in unique:
        ap = db.get(AccessPoint, ap_id)
        if ap is None:
            raise FirmwareRequestError(404, "an access point in the list no longer exists")
        aps.append(ap)
    return image, aps


def preview(db: Session, image_id: str, ap_ids: list[str]) -> dict[str, Any]:
    image, aps = _targets(db, image_id, ap_ids)
    server = fwlib.server_status()
    rows = []
    for ap in aps:
        state = eligibility(ap)
        reading = load_observations(db, ap.id).get("image")
        running = None if reading is None else {"primary": reading.get("primary"), "backup": reading.get("backup"), "classes": reading.get("classes", [])}
        has_backup = db.scalar(select(ConfigBackup.id).where(ConfigBackup.access_point_id == ap.id).limit(1)) is not None
        checks = upgrade_checks(image={"ap_class": image.ap_class, "version": image.version}, running=running, writable=state["writable"], writable_reason=state["reason"],
                                online=ap.status == "online", has_backup=has_backup, server_ready=server["ready"], server_reason=server["reason"])
        # The platform gate looks at the firmware release: an AP that is writable now may stop being so on the release it is about to get.
        if state["writable"]:
            after = assess_platform(ap.model, image.version, identity=identity_of(ap.device_data))
            if not after.write_eligible:
                checks.append(Check("read_only_after", "warn", f"After this upgrade the manager will treat this AP as READ-ONLY ({after.compatibility_status}): {after.compatibility_reason} "
                                    "Settings, wireless deployments and further upgrades would be refused for it until that release has been validated; its own CLI is unaffected."))
        checks.append(UNVALIDATED)
        rows.append({
            "ap_id": ap.id, "ap_name": ap.name, "address": ap.address, "model": ap.model, "running": None if running is None else running["primary"],
            "blocked": any(c.severity == "block" for c in checks), "checks": [{"code": c.code, "severity": c.severity, "text": c.text} for c in checks],
        })
    return {"image": image_out(image), "server": server, "targets": rows, "needs_acknowledgement": True}


def _refuse_if_busy(db: Session, ap_ids: list[str]) -> None:
    wanted = set(ap_ids)
    for job in db.scalars(select(Job).where(Job.job_type.in_(("firmware_upgrade", "settings_apply", "deploy")), Job.status.in_(("queued", "running")))):
        busy = {t["ap_id"] if isinstance(t, dict) else t for t in (job.payload or {}).get("targets", [])}
        if busy & wanted:
            raise FirmwareRequestError(409, "another change (settings, deployment or upgrade) for one of these access points is still queued or running")


def queue(db: Session, *, image_id: str, ap_ids: list[str], acknowledge: bool, actor: str) -> Job:
    out = preview(db, image_id, ap_ids)
    blocked = [f"{r['ap_name'] or r['address']}: " + "; ".join(c["text"] for c in r["checks"] if c["severity"] == "block") for r in out["targets"] if r["blocked"]]
    if blocked:
        raise FirmwareRequestError(409, " | ".join(blocked)[:900])
    if not acknowledge:
        raise FirmwareRequestError(409, "confirm that you have read the warnings: the access point will reboot and this upgrade path has not yet run on a real AP")
    _refuse_if_busy(db, ap_ids)
    image = db.get(FirmwareImage, image_id)
    if not fwlib.image_path(image).exists():
        raise FirmwareRequestError(409, "the image file is missing from the firmware volume: delete it and upload it again")
    targets = [{"ap_id": t["ap_id"]} for t in out["targets"]]
    job = enqueue_job(db, job_type="firmware_upgrade", access_point_id=targets[0]["ap_id"] if len(targets) == 1 else None, requested_by=actor,
                      payload={"image_id": image.id, "version": image.version, "targets": targets})
    record_event(db, action="firmware.upgrade.queued", actor_user_id=actor, object_type="job", object_id=job.id,
                 details={"image": image.filename, "version": image.version, "sha256": image.sha256, "access_points": [t["ap_id"] for t in targets]})
    return job
