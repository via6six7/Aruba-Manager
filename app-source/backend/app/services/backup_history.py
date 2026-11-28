"""Backup policy, change attribution, fleet backup status, and the backup scheduler.

The scheduler does not run anything itself. Each worker tick enqueues ordinary ``backup`` jobs
for access points whose backup is due, so scheduled backups use exactly the same queue, retry,
audit, and failure handling as manual ones.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import (
    AccessPoint,
    BackupPolicy,
    ConfigBackup,
    Deployment,
    DeploymentTarget,
    Job,
    utcnow,
)
from app.services.audit import record_event
from app.services.config_text import config_digest, diff_configs
from app.services.jobs import enqueue_job
from app.settings import get_settings

logger = logging.getLogger("aruba-manager-backup-history")

# After a failed or unfinished scheduled attempt, try again after this long (never later than the interval).
RETRY_AFTER = timedelta(minutes=60)
# "Changed outside the manager" is reported on the dashboard for this long after it was seen.
EXTERNAL_CHANGE_WINDOW = timedelta(days=7)
# Access points the scheduler may back up: they have been trusted before and are not mid-onboarding.
SCHEDULABLE_STATUSES = {"online", "unreachable", "error"}
# The scheduler is reported stale when it has not ticked for this long while scheduling is enabled.
SCHEDULER_STALE_AFTER = timedelta(minutes=5)

_ACTIVE_JOB_TYPES = ("probe", "discover", "backup", "deploy", "rollback_deployment")
_ACTIVE_DEPLOYMENT_STATES = ("queued", "running", "rolling_back")


def aware(value: datetime | None) -> datetime | None:
    """SQLite hands back naive datetimes; PostgreSQL hands back aware ones. Treat naive as UTC."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def get_policy(db: Session) -> BackupPolicy:
    policy = db.get(BackupPolicy, "default")
    if policy is not None:
        return policy
    try:
        with db.begin_nested():
            db.add(BackupPolicy(id="default", export_settings={}))
            db.flush()
    except IntegrityError:  # another process created it first
        pass
    return db.get(BackupPolicy, "default")


# --------------------------------------------------------------------------------------
# Change attribution (runs for every backup, whatever triggered it)
# --------------------------------------------------------------------------------------


def _explained_by_manager(db: Session, ap_id: str, window_start: datetime, window_end: datetime) -> bool:
    """True if a manager deployment touched this AP during the window between two backups."""
    return bool(
        db.scalar(
            select(func.count(DeploymentTarget.id)).where(
                DeploymentTarget.access_point_id == ap_id,
                DeploymentTarget.change_started.is_(True),
                DeploymentTarget.started_at.is_not(None),
                DeploymentTarget.started_at <= window_end,
                or_(DeploymentTarget.finished_at.is_(None), DeploymentTarget.finished_at >= window_start),
            )
        )
    )


def analyze_new_backup(
    db: Session,
    *,
    ap: AccessPoint,
    backup: ConfigBackup,
    plaintext: str,
    crypto: CryptoBox | None = None,
) -> None:
    """Record the digest and, against the previous backup, whether and how the config changed.

    ``change_source``: baseline (first backup), unchanged, manager (a manager deployment finished
    on this AP since the previous backup), or external (it changed and no deployment explains it).
    A manager change and an external change inside the same window cannot be told apart.
    """
    from app.services.backups import decrypt_backup  # local import: backups.py calls this module

    box = crypto or CryptoBox()
    digest = config_digest(plaintext)
    backup.normalized_sha256 = digest
    previous = db.scalar(
        select(ConfigBackup)
        .where(
            ConfigBackup.access_point_id == ap.id,
            ConfigBackup.id != backup.id,
            ConfigBackup.created_at <= aware(backup.created_at),
        )
        .order_by(ConfigBackup.created_at.desc())
        .limit(1)
    )
    if previous is None:
        backup.change_source, backup.diff_added, backup.diff_removed = "baseline", 0, 0
        return
    previous_text: str | None = None
    previous_digest = previous.normalized_sha256
    if previous_digest is None:  # backup predates this feature: derive and remember its digest
        previous_text = decrypt_backup(previous, box)
        previous_digest = previous.normalized_sha256 = config_digest(previous_text)
    if previous_digest == digest:
        backup.change_source, backup.diff_added, backup.diff_removed = "unchanged", 0, 0
        return
    if previous_text is None:
        previous_text = decrypt_backup(previous, box)
    diff = diff_configs(previous_text, plaintext)
    backup.diff_added, backup.diff_removed = diff.added, diff.removed
    explained = _explained_by_manager(db, ap.id, aware(previous.created_at), aware(backup.created_at))
    backup.change_source = "manager" if explained else "external"
    if not explained:
        record_event(
            db,
            action="ap.config.changed_outside_manager",
            actor_user_id=None,
            object_type="config_backup",
            object_id=backup.id,
            details={
                "access_point_id": ap.id,
                "previous_backup_id": previous.id,
                "lines_added": diff.added,
                "lines_removed": diff.removed,
                "sections": [item["section"] for item in diff.sections[:20]],
            },
        )


def mark_for_off_host_copy(db: Session, backup: ConfigBackup) -> None:
    policy = db.get(BackupPolicy, "default")
    if policy is not None and policy.export_enabled and policy.export_kind:
        backup.export_status = "pending"
        backup.export_attempts = 0
        backup.export_next_attempt_at = None


# --------------------------------------------------------------------------------------
# Scheduling
# --------------------------------------------------------------------------------------


def schedulable(ap: AccessPoint) -> bool:
    trusted = ap.tls_trusted_at is not None or ap.ssh_trusted_at is not None
    return bool(ap.backup_enabled and trusted and ap.status in SCHEDULABLE_STATUSES)


def next_due_at(ap: AccessPoint, policy: BackupPolicy, now: datetime) -> datetime:
    """When this AP's next scheduled backup is due.

    A backup of any kind (manual, pre-deployment) restarts the interval, so the schedule never
    duplicates a backup that was just taken. A failed or unfinished attempt is retried sooner.
    """
    interval = timedelta(hours=policy.interval_hours)
    last_success = aware(ap.last_backup_at)
    attempted = aware(ap.backup_attempted_at)
    if attempted is not None and (last_success is None or attempted > last_success):
        return attempted + min(RETRY_AFTER, interval)
    anchor = last_success or attempted
    return anchor + interval if anchor is not None else now


def run_scheduler_tick(db: Session, now: datetime | None = None, *, max_enqueue: int | None = None) -> dict[str, Any]:
    """Enqueue backups that are due. Safe to call from several workers at once and to repeat."""
    now = aware(now) or utcnow()
    limit = max_enqueue if max_enqueue is not None else get_settings().scheduler_max_enqueue_per_tick
    policy = get_policy(db)
    enqueued: list[str] = []
    if policy.schedule_enabled:
        busy_jobs = set(
            db.scalars(
                select(Job.access_point_id).where(
                    Job.status.in_(("queued", "running")),
                    Job.job_type.in_(_ACTIVE_JOB_TYPES),
                    Job.access_point_id.is_not(None),
                )
            )
        )
        busy_deployments = set(
            db.scalars(
                select(DeploymentTarget.access_point_id)
                .join(Deployment, Deployment.id == DeploymentTarget.deployment_id)
                .where(Deployment.status.in_(_ACTIVE_DEPLOYMENT_STATES))
            )
        )
        # SKIP LOCKED on PostgreSQL: a second worker ticking at the same moment sees none of these rows.
        candidates = list(db.scalars(select(AccessPoint).with_for_update(skip_locked=True)))
        due = [
            (next_due_at(ap, policy, now), ap)
            for ap in candidates
            if schedulable(ap) and ap.id not in busy_jobs and ap.id not in busy_deployments
        ]
        due = [(when, ap) for when, ap in due if when <= now]
        due.sort(key=lambda item: item[0])  # most overdue first
        for _, ap in due[:limit]:
            enqueue_job(
                db,
                job_type="backup",
                access_point_id=ap.id,
                requested_by=None,
                payload={"reason": "scheduled"},
            )
            ap.backup_attempted_at = now
            enqueued.append(ap.id)
    policy.scheduler_last_tick_at = now
    db.commit()
    return {"enqueued": len(enqueued), "access_point_ids": enqueued, "schedule_enabled": bool(policy.schedule_enabled)}


# --------------------------------------------------------------------------------------
# Status for the API and dashboard
# --------------------------------------------------------------------------------------


def backup_status_rows(db: Session, now: datetime | None = None) -> list[dict[str, Any]]:
    now = aware(now) or utcnow()
    policy = get_policy(db)
    aps = list(db.scalars(select(AccessPoint).order_by(AccessPoint.name, AccessPoint.address)))
    failures: dict[str, tuple[datetime | None, str | None]] = {}
    for ap_id, finished, message in db.execute(
        select(Job.access_point_id, Job.finished_at, Job.error_message)
        .where(Job.job_type == "backup", Job.status == "failed", Job.access_point_id.is_not(None))
        .order_by(Job.finished_at.desc())
        .limit(5000)
    ):
        failures.setdefault(ap_id, (aware(finished), message))
    interval = timedelta(hours=policy.interval_hours)
    rows: list[dict[str, Any]] = []
    for ap in aps:
        last_success = aware(ap.last_backup_at)
        failed_at, failed_message = failures.get(ap.id, (None, None))
        if not ap.backup_enabled:
            state = "disabled"
        elif ap.tls_trusted_at is None and ap.ssh_trusted_at is None:
            state = "needs_trust"
        elif failed_at is not None and (last_success is None or failed_at > last_success):
            state = "failing"
        elif last_success is None:
            state = "never"
        elif policy.schedule_enabled and now - last_success > 2 * interval:
            state = "overdue"
        else:
            state = "ok"
        due = next_due_at(ap, policy, now) if policy.schedule_enabled and schedulable(ap) else None
        rows.append(
            {
                "access_point_id": ap.id,
                "name": ap.name,
                "address": ap.address,
                "backup_enabled": bool(ap.backup_enabled),
                "state": state,
                "last_success_at": last_success,
                "last_failure_at": failed_at if state == "failing" else None,
                "last_failure_message": failed_message if state == "failing" else None,
                "next_due_at": due,
            }
        )
    return rows


def backup_summary(db: Session, now: datetime | None = None) -> dict[str, Any]:
    now = aware(now) or utcnow()
    policy = get_policy(db)
    rows = backup_status_rows(db, now)
    failures_24h = int(
        db.scalar(
            select(func.count(Job.id)).where(
                Job.job_type == "backup", Job.status == "failed", Job.finished_at >= now - timedelta(hours=24)
            )
        )
        or 0
    )
    external = int(
        db.scalar(
            select(func.count(func.distinct(ConfigBackup.access_point_id))).where(
                ConfigBackup.change_source == "external",
                ConfigBackup.created_at >= now - EXTERNAL_CHANGE_WINDOW,
            )
        )
        or 0
    )
    last_tick = aware(policy.scheduler_last_tick_at)
    pending = int(db.scalar(select(func.count(ConfigBackup.id)).where(ConfigBackup.export_status == "pending")) or 0)
    failed = int(db.scalar(select(func.count(ConfigBackup.id)).where(ConfigBackup.export_status == "failed")) or 0)
    return {
        "last_success_at": aware(db.scalar(select(func.max(ConfigBackup.created_at)))),
        "failures_24h": failures_24h,
        "access_points_failing": sum(row["state"] == "failing" for row in rows),
        "access_points_overdue": sum(row["state"] == "overdue" for row in rows),
        "access_points_never_backed_up": sum(row["state"] == "never" for row in rows),
        "changed_outside_manager_7d": external,
        "scheduler": {
            "enabled": bool(policy.schedule_enabled),
            "interval_hours": policy.interval_hours,
            "last_tick_at": last_tick,
            "stale": bool(
                policy.schedule_enabled and (last_tick is None or now - last_tick > SCHEDULER_STALE_AFTER)
            ),
        },
        "off_host": {
            "enabled": bool(policy.export_enabled),
            "kind": policy.export_kind,
            "pending": pending,
            "failed": failed,
            "last_success_at": aware(policy.export_last_success_at),
            "last_error": policy.export_last_error,
        },
    }
