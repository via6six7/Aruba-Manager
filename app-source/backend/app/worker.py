from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.adapters.aruba_instant import ArubaInstantRestAdapter, ArubaInstantSSHAdapter
from app.adapters.base import AdapterError, CollectSpec, DeviceAuthenticationError, DeviceIdentityMismatch, DeviceProtocolError, FirmwareFailed, SettingsFailed
from app.adapters.parsers import get_ssid_profile, parse_wlans
from app.adapters.rest import probe_rest_identity
from app.adapters.ssh import factory_first_login, probe_ssh_identity, run_ssh_commands
from app.crypto import CryptoBox
from app.database import SessionLocal
from app.models import (
    AccessPoint,
    ConfigBackup,
    CredentialProfile,
    Deployment,
    DeploymentTarget,
    FirmwareImage,
    Job,
    ManagedSSIDAssignment,
    new_id,
)
from app.platforms import (
    apply_assessment_to_access_point,
    assess_platform,
    identity_of,
    profile_compatibility,
)
from app.services.audit import record_event
from app.services import ap_settings
from app.services import firmware_library as fwlib
from app.services.firmware import compare_versions, parse_image_version, parse_upgrade_info
from app.services.backups import create_backup, decrypt_backup, enforce_retention
from app.services.backup_history import get_policy, run_scheduler_tick
from app.services.diagnostic_bundles import enforce_bundle_retention, store_bundle
from app.services.diagnostics import MAX_BUNDLE_BYTES, MAX_COLLECT_SECONDS, profile_commands
from app.services.exports import load_target, sweep_exports, test_target
from app.services.observations import analyze_clients, parse_summary_facts, store_observation
from app.schemas import CredentialProfileCreate
from app.services.credentials import create_profile, decrypt_password
from app.services.factory import device_login_profile_name, generate_device_password
from app.services.netconfig import auth_server_defined
from app.services.jobs import enqueue_job
from app.settings import get_settings
from app.wlan import dialect_for, needs_ssh, state_hash, verify_profile_state


logging.basicConfig(
    level=getattr(logging, get_settings().log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("aruba-manager-worker")
settings = get_settings()


def claim_job(db: Session) -> Job | None:
    now = datetime.now(timezone.utc)
    with db.begin():
        job = db.scalar(
            select(Job)
            .where(Job.status == "queued", Job.not_before <= now)
            .order_by(Job.created_at.asc())
            .with_for_update(skip_locked=True)
            .limit(1)
        )
        if job:
            job.status = "running"
            job.started_at = now
            job.attempts += 1
    return job


def recover_stale_jobs(
    db: Session,
    *,
    now: datetime | None = None,
    stale_minutes: int | None = None,
    max_attempts: int | None = None,
) -> int:
    """Recover work left in ``running`` after a worker interruption.

    Read-only jobs can simply run again. Deployment jobs persist each target's
    stage before and after a device mutation, so their handler first reconciles
    any interrupted target against live configuration and either completes it
    or rolls it back before processing another target.
    """

    current = now or datetime.now(timezone.utc)
    stale_after = stale_minutes if stale_minutes is not None else settings.worker_stale_minutes
    attempts_limit = max_attempts if max_attempts is not None else settings.worker_max_attempts
    cutoff = current - timedelta(minutes=stale_after)
    recovered = 0
    with db.begin():
        jobs = list(
            db.scalars(
                select(Job)
                .where(
                    Job.status == "running",
                    Job.started_at.is_not(None),
                    Job.started_at < cutoff,
                )
                .order_by(Job.started_at.asc())
                .with_for_update(skip_locked=True)
            )
        )
        for job in jobs:
            firmware = job.job_type == "firmware_upgrade"
            if firmware and current - job.started_at < timedelta(minutes=settings.firmware_upgrade_timeout_minutes + 15):
                continue          # an upgrade legitimately runs for a long time: only give up on it well after its own time limit
            recovered += 1
            ap = db.get(AccessPoint, job.access_point_id) if job.access_point_id else None
            if firmware:
                # NEVER requeued: sending an upgrade twice is not safe. The AP's real state must be read before anyone tries again.
                job.status = "failed"
                job.finished_at = current
                job.error_code = "worker_interrupted"
                job.error_message = "the worker stopped during a firmware upgrade; the AP's state is unknown: read its image (Refresh) before trying again"
                if ap:
                    ap.last_error = job.error_message
                record_event(db, action="job.stale_recovered", actor_user_id=None, object_type="job", object_id=job.id, success=False,
                             details={"outcome": "failed", "attempts": job.attempts, "job_type": job.job_type})
                continue
            if job.attempts < attempts_limit:
                job.status = "queued"
                job.not_before = current
                job.started_at = None
                job.error_code = "worker_interrupted"
                job.error_message = "worker interruption detected; job safely requeued"
                if ap:
                    ap.status = "retrying"
                    ap.last_error = job.error_message
                outcome = "requeued"
            else:
                job.status = "failed"
                job.finished_at = current
                job.error_code = "worker_interrupted"
                job.error_message = "worker interruption detected after maximum attempts"
                if ap:
                    ap.status = "error"
                    ap.last_error = job.error_message
                outcome = "failed"
            record_event(
                db,
                action="job.stale_recovered",
                actor_user_id=None,
                object_type="job",
                object_id=job.id,
                success=outcome == "requeued",
                details={"outcome": outcome, "attempts": job.attempts, "job_type": job.job_type},
            )
    return recovered


def _load_ap(db: Session, ap_id: str | None) -> AccessPoint:
    if not ap_id:
        raise RuntimeError("job does not reference an access point")
    ap = db.scalar(
        select(AccessPoint)
        .options(joinedload(AccessPoint.credential_profile))
        .where(AccessPoint.id == ap_id)
    )
    if not ap:
        raise RuntimeError("access point no longer exists")
    return ap


def _probe_job(db: Session, job: Job) -> dict:
    ap = _load_ap(db, job.access_point_id)
    profile = ap.credential_profile
    rest = probe_rest_identity(ap.address, profile.rest_port, profile.rest_tls_mode)
    ssh = probe_ssh_identity(ap.address, profile.ssh_port)

    pending: dict[str, str] = {}
    previous: dict[str, str] = {}
    identity_mismatch = False
    now = datetime.now(timezone.utc)
    if rest.reachable and rest.fingerprint_sha256:
        changed = bool(
            ap.tls_trusted_at
            and ap.tls_fingerprint_sha256
            and ap.tls_fingerprint_sha256 != rest.fingerprint_sha256
        )
        if changed and not (profile.rest_tls_mode == "strict" and rest.strict_valid):
            previous["rest_fingerprint_sha256"] = ap.tls_fingerprint_sha256 or ""
            pending["rest_fingerprint_sha256"] = rest.fingerprint_sha256
            ap.tls_trusted_at = None
            identity_mismatch = True
        ap.tls_fingerprint_sha256 = rest.fingerprint_sha256
        ap.tls_subject = rest.subject
        ap.tls_issuer = rest.issuer
        if profile.rest_tls_mode == "strict" and rest.strict_valid:
            ap.tls_trusted_at = now

    if ssh.reachable and ssh.fingerprint:
        changed = bool(
            ap.ssh_trusted_at
            and ap.ssh_host_key_fingerprint
            and ap.ssh_host_key_fingerprint != ssh.fingerprint
        )
        if changed:
            previous["ssh_host_key_fingerprint"] = ap.ssh_host_key_fingerprint or ""
            pending["ssh_host_key_fingerprint"] = ssh.fingerprint
            ap.ssh_trusted_at = None
            identity_mismatch = True
        ap.ssh_host_key_fingerprint = ssh.fingerprint
        ap.ssh_host_key_line = ssh.host_key_line

    ap.capabilities = {
        **(ap.capabilities or {}),
        "rest_reachable": rest.reachable,
        "rest_strict_valid": rest.strict_valid,
        "ssh_reachable": ssh.reachable,
        "ssh_host_key_algorithm": ssh.algorithm,
    }
    ap.device_data = {
        **(ap.device_data or {}),
        "probe": {
            "rest_error": rest.error,
            "ssh_error": ssh.error,
            "rest_not_before": rest.not_before,
            "rest_not_after": rest.not_after,
            "pending_identity": pending,
            "previous_identity": previous,
        },
    }

    if identity_mismatch:
        ap.status = "identity_mismatch"
        ap.last_error = "device identity changed; administrator review required"
    elif not rest.reachable and not ssh.reachable:
        ap.status = "unreachable"
        ap.last_error = "neither Aruba REST nor SSH was reachable"
    else:
        try:
            selected_protocol = _select_protocol(ap, profile)
        except DeviceIdentityMismatch:
            selected_protocol = None
        if selected_protocol is not None:
            ap.status = "queued"
            enqueue_job(
                db,
                job_type="discover",
                access_point_id=ap.id,
                requested_by=job.requested_by,
                payload={"trigger": "trusted-identity-probe", "protocol": selected_protocol},
            )
        else:
            ap.status = "awaiting_trust"
        ap.last_error = None

    record_event(
        db,
        action="ap.identity.probed",
        actor_user_id=job.requested_by,
        object_type="access_point",
        object_id=ap.id,
        success=not identity_mismatch,
        details={
            "rest_reachable": rest.reachable,
            "ssh_reachable": ssh.reachable,
            "identity_mismatch": identity_mismatch,
            "previous_identity": previous,
            "pending_identity": pending,
        },
    )
    return {
        "rest_reachable": rest.reachable,
        "rest_fingerprint_sha256": rest.fingerprint_sha256,
        "ssh_reachable": ssh.reachable,
        "ssh_host_key_fingerprint": ssh.fingerprint,
        "status": ap.status,
    }


def _select_protocol(ap: AccessPoint, profile: CredentialProfile) -> str:
    if profile.rest_tls_mode == "strict":
        rest_ready = bool(
            ap.capabilities.get("rest_reachable")
            and ap.capabilities.get("rest_strict_valid")
        )
    else:
        rest_ready = bool(ap.capabilities.get("rest_reachable") and ap.tls_trusted_at)
    ssh_ready = bool(ap.capabilities.get("ssh_reachable") and ap.ssh_trusted_at)
    if profile.preferred_protocol == "rest":
        if not rest_ready:
            raise DeviceIdentityMismatch("REST identity is not trusted or REST is unavailable")
        return "rest"
    if profile.preferred_protocol == "ssh":
        if not ssh_ready:
            raise DeviceIdentityMismatch("SSH identity is not trusted or SSH is unavailable")
        return "ssh"
    if rest_ready:
        return "rest"
    if ssh_ready:
        return "ssh"
    raise DeviceIdentityMismatch("no trusted management protocol is available")


def _adapter(ap: AccessPoint, profile: CredentialProfile, protocol: str, password: str):
    if protocol == "rest":
        return ArubaInstantRestAdapter(
            address=ap.address,
            port=profile.rest_port,
            username=profile.username,
            password=password,
            tls_mode=profile.rest_tls_mode,
            expected_fingerprint=ap.tls_fingerprint_sha256,
        )
    return ArubaInstantSSHAdapter(
        address=ap.address,
        port=profile.ssh_port,
        username=profile.username,
        password=password,
        expected_host_key_line=ap.ssh_host_key_line,
        dialect=dialect_for(ap.os_family),
    )


def _discover_job(db: Session, job: Job) -> dict:
    ap = _load_ap(db, job.access_point_id)
    profile = ap.credential_profile
    protocol = _select_protocol(ap, profile)
    password = decrypt_password(profile, CryptoBox())
    result = _adapter(ap, profile, protocol, password).discover()
    now = datetime.now(timezone.utc)

    ap.name = ap.name or result.name or f"AP-{ap.address}"
    ap.model = result.model
    ap.serial_number = result.serial_number
    ap.mac_address = result.mac_address
    ap.firmware_version = result.firmware_version
    ap.active_protocol = protocol
    ap.status = "online"
    ap.last_seen_at = now
    ap.last_error = None
    ap.capabilities = {
        **(ap.capabilities or {}),
        **result.capabilities,
    }
    assessment = assess_platform(
        result.model,
        result.firmware_version,
        identity=identity_of(result.device_data),
    )
    apply_assessment_to_access_point(ap, assessment)
    # The live summary facts go to their own admin-only table, not into device_data (which every role can read).
    summary_facts = result.device_data.pop("summary_facts", None)
    ap.device_data = {
        **(ap.device_data or {}),
        **result.device_data,
        "client_count": result.client_count,
        "wlans": result.wlans,
    }
    if summary_facts and (summary_facts.get("pairs") or summary_facts.get("tables")):
        store_observation(db, ap, "summary", summary_facts, now)

    backup_id = None
    if result.configuration:
        backup = create_backup(
            db,
            ap=ap,
            configuration=result.configuration,
            source_protocol=protocol,
            reason="initial-discovery",
            created_by=job.requested_by,
        )
        enforce_retention(db, ap.id)
        ap.last_backup_at = now
        backup_id = backup.id

    record_event(
        db,
        action="ap.discovered",
        actor_user_id=job.requested_by,
        object_type="access_point",
        object_id=ap.id,
        details={
            "protocol": protocol,
            "backup_id": backup_id,
            "model": assessment.model,
            "compatibility_status": assessment.compatibility_status,
            "write_eligible": assessment.write_eligible,
            "platform_catalog_version": assessment.catalog_version,
        },
    )
    return {
        "protocol": protocol,
        "model": assessment.model,
        "firmware_version": result.firmware_version,
        "compatibility_status": assessment.compatibility_status,
        "compatibility_reason": assessment.compatibility_reason,
        "write_eligible": assessment.write_eligible,
        "platform_catalog_version": assessment.catalog_version,
        "backup_id": backup_id,
        "wlan_count": len(result.wlans),
        "client_count": result.client_count,
    }


_OBSERVE_SPECS = (
    CollectSpec("show summary", 30.0, 2 * 1024 * 1024),
    CollectSpec("show clients", 30.0, 4 * 1024 * 1024),
    CollectSpec("show image version", 30.0, 64 * 1024),
)


def _observe_job(db: Session, job: Job) -> dict:
    """Read `show summary`, `show clients` and `show image version` from one AP and keep the newest reading (read-only).

    A command the AP refuses is recorded rather than hidden: the clients reading then says so and keeps the AP's words.
    The job fails only when neither command produced output.
    """
    ap = _load_ap(db, job.access_point_id)
    profile = ap.credential_profile
    protocol = _select_protocol(ap, profile)
    password = decrypt_password(profile, CryptoBox())
    sections = {
        item["command"]: item
        for item in _adapter(ap, profile, protocol, password).collect(list(_OBSERVE_SPECS), total_limit=8 * 1024 * 1024, overall_timeout=120.0)
    }
    usable = {c: s for c, s in sections.items() if s["status"] in {"ok", "truncated"}}
    if not usable:
        first = next((s for s in sections.values() if s.get("message")), None)
        raise DeviceProtocolError(f"the AP returned neither command's output ({first['command']}: {first['message']})" if first else "no command ran")
    now = datetime.now(timezone.utc)
    result: dict = {"protocol": protocol}
    if "show summary" in usable:
        facts = parse_summary_facts(usable["show summary"]["output"])
        store_observation(db, ap, "summary", facts, now)
        result["summary_pairs"] = len(facts["pairs"])
    image = usable.get("show image version")
    if image is not None:
        parsed = parse_image_version(image["output"])
        if parsed["primary"] is not None or parsed["classes"]:
            store_observation(db, ap, "image", parsed, now)
            result["image_version"] = (parsed["primary"] or {}).get("version")
    clients = sections.get("show clients")
    if clients is not None:
        if clients["status"] in {"ok", "truncated"}:
            data = analyze_clients(clients["output"])
            data["status"] = clients["status"]
        else:
            data = {"parsed": False, "columns": [], "rows": [], "count": 0, "raw": clients.get("output") or "", "raw_truncated": False,
                    "status": clients["status"], "error": clients.get("message")}
        store_observation(db, ap, "clients", data, now)
        result["clients"] = data["count"]
        result["clients_parsed"] = data["parsed"]
    ap.last_seen_at = now
    record_event(
        db,
        action="ap.observed",
        actor_user_id=job.requested_by,
        object_type="access_point",
        object_id=ap.id,
        details={"protocol": protocol, "commands_ok": sorted(usable), **{k: v for k, v in result.items() if k != "protocol"}},
    )
    return result


def _backup_job(db: Session, job: Job) -> dict:
    ap = _load_ap(db, job.access_point_id)
    profile = ap.credential_profile
    protocol = _select_protocol(ap, profile)
    password = decrypt_password(profile, CryptoBox())
    configuration = _adapter(ap, profile, protocol, password).backup()
    if not configuration:
        raise RuntimeError("device returned an empty running configuration")
    backup = create_backup(
        db,
        ap=ap,
        configuration=configuration,
        source_protocol=protocol,
        reason=str(job.payload.get("reason") or "manual")[:64],
        created_by=job.requested_by,
    )
    enforce_retention(db, ap.id)
    ap.last_backup_at = datetime.now(timezone.utc)
    ap.last_seen_at = datetime.now(timezone.utc)
    ap.status = "online"
    ap.last_error = None
    record_event(
        db,
        action="ap.backup.created",
        actor_user_id=job.requested_by,
        object_type="config_backup",
        object_id=backup.id,
        details={"access_point_id": ap.id, "protocol": protocol},
    )
    return {"backup_id": backup.id, "sha256": backup.plaintext_sha256, "size": backup.plaintext_size}


def _diagnostics_job(db: Session, job: Job) -> dict:
    """Collect an allow-listed support bundle from one AP and store it encrypted.

    Commands are fixed by the requested profile (see ``services.diagnostics.COLLECTION_PROFILES``); the job
    payload carries only the profile name. A command that fails is recorded in the bundle and the others
    still run; the job itself fails only when nothing usable came back.
    """
    ap = _load_ap(db, job.access_point_id)
    profile_name = str(job.payload.get("profile") or "snapshot")
    specs = list(profile_commands(profile_name))
    credential_profile = ap.credential_profile
    protocol = _select_protocol(ap, credential_profile)
    password = decrypt_password(credential_profile, CryptoBox())
    # Stay well inside the stale-job window or the queue would re-run a collection that is still going.
    overall = float(max(60, min(MAX_COLLECT_SECONDS, settings.worker_stale_minutes * 60 - 90)))
    sections = _adapter(ap, credential_profile, protocol, password).collect(
        specs, total_limit=MAX_BUNDLE_BYTES, overall_timeout=overall
    )
    usable = [item for item in sections if item["status"] in {"ok", "truncated"}]
    if not usable:
        first = next((item for item in sections if item.get("message")), None)
        detail = f"{first['command']}: {first['message']}" if first else "no command ran"
        raise DeviceProtocolError(f"the AP returned no diagnostic output ({detail})")
    bundle = store_bundle(
        db, ap=ap, profile=profile_name, protocol=protocol, sections=sections, created_by=job.requested_by
    )
    enforce_bundle_retention(db, ap.id)
    now = datetime.now(timezone.utc)
    ap.last_seen_at = now
    ap.status = "online"
    ap.last_error = None
    record_event(
        db,
        action="ap.diagnostics.collected",
        actor_user_id=job.requested_by,
        object_type="diagnostic_bundle",
        object_id=bundle.id,
        details={
            "access_point_id": ap.id,
            "profile": profile_name,
            "protocol": protocol,
            "state": bundle.state,
            "commands_ok": len(usable),
            "commands_total": len(sections),
        },
    )
    return {
        "bundle_id": bundle.id,
        "profile": profile_name,
        "state": bundle.state,
        "commands_ok": len(usable),
        "commands_total": len(sections),
        "bytes": bundle.plaintext_size,
    }


# ---------------------------------------------------------------------------
# v0.1.4.5 capability-driven desired-state deployment engine
# ---------------------------------------------------------------------------


def _load_deployment(db: Session, deployment_id: str) -> Deployment:
    statement = (
        select(Deployment)
        .options(
            joinedload(Deployment.targets)
            .joinedload(DeploymentTarget.access_point)
            .joinedload(AccessPoint.credential_profile)
        )
        .where(Deployment.id == deployment_id)
    )
    deployment = db.execute(statement).unique().scalar_one_or_none()
    if not deployment:
        raise RuntimeError("deployment no longer exists")
    return deployment


def _deployment_secret(deployment: Deployment, box: CryptoBox) -> str | None:
    if deployment.secret_encrypted is None:
        return None
    return box.decrypt(
        deployment.secret_encrypted,
        purpose="deployment-profile-secret",
        object_id=deployment.id,
    ).decode("utf-8")


def _assignment_secret(assignment: ManagedSSIDAssignment, box: CryptoBox) -> str | None:
    if assignment.secret_encrypted is None:
        return None
    return box.decrypt(
        assignment.secret_encrypted,
        purpose="managed-ssid-secret",
        object_id=assignment.id,
    ).decode("utf-8")


def _target_previous_secret(target: DeploymentTarget, box: CryptoBox) -> str | None:
    if target.previous_secret_encrypted is None:
        return None
    return box.decrypt(
        target.previous_secret_encrypted,
        purpose="deployment-previous-secret",
        object_id=target.id,
    ).decode("utf-8")


def _encrypt_assignment_secret(assignment_id: str, secret: str | None, box: CryptoBox) -> bytes | None:
    if secret is None:
        return None
    return box.encrypt(
        secret.encode("utf-8"),
        purpose="managed-ssid-secret",
        object_id=assignment_id,
    )


def _encrypt_previous_secret(target_id: str, secret: str | None, box: CryptoBox) -> bytes | None:
    if secret is None:
        return None
    return box.encrypt(
        secret.encode("utf-8"),
        purpose="deployment-previous-secret",
        object_id=target_id,
    )


def _managed_assignment(db: Session, ap_id: str, profile_name: str) -> ManagedSSIDAssignment | None:
    return db.scalar(
        select(ManagedSSIDAssignment).where(
            ManagedSSIDAssignment.access_point_id == ap_id,
            ManagedSSIDAssignment.profile_name == profile_name,
        )
    )


def _device_context(target: DeploymentTarget, desired: dict | None = None):
    ap = target.access_point
    if ap is None:
        raise RuntimeError("deployment target access point no longer exists")
    assessment = assess_platform(ap.model, ap.firmware_version, identity=identity_of(ap.device_data))
    if not assessment.write_eligible:
        raise DeviceProtocolError(
            f"platform write blocked ({assessment.compatibility_status}): {assessment.compatibility_reason}"
        )
    if desired is not None:
        compatibility = profile_compatibility(assessment, desired)
        if not compatibility.compatible:
            raise DeviceProtocolError(
                f"platform/profile compatibility blocked ({compatibility.code}): {compatibility.reason}"
            )
    profile = ap.credential_profile
    protocol = _select_protocol(ap, profile)
    if protocol == "rest" and (needs_ssh(desired or {}) or needs_ssh(target.previous_state or {})):
        # WPA3 / Enhanced Open and the optional SSID options have a verified form over SSH only: use SSH, or refuse.
        if not (ap.capabilities.get("ssh_reachable") and ap.ssh_trusted_at and ap.ssh_host_key_line):
            raise DeviceProtocolError("this profile uses options that are only written over SSH, and this AP has no trusted SSH identity")
        protocol = "ssh"
    password = decrypt_password(profile, CryptoBox())
    return ap, protocol, _adapter(ap, profile, protocol, password)


def _safe_error(exc: Exception, *secrets: str | None) -> str:
    message = str(exc)[:1000] or exc.__class__.__name__
    for secret in secrets:
        if secret:
            message = message.replace(secret, "<redacted>")
    return message


def _create_device_backup(
    db: Session,
    *,
    ap: AccessPoint,
    protocol: str,
    configuration: str,
    reason: str,
    actor: str | None,
):
    if not configuration.strip():
        raise DeviceProtocolError("device returned an empty running configuration")
    backup = create_backup(
        db,
        ap=ap,
        configuration=configuration,
        source_protocol=protocol,
        reason=reason[:64],
        created_by=actor,
    )
    enforce_retention(db, ap.id)
    now = datetime.now(timezone.utc)
    ap.last_backup_at = now
    ap.last_seen_at = now
    ap.status = "online"
    ap.last_error = None
    return backup


def _upsert_assignment(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    desired: dict,
    secret: str | None,
    box: CryptoBox,
) -> ManagedSSIDAssignment:
    profile_name = str(desired["name"])
    assignment = _managed_assignment(db, target.access_point_id, profile_name)
    if assignment is None:
        assignment = ManagedSSIDAssignment(
            id=new_id(),
            access_point_id=target.access_point_id,
            wireless_profile_id=deployment.wireless_profile_id,
            profile_name=profile_name,
            profile_revision=deployment.profile_revision,
            desired_state=desired,
            state_hash=state_hash(desired),
            status="compliant",
        )
        db.add(assignment)
        db.flush()
    assignment.wireless_profile_id = deployment.wireless_profile_id
    assignment.profile_revision = deployment.profile_revision
    assignment.desired_state = desired
    assignment.state_hash = state_hash(desired)
    assignment.status = "compliant"
    assignment.last_verified_at = datetime.now(timezone.utc)
    assignment.secret_encrypted = _encrypt_assignment_secret(assignment.id, secret, box)
    return assignment


def _restore_assignment(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    previous: dict,
    secret: str | None,
    box: CryptoBox,
) -> None:
    profile_name = str(previous["name"])
    metadata = previous.get("_manager") or {}
    assignment = _managed_assignment(db, target.access_point_id, profile_name)
    if assignment is None:
        assignment = ManagedSSIDAssignment(
            id=new_id(),
            access_point_id=target.access_point_id,
            wireless_profile_id=str(metadata.get("wireless_profile_id") or deployment.wireless_profile_id),
            profile_name=profile_name,
            profile_revision=int(metadata.get("profile_revision") or deployment.profile_revision),
            desired_state={key: value for key, value in previous.items() if not key.startswith("_")},
            state_hash=str(metadata.get("state_hash") or state_hash(previous)),
            status="compliant",
        )
        db.add(assignment)
        db.flush()
    clean = {key: value for key, value in previous.items() if not key.startswith("_")}
    assignment.wireless_profile_id = str(metadata.get("wireless_profile_id") or deployment.wireless_profile_id)
    assignment.profile_revision = int(metadata.get("profile_revision") or deployment.profile_revision)
    assignment.desired_state = clean
    assignment.state_hash = str(metadata.get("state_hash") or state_hash(clean))
    assignment.status = "compliant"
    assignment.last_verified_at = datetime.now(timezone.utc)
    assignment.secret_encrypted = _encrypt_assignment_secret(assignment.id, secret, box)


def _finalize_target_success(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    configuration: str,
    protocol: str,
    actor: str | None,
    desired_secret: str | None,
    box: CryptoBox,
    backup_reason: str = "post-deployment",
) -> None:
    desired = dict(deployment.plan["profile"])
    actual = get_ssid_profile(configuration, str(desired["name"]))
    if deployment.operation == "apply":
        verification = verify_profile_state(desired, actual, strict=True)
        if not verification["matches"]:
            target.verification = verification
            raise DeviceProtocolError("post-change SSID verification failed")
    else:
        verification = {
            "matches": actual is None,
            "differences": [] if actual is None else [{"field": "profile", "expected": "absent", "actual": "present"}],
        }
        if actual is not None:
            target.verification = verification
            raise DeviceProtocolError("post-removal SSID verification failed")

    post = _create_device_backup(
        db,
        ap=target.access_point,
        protocol=protocol,
        configuration=configuration,
        reason=backup_reason,
        actor=actor,
    )
    target.post_backup_id = post.id
    target.verification = verification
    if deployment.operation == "apply":
        _upsert_assignment(
            db,
            deployment=deployment,
            target=target,
            desired=desired,
            secret=desired_secret,
            box=box,
        )
    else:
        assignment = _managed_assignment(db, target.access_point_id, str(desired["name"]))
        if assignment is not None:
            db.delete(assignment)
    target.status = "succeeded"
    target.error_code = None
    target.error_message = None
    target.finished_at = datetime.now(timezone.utc)
    target.access_point.device_data = {
        **(target.access_point.device_data or {}),
        "wlans": parse_wlans(configuration),
    }


def _reconcile_interrupted_target(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    actor: str | None,
    box: CryptoBox,
) -> bool:
    """Resolve a target which may have been mutated before a worker crash."""

    if target.status not in {"applying", "verifying"}:
        return False
    desired = dict(deployment.plan["profile"])
    ap, protocol, adapter = _device_context(target, desired)
    desired_secret = _deployment_secret(deployment, box)
    configuration = adapter.backup()
    actual = get_ssid_profile(configuration, str(desired["name"]))
    verification = (
        verify_profile_state(desired, actual, strict=True)
        if deployment.operation == "apply"
        else {"matches": actual is None, "differences": [] if actual is None else ["profile still present"]}
    )
    if verification["matches"]:
        _finalize_target_success(
            db,
            deployment=deployment,
            target=target,
            configuration=configuration,
            protocol=protocol,
            actor=actor,
            desired_secret=desired_secret,
            box=box,
            backup_reason="post-deployment-recovery",
        )
        db.commit()
        return True
    target.status = "failed"
    target.verification = verification
    target.error_code = "interrupted_change_unverified"
    target.error_message = "worker interruption left a change which did not match desired state"
    target.finished_at = datetime.now(timezone.utc)
    ap.last_error = target.error_message
    db.commit()
    return False


def _apply_target(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    actor: str | None,
    box: CryptoBox,
) -> None:
    if target.status in {"succeeded", "rolled_back", "skipped"}:
        return
    if target.status in {"applying", "verifying"}:
        if _reconcile_interrupted_target(
            db, deployment=deployment, target=target, actor=actor, box=box
        ):
            return
        raise DeviceProtocolError("interrupted target could not be reconciled")

    desired = dict(deployment.plan["profile"])
    desired_secret = _deployment_secret(deployment, box)
    target.status = "backing_up"
    target.started_at = target.started_at or datetime.now(timezone.utc)
    db.commit()

    ap, protocol, adapter = _device_context(target, desired)
    target.protocol = protocol
    configuration = adapter.backup()
    pre = _create_device_backup(
        db,
        ap=ap,
        protocol=protocol,
        configuration=configuration,
        reason="pre-deployment",
        actor=actor,
    )
    target.pre_backup_id = pre.id
    current = get_ssid_profile(configuration, str(desired["name"]))
    assignment = _managed_assignment(db, ap.id, str(desired["name"]))

    if deployment.operation == "apply":
        if current is not None and assignment is None:
            raise DeviceProtocolError("unmanaged SSID conflict detected during live preflight")
        if assignment is not None:
            compliance = verify_profile_state(assignment.desired_state, current)
            if not compliance["matches"]:
                assignment.status = "drifted"
                assignment.last_verified_at = datetime.now(timezone.utc)
                raise DeviceProtocolError("configuration drift detected during live preflight")
    else:
        if assignment is None:
            raise DeviceProtocolError("SSID is no longer manager-owned")
        compliance = verify_profile_state(assignment.desired_state, current)
        if not compliance["matches"]:
            assignment.status = "drifted"
            assignment.last_verified_at = datetime.now(timezone.utc)
            raise DeviceProtocolError("configuration drift detected during live preflight")

    if deployment.operation == "apply" and desired.get("security_mode") == "wpa2-enterprise":
        defined, known = auth_server_defined(configuration, desired.get("auth_server"))
        if not defined:
            # Checked against the configuration just read from the AP, before anything is written.
            raise DeviceProtocolError(
                f"the authentication server '{desired.get('auth_server')}' is not defined on this access point (it defines: {', '.join(known)})"
            )

    target.previous_profile_existed = current is not None
    if current is not None:
        previous = dict(current)
        if assignment is not None:
            previous["_manager"] = {
                "wireless_profile_id": assignment.wireless_profile_id,
                "profile_revision": assignment.profile_revision,
                "state_hash": assignment.state_hash,
            }
            previous_secret = _assignment_secret(assignment, box)
            target.previous_secret_encrypted = _encrypt_previous_secret(
                target.id, previous_secret, box
            )
        target.previous_state = previous
    else:
        target.previous_state = {}
        target.previous_secret_encrypted = None
    db.commit()  # mandatory backup and rollback data are durable before mutation

    target.change_started = True
    target.status = "applying"
    db.commit()
    if deployment.operation == "apply":
        adapter.apply_ssid(desired, desired_secret, previous_state=current)
    else:
        adapter.delete_ssid(str(desired["name"]))

    target.status = "verifying"
    db.commit()
    if settings.deployment_verify_delay_seconds:
        time.sleep(settings.deployment_verify_delay_seconds)
    post_configuration = adapter.backup()
    _finalize_target_success(
        db,
        deployment=deployment,
        target=target,
        configuration=post_configuration,
        protocol=protocol,
        actor=actor,
        desired_secret=desired_secret,
        box=box,
    )
    record_event(
        db,
        action="deployment.target.succeeded",
        actor_user_id=actor,
        object_type="deployment_target",
        object_id=target.id,
        details={
            "deployment_id": deployment.id,
            "access_point_id": ap.id,
            "operation": deployment.operation,
            "protocol": protocol,
        },
    )
    db.commit()


def _rollback_target(
    db: Session,
    *,
    deployment: Deployment,
    target: DeploymentTarget,
    actor: str | None,
    box: CryptoBox,
    strict_current: bool = False,
) -> bool:
    if target.status in {"rolled_back", "skipped"}:
        return True
    target.status = "rolling_back"
    db.commit()
    previous_secret = _target_previous_secret(target, box)
    desired_secret = _deployment_secret(deployment, box)
    try:
        ap, protocol, adapter = _device_context(target)
        profile_name = str(deployment.plan["profile"]["name"])
        desired = dict(deployment.plan["profile"])
        previous = (
            {
                key: value
                for key, value in target.previous_state.items()
                if not key.startswith("_")
            }
            if target.previous_profile_existed
            else None
        )

        # Always inspect live state before a rollback mutation.  This makes a
        # retried rollback idempotent and prevents a later/manual rollback from
        # overwriting changes made after the original deployment.
        rollback_running = adapter.backup()
        rollback_current = get_ssid_profile(rollback_running, profile_name)
        rollback_goal = (
            verify_profile_state(previous, rollback_current)
            if previous is not None
            else {
                "matches": rollback_current is None,
                "differences": (
                    []
                    if rollback_current is None
                    else [
                        {
                            "field": "profile",
                            "expected": "absent",
                            "actual": "present",
                        }
                    ]
                ),
            }
        )

        if not rollback_goal["matches"] and strict_current:
            deployment_result = (
                verify_profile_state(desired, rollback_current)
                if deployment.operation == "apply"
                else {
                    "matches": rollback_current is None,
                    "differences": (
                        []
                        if rollback_current is None
                        else [
                            {
                                "field": "profile",
                                "expected": "absent",
                                "actual": "present",
                            }
                        ]
                    ),
                }
            )
            if not deployment_result["matches"]:
                target.verification = {
                    "rollback_precondition": deployment_result,
                    "rollback_goal": rollback_goal,
                }
                raise DeviceProtocolError(
                    "rollback blocked because live SSID no longer matches "
                    "the deployment result"
                )

        mutated = False
        if target.previous_profile_existed:
            if previous is None:  # defensive; the persisted flag and state must agree
                raise DeviceProtocolError("rollback state is incomplete")
            if not rollback_goal["matches"]:
                adapter.apply_ssid(
                    previous,
                    previous_secret,
                    previous_state=rollback_current,
                )
                mutated = True
        elif rollback_current is not None:
            adapter.delete_ssid(profile_name)
            mutated = True
        if mutated and settings.deployment_verify_delay_seconds:
            time.sleep(settings.deployment_verify_delay_seconds)
        configuration = adapter.backup()
        actual = get_ssid_profile(configuration, profile_name)
        if target.previous_profile_existed:
            if previous is None:  # defensive; see above
                raise DeviceProtocolError("rollback state is incomplete")
            verification = verify_profile_state(previous, actual)
        else:
            verification = {
                "matches": actual is None,
                "differences": [] if actual is None else [{"field": "profile", "expected": "absent", "actual": "present"}],
            }
        if not verification["matches"]:
            raise DeviceProtocolError("rollback verification failed")
        backup = _create_device_backup(
            db,
            ap=ap,
            protocol=protocol,
            configuration=configuration,
            reason="rollback",
            actor=actor,
        )
        target.rollback_backup_id = backup.id
        target.verification = {"rollback": verification}
        if target.previous_profile_existed:
            _restore_assignment(
                db,
                deployment=deployment,
                target=target,
                previous=target.previous_state,
                secret=previous_secret,
                box=box,
            )
        else:
            assignment = _managed_assignment(
                db, target.access_point_id, profile_name
            )
            if assignment is not None:
                db.delete(assignment)
        target.status = "rolled_back"
        target.error_code = None
        target.error_message = None
        target.finished_at = datetime.now(timezone.utc)
        ap.device_data = {**(ap.device_data or {}), "wlans": parse_wlans(configuration)}
        record_event(
            db,
            action="deployment.target.rolled_back",
            actor_user_id=actor,
            object_type="deployment_target",
            object_id=target.id,
            details={"deployment_id": deployment.id, "access_point_id": ap.id},
        )
        db.commit()
        return True
    except Exception as exc:
        target.status = "failed"
        target.error_code = exc.code if isinstance(exc, AdapterError) else "rollback_failed"
        target.error_message = _safe_error(exc, previous_secret, desired_secret)
        target.finished_at = datetime.now(timezone.utc)
        record_event(
            db,
            action="deployment.target.rollback_failed",
            actor_user_id=actor,
            object_type="deployment_target",
            object_id=target.id,
            success=False,
            details={"deployment_id": deployment.id, "error_code": target.error_code},
        )
        db.commit()
        return False


def _rollback_changed_targets(
    db: Session,
    *,
    deployment: Deployment,
    actor: str | None,
    box: CryptoBox,
    manual: bool,
) -> bool:
    deployment.status = "rolling_back"
    db.commit()
    candidates = [
        target
        for target in deployment.targets
        if target.change_started
        and target.status not in {"pending", "skipped", "rolled_back"}
    ]
    all_ok = True
    for target in sorted(candidates, key=lambda item: item.order_index, reverse=True):
        # Manual rollback must never overwrite a profile that changed after the
        # deployment.  During automatic rollback the failed target may be in a
        # partial state, while targets that completed successfully must still
        # match the deployment result before we reverse them.
        strict_current = manual or target.status == "succeeded"
        if not _rollback_target(
            db,
            deployment=deployment,
            target=target,
            actor=actor,
            box=box,
            strict_current=strict_current,
        ):
            all_ok = False
    return all_ok


def process_deployment_job(db: Session, job: Job) -> dict:
    deployment_id = str(job.payload.get("deployment_id") or "")
    if not deployment_id:
        raise RuntimeError("deployment job omitted deployment_id")
    deployment = _load_deployment(db, deployment_id)
    box = CryptoBox()
    actor = job.requested_by or deployment.requested_by

    if job.job_type == "rollback_deployment":
        deployment.status = "rolling_back"
        deployment.started_at = deployment.started_at or datetime.now(timezone.utc)
        db.commit()
        ok = _rollback_changed_targets(
            db,
            deployment=deployment,
            actor=actor,
            box=box,
            manual=True,
        )
        deployment.status = "rolled_back" if ok else "partial"
        deployment.finished_at = datetime.now(timezone.utc)
        deployment.last_error = None if ok else "one or more rollback targets failed"
        record_event(
            db,
            action="deployment.rollback.completed",
            actor_user_id=actor,
            object_type="deployment",
            object_id=deployment.id,
            success=ok,
            details={"status": deployment.status},
        )
        db.commit()
        return {"deployment_id": deployment.id, "status": deployment.status}

    if deployment.status in {"succeeded", "rolled_back", "cancelled"}:
        return {"deployment_id": deployment.id, "status": deployment.status, "idempotent": True}

    deployment.status = "running"
    deployment.started_at = deployment.started_at or datetime.now(timezone.utc)
    deployment.last_error = None
    record_event(
        db,
        action="deployment.started",
        actor_user_id=actor,
        object_type="deployment",
        object_id=deployment.id,
        details={
            "operation": deployment.operation,
            "target_count": len(deployment.targets),
            "profile_revision": deployment.profile_revision,
        },
    )
    db.commit()

    failed_target: DeploymentTarget | None = None
    failed_error: Exception | None = None
    waves = sorted({target.wave for target in deployment.targets})
    for wave in waves:
        for target in sorted(
            [item for item in deployment.targets if item.wave == wave],
            key=lambda item: item.order_index,
        ):
            try:
                _apply_target(
                    db,
                    deployment=deployment,
                    target=target,
                    actor=actor,
                    box=box,
                )
            except Exception as exc:
                db.rollback()
                target = db.get(DeploymentTarget, target.id) or target
                desired_secret = _deployment_secret(deployment, box)
                target.status = "failed"
                target.error_code = exc.code if isinstance(exc, AdapterError) else "deployment_failed"
                target.error_message = _safe_error(exc, desired_secret)
                target.finished_at = datetime.now(timezone.utc)
                deployment = _load_deployment(db, deployment.id)
                deployment.last_error = target.error_message
                record_event(
                    db,
                    action="deployment.target.failed",
                    actor_user_id=actor,
                    object_type="deployment_target",
                    object_id=target.id,
                    success=False,
                    details={
                        "deployment_id": deployment.id,
                        "access_point_id": target.access_point_id,
                        "error_code": target.error_code,
                    },
                )
                db.commit()
                failed_target = target
                failed_error = exc
                break
        if failed_target:
            break

    if failed_target is not None:
        deployment = _load_deployment(db, deployment.id)
        for target in deployment.targets:
            if target.status == "pending":
                target.status = "skipped"
                target.error_code = "deployment_halted"
                target.error_message = "not attempted because an earlier target failed"
                target.finished_at = datetime.now(timezone.utc)
        db.commit()
        changed = any(target.change_started for target in deployment.targets)
        if deployment.auto_rollback and changed:
            rollback_ok = _rollback_changed_targets(
                db,
                deployment=deployment,
                actor=actor,
                box=box,
                manual=False,
            )
            deployment = _load_deployment(db, deployment.id)
            deployment.status = "rolled_back" if rollback_ok else "partial"
        else:
            deployment.status = "failed"
        deployment.finished_at = datetime.now(timezone.utc)
        deployment.last_error = _safe_error(failed_error or RuntimeError("deployment failed"))
        record_event(
            db,
            action="deployment.completed",
            actor_user_id=actor,
            object_type="deployment",
            object_id=deployment.id,
            success=False,
            details={"status": deployment.status, "failed_target_id": failed_target.id},
        )
        db.commit()
        return {
            "deployment_id": deployment.id,
            "status": deployment.status,
            "failed_target_id": failed_target.id,
        }

    deployment = _load_deployment(db, deployment.id)
    deployment.status = "succeeded"
    deployment.finished_at = datetime.now(timezone.utc)
    deployment.last_error = None
    record_event(
        db,
        action="deployment.completed",
        actor_user_id=actor,
        object_type="deployment",
        object_id=deployment.id,
        details={"status": "succeeded", "target_count": len(deployment.targets)},
    )
    db.commit()
    return {"deployment_id": deployment.id, "status": deployment.status}


def _export_probe_job(db: Session, job: Job) -> dict:
    """Fetch (without credentials) the SSH host key an off-host SFTP server presents, for the operator to pin."""
    host = str(job.payload.get("host") or "")
    port = int(job.payload.get("port") or 22)
    identity = probe_ssh_identity(host, port)
    return {
        "host": host,
        "port": port,
        "reachable": identity.reachable,
        "fingerprint": identity.fingerprint,
        "host_key_line": identity.host_key_line,
        "algorithm": identity.algorithm,
        "error": identity.error,
    }


def _export_test_job(db: Session, job: Job) -> dict:
    """Write and remove a small object on the saved off-host target (raises TargetError on any problem)."""
    config = load_target(get_policy(db), CryptoBox())
    location = test_target(config)
    record_event(
        db,
        action="backup.export_target.tested",
        actor_user_id=job.requested_by,
        object_type="backup_policy",
        object_id="default",
        details={"kind": config.kind},
    )
    return {"ok": True, "location": location}


def _login_works(address: str, port: int, username: str, password: str, host_key_line: str) -> bool:
    try:
        run_ssh_commands(host=address, port=port, username=username, password=password, expected_host_key_line=host_key_line, commands=["show version"])
        return True
    except Exception:
        return False


def _factory_setup_job(db: Session, job: Job) -> dict:
    """Set a new management password on a factory-default AP, keep it in a profile of its own, then discover the AP.

    Order matters because the AP cannot be asked what it was set to: the new credential is committed BEFORE the AP is changed,
    and if the AP session fails part-way the new password is tried before the credential is thrown away.
    """
    ap = _load_ap(db, job.access_point_id)
    old = ap.credential_profile
    if not (ap.capabilities.get("ssh_reachable") and ap.ssh_trusted_at and ap.ssh_host_key_line):
        raise DeviceIdentityMismatch("SSH identity is not trusted or SSH is unavailable")
    current = decrypt_password(old, CryptoBox())
    new_password = generate_device_password()
    taken = set(db.scalars(select(CredentialProfile.name)))
    profile = create_profile(
        db,
        data=CredentialProfileCreate(
            name=device_login_profile_name(ap.name or ap.address, taken),
            username=old.username,
            password=new_password,
            preferred_protocol="ssh",
            rest_port=old.rest_port,
            ssh_port=old.ssh_port,
            rest_tls_mode=old.rest_tls_mode,
        ),
        created_by=job.requested_by,
    )
    profile_id = profile.id
    db.commit()                       # the new credential must survive a crash between the AP change and the end of this job
    ap = _load_ap(db, job.access_point_id)
    old = ap.credential_profile
    try:
        outcome = factory_first_login(
            host=ap.address, port=old.ssh_port, username=old.username, current_password=current,
            new_password=new_password, expected_host_key_line=ap.ssh_host_key_line,
        )
    except Exception:
        if _login_works(ap.address, old.ssh_port, old.username, new_password, ap.ssh_host_key_line):
            outcome = {"password_change_required": True, "changed": True}     # the change went through before the session broke
        else:
            db.rollback()
            doomed = db.get(CredentialProfile, profile_id)
            if doomed is not None:
                db.delete(doomed)
                db.commit()
            raise
    if not outcome.get("changed"):
        # The default login worked and no password change was asked for: the AP is not at factory defaults after all.
        doomed = db.get(CredentialProfile, profile_id)
        if doomed is not None:
            db.delete(doomed)
            db.flush()
        changed, verified, used = False, True, old.name
    else:
        verified = _login_works(ap.address, old.ssh_port, old.username, new_password, ap.ssh_host_key_line)
        ap.credential_profile_id = profile_id
        changed, used = True, profile.name
        if not verified:
            ap.status = "error"
            ap.last_error = "the AP's password was changed but a fresh login with it could not be confirmed; its credential is kept"
    record_event(
        db,
        action="ap.factory_setup",
        actor_user_id=job.requested_by,
        object_type="access_point",
        object_id=ap.id,
        success=verified,
        details={"password_changed": changed, "verified": verified, "credential_profile": used},
    )
    if verified:
        ap.status = "queued"
        enqueue_job(db, job_type="discover", access_point_id=ap.id, requested_by=job.requested_by,
                    payload={"trigger": "factory-setup", "protocol": "ssh"})
    else:
        raise DeviceProtocolError("the AP's password was changed but a fresh login with the new credential failed; see the credential kept for this AP")
    return {"password_changed": changed, "verified": verified, "credential_profile": used}



_SETTINGS_OK = {"applied", "unchanged"}


def _strings_in(value) -> list[str]:
    """Every string inside a nested secrets structure, for redacting error messages."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings_in(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings_in(v)]
    return []


def _settings_one(db: Session, job: Job, spec: dict, *, group: str, desired: dict | None, box: CryptoBox, redact: list[str]) -> dict:
    """Apply (or undo) one settings group on one AP: back up, plan from the live configuration, send, read back, verify, roll back."""
    out: dict = {"ap_id": spec["ap_id"], "status": "failed", "commands": [], "warnings": [], "differences": [], "pre_backup_id": None, "post_backup_id": None, "message": None}
    ap = db.get(AccessPoint, spec["ap_id"])
    if ap is None:
        out["message"] = "the access point no longer exists"
        return out
    out.update(ap_name=ap.name, address=ap.address)
    try:
        assessment = assess_platform(ap.model, ap.firmware_version, identity=identity_of(ap.device_data))
        if not assessment.write_eligible:
            out.update(status="blocked", message=f"writes to this platform are not enabled ({assessment.compatibility_status}): {assessment.compatibility_reason}")
            return out
        profile = ap.credential_profile
        if not (ap.capabilities.get("ssh_reachable") and ap.ssh_trusted_at and ap.ssh_host_key_line):
            out.update(status="blocked", message="settings are written over SSH, and this AP has no trusted SSH identity")
            return out
        adapter = _adapter(ap, profile, "ssh", decrypt_password(profile, box))
        pre_configuration = adapter.backup()
        pre = _create_device_backup(db, ap=ap, protocol="ssh", configuration=pre_configuration, reason="pre-settings", actor=job.requested_by)
        out["pre_backup_id"] = pre.id
        db.commit()
        before = ap_settings.parse_current(pre_configuration, reveal=True)
        if desired is None:        # an undo: the values come from the backup taken before the change being undone
            row = db.get(ConfigBackup, spec["backup_id"])
            if row is None or row.access_point_id != ap.id:
                out["message"] = "the backup to restore from no longer exists"
                return out
            desired = ap_settings.desired_from_state(group, ap_settings.parse_current(decrypt_backup(row, box), reveal=True))
            try:
                desired = ap_settings.clean(group, desired)
            except ap_settings.SettingsError:
                if group != "snmp":
                    out["message"] = f"the earlier value cannot be re-entered by the manager (it uses characters this editor does not allow); restore it from backup {row.id}"
                    return out
        plan = ap_settings.plan(group, before, desired)
        out["warnings"] = plan.warnings
        out["unrestorable"] = plan.unrestorable
        if not plan.changed:
            out["status"] = "unchanged"
            out["message"] = "the AP already has these values"
            return out
        out["commands"] = plan.shown
        apply_error = None
        try:
            adapter.apply_settings(plan.commands)
        except Exception as exc:    # noqa: BLE001 - whatever happened, the AP is read back before anything is concluded
            apply_error = _safe_error(exc, *redact)
        if settings.deployment_verify_delay_seconds:
            time.sleep(settings.deployment_verify_delay_seconds)
        post_configuration = adapter.backup()
        post = _create_device_backup(db, ap=ap, protocol="ssh", configuration=post_configuration, reason="post-settings", actor=job.requested_by)
        out["post_backup_id"] = post.id
        db.commit()
        after = ap_settings.parse_current(post_configuration, reveal=True)
        differences = ap_settings.verify(group, after, desired, before)
        if apply_error and "nothing was committed" in apply_error:
            out.update(message=apply_error, differences=[])
            return out
        if not differences:
            out["status"] = "applied"
            if apply_error:
                # The session broke (or the AP closed it) after the change was committed: the read-back is what counts.
                out["warnings"] = out["warnings"] + [f"the SSH session reported a problem ({apply_error}) but the configuration read back from the AP matches"]
            return out
        out["differences"] = differences
        out["message"] = apply_error or "the AP's configuration does not match what was asked for after the change"
        rollback = ap_settings.rollback_desired(group, before, desired, after)
        try:
            rollback = ap_settings.clean(group, rollback)
        except ap_settings.SettingsError:
            if group != "snmp":
                out.update(status="rollback_failed", message=out["message"] + "; the earlier value cannot be re-entered by the manager, restore backup " + pre.id)
                return out
        undo = ap_settings.plan(group, after, rollback)
        if undo.changed:
            try:
                adapter.apply_settings(undo.commands)
            except Exception as exc:    # noqa: BLE001
                out["message"] += "; undo failed: " + _safe_error(exc, *redact)
            settled = adapter.backup()
            again = _create_device_backup(db, ap=ap, protocol="ssh", configuration=settled, reason="post-settings-rollback", actor=job.requested_by)
            out["rollback_backup_id"] = again.id
            db.commit()
            left = ap_settings.verify(group, ap_settings.parse_current(settled, reveal=True), rollback, None)
        else:
            left = []
        out["status"] = "rolled_back" if not left else "rollback_failed"
        if left:
            out["differences"] = out["differences"] + [f"after the undo: {item}" for item in left]
        return out
    except Exception as exc:        # noqa: BLE001
        db.rollback()
        out["message"] = _safe_error(exc, *redact)
        return out


def _settings_job(db: Session, job: Job) -> dict:
    """Change one group of settings on one or more APs, one AP at a time, the first AP being the canary.

    The first AP that does not end in the requested state stops the batch; the rest are reported as skipped. The job fails (so it is
    seen as failed) but its result still says exactly what happened to every AP. A job is never retried automatically.
    """
    payload = dict(job.payload or {})
    group = str(payload.get("group") or "")
    mode = payload.get("mode", "apply")
    if group not in ap_settings.GROUPS:
        raise DeviceProtocolError("unknown settings group")
    box = CryptoBox()
    secret: dict = {}
    if payload.get("secrets_enc"):
        import base64
        import json
        secret = json.loads(box.decrypt(base64.b64decode(payload["secrets_enc"]), purpose="settings-secrets", object_id=job.id).decode("utf-8"))
    redact = [x for x in _strings_in(secret) if x]
    targets = payload.get("targets") or []
    desired = None if mode == "undo" else ap_settings.merge_secrets(group, payload.get("desired") or {}, secret)
    results: list[dict] = []
    halted = False
    for position, spec in enumerate(targets):
        spec = spec if isinstance(spec, dict) else {"ap_id": spec}
        if halted:
            results.append({"ap_id": spec["ap_id"], "status": "skipped", "commands": [], "warnings": [], "differences": [], "message": "not attempted: an earlier AP did not end in the requested state"})
        else:
            outcome = _settings_one(db, job, spec, group=group, desired=desired, box=box, redact=redact)
            outcome["canary"] = position == 0 and len(targets) > 1
            results.append(outcome)
            record_event(
                db, action=f"ap.settings.{mode}", actor_user_id=job.requested_by, object_type="access_point", object_id=spec["ap_id"],
                success=outcome["status"] in _SETTINGS_OK,
                details={"group": group, "status": outcome["status"], "commands": outcome["commands"], "differences": outcome["differences"], "job_id": job.id},
            )
            halted = outcome["status"] not in _SETTINGS_OK
        job.result = {"group": group, "mode": mode, "targets": results, "done": False}
        db.commit()
    ok = all(r["status"] in _SETTINGS_OK for r in results)
    job.payload = {k: v for k, v in payload.items() if k != "secrets_enc"}    # the encrypted secrets are not kept once the job is over
    job.result = {"group": group, "mode": mode, "targets": results, "done": True, "ok": ok}
    db.commit()
    if not ok:
        bad = next(r for r in results if r["status"] not in _SETTINGS_OK and r["status"] != "skipped")
        raise SettingsFailed(f"{bad.get('ap_name') or bad['ap_id']}: {bad['status'].replace('_', ' ')}: {bad.get('message') or 'see the job result'}"[:600])
    return job.result


_FIRMWARE_OK = {"upgraded"}


def _image_summary(parsed: dict | None) -> dict | None:
    if not parsed or not parsed.get("primary"):
        return None
    return {"primary": parsed["primary"], "backup": parsed.get("backup"), "classes": parsed.get("classes", [])}


def _firmware_one(db: Session, job: Job, spec: dict, *, image, box: CryptoBox) -> dict:
    """Upgrade one AP: checks against the AP itself, a backup, a one-time download token, `upgrade-image <url>`, then wait until the AP reports the new version.

    Never rolls back on its own (the AP keeps its previous image in the other partition, and what to do is a person's call), never retries, and always revokes the token.
    """
    out: dict = {"ap_id": spec["ap_id"], "status": "failed", "message": None, "before": None, "after": None, "pre_backup_id": None, "post_backup_id": None,
                 "checks": [], "start": None, "progress": None, "polls": 0}
    ap = db.get(AccessPoint, spec["ap_id"])
    if ap is None:
        out["message"] = "the access point no longer exists"
        return out
    out.update(ap_name=ap.name, address=ap.address)
    token = None
    try:
        from app.services.settings_jobs import eligibility
        state = eligibility(ap)
        if not state["writable"]:
            out.update(status="blocked", message=state["reason"])
            return out
        profile = ap.credential_profile
        adapter = _adapter(ap, profile, "ssh", decrypt_password(profile, box))
        before = parse_image_version(adapter.read_image_info())
        out["before"] = _image_summary(before)
        server = fwlib.server_status()
        from app.services.firmware import upgrade_checks
        checks = upgrade_checks(image={"ap_class": image.ap_class, "version": image.version}, running=before, writable=True, writable_reason=None, online=True,
                                has_backup=True, server_ready=server["ready"], server_reason=server["reason"])
        out["checks"] = [{"code": c.code, "severity": c.severity, "text": c.text} for c in checks]
        blockers = [c for c in checks if c.severity == "block"]
        if blockers:
            out.update(status="blocked", message="; ".join(c.text for c in blockers))
            return out
        if not before.get("primary"):
            out.update(status="blocked", message="the AP did not report its running image, so nothing was sent")
            return out
        pre = _create_device_backup(db, ap=ap, protocol="ssh", configuration=adapter.backup(), reason="pre-upgrade", actor=job.requested_by)
        out["pre_backup_id"] = pre.id
        db.commit()
        token = fwlib.create_token(image, ap.address)
        out["start"] = adapter.start_upgrade(fwlib.download_url(token, image))
        job.result = {**(job.result or {}), "current": out}
        db.commit()
        deadline = time.monotonic() + settings.firmware_upgrade_timeout_minutes * 60
        unreachable = 0
        while True:
            time.sleep(settings.firmware_poll_seconds)
            out["polls"] += 1
            progress = fwlib.read_progress(token)
            if progress:
                out["progress"] = {"served_bytes": progress.get("served_to"), "size": progress.get("size"), "client": progress.get("client")}
            try:
                now_image = parse_image_version(adapter.read_image_info())
            except (DeviceAuthenticationError, DeviceIdentityMismatch) as exc:
                out["message"] = f"the AP answered but its login or SSH host key is no longer accepted ({exc.code}); re-trust it and read its image"
                return out
            except Exception:       # noqa: BLE001 - an AP that is rebooting is unreachable: keep waiting
                unreachable += 1
                now_image = None
            if now_image and now_image.get("primary") and now_image["primary"].get("version") == image.version:
                out["after"] = _image_summary(now_image)
                break
            if time.monotonic() > deadline:
                try:
                    info = parse_upgrade_info(adapter.read_upgrade_info())
                    out["upgrade_info"] = {"rows": info["rows"][:4], "settings": {k: v for k, v in list(info["settings"].items())[:8]}}
                except Exception:   # noqa: BLE001
                    pass
                out.update(status="timeout", message=f"the AP did not report {image.version} within {settings.firmware_upgrade_timeout_minutes} minutes "
                           f"({out['polls']} readings, {unreachable} unreachable). Its state is unknown: read its image before doing anything else", after=_image_summary(now_image))
                return out
        post = _create_device_backup(db, ap=ap, protocol="ssh", configuration=adapter.backup(), reason="post-upgrade", actor=job.requested_by)
        out["post_backup_id"] = post.id
        ap.firmware_version = image.version
        enqueue_job(db, job_type="discover", access_point_id=ap.id, requested_by=job.requested_by, payload={"trigger": "firmware-upgrade", "protocol": "ssh"})
        db.commit()
        out["status"] = "upgraded"
        return out
    except Exception as exc:        # noqa: BLE001
        db.rollback()
        out["message"] = _safe_error(exc)
        return out
    finally:
        if token:
            fwlib.revoke_token(token)


def _firmware_job(db: Session, job: Job) -> dict:
    """Upgrade one or more APs to one image, one AP at a time, the first being the canary; the first that does not end on the new version stops the batch."""
    payload = dict(job.payload or {})
    image = db.get(FirmwareImage, payload.get("image_id"))
    if image is None:
        raise DeviceProtocolError("the firmware image is no longer in the library")
    if not fwlib.image_path(image).exists():
        raise DeviceProtocolError("the firmware image file is missing from the firmware volume")
    box = CryptoBox()
    results: list[dict] = []
    halted = False
    for position, spec in enumerate(payload.get("targets") or []):
        spec = spec if isinstance(spec, dict) else {"ap_id": spec}
        if halted:
            results.append({"ap_id": spec["ap_id"], "status": "skipped", "message": "not attempted: an earlier AP did not end on the new version", "checks": []})
        else:
            outcome = _firmware_one(db, job, spec, image=image, box=box)
            outcome["canary"] = position == 0 and len(payload["targets"]) > 1
            results.append(outcome)
            record_event(db, action="ap.firmware_upgrade", actor_user_id=job.requested_by, object_type="access_point", object_id=spec["ap_id"],
                         success=outcome["status"] in _FIRMWARE_OK,
                         details={"status": outcome["status"], "image": image.filename, "version": image.version, "sha256": image.sha256,
                                  "before": (outcome.get("before") or {}).get("primary", {}).get("version") if outcome.get("before") else None, "job_id": job.id})
            halted = outcome["status"] not in _FIRMWARE_OK
        job.result = {"image": {"id": image.id, "filename": image.filename, "version": image.version}, "targets": results, "done": False}
        db.commit()
    ok = all(r["status"] in _FIRMWARE_OK for r in results)
    job.result = {"image": {"id": image.id, "filename": image.filename, "version": image.version}, "targets": results, "done": True, "ok": ok}
    db.commit()
    if not ok:
        bad = next(r for r in results if r["status"] not in _FIRMWARE_OK and r["status"] != "skipped")
        raise FirmwareFailed(f"{bad.get('ap_name') or bad['ap_id']}: {bad['status']}: {bad.get('message') or 'see the job result'}"[:600])
    return job.result

_HANDLERS: dict[str, Callable[[Session, Job], dict]] = {
    "probe": _probe_job,
    "discover": _discover_job,
    "backup": _backup_job,
    "diagnostics": _diagnostics_job,
    "observe": _observe_job,
    "factory_setup": _factory_setup_job,
    "settings_apply": _settings_job,
    "firmware_upgrade": _firmware_job,
    "export_probe": _export_probe_job,
    "export_test": _export_test_job,
}


def _scheduler_step(db: Session) -> None:
    """Enqueue due backups and push pending off-host copies. Never raises, always closes its transaction."""
    try:
        result = run_scheduler_tick(db)
        if result["enqueued"]:
            logger.info("scheduler enqueued %s backup job(s)", result["enqueued"])
    except Exception:
        db.rollback()
        logger.exception("scheduler tick failed")
    try:
        sweep = sweep_exports(db)
        if sweep["exported"] or sweep["failed"]:
            logger.info("off-host copies: %s exported, %s failed", sweep["exported"], sweep["failed"])
    except Exception:
        db.rollback()
        logger.exception("off-host export sweep failed")
    finally:
        db.commit()  # claim_job opens its own transaction, so nothing may be left open here


def mark_success(job: Job, result: dict) -> None:
    job.status = "succeeded"
    job.result = result
    job.error_code = None
    job.error_message = None
    job.finished_at = datetime.now(timezone.utc)


def finish_failure(db: Session, job_id: str, exc: Exception) -> None:
    job = db.get(Job, job_id)
    if not job:
        return
    retryable = isinstance(exc, AdapterError) and exc.retryable
    # A deployment with durable stage data can be re-entered after an
    # unexpected worker failure. Limit retries using the normal worker policy.
    if job.job_type in {"deploy", "rollback_deployment"}:
        retryable = True
    error_code = exc.code if isinstance(exc, AdapterError) else "internal_error"
    message = _safe_error(exc)
    # A settings or firmware batch reports what happened to each AP in its own result; the AP itself is not 'in error' because a change was refused or rolled back.
    ap = db.get(AccessPoint, job.access_point_id) if job.access_point_id and not isinstance(exc, SettingsFailed) else None

    if retryable and job.attempts < settings.worker_max_attempts:
        delay = min(60, 5 * (2 ** max(0, job.attempts - 1)))
        job.status = "queued"
        job.not_before = datetime.now(timezone.utc) + timedelta(seconds=delay)
        job.error_code = error_code
        job.error_message = message
        if ap:
            ap.status = "retrying"
            ap.last_error = message
    else:
        job.status = "failed"
        job.error_code = error_code
        job.error_message = message
        job.finished_at = datetime.now(timezone.utc)
        if ap:
            ap.status = "identity_mismatch" if isinstance(exc, DeviceIdentityMismatch) else "error"
            ap.last_error = message
        record_event(
            db,
            action="job.failed",
            actor_user_id=job.requested_by,
            object_type="job",
            object_id=job.id,
            success=False,
            details={"job_type": job.job_type, "error_code": error_code},
        )
    db.commit()


def run_forever() -> None:
    logger.info("Aruba Manager worker v0.1.4.5 started")
    next_recovery = 0.0
    next_scheduler = 0.0
    while True:
        with SessionLocal() as db:
            monotonic_now = time.monotonic()
            if monotonic_now >= next_recovery:
                recovered = recover_stale_jobs(db)
                if recovered:
                    logger.warning("recovered %s stale job(s)", recovered)
                next_recovery = monotonic_now + 60.0
            if monotonic_now >= next_scheduler:
                _scheduler_step(db)
                next_scheduler = monotonic_now + settings.scheduler_tick_seconds
            job = claim_job(db)
            if not job:
                time.sleep(settings.worker_poll_seconds)
                continue
            job_id = job.id
            logger.info("processing job %s type=%s attempt=%s", job.id, job.job_type, job.attempts)
            try:
                if job.job_type in {"deploy", "rollback_deployment"}:
                    result = process_deployment_job(db, job)
                    job = db.get(Job, job_id)
                    if job is None:
                        raise RuntimeError("job disappeared while processing deployment")
                    mark_success(job, result)
                    db.commit()
                else:
                    handler = _HANDLERS.get(job.job_type)
                    if not handler:
                        raise RuntimeError(f"unsupported job type: {job.job_type}")
                    result = handler(db, job)
                    mark_success(job, result)
                    db.commit()
            except Exception as exc:
                db.rollback()
                if isinstance(exc, SettingsFailed):
                    logger.warning("job %s: %s", job_id, exc)      # an expected outcome (a verified rollback), already recorded per AP: no traceback
                else:
                    logger.exception("job %s failed", job_id)
                finish_failure(db, job_id, exc)


if __name__ == "__main__":
    run_forever()
