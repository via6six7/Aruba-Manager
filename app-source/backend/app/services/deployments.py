from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.adapters.parsers import get_ssid_profile
from app.crypto import CryptoBox
from app.models import (
    AccessPoint,
    ConfigBackup,
    Deployment,
    DeploymentTarget,
    ManagedSSIDAssignment,
    WirelessProfile,
    new_id,
)
from app.platforms import assess_platform, identity_of, profile_compatibility
from app.schemas import DeploymentCreate, DeploymentPreviewRequest
from app.services.backups import decrypt_backup
from app.services.netconfig import auth_server_defined
from app.services.jobs import enqueue_job
from app.services.wireless import decrypt_profile_passphrase, profile_to_state
from app.settings import get_settings
from app.wlan import needs_ssh, redacted_diff, state_hash, verify_profile_state


_ACTIVE_DEPLOYMENT_STATES = {"queued", "running", "rolling_back"}


@dataclass(slots=True)
class PreviewFailure:
    code: str
    message: str


class DeploymentValidationError(RuntimeError):
    def __init__(self, message: str, *, preview: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.preview = preview


def _latest_backup(db: Session, access_point_id: str) -> ConfigBackup | None:
    return db.scalar(
        select(ConfigBackup)
        .where(ConfigBackup.access_point_id == access_point_id)
        .order_by(ConfigBackup.created_at.desc())
        .limit(1)
    )


def _assignment(db: Session, ap_id: str, profile_name: str) -> ManagedSSIDAssignment | None:
    return db.scalar(
        select(ManagedSSIDAssignment).where(
            ManagedSSIDAssignment.access_point_id == ap_id,
            ManagedSSIDAssignment.profile_name == profile_name,
        )
    )


def _has_active_deployment(db: Session, ap_id: str) -> bool:
    return bool(
        db.scalar(
            select(func.count(DeploymentTarget.id))
            .join(Deployment, Deployment.id == DeploymentTarget.deployment_id)
            .where(
                DeploymentTarget.access_point_id == ap_id,
                Deployment.status.in_(_ACTIVE_DEPLOYMENT_STATES),
            )
        )
    )


def _ssh_trusted(ap: AccessPoint) -> bool:
    capabilities = ap.capabilities or {}
    return bool(capabilities.get("ssh_reachable") and ap.ssh_trusted_at is not None and ap.ssh_host_key_line)


def _trusted_protocol_available(ap: AccessPoint) -> bool:
    capabilities = ap.capabilities or {}
    rest_ready = bool(
        capabilities.get("rest_reachable")
        and (
            capabilities.get("rest_strict_valid")
            or ap.tls_trusted_at is not None
        )
    )
    ssh_ready = bool(capabilities.get("ssh_reachable") and ap.ssh_trusted_at is not None)
    return rest_ready or ssh_ready


def _target_wave(index: int, *, ap_id: str, canary_id: str | None, batch_size: int) -> tuple[str, int]:
    if canary_id and ap_id == canary_id:
        return "canary", 0
    non_canary_position = index
    if canary_id:
        non_canary_position -= 1
    return "batch", 1 + max(0, non_canary_position) // batch_size


def build_deployment_preview(
    db: Session,
    request: DeploymentPreviewRequest,
    *,
    crypto: CryptoBox | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    if len(request.access_point_ids) > settings.deployment_max_targets:
        raise DeploymentValidationError(
            f"deployment exceeds the configured limit of {settings.deployment_max_targets} targets"
        )
    profile = db.get(WirelessProfile, request.wireless_profile_id)
    if not profile:
        raise DeploymentValidationError("wireless profile not found")
    desired = profile_to_state(profile)

    ids = list(request.access_point_ids)
    if request.canary_access_point_id:
        ids.remove(request.canary_access_point_id)
        ids.insert(0, request.canary_access_point_id)

    aps = {
        ap.id: ap
        for ap in db.scalars(select(AccessPoint).where(AccessPoint.id.in_(ids)))
    }
    targets: list[dict[str, Any]] = []
    for index, ap_id in enumerate(ids):
        ap = aps.get(ap_id)
        role, wave = _target_wave(
            index,
            ap_id=ap_id,
            canary_id=request.canary_access_point_id,
            batch_size=request.batch_size,
        )
        base = {
            "access_point_id": ap_id,
            "access_point_name": (ap.name if ap else None) or "Unknown AP",
            "address": ap.address if ap else "unknown",
            "role": role,
            "wave": wave,
            "deployable": True,
            "blocking_reason": None,
            "current_managed": False,
            "platform_status": None,
            "compatibility_warnings": [],
            "diff": "",
        }
        failure: PreviewFailure | None = None
        current: dict[str, Any] | None = None
        assignment: ManagedSSIDAssignment | None = None
        config: str | None = None

        assessment = (
            assess_platform(ap.model, ap.firmware_version, identity=identity_of(ap.device_data))
            if ap is not None
            else None
        )
        compatibility = (
            profile_compatibility(assessment, desired)
            if assessment is not None and request.operation == "apply"
            else None
        )
        if assessment is not None:
            base["platform_status"] = assessment.compatibility_status
            if compatibility is not None:
                base["compatibility_warnings"] = list(compatibility.warnings)

        if ap is None:
            failure = PreviewFailure("ap_not_found", "access point not found")
        elif ap.status != "online":
            failure = PreviewFailure("ap_not_online", f"access point status is {ap.status}")
        elif assessment is None or not assessment.write_eligible:
            failure = PreviewFailure(
                assessment.compatibility_status if assessment else "platform_unknown",
                assessment.compatibility_reason if assessment else "platform compatibility could not be evaluated",
            )
        elif compatibility is not None and not compatibility.compatible:
            failure = PreviewFailure(compatibility.code, compatibility.reason)
        elif not _trusted_protocol_available(ap):
            failure = PreviewFailure("identity_not_trusted", "no trusted reachable management protocol")
        elif needs_ssh(desired) and not _ssh_trusted(ap):
            failure = PreviewFailure(
                "needs_ssh",
                "this profile uses WPA3 / Enhanced Open or optional SSID options, which are only written over SSH, and this AP has no trusted SSH identity",
            )
        elif _has_active_deployment(db, ap.id):
            failure = PreviewFailure("deployment_in_progress", "access point is already in an active deployment")
        else:
            backup = _latest_backup(db, ap.id)
            if backup is None:
                failure = PreviewFailure("backup_required", "no configuration backup is available")
            else:
                try:
                    config = decrypt_backup(backup, crypto)
                    current = get_ssid_profile(config, profile.name)
                except Exception:
                    failure = PreviewFailure("backup_unreadable", "latest configuration backup could not be read")
                assignment = _assignment(db, ap.id, profile.name)
                base["current_managed"] = assignment is not None

        if failure is None and ap is not None:
            if request.operation == "apply":
                if desired.get("security_mode") == "wpa2-enterprise" and config is not None:
                    defined, known = auth_server_defined(config, desired.get("auth_server"))
                    if not defined:
                        failure = PreviewFailure(
                            "auth_server_missing",
                            f"the authentication server '{desired.get('auth_server')}' is not defined on this access point "
                            f"(its latest backup defines: {', '.join(known)}); define it on the AP first, or the SSID could not authenticate anyone",
                        )
                if failure is not None:
                    pass
                elif current is not None and assignment is None:
                    failure = PreviewFailure(
                        "unmanaged_profile_conflict",
                        "an unmanaged SSID profile with this name already exists; v0.1.4.5 will not adopt or overwrite it",
                    )
                elif assignment is not None:
                    compliance = verify_profile_state(assignment.desired_state, current)
                    assignment.status = "compliant" if compliance["matches"] else "drifted"
                    if not compliance["matches"]:
                        failure = PreviewFailure(
                            "configuration_drift",
                            "running configuration differs from the last manager-owned desired state",
                        )
                base["diff"] = redacted_diff(current, desired)
            else:
                if assignment is None:
                    failure = PreviewFailure(
                        "not_manager_owned",
                        "profile removal is permitted only for SSIDs previously deployed by this manager",
                    )
                else:
                    compliance = verify_profile_state(assignment.desired_state, current)
                    assignment.status = "compliant" if compliance["matches"] else "drifted"
                    if not compliance["matches"]:
                        failure = PreviewFailure(
                            "configuration_drift",
                            "running configuration differs from the manager-owned state; reconcile before removal",
                        )
                base["diff"] = redacted_diff(current, None)

        if failure:
            base["deployable"] = False
            base["blocking_reason"] = f"{failure.code}: {failure.message}"
        targets.append(base)

    return {
        "profile_id": profile.id,
        "profile_revision": profile.revision,
        "operation": request.operation,
        "target_count": len(targets),
        "canary_access_point_id": request.canary_access_point_id,
        "batch_size": request.batch_size,
        "targets": targets,
    }


def create_deployment(
    db: Session,
    *,
    request: DeploymentCreate,
    requested_by: str | None,
    crypto: CryptoBox | None = None,
) -> tuple[Deployment, Any]:
    # Serialize deployment planning for every target AP. On PostgreSQL this
    # prevents two concurrent requests from both passing the active-deployment
    # check before either inserts its targets. Sorting produces a stable lock
    # order for overlapping multi-AP requests and avoids deadlocks. SQLite
    # ignores FOR UPDATE, which is acceptable for the single-process test path.
    locked_ids = sorted(set(request.access_point_ids))
    if locked_ids:
        list(
            db.scalars(
                select(AccessPoint)
                .where(AccessPoint.id.in_(locked_ids))
                .order_by(AccessPoint.id)
                .with_for_update()
            )
        )
    preview = build_deployment_preview(db, request, crypto=crypto)
    blocked = [target for target in preview["targets"] if not target["deployable"]]
    if blocked:
        raise DeploymentValidationError(
            f"deployment blocked for {len(blocked)} target(s)", preview=preview
        )

    profile = db.get(WirelessProfile, request.wireless_profile_id)
    if profile is None:  # defensive; preview already checks
        raise DeploymentValidationError("wireless profile not found")
    desired = profile_to_state(profile)
    deployment_id = new_id()
    box = crypto or CryptoBox()
    passphrase = decrypt_profile_passphrase(profile, box)
    secret_encrypted = None
    if passphrase is not None:
        secret_encrypted = box.encrypt(
            passphrase.encode("utf-8"),
            purpose="deployment-profile-secret",
            object_id=deployment_id,
        )

    deployment = Deployment(
        id=deployment_id,
        wireless_profile_id=profile.id,
        operation=request.operation,
        status="queued",
        profile_revision=profile.revision,
        plan={
            "schema_version": 1,
            "profile": desired,
            "profile_state_hash": state_hash(desired),
            "target_ids": list(request.access_point_ids),
        },
        secret_encrypted=secret_encrypted,
        canary_access_point_id=request.canary_access_point_id,
        batch_size=request.batch_size,
        auto_rollback=request.auto_rollback,
        rollback_scope="all_changed",
        requested_by=requested_by,
    )
    db.add(deployment)
    db.flush()

    for order_index, target in enumerate(preview["targets"]):
        db.add(
            DeploymentTarget(
                deployment_id=deployment.id,
                access_point_id=target["access_point_id"],
                role=target["role"],
                wave=target["wave"],
                order_index=order_index,
                status="pending",
                desired_state_hash=state_hash(desired) if request.operation == "apply" else None,
                preview_diff=target["diff"],
            )
        )
    job = enqueue_job(
        db,
        job_type="deploy",
        access_point_id=None,
        requested_by=requested_by,
        payload={"deployment_id": deployment.id},
    )
    db.flush()
    return deployment, job


def queue_manual_rollback(
    db: Session,
    *,
    deployment: Deployment,
    requested_by: str | None,
):
    if deployment.status not in {"succeeded", "failed", "partial"}:
        raise DeploymentValidationError(
            "manual rollback is available only after a completed deployment"
        )
    eligible = [
        target
        for target in deployment.targets
        if target.change_started
        and target.status in {"succeeded", "failed"}
        and target.pre_backup_id is not None
    ]
    if not eligible:
        raise DeploymentValidationError("deployment has no changed targets eligible for rollback")
    deployment.status = "rolling_back"
    deployment.finished_at = None
    deployment.last_error = None
    return enqueue_job(
        db,
        job_type="rollback_deployment",
        access_point_id=None,
        requested_by=requested_by,
        payload={"deployment_id": deployment.id},
    )
