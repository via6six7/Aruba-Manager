from __future__ import annotations

import hmac
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__
from app.database import SessionLocal, get_db
from app.deps import (
    AuthContext,
    get_auth_context,
    require_admin,
    require_admin_csrf,
    require_csrf,
    require_ready_csrf,
    require_ready_user,
)
from app.middleware import MaxBodySizeMiddleware, SecurityHeadersMiddleware
from app.models import (
    AccessPoint,
    FirmwareImage,
    AuditEvent,
    BackupPolicy,
    ConfigBackup,
    CredentialProfile,
    Deployment,
    DeploymentTarget,
    Building,
    DiagnosticBundle,
    Floor,
    Job,
    Site,
    ManagedSSIDAssignment,
    UserSession,
    WirelessProfile,
)
from app.schemas import (
    AccessPointCreate,
    AccessPointOut,
    BackupEnabledUpdate,
    BackupPolicyOut,
    BackupPolicyUpdate,
    BackupStatusRowOut,
    BackupSummaryOut,
    ExportProbeRequest,
    ExportTargetOut,
    ExportTargetUpdate,
    AuditEventOut,
    BackupOut,
    CredentialProfileCreate,
    CredentialRevealRequest,
    FirmwareImageOut,
    FirmwareImageUpdate,
    FirmwareUpgradeRequest,
    SettingsChangeRequest,
    CredentialProfileOut,
    DashboardOut,
    DeploymentCreate,
    DeploymentDetailOut,
    DeploymentOut,
    DeploymentPreviewOut,
    DeploymentPreviewRequest,
    BuildingCreate,
    BuildingUpdate,
    DiagnosticBundleOut,
    FloorCreate,
    FloorOut,
    FloorUpdate,
    LayoutSave,
    ScaleSet,
    SiteCreate,
    SiteTreeOut,
    SiteUpdate,
    DiagnosticCollectRequest,
    DiagnosticExportRequest,
    DiagnosticsOverviewOut,
    JobOut,
    LoginRequest,
    LoginResponse,
    MeResponse,
    PasswordChangeRequest,
    PlatformCatalogOut,
    TrustDeviceRequest,
    UserOut,
    ManagedSSIDAssignmentOut,
    WirelessProfileCreate,
    WirelessProfileOut,
    WirelessProfileUpdate,
)
from app.platforms import get_platform_catalog
from app.services import exports as export_service
from app.services.backup_history import backup_status_rows, backup_summary, get_policy
from app.services.config_text import diff_configs
from app.services import floorplans as fp
from app.services import ap_settings, settings_jobs
from app.services import firmware_jobs, firmware_library as fwlib
from app.services.firmware import FirmwareError, clean_metadata
from app.services.clusters import build_clusters
from app.radius_api import router as radius_router
from app.services.netconfig import analyze as analyze_netconfig
from app.services.help_content import build_help
from app.services.observations import load_observations
from app.services.diagnostic_bundles import (
    active_collection as diag_active_collection,
    bundle_summary as diag_bundle_summary,
    load_document as diag_load_document,
    overview as diag_overview,
)
from app.services.diagnostics import (
    profile_catalog as diag_profile_catalog,
    redact_diagnostic_text as diag_redact,
    render_bundle as diag_render,
)
from app.security import (
    hash_password,
    token_hash,
    validate_ap_address,
    validate_password,
    verify_password,
)
from app.services.audit import record_event
from app.services.auth import (
    AuthenticationError,
    RateLimitError,
    authenticate,
    client_key,
    create_session,
    revoke_session,
)
from app.services.backups import decrypt_backup
from app.crypto import CryptoBox
from app.services.credentials import DuplicateCredentialProfile, create_profile, decrypt_password
from app.services.jobs import enqueue_job
from app.services.deployments import (
    DeploymentValidationError,
    build_deployment_preview,
    create_deployment,
    queue_manual_rollback,
)
from app.services.wireless import (
    DuplicateWirelessProfile,
    create_wireless_profile,
    update_wireless_profile,
)
from app.settings import get_settings


settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.master_key  # fail closed if the encryption key is missing or malformed
    get_platform_catalog()  # fail closed on a malformed or unpinned catalog overlay
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    yield


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    docs_url="/api/docs" if settings.docs_enabled else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.docs_enabled else None,
    lifespan=lifespan,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
app.add_middleware(MaxBodySizeMiddleware, max_bytes=settings.request_max_bytes, session_cookie_name=settings.session_cookie_name, streamed_max_bytes=settings.firmware_max_bytes + 65536)
app.add_middleware(SecurityHeadersMiddleware, production=settings.app_env == "production")


def _set_auth_cookies(response: Response, cookie_token: str, csrf_token: str) -> None:
    max_age = settings.session_ttl_minutes * 60
    response.set_cookie(
        settings.session_cookie_name,
        cookie_token,
        max_age=max_age,
        secure=True,
        httponly=True,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        "asm_csrf",
        csrf_token,
        max_age=max_age,
        secure=True,
        httponly=False,
        samesite="strict",
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(settings.session_cookie_name, path="/", secure=True, httponly=True, samesite="strict")
    response.delete_cookie("asm_csrf", path="/", secure=True, httponly=False, samesite="strict")


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _safe_filename(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")
    return cleaned[:100] or "access-point"


@app.get("/healthz")
def healthz() -> dict:
    result = {"status": "ok", "version": __version__}
    if settings.appliance_instance_id:
        result["instance_id"] = settings.appliance_instance_id
    return result


@app.get("/readyz")
def readyz(db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    result = {"status": "ready", "version": __version__}
    if settings.appliance_instance_id:
        result["instance_id"] = settings.appliance_instance_id
    return result


@app.post("/api/v1/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        user = authenticate(
            db,
            username=payload.username,
            password=payload.password,
            client_ip=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    except RateLimitError as exc:
        record_event(
            db,
            action="auth.login.rate_limited",
            success=False,
            details={"username": payload.username.strip().lower(), "client": client_key(_client_ip(request), request.headers.get("user-agent"))},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except (AuthenticationError, ValueError) as exc:
        record_event(
            db,
            action="auth.login.failed",
            success=False,
            details={"username": payload.username.strip().lower()},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid username or password") from exc

    tokens = create_session(db, user=user, user_agent=request.headers.get("user-agent"))
    record_event(db, action="auth.login.succeeded", actor_user_id=user.id, object_type="user", object_id=user.id)
    db.commit()
    _set_auth_cookies(response, tokens.cookie_token, tokens.csrf_token)
    return LoginResponse(user=UserOut.model_validate(user), csrf_token=tokens.csrf_token)


@app.get("/api/v1/auth/me", response_model=MeResponse)
def me(auth: AuthContext = Depends(get_auth_context)):
    if not auth.csrf_token or not hmac.compare_digest(token_hash(auth.csrf_token), auth.session.csrf_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="CSRF session cookie is missing")
    return MeResponse(user=UserOut.model_validate(auth.user), csrf_token=auth.csrf_token)


@app.post("/api/v1/auth/change-password", response_model=LoginResponse)
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if not verify_password(auth.user.password_hash, payload.current_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="current password is incorrect")
    try:
        validate_password(payload.new_password, auth.user.username)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if verify_password(auth.user.password_hash, payload.new_password):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="new password must differ from the current password")

    auth.user.password_hash = hash_password(payload.new_password)
    auth.user.must_change_password = False
    db.execute(delete(UserSession).where(UserSession.user_id == auth.user.id))
    tokens = create_session(db, user=auth.user, user_agent=request.headers.get("user-agent"))
    record_event(
        db,
        action="auth.password.changed",
        actor_user_id=auth.user.id,
        object_type="user",
        object_id=auth.user.id,
    )
    db.commit()
    _set_auth_cookies(response, tokens.cookie_token, tokens.csrf_token)
    return LoginResponse(user=UserOut.model_validate(auth.user), csrf_token=tokens.csrf_token)


@app.post("/api/v1/auth/logout", status_code=204)
def logout(
    response: Response,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    record_event(db, action="auth.logout", actor_user_id=auth.user.id, object_type="user", object_id=auth.user.id)
    revoke_session(db, auth.session)
    db.commit()
    _clear_auth_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@app.get("/api/v1/platforms", response_model=PlatformCatalogOut)
def platform_catalog(_: AuthContext = Depends(require_ready_user)):
    return get_platform_catalog().public_dict()


@app.get("/api/v1/dashboard", response_model=DashboardOut)
def dashboard(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    aps = list(db.scalars(select(AccessPoint)))
    total = len(aps)
    online = sum(ap.status == "online" for ap in aps)
    attention = sum(ap.status not in {"online", "queued", "retrying"} for ap in aps)
    backups = int(db.scalar(select(func.count(ConfigBackup.id))) or 0)
    jobs_active = int(db.scalar(select(func.count(Job.id)).where(Job.status.in_(["queued", "running"]))) or 0)
    wlan_names: set[str] = set()
    client_count = 0
    for ap in aps:
        client_count += int((ap.device_data or {}).get("client_count") or 0)
        for wlan in (ap.device_data or {}).get("wlans") or []:
            name = str(wlan.get("ssid") or wlan.get("profile") or "")
            if name:
                wlan_names.add(name)
    wireless_profiles_total = int(db.scalar(select(func.count(WirelessProfile.id))) or 0)
    deployments_active = int(
        db.scalar(
            select(func.count(Deployment.id)).where(
                Deployment.status.in_(["queued", "running", "rolling_back"])
            )
        )
        or 0
    )
    deployments_failed = int(
        db.scalar(
            select(func.count(Deployment.id)).where(Deployment.status.in_(["failed", "partial"]))
        )
        or 0
    )
    assignments_drifted = int(
        db.scalar(
            select(func.count(ManagedSSIDAssignment.id)).where(
                ManagedSSIDAssignment.status == "drifted"
            )
        )
        or 0
    )
    return DashboardOut(
        access_points_total=total,
        access_points_online=online,
        access_points_attention=attention,
        backups_total=backups,
        jobs_active=jobs_active,
        wlan_count=len(wlan_names),
        client_count=client_count,
        wireless_profiles_total=wireless_profiles_total,
        deployments_active=deployments_active,
        deployments_failed=deployments_failed,
        assignments_drifted=assignments_drifted,
        access_points_write_eligible=sum(bool(ap.write_eligible) for ap in aps),
        access_points_read_only=sum(not bool(ap.write_eligible) for ap in aps),
        backup_health=BackupSummaryOut(**backup_summary(db)),
    )


@app.get("/api/v1/credentials", response_model=list[CredentialProfileOut])
def list_credentials(_: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    return list(db.scalars(select(CredentialProfile).order_by(CredentialProfile.name)))


@app.post("/api/v1/credentials", response_model=CredentialProfileOut, status_code=201)
def add_credential_profile(
    payload: CredentialProfileCreate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        profile = create_profile(db, data=payload, created_by=auth.user.id)
        record_event(
            db,
            action="credential_profile.created",
            actor_user_id=auth.user.id,
            object_type="credential_profile",
            object_id=profile.id,
            details={"name": profile.name, "username": profile.username, "protocol": profile.preferred_protocol},
        )
        db.commit()
        db.refresh(profile)
        return profile
    except DuplicateCredentialProfile as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


_REVEAL_WINDOW = timedelta(minutes=10)
_REVEAL_MAX_REFUSALS = 5


@app.post("/api/v1/credentials/{profile_id}/reveal")
def reveal_credential_profile(
    profile_id: str,
    payload: CredentialRevealRequest,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    """Show a stored device password once, to an administrator who proves who they are again. Audited; never cached.

    Device passwords that this manager generated (factory setup) exist nowhere else, and a console login needs them.
    """
    profile = db.get(CredentialProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="credential profile not found")
    since = datetime.now(timezone.utc) - _REVEAL_WINDOW
    refused = int(
        db.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action == "credential_profile.reveal_refused",
                AuditEvent.actor_user_id == auth.user.id,
                AuditEvent.created_at > since,
            )
        )
        or 0
    )
    if refused >= _REVEAL_MAX_REFUSALS:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="too many wrong passwords; try again in a few minutes")
    if not verify_password(auth.user.password_hash, payload.current_password):
        record_event(
            db,
            action="credential_profile.reveal_refused",
            actor_user_id=auth.user.id,
            object_type="credential_profile",
            object_id=profile.id,
            success=False,
            details={"name": profile.name},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="your password is incorrect")
    secret = decrypt_password(profile, CryptoBox())
    record_event(
        db,
        action="credential_profile.revealed",
        actor_user_id=auth.user.id,
        object_type="credential_profile",
        object_id=profile.id,
        details={"name": profile.name, "username": profile.username},
    )
    db.commit()
    return JSONResponse(
        {"name": profile.name, "username": profile.username, "password": secret},
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


@app.delete("/api/v1/credentials/{profile_id}", status_code=204)
def delete_credential_profile(
    profile_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    profile = db.get(CredentialProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="credential profile not found")
    used = int(db.scalar(select(func.count(AccessPoint.id)).where(AccessPoint.credential_profile_id == profile.id)) or 0)
    if used:
        raise HTTPException(status_code=409, detail="credential profile is assigned to one or more access points")
    record_event(
        db,
        action="credential_profile.deleted",
        actor_user_id=auth.user.id,
        object_type="credential_profile",
        object_id=profile.id,
        details={"name": profile.name},
    )
    db.delete(profile)
    db.commit()
    return Response(status_code=204)


@app.get("/api/v1/aps", response_model=list[AccessPointOut])
def list_access_points(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(AccessPoint).order_by(AccessPoint.name.nullslast(), AccessPoint.address)))


@app.get("/api/v1/aps/{ap_id}", response_model=AccessPointOut)
def get_access_point(ap_id: str, _: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    return ap


@app.post("/api/v1/aps", response_model=JobOut, status_code=202)
def add_access_point(
    payload: AccessPointCreate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        address = validate_ap_address(str(payload.address))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    profile = db.get(CredentialProfile, payload.credential_profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="credential profile not found")
    ap = AccessPoint(
        address=address,
        name=payload.name,
        credential_profile_id=profile.id,
        status="queued",
        imported_by=auth.user.id,
    )
    db.add(ap)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="access point address is already imported") from exc
    job = enqueue_job(
        db,
        job_type="probe",
        access_point_id=ap.id,
        requested_by=auth.user.id,
        payload={"reason": "initial-import"},
    )
    record_event(
        db,
        action="ap.imported",
        actor_user_id=auth.user.id,
        object_type="access_point",
        object_id=ap.id,
        details={"address": ap.address, "credential_profile_id": profile.id},
    )
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/aps/{ap_id}/trust", response_model=JobOut, status_code=202)
def trust_access_point_identity(
    ap_id: str,
    payload: TrustDeviceRequest,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    trusted: list[str] = []
    now = datetime.now(timezone.utc)
    if payload.trust_rest:
        if not ap.capabilities.get("rest_reachable") or not ap.tls_fingerprint_sha256:
            raise HTTPException(status_code=409, detail="REST identity is not available to trust")
        if not payload.rest_fingerprint_sha256 or not hmac.compare_digest(
            payload.rest_fingerprint_sha256, ap.tls_fingerprint_sha256
        ):
            raise HTTPException(status_code=409, detail="REST certificate fingerprint no longer matches")
        ap.tls_trusted_at = now
        trusted.append("rest")
    if payload.trust_ssh:
        if not ap.capabilities.get("ssh_reachable") or not ap.ssh_host_key_fingerprint or not ap.ssh_host_key_line:
            raise HTTPException(status_code=409, detail="SSH identity is not available to trust")
        if not payload.ssh_host_key_fingerprint or not hmac.compare_digest(
            payload.ssh_host_key_fingerprint, ap.ssh_host_key_fingerprint
        ):
            raise HTTPException(status_code=409, detail="SSH host-key fingerprint no longer matches")
        ap.ssh_trusted_at = now
        trusted.append("ssh")
    if not trusted:
        raise HTTPException(status_code=422, detail="select at least one reachable device identity")
    if payload.factory_default and trusted != ["ssh"]:
        # A factory-default AP has no REST service to speak of, and its password can only be changed over its CLI.
        raise HTTPException(status_code=422, detail="a factory-default access point is set up over SSH only: trust the SSH identity and nothing else")

    ap.status = "queued"
    ap.last_error = None
    job = enqueue_job(
        db,
        # The first login of a factory-default AP forces a new management password, so it is set before anything is read.
        job_type="factory_setup" if payload.factory_default else "discover",
        access_point_id=ap.id,
        requested_by=auth.user.id,
        payload={"trusted_protocols": trusted, **({"factory_default": True} if payload.factory_default else {})},
    )
    record_event(
        db,
        action="ap.identity.trusted",
        actor_user_id=auth.user.id,
        object_type="access_point",
        object_id=ap.id,
        details={"protocols": trusted, "factory_default": payload.factory_default},
    )
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/aps/{ap_id}/reprobe", response_model=JobOut, status_code=202)
def reprobe_access_point(
    ap_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    ap.status = "queued"
    job = enqueue_job(db, job_type="probe", access_point_id=ap.id, requested_by=auth.user.id, payload={"reason": "manual-reprobe"})
    record_event(db, action="ap.reprobe.queued", actor_user_id=auth.user.id, object_type="access_point", object_id=ap.id)
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/aps/{ap_id}/reset-trust", response_model=JobOut, status_code=202)
def reset_access_point_trust(
    ap_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    ap.tls_trusted_at = None
    ap.ssh_trusted_at = None
    ap.active_protocol = None
    ap.status = "queued"
    job = enqueue_job(db, job_type="probe", access_point_id=ap.id, requested_by=auth.user.id, payload={"reason": "trust-reset"})
    record_event(db, action="ap.identity.trust_reset", actor_user_id=auth.user.id, object_type="access_point", object_id=ap.id)
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/aps/{ap_id}/backup", response_model=JobOut, status_code=202)
def backup_access_point(
    ap_id: str,
    auth: AuthContext = Depends(require_ready_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    job = enqueue_job(
        db,
        job_type="backup",
        access_point_id=ap.id,
        requested_by=auth.user.id,
        payload={"reason": "manual"},
    )
    record_event(db, action="ap.backup.queued", actor_user_id=auth.user.id, object_type="access_point", object_id=ap.id)
    db.commit()
    db.refresh(job)
    return job


@app.delete("/api/v1/aps/{ap_id}", status_code=204)
def delete_access_point(
    ap_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    assignment_count = int(
        db.scalar(
            select(func.count(ManagedSSIDAssignment.id)).where(
                ManagedSSIDAssignment.access_point_id == ap.id
            )
        )
        or 0
    )
    deployment_count = int(
        db.scalar(
            select(func.count(DeploymentTarget.id)).where(
                DeploymentTarget.access_point_id == ap.id
            )
        )
        or 0
    )
    if assignment_count or deployment_count:
        raise HTTPException(
            status_code=409,
            detail="access point has managed SSIDs or deployment history and cannot be deleted",
        )
    details = {"address": ap.address, "name": ap.name}
    db.delete(ap)
    record_event(db, action="ap.deleted", actor_user_id=auth.user.id, object_type="access_point", object_id=ap_id, details=details)
    db.commit()
    return Response(status_code=204)



@app.get("/api/v1/wireless-profiles", response_model=list[WirelessProfileOut])
def list_wireless_profiles(
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    return list(db.scalars(select(WirelessProfile).order_by(WirelessProfile.name)))


@app.post("/api/v1/wireless-profiles", response_model=WirelessProfileOut, status_code=201)
def add_wireless_profile(
    payload: WirelessProfileCreate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        profile = create_wireless_profile(db, data=payload, created_by=auth.user.id)
    except DuplicateWirelessProfile as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_event(
        db,
        action="wireless_profile.created",
        actor_user_id=auth.user.id,
        object_type="wireless_profile",
        object_id=profile.id,
        details={
            "name": profile.name,
            "security_mode": profile.security_mode,
            "vlan_id": profile.vlan_id,
            "revision": profile.revision,
        },
    )
    db.commit()
    db.refresh(profile)
    return profile


@app.get("/api/v1/wireless-profiles/{profile_id}", response_model=WirelessProfileOut)
def get_wireless_profile(
    profile_id: str,
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    profile = db.get(WirelessProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="wireless profile not found")
    return profile


@app.patch("/api/v1/wireless-profiles/{profile_id}", response_model=WirelessProfileOut)
def patch_wireless_profile(
    profile_id: str,
    payload: WirelessProfileUpdate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    profile = db.get(WirelessProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="wireless profile not found")
    active = int(
        db.scalar(
            select(func.count(Deployment.id)).where(
                Deployment.wireless_profile_id == profile.id,
                Deployment.status.in_(["queued", "running", "rolling_back"]),
            )
        )
        or 0
    )
    if active:
        raise HTTPException(
            status_code=409,
            detail="wireless profile cannot be edited while a deployment is active",
        )
    previous_revision = profile.revision
    try:
        update_wireless_profile(
            db,
            profile=profile,
            data=payload,
            updated_by=auth.user.id,
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_event(
        db,
        action="wireless_profile.updated",
        actor_user_id=auth.user.id,
        object_type="wireless_profile",
        object_id=profile.id,
        details={
            "name": profile.name,
            "previous_revision": previous_revision,
            "revision": profile.revision,
            "changed_fields": sorted(payload.model_fields_set - {"passphrase"}),
            "passphrase_changed": "passphrase" in payload.model_fields_set or payload.clear_passphrase,
        },
    )
    db.commit()
    db.refresh(profile)
    return profile


@app.delete("/api/v1/wireless-profiles/{profile_id}", status_code=204)
def delete_wireless_profile(
    profile_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    profile = db.get(WirelessProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="wireless profile not found")
    assignments = int(
        db.scalar(
            select(func.count(ManagedSSIDAssignment.id)).where(
                ManagedSSIDAssignment.wireless_profile_id == profile.id
            )
        )
        or 0
    )
    deployments = int(
        db.scalar(
            select(func.count(Deployment.id)).where(
                Deployment.wireless_profile_id == profile.id
            )
        )
        or 0
    )
    if assignments or deployments:
        raise HTTPException(
            status_code=409,
            detail="wireless profile has managed assignments or deployment history and cannot be deleted",
        )
    record_event(
        db,
        action="wireless_profile.deleted",
        actor_user_id=auth.user.id,
        object_type="wireless_profile",
        object_id=profile.id,
        details={"name": profile.name, "revision": profile.revision},
    )
    db.delete(profile)
    db.commit()
    return Response(status_code=204)


@app.post("/api/v1/deployments/preview", response_model=DeploymentPreviewOut)
def preview_deployment(
    payload: DeploymentPreviewRequest,
    _: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        preview = build_deployment_preview(db, payload)
    except DeploymentValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    db.commit()  # persist compliance observations made by the preview
    return preview


@app.post("/api/v1/deployments", response_model=DeploymentDetailOut, status_code=202)
def add_deployment(
    payload: DeploymentCreate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        deployment, job = create_deployment(
            db,
            request=payload,
            requested_by=auth.user.id,
        )
    except DeploymentValidationError as exc:
        db.rollback()
        detail: object = str(exc)
        if exc.preview is not None:
            detail = {"message": str(exc), "preview": exc.preview}
        raise HTTPException(status_code=409, detail=detail) from exc
    record_event(
        db,
        action="deployment.queued",
        actor_user_id=auth.user.id,
        object_type="deployment",
        object_id=deployment.id,
        details={
            "operation": deployment.operation,
            "target_count": len(payload.access_point_ids),
            "canary_access_point_id": deployment.canary_access_point_id,
            "batch_size": deployment.batch_size,
            "job_id": job.id,
        },
    )
    db.commit()
    statement = (
        select(Deployment)
        .options(selectinload(Deployment.targets))
        .where(Deployment.id == deployment.id)
    )
    return db.scalar(statement)


@app.get("/api/v1/deployments", response_model=list[DeploymentOut])
def list_deployments(
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    return list(
        db.scalars(
            select(Deployment).order_by(Deployment.created_at.desc()).limit(limit)
        )
    )


@app.get("/api/v1/deployments/{deployment_id}", response_model=DeploymentDetailOut)
def get_deployment(
    deployment_id: str,
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    deployment = db.scalar(
        select(Deployment)
        .options(selectinload(Deployment.targets))
        .where(Deployment.id == deployment_id)
    )
    if not deployment:
        raise HTTPException(status_code=404, detail="deployment not found")
    return deployment


@app.post("/api/v1/deployments/{deployment_id}/rollback", response_model=JobOut, status_code=202)
def rollback_deployment(
    deployment_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    deployment = db.scalar(
        select(Deployment)
        .options(selectinload(Deployment.targets))
        .where(Deployment.id == deployment_id)
    )
    if not deployment:
        raise HTTPException(status_code=404, detail="deployment not found")
    try:
        job = queue_manual_rollback(
            db,
            deployment=deployment,
            requested_by=auth.user.id,
        )
    except DeploymentValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_event(
        db,
        action="deployment.rollback.queued",
        actor_user_id=auth.user.id,
        object_type="deployment",
        object_id=deployment.id,
        details={"job_id": job.id},
    )
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/managed-ssids", response_model=list[ManagedSSIDAssignmentOut])
def list_managed_ssids(
    ap_id: str | None = None,
    wireless_profile_id: str | None = None,
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    statement = select(ManagedSSIDAssignment)
    if ap_id:
        statement = statement.where(ManagedSSIDAssignment.access_point_id == ap_id)
    if wireless_profile_id:
        statement = statement.where(
            ManagedSSIDAssignment.wireless_profile_id == wireless_profile_id
        )
    return list(
        db.scalars(
            statement.order_by(
                ManagedSSIDAssignment.status.desc(),
                ManagedSSIDAssignment.profile_name,
            )
        )
    )

@app.get("/api/v1/jobs", response_model=list[JobOut])
def list_jobs(
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    return list(db.scalars(select(Job).order_by(Job.created_at.desc()).limit(limit)))


@app.get("/api/v1/jobs/{job_id}", response_model=JobOut)
def read_job(job_id: str, _: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    job = db.get(Job, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    return job


@app.get("/api/v1/backups", response_model=list[BackupOut])
def list_backups(
    ap_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    stmt = select(ConfigBackup)
    if ap_id:
        stmt = stmt.where(ConfigBackup.access_point_id == ap_id)
    return list(db.scalars(stmt.order_by(ConfigBackup.created_at.desc()).limit(limit)))


# ---------------------------------------------------------------------------
# Scheduled backups, change history, and encrypted off-host copies
# ---------------------------------------------------------------------------

_DIFF_NOTICE = (
    "Secret values (passphrases, keys, community strings, password hashes) are masked and are not compared, "
    "so a change to only a secret does not appear here."
)


def _policy_out(db: Session, policy: BackupPolicy) -> BackupPolicyOut:
    pending = int(db.scalar(select(func.count(ConfigBackup.id)).where(ConfigBackup.export_status == "pending")) or 0)
    failed = int(db.scalar(select(func.count(ConfigBackup.id)).where(ConfigBackup.export_status == "failed")) or 0)
    return BackupPolicyOut(
        schedule_enabled=bool(policy.schedule_enabled),
        interval_hours=policy.interval_hours,
        scheduler_last_tick_at=policy.scheduler_last_tick_at,
        retention_per_ap=settings.backup_retention_per_ap,
        export=ExportTargetOut(
            enabled=bool(policy.export_enabled),
            kind=policy.export_kind,
            settings=dict(policy.export_settings or {}),
            has_secret=bool(policy.export_secret_encrypted),
            last_success_at=policy.export_last_success_at,
            last_error=policy.export_last_error,
            pending=pending,
            failed=failed,
        ),
    )


def _mark_latest_backups_pending(db: Session) -> None:
    """When a target is (re)enabled, copy each AP's most recent backup there so a copy exists immediately."""
    for ap_id in db.scalars(select(AccessPoint.id)):
        latest = db.scalar(
            select(ConfigBackup)
            .where(ConfigBackup.access_point_id == ap_id)
            .order_by(ConfigBackup.created_at.desc())
            .limit(1)
        )
        if latest is not None:
            latest.export_status, latest.export_attempts = "pending", 0
            latest.export_next_attempt_at, latest.export_error = None, None


def _clear_export_marks(db: Session) -> None:
    db.execute(
        update(ConfigBackup)
        .where(ConfigBackup.export_status.in_(("pending", "failed")))
        .values(export_status=None, export_error=None, export_next_attempt_at=None)
    )


@app.get("/api/v1/backup-policy", response_model=BackupPolicyOut)
def read_backup_policy(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    policy = get_policy(db)
    out = _policy_out(db, policy)
    db.commit()
    return out


@app.put("/api/v1/backup-policy", response_model=BackupPolicyOut)
def update_backup_policy(
    payload: BackupPolicyUpdate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    policy = get_policy(db)
    before = {"schedule_enabled": bool(policy.schedule_enabled), "interval_hours": policy.interval_hours}
    policy.schedule_enabled, policy.interval_hours, policy.updated_by = payload.schedule_enabled, payload.interval_hours, auth.user.id
    record_event(
        db,
        action="backup.policy.updated",
        actor_user_id=auth.user.id,
        object_type="backup_policy",
        object_id="default",
        details={"before": before, "after": {"schedule_enabled": payload.schedule_enabled, "interval_hours": payload.interval_hours}},
    )
    db.commit()
    return _policy_out(db, policy)


@app.put("/api/v1/backup-policy/export", response_model=BackupPolicyOut)
def update_export_target(
    payload: ExportTargetUpdate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    policy = get_policy(db)
    try:
        settings_value = export_service.validate_export_settings(payload.kind, payload.settings)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    secret_encrypted = None
    if payload.kind == "sftp":
        auth_kind = settings_value["auth"]
        if payload.secret:
            try:
                secret_encrypted = export_service.encrypt_target_secret(
                    export_service.validate_export_secret(auth_kind, payload.secret)
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        elif policy.export_kind == "sftp" and (policy.export_settings or {}).get("auth") == auth_kind and policy.export_secret_encrypted:
            secret_encrypted = policy.export_secret_encrypted  # keep the stored secret
        else:
            raise HTTPException(status_code=422, detail="a password or private key is required")
    changed = (
        payload.kind != policy.export_kind
        or settings_value != (policy.export_settings or {})
        or bool(payload.secret)
        or (payload.enabled and not policy.export_enabled)
    )
    policy.export_kind, policy.export_settings = payload.kind, settings_value
    policy.export_secret_encrypted, policy.export_enabled, policy.updated_by = secret_encrypted, payload.enabled, auth.user.id
    if changed:
        policy.export_last_error = None
    if not payload.enabled:
        _clear_export_marks(db)
    elif changed:
        _mark_latest_backups_pending(db)
    record_event(
        db,
        action="backup.export_target.updated",
        actor_user_id=auth.user.id,
        object_type="backup_policy",
        object_id="default",
        details={
            "kind": payload.kind,
            "enabled": payload.enabled,
            "destination": settings_value.get("host") or settings_value.get("path"),
            "secret_replaced": bool(payload.secret),
        },
    )
    db.commit()
    return _policy_out(db, policy)


@app.delete("/api/v1/backup-policy/export", status_code=204)
def clear_export_target(auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    policy = get_policy(db)
    policy.export_enabled, policy.export_kind, policy.export_settings = False, None, {}
    policy.export_secret_encrypted, policy.export_last_error, policy.updated_by = None, None, auth.user.id
    _clear_export_marks(db)
    record_event(db, action="backup.export_target.cleared", actor_user_id=auth.user.id, object_type="backup_policy", object_id="default")
    db.commit()
    return Response(status_code=204)


@app.post("/api/v1/backup-policy/export/probe", response_model=JobOut, status_code=202)
def probe_export_target(
    payload: ExportProbeRequest,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    try:
        host = export_service.validate_host(payload.host)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    job = enqueue_job(
        db, job_type="export_probe", access_point_id=None, requested_by=auth.user.id,
        payload={"host": host, "port": payload.port},
    )
    record_event(
        db, action="backup.export_target.probe_queued", actor_user_id=auth.user.id,
        object_type="backup_policy", object_id="default", details={"host": host, "port": payload.port},
    )
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/backup-policy/export/test", response_model=JobOut, status_code=202)
def test_export_target(auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    policy = get_policy(db)
    if not policy.export_kind:
        raise HTTPException(status_code=409, detail="save an off-host target before testing it")
    job = enqueue_job(db, job_type="export_test", access_point_id=None, requested_by=auth.user.id, payload={})
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/backup-status", response_model=list[BackupStatusRowOut])
def read_backup_status(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    rows = backup_status_rows(db)
    db.commit()
    return rows


@app.put("/api/v1/aps/{ap_id}/backup-enabled", response_model=AccessPointOut)
def set_ap_backup_enabled(
    ap_id: str,
    payload: BackupEnabledUpdate,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    ap.backup_enabled = payload.enabled
    record_event(
        db, action="ap.backup_schedule.updated", actor_user_id=auth.user.id,
        object_type="access_point", object_id=ap.id, details={"enabled": payload.enabled},
    )
    db.commit()
    db.refresh(ap)
    return ap


@app.get("/api/v1/backups/{backup_id}/diff")
def read_backup_diff(
    backup_id: str,
    against: str = Query(default="previous", max_length=36),
    _: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    backup = db.get(ConfigBackup, backup_id)
    if not backup:
        raise HTTPException(status_code=404, detail="backup not found")
    if against == "previous":
        base = db.scalar(
            select(ConfigBackup)
            .where(
                ConfigBackup.access_point_id == backup.access_point_id,
                ConfigBackup.id != backup.id,
                ConfigBackup.created_at <= backup.created_at,
            )
            .order_by(ConfigBackup.created_at.desc())
            .limit(1)
        )
        if base is None:
            raise HTTPException(status_code=404, detail="this is the first backup of the access point; there is nothing earlier to compare with")
    else:
        base = db.get(ConfigBackup, against)
        if base is None or base.access_point_id != backup.access_point_id:
            raise HTTPException(status_code=404, detail="the comparison backup was not found for this access point")
    try:
        result = diff_configs(decrypt_backup(base), decrypt_backup(backup))
    except Exception as exc:
        raise HTTPException(status_code=409, detail="a backup could not be decrypted or failed its integrity check") from exc
    ap = db.get(AccessPoint, backup.access_point_id)

    def brief(item: ConfigBackup) -> dict:
        return {"id": item.id, "created_at": item.created_at, "reason": item.reason, "change_source": item.change_source}

    return {
        "access_point": {"id": ap.id, "name": ap.name, "address": ap.address},
        "from_backup": brief(base),
        "to_backup": brief(backup),
        "change_source": backup.change_source,
        "diff": result.as_dict(),
        "notice": _DIFF_NOTICE,
    }


@app.post("/api/v1/backups/{backup_id}/export")
def export_backup(
    backup_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    backup = db.get(ConfigBackup, backup_id)
    if not backup:
        raise HTTPException(status_code=404, detail="backup not found")
    configuration = decrypt_backup(backup)
    ap = db.get(AccessPoint, backup.access_point_id)
    name = _safe_filename((ap.name if ap else None) or (ap.address if ap else backup.access_point_id))
    record_event(
        db,
        action="backup.exported",
        actor_user_id=auth.user.id,
        object_type="config_backup",
        object_id=backup.id,
        details={"access_point_id": backup.access_point_id},
    )
    db.commit()
    return PlainTextResponse(
        configuration,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}-{backup.created_at:%Y%m%dT%H%M%SZ}.cfg"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------------------
# Diagnostics: health findings and support bundles
# ---------------------------------------------------------------------------

_VIEW_MAX_LINES = 3000


def _load_bundle_or_404(db: Session, bundle_id: str) -> DiagnosticBundle:
    bundle = db.get(DiagnosticBundle, bundle_id)
    if not bundle:
        raise HTTPException(status_code=404, detail="diagnostic bundle not found")
    return bundle


def _open_bundle(bundle: DiagnosticBundle) -> dict:
    try:
        return diag_load_document(bundle)
    except Exception:
        # Wrong master key, corruption, or tampering: say so without leaking internals.
        raise HTTPException(status_code=500, detail="the stored bundle could not be decrypted or failed its integrity check")


@app.get("/api/v1/diagnostics", response_model=DiagnosticsOverviewOut)
def read_diagnostics(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    rows = diag_overview(db)
    counts = {"critical": 0, "warning": 0, "info": 0, "ok": 0}
    for row in rows:
        counts[row["worst"]] += 1
    db.commit()  # end the read transaction
    return DiagnosticsOverviewOut(
        generated_at=datetime.now(timezone.utc),
        retention_per_ap=settings.diagnostic_retention_per_ap,
        counts=counts,
        profiles=diag_profile_catalog(),
        access_points=rows,
    )


@app.post("/api/v1/aps/{ap_id}/diagnostics", response_model=JobOut, status_code=202)
def collect_diagnostics(
    ap_id: str,
    body: DiagnosticCollectRequest,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    if ap.tls_trusted_at is None and ap.ssh_trusted_at is None:
        raise HTTPException(status_code=409, detail="trust this access point's identity before collecting diagnostics")
    if diag_active_collection(db, ap.id):
        raise HTTPException(status_code=409, detail="a diagnostics collection for this access point is already queued or running")
    job = enqueue_job(
        db,
        job_type="diagnostics",
        access_point_id=ap.id,
        requested_by=auth.user.id,
        payload={"profile": body.profile},
    )
    record_event(
        db,
        action="ap.diagnostics.queued",
        actor_user_id=auth.user.id,
        object_type="access_point",
        object_id=ap.id,
        details={"profile": body.profile},
    )
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/diagnostics/bundles", response_model=list[DiagnosticBundleOut])
def list_diagnostic_bundles(
    ap_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    _: AuthContext = Depends(require_ready_user),
    db: Session = Depends(get_db),
):
    stmt = select(DiagnosticBundle)
    if ap_id:
        stmt = stmt.where(DiagnosticBundle.access_point_id == ap_id)
    return [diag_bundle_summary(item) for item in db.scalars(stmt.order_by(DiagnosticBundle.created_at.desc()).limit(limit))]


@app.get("/api/v1/diagnostics/bundles/{bundle_id}", response_model=DiagnosticBundleOut)
def read_diagnostic_bundle(bundle_id: str, _: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    return diag_bundle_summary(_load_bundle_or_404(db, bundle_id))


@app.get("/api/v1/diagnostics/bundles/{bundle_id}/view")
def view_diagnostic_output(
    bundle_id: str,
    command: str = Query(max_length=128),
    _: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """One command's output for on-screen reading: secrets masked (best effort), first lines only."""
    bundle = _load_bundle_or_404(db, bundle_id)
    document = _open_bundle(bundle)
    section = next((item for item in document["sections"] if item["command"] == command), None)
    if section is None:
        raise HTTPException(status_code=404, detail="that command is not part of this bundle")
    masked, changed = diag_redact(section.get("output") or "")
    lines = masked.split("\n") if masked else []
    return {
        "command": section["command"],
        "status": section["status"],
        "message": section.get("message"),
        "lines_total": len(lines),
        "lines_shown": min(len(lines), _VIEW_MAX_LINES),
        "truncated_view": len(lines) > _VIEW_MAX_LINES,
        "masked_lines": changed,
        "text": "\n".join(lines[:_VIEW_MAX_LINES]),
        "notice": "Masking is best effort and cannot be proven complete. MAC addresses, serial numbers, IP addresses and SSID names are not masked.",
    }


@app.post("/api/v1/diagnostics/bundles/{bundle_id}/export")
def export_diagnostic_bundle(
    bundle_id: str,
    body: DiagnosticExportRequest,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    bundle = _load_bundle_or_404(db, bundle_id)
    document = _open_bundle(bundle)
    text_out = diag_render(document, masked=body.mode == "masked")
    ap = db.get(AccessPoint, bundle.access_point_id)
    name = _safe_filename((ap.name if ap else None) or (ap.address if ap else bundle.access_point_id))
    record_event(
        db,
        action="diagnostics.exported",
        actor_user_id=auth.user.id,
        object_type="diagnostic_bundle",
        object_id=bundle.id,
        details={"access_point_id": bundle.access_point_id, "mode": body.mode, "profile": bundle.profile},
    )
    db.commit()
    suffix = "" if body.mode == "masked" else "-RAW"
    return PlainTextResponse(
        text_out,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}-diagnostics-{bundle.profile}-{bundle.created_at:%Y%m%dT%H%M%SZ}{suffix}.txt"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.delete("/api/v1/diagnostics/bundles/{bundle_id}", status_code=204)
def delete_diagnostic_bundle(
    bundle_id: str,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    bundle = _load_bundle_or_404(db, bundle_id)
    record_event(
        db,
        action="diagnostics.deleted",
        actor_user_id=auth.user.id,
        object_type="diagnostic_bundle",
        object_id=bundle.id,
        details={"access_point_id": bundle.access_point_id, "profile": bundle.profile},
    )
    db.delete(bundle)
    db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Sites, floor plans and RF planning
# ---------------------------------------------------------------------------


def _layout_counts(floor: Floor) -> tuple[int, int, int]:
    layout = floor.layout if isinstance(floor.layout, dict) else {}
    return len(layout.get("walls", [])), len(layout.get("aps", [])), len(layout.get("zones", []))


def _floor_summary(floor: Floor) -> dict:
    walls, aps, zones = _layout_counts(floor)
    return {
        "id": floor.id, "name": floor.name, "level": floor.level, "has_plan": floor.plan_width is not None,
        "scale_set": floor.scale_px_per_m is not None, "walls": walls, "aps": aps, "zones": zones, "revision": floor.revision,
    }


def _site_tree(site: Site) -> dict:
    return {
        "id": site.id, "name": site.name, "address": site.address, "notes": site.notes,
        "buildings": [
            {"id": b.id, "name": b.name, "notes": b.notes, "floors": [_floor_summary(f) for f in b.floors]}
            for b in site.buildings
        ],
    }


def _floor_out(floor: Floor) -> dict:
    building = floor.building
    return {
        "id": floor.id, "building_id": building.id, "building_name": building.name, "site_id": building.site.id,
        "site_name": building.site.name, "name": floor.name, "level": floor.level, "notes": floor.notes,
        "has_plan": floor.plan_width is not None, "plan_mime": floor.plan_mime, "plan_width": floor.plan_width,
        "plan_height": floor.plan_height, "plan_size": floor.plan_size, "plan_sha256": floor.plan_sha256,
        "plan_updated_at": floor.plan_updated_at, "scale_px_per_m": floor.scale_px_per_m, "layout": floor.layout,
        "revision": floor.revision, "updated_at": floor.updated_at,
    }


def _get_floor(db: Session, floor_id: str) -> Floor:
    floor = db.get(Floor, floor_id)
    if not floor:
        raise HTTPException(status_code=404, detail="floor not found")
    return floor


@app.get("/api/v1/rf/model")
def read_rf_model(_: AuthContext = Depends(require_ready_user)):
    return fp.rf_model()


@app.get("/api/v1/sites", response_model=list[SiteTreeOut])
def list_sites(_: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    sites = db.scalars(
        select(Site).options(selectinload(Site.buildings).selectinload(Building.floors)).order_by(Site.name)
    ).all()
    return [_site_tree(site) for site in sites]


@app.post("/api/v1/sites", response_model=SiteTreeOut, status_code=201)
def create_site(body: SiteCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    site = Site(name=body.name, address=body.address, notes=body.notes)
    db.add(site)
    db.flush()
    record_event(db, action="site.created", actor_user_id=auth.user.id, object_type="site", object_id=site.id, details={"name": site.name})
    db.commit()
    db.refresh(site)
    return _site_tree(site)


@app.patch("/api/v1/sites/{site_id}", response_model=SiteTreeOut)
def update_site(site_id: str, body: SiteUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    site = db.get(Site, site_id)
    if not site:
        raise HTTPException(status_code=404, detail="site not found")
    changes = body.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(site, key, value)
    record_event(db, action="site.updated", actor_user_id=auth.user.id, object_type="site", object_id=site.id, details={"fields": sorted(changes)})
    db.commit()
    db.refresh(site)
    return _site_tree(site)


@app.delete("/api/v1/sites/{site_id}", status_code=204)
def delete_site(site_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    site = db.get(Site, site_id)
    if not site:
        raise HTTPException(status_code=404, detail="site not found")
    floors = sum(len(b.floors) for b in site.buildings)
    record_event(db, action="site.deleted", actor_user_id=auth.user.id, object_type="site", object_id=site.id,
                 details={"name": site.name, "buildings": len(site.buildings), "floors": floors})
    db.delete(site)
    db.commit()
    return Response(status_code=204)


@app.post("/api/v1/sites/{site_id}/buildings", response_model=SiteTreeOut, status_code=201)
def create_building(site_id: str, body: BuildingCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    site = db.get(Site, site_id)
    if not site:
        raise HTTPException(status_code=404, detail="site not found")
    building = Building(site_id=site.id, name=body.name, notes=body.notes)
    db.add(building)
    db.flush()
    record_event(db, action="building.created", actor_user_id=auth.user.id, object_type="building", object_id=building.id,
                 details={"name": building.name, "site_id": site.id})
    db.commit()
    db.refresh(site)
    return _site_tree(site)


@app.patch("/api/v1/buildings/{building_id}", response_model=SiteTreeOut)
def update_building(building_id: str, body: BuildingUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    building = db.get(Building, building_id)
    if not building:
        raise HTTPException(status_code=404, detail="building not found")
    changes = body.model_dump(exclude_unset=True, exclude={"address"})
    for key, value in changes.items():
        setattr(building, key, value)
    record_event(db, action="building.updated", actor_user_id=auth.user.id, object_type="building", object_id=building.id, details={"fields": sorted(changes)})
    db.commit()
    site = db.get(Site, building.site_id)
    db.refresh(site)
    return _site_tree(site)


@app.delete("/api/v1/buildings/{building_id}", status_code=204)
def delete_building(building_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    building = db.get(Building, building_id)
    if not building:
        raise HTTPException(status_code=404, detail="building not found")
    record_event(db, action="building.deleted", actor_user_id=auth.user.id, object_type="building", object_id=building.id,
                 details={"name": building.name, "floors": len(building.floors)})
    db.delete(building)
    db.commit()
    return Response(status_code=204)


@app.post("/api/v1/buildings/{building_id}/floors", response_model=FloorOut, status_code=201)
def create_floor(building_id: str, body: FloorCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    building = db.get(Building, building_id)
    if not building:
        raise HTTPException(status_code=404, detail="building not found")
    floor = Floor(building_id=building.id, name=body.name, level=body.level, notes=body.notes)
    db.add(floor)
    db.flush()
    record_event(db, action="floor.created", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"name": floor.name, "building_id": building.id})
    db.commit()
    db.refresh(floor)
    return _floor_out(floor)


@app.get("/api/v1/floors/{floor_id}", response_model=FloorOut)
def read_floor(floor_id: str, _: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    return _floor_out(_get_floor(db, floor_id))


@app.patch("/api/v1/floors/{floor_id}", response_model=FloorOut)
def update_floor(floor_id: str, body: FloorUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    floor = _get_floor(db, floor_id)
    changes = body.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(floor, key, value)
    record_event(db, action="floor.updated", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id, details={"fields": sorted(changes)})
    db.commit()
    db.refresh(floor)
    return _floor_out(floor)


@app.delete("/api/v1/floors/{floor_id}", status_code=204)
def delete_floor(floor_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    floor = _get_floor(db, floor_id)
    walls, aps, zones = _layout_counts(floor)
    record_event(db, action="floor.deleted", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"name": floor.name, "walls": walls, "aps": aps, "zones": zones})
    db.delete(floor)
    db.commit()
    return Response(status_code=204)


@app.get("/api/v1/floors/{floor_id}/plan")
def read_floor_plan(floor_id: str, _: AuthContext = Depends(require_ready_user), db: Session = Depends(get_db)):
    floor = _get_floor(db, floor_id)
    data = floor.plan_image
    if not data:
        raise HTTPException(status_code=404, detail="this floor has no plan image")
    return Response(
        bytes(data),
        media_type=floor.plan_mime,
        headers={"X-Content-Type-Options": "nosniff", "Content-Disposition": "inline", "Cache-Control": "private, no-store"},
    )


@app.put("/api/v1/floors/{floor_id}/plan", response_model=FloorOut)
def upload_floor_plan(
    floor_id: str,
    data: bytes = Body(..., media_type="image/png"),
    confirm_reset: bool = False,
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    """Upload a PNG or JPEG plan as the raw request body (Content-Type image/png or image/jpeg)."""
    floor = _get_floor(db, floor_id)
    if len(data) > fp.MAX_PLAN_BYTES:
        raise HTTPException(status_code=413, detail=f"the plan is larger than {fp.MAX_PLAN_BYTES // (1024 * 1024)} MiB")
    try:
        mime, width, height = fp.sniff_image(data)
    except fp.PlanImageError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    walls, aps, zones = _layout_counts(floor)
    drawn = bool(walls or aps or zones or floor.scale_px_per_m is not None)
    reset = False
    if floor.plan_width is not None and (floor.plan_width, floor.plan_height) != (width, height) and drawn:
        if not confirm_reset:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"the new image is {width} x {height} px but the current plan is {floor.plan_width} x {floor.plan_height} px; "
                    "the scale, walls, APs and zones drawn on the old plan would no longer line up. "
                    "Upload again with confirm_reset=true to discard them."
                ),
            )
        reset = True
    floor.plan_image, floor.plan_mime, floor.plan_width, floor.plan_height = data, mime, width, height
    floor.plan_size, floor.plan_sha256, floor.plan_updated_at = len(data), fp.plan_digest(data), datetime.now(timezone.utc)
    if reset:
        floor.layout = {"params": dict((floor.layout or {}).get("params") or {"exponent": fp.DEFAULT_EXPONENT}), "walls": [], "aps": [], "zones": [], "measurements": []}
        floor.scale_px_per_m = None
    floor.revision += 1
    record_event(db, action="floor.plan.uploaded", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"mime": mime, "width": width, "height": height, "bytes": len(data), "sha256": floor.plan_sha256, "layout_reset": reset})
    db.commit()
    db.refresh(floor)
    return _floor_out(floor)


@app.delete("/api/v1/floors/{floor_id}/plan", status_code=204)
def delete_floor_plan(floor_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Remove the image. The scale and layout only make sense on that image, so they are cleared too."""
    floor = _get_floor(db, floor_id)
    walls, aps, zones = _layout_counts(floor)
    floor.plan_image = floor.plan_mime = floor.plan_sha256 = floor.plan_updated_at = None
    floor.plan_width = floor.plan_height = floor.plan_size = floor.scale_px_per_m = None
    floor.layout = {"params": dict((floor.layout or {}).get("params") or {"exponent": fp.DEFAULT_EXPONENT}), "walls": [], "aps": [], "zones": [], "measurements": []}
    floor.revision += 1
    record_event(db, action="floor.plan.deleted", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"walls": walls, "aps": aps, "zones": zones})
    db.commit()
    return Response(status_code=204)


@app.put("/api/v1/floors/{floor_id}/scale", response_model=FloorOut)
def set_floor_scale(floor_id: str, body: ScaleSet, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    floor = _get_floor(db, floor_id)
    if floor.plan_width is None:
        raise HTTPException(status_code=409, detail="upload a plan before setting its scale")
    for value, limit in ((body.x1, floor.plan_width), (body.x2, floor.plan_width), (body.y1, floor.plan_height), (body.y2, floor.plan_height)):
        if value > limit:
            raise HTTPException(status_code=422, detail="the scale points must lie on the plan")
    try:
        floor.scale_px_per_m = fp.scale_from_points(body.x1, body.y1, body.x2, body.y2, body.meters)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    floor.revision += 1
    record_event(db, action="floor.scale.set", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"px_per_m": round(floor.scale_px_per_m, 4), "meters": body.meters})
    db.commit()
    db.refresh(floor)
    return _floor_out(floor)


@app.put("/api/v1/floors/{floor_id}/layout", response_model=FloorOut)
def save_floor_layout(floor_id: str, body: LayoutSave, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    floor = _get_floor(db, floor_id)
    if floor.plan_width is None:
        raise HTTPException(status_code=409, detail="upload a plan before drawing on it")
    if body.revision != floor.revision:
        raise HTTPException(status_code=409, detail="this floor was changed by someone else since you opened it; reload to see their changes")
    width, height = floor.plan_width, floor.plan_height
    for collection, ids in (("walls", [w.id for w in body.walls]), ("aps", [a.id for a in body.aps]), ("zones", [z.id for z in body.zones])):
        if len(ids) != len(set(ids)):
            raise HTTPException(status_code=422, detail=f"duplicate ids in {collection}")
    outside = any(
        w.x1 > width or w.x2 > width or w.y1 > height or w.y2 > height for w in body.walls
    ) or any(a.x > width or a.y > height for a in body.aps) or any(
        x > width or y > height for z in body.zones for x, y in z.points
    )
    if outside:
        raise HTTPException(status_code=422, detail="something is drawn outside the plan image")
    inventory = [a.access_point_id for a in body.aps if a.access_point_id]
    if len(inventory) != len(set(inventory)):
        raise HTTPException(status_code=422, detail="the same access point is placed twice on this floor")
    if inventory:
        known = set(db.scalars(select(AccessPoint.id).where(AccessPoint.id.in_(inventory))))
        missing = [item for item in inventory if item not in known]
        if missing:
            raise HTTPException(status_code=422, detail="a placed access point is not in the inventory")
        for other_id, other_name, other_layout in db.execute(
            select(Floor.id, Floor.name, Floor.layout).where(Floor.id != floor.id)
        ):
            placed = {a.get("access_point_id") for a in (other_layout or {}).get("aps", [])}
            clash = placed.intersection(inventory)
            if clash:
                raise HTTPException(status_code=409, detail=f"that access point is already placed on floor '{other_name}'")
    floor.layout = body.model_dump(exclude={"revision"}, mode="json")
    floor.revision += 1
    record_event(db, action="floor.layout.saved", actor_user_id=auth.user.id, object_type="floor", object_id=floor.id,
                 details={"walls": len(body.walls), "aps": len(body.aps), "zones": len(body.zones), "revision": floor.revision})
    db.commit()
    db.refresh(floor)
    return _floor_out(floor)


@app.get("/api/v1/help")
def read_help(_: AuthContext = Depends(require_ready_user)):
    """The in-app help and CLI guide. Static content shipped with this release; readable by any signed-in user."""
    return build_help()


@app.post("/api/v1/aps/{ap_id}/observe", response_model=JobOut, status_code=202)
def observe_access_point(ap_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Queue a read-only refresh of `show summary` and `show clients` for the Security, Network Services and Guests pages."""
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    if ap.tls_trusted_at is None and ap.ssh_trusted_at is None:
        raise HTTPException(status_code=409, detail="trust this access point's identity before reading from it")
    if db.scalar(select(Job).where(Job.job_type == "observe", Job.access_point_id == ap.id, Job.status.in_(("queued", "running")))):
        raise HTTPException(status_code=409, detail="a refresh for this access point is already queued or running")
    job = enqueue_job(db, job_type="observe", access_point_id=ap.id, requested_by=auth.user.id, payload={})
    record_event(db, action="ap.observe.queued", actor_user_id=auth.user.id, object_type="access_point", object_id=ap.id)
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/aps/{ap_id}/observations")
def read_observations(ap_id: str, _: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """The newest live readings (summary facts and client table) for one AP. Administrators only: clients are personal data."""
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    return {
        "access_point": {"id": ap.id, "name": ap.name, "address": ap.address, "model": ap.model, "firmware_version": ap.firmware_version},
        "observations": load_observations(db, ap.id),
    }


@app.get("/api/v1/aps/{ap_id}/network-config")
def read_network_config(ap_id: str, _: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """Security and network-services view of an access point's newest stored backup (read-only, secrets masked)."""
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    backup = db.scalar(
        select(ConfigBackup).where(ConfigBackup.access_point_id == ap.id).order_by(ConfigBackup.created_at.desc()).limit(1)
    )
    if backup is None:
        raise HTTPException(status_code=409, detail="this access point has no stored backup yet; take a backup first")
    try:
        configuration = decrypt_backup(backup)
    except Exception:
        raise HTTPException(status_code=500, detail="the stored backup could not be decrypted or failed its integrity check")
    return {
        "access_point": {"id": ap.id, "name": ap.name, "address": ap.address, "model": ap.model, "firmware_version": ap.firmware_version},
        "backup": {"id": backup.id, "created_at": backup.created_at, "change_source": backup.change_source, "reason": backup.reason},
        "analysis": analyze_netconfig(configuration),
    }


app.include_router(radius_router)


@app.get("/api/v1/clusters")
def read_clusters(_: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """Access points grouped into clusters by the conductor address each reports (read-only; from the newest `show summary` readings)."""
    return build_clusters(db)


@app.get("/api/v1/firmware")
def firmware_overview(_: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """The image library, what each AP is running (from its latest reading) and whether the APs can fetch an image from this server."""
    images = list(db.scalars(select(FirmwareImage).order_by(FirmwareImage.created_at.desc())))
    return {
        "images": [firmware_jobs.image_out(i) for i in images],
        "access_points": firmware_jobs.ap_states(db),
        "server": fwlib.server_status(),
        "limits": {"max_image_bytes": get_settings().firmware_max_bytes, "library_bytes": fwlib.library_bytes(db), "max_library_bytes": get_settings().firmware_max_total_bytes},
    }


@app.put("/api/v1/firmware/images", response_model=FirmwareImageOut, status_code=201)
async def upload_firmware_image(
    request: Request,
    filename: str = Query(min_length=1, max_length=128),
    ap_class: str | None = Query(default=None, max_length=32),
    version: str | None = Query(default=None, max_length=32),
    build: str | None = Query(default=None, max_length=16),
    notes: str | None = Query(default=None, max_length=500),
    auth: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
):
    """Receive one image as the raw request body (streamed to disk, never held in memory). The file name must be plain; the class and version come from the
    name when it follows the usual pattern, else from the query."""
    try:
        image = await fwlib.store_upload(db, request.stream(), filename=filename, ap_class=ap_class, version=version, build=build, notes=notes, uploader=auth.user.id)
    except FirmwareError as exc:
        db.rollback()
        detail = {"message": str(exc), "existing_id": exc.existing.id} if isinstance(exc, fwlib.DuplicateImage) else str(exc)
        raise HTTPException(status_code=exc.status, detail=detail)
    record_event(db, action="firmware.image.uploaded", actor_user_id=auth.user.id, object_type="firmware_image", object_id=image.id,
                 details={"filename": image.filename, "ap_class": image.ap_class, "version": image.version, "size_bytes": image.size_bytes, "sha256": image.sha256})
    db.commit()
    db.refresh(image)
    return image


@app.patch("/api/v1/firmware/images/{image_id}", response_model=FirmwareImageOut)
def update_firmware_image(image_id: str, body: FirmwareImageUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    image = db.get(FirmwareImage, image_id)
    if not image:
        raise HTTPException(status_code=404, detail="firmware image not found")
    try:
        meta = clean_metadata(filename=image.filename, ap_class=body.ap_class if body.ap_class is not None else image.ap_class,
                              version=body.version if body.version is not None else image.version, build=image.build,
                              notes=body.notes if body.notes is not None else image.notes)
    except FirmwareError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc))
    image.ap_class, image.version, image.notes = meta["ap_class"], meta["version"], meta["notes"]
    record_event(db, action="firmware.image.updated", actor_user_id=auth.user.id, object_type="firmware_image", object_id=image.id,
                 details={"ap_class": image.ap_class, "version": image.version})
    db.commit()
    db.refresh(image)
    return image


@app.delete("/api/v1/firmware/images/{image_id}", status_code=204)
def delete_firmware_image(image_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    image = db.get(FirmwareImage, image_id)
    if not image:
        raise HTTPException(status_code=404, detail="firmware image not found")
    details = {"filename": image.filename, "version": image.version, "sha256": image.sha256}
    try:
        fwlib.delete_image(db, image)
    except FirmwareError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc))
    record_event(db, action="firmware.image.deleted", actor_user_id=auth.user.id, object_type="firmware_image", object_id=image_id, details=details)
    db.commit()
    return Response(status_code=204)


@app.post("/api/v1/firmware/upgrade/preview")
def preview_firmware_upgrade(body: FirmwareUpgradeRequest, _: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    try:
        return firmware_jobs.preview(db, body.image_id, body.ap_ids)
    except firmware_jobs.FirmwareRequestError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message)


@app.post("/api/v1/firmware/upgrade", response_model=JobOut, status_code=202)
def start_firmware_upgrade(body: FirmwareUpgradeRequest, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Queue an upgrade. The first access point is the canary: the batch stops at the first one that does not end on the new version."""
    try:
        job = firmware_jobs.queue(db, image_id=body.image_id, ap_ids=body.ap_ids, acknowledge=body.acknowledge, actor=auth.user.id)
    except firmware_jobs.FirmwareRequestError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=exc.message)
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/settings/catalog")
def settings_catalog(_: AuthContext = Depends(require_admin)):
    """What the settings forms are made of (fields, limits, hints)."""
    return {"groups": ap_settings.catalog(), "max_targets": settings_jobs.MAX_TARGETS}


@app.get("/api/v1/aps/{ap_id}/settings")
def read_ap_settings(ap_id: str, _: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """The editable settings of one AP as its newest stored backup states them (secrets are never part of it)."""
    ap = db.get(AccessPoint, ap_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    try:
        return settings_jobs.current_settings(db, ap)
    except settings_jobs.SettingsRequestError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message)
    except Exception:
        raise HTTPException(status_code=500, detail="the stored backup could not be decrypted or failed its integrity check")


@app.post("/api/v1/settings/preview")
def preview_settings(body: SettingsChangeRequest, _: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """What a change would send to each AP (secrets masked), without sending anything."""
    try:
        return settings_jobs.preview(db, body.group, body.ap_ids, body.values)
    except settings_jobs.SettingsRequestError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message)


@app.post("/api/v1/settings/apply", response_model=JobOut, status_code=202)
def apply_settings(body: SettingsChangeRequest, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Queue a settings change. The first access point listed is the canary: the batch stops at the first one that does not verify."""
    try:
        job = settings_jobs.queue_apply(db, group=body.group, ap_ids=body.ap_ids, values=body.values, acknowledge=body.acknowledge, actor=auth.user.id)
    except settings_jobs.SettingsRequestError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=exc.message)
    db.commit()
    db.refresh(job)
    return job


@app.post("/api/v1/settings/jobs/{job_id}/undo", response_model=JobOut, status_code=202)
def undo_settings(job_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Put back the values an earlier settings change replaced, from the backup taken just before it (secrets that the AP keeps only
    as hashes cannot be restored; the preview and the job result say so)."""
    try:
        job = settings_jobs.queue_undo(db, job_id=job_id, actor=auth.user.id)
    except settings_jobs.SettingsRequestError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=exc.message)
    db.commit()
    db.refresh(job)
    return job


@app.get("/api/v1/audit", response_model=list[AuditEventOut])
def list_audit_events(
    limit: int = Query(default=200, ge=1, le=1000),
    _: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return list(db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit)))


@app.exception_handler(IntegrityError)
def handle_integrity_error(_: Request, __: IntegrityError):
    return JSONResponse(status_code=409, content={"detail": "the requested change conflicts with existing data"})


static_dir = Path(__file__).resolve().parent / "static"
app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
