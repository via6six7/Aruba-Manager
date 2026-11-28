from __future__ import annotations

import hmac
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, func, select, text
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
    AuditEvent,
    ConfigBackup,
    CredentialProfile,
    Deployment,
    DeploymentTarget,
    Job,
    ManagedSSIDAssignment,
    UserSession,
    WirelessProfile,
)
from app.schemas import (
    AccessPointCreate,
    AccessPointOut,
    AuditEventOut,
    BackupOut,
    CredentialProfileCreate,
    CredentialProfileOut,
    DashboardOut,
    DeploymentCreate,
    DeploymentDetailOut,
    DeploymentOut,
    DeploymentPreviewOut,
    DeploymentPreviewRequest,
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
from app.services.credentials import DuplicateCredentialProfile, create_profile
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
app.add_middleware(MaxBodySizeMiddleware, max_bytes=settings.request_max_bytes)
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

    ap.status = "queued"
    ap.last_error = None
    job = enqueue_job(
        db,
        job_type="discover",
        access_point_id=ap.id,
        requested_by=auth.user.id,
        payload={"trusted_protocols": trusted},
    )
    record_event(
        db,
        action="ap.identity.trusted",
        actor_user_id=auth.user.id,
        object_type="access_point",
        object_id=ap.id,
        details={"protocols": trusted},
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
