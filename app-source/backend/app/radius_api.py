"""HTTP API of the hosted RADIUS server (administrators only; every change needs the CSRF token and is audited without any password, hash or secret)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.database import get_db
from app.deps import AuthContext, require_admin, require_admin_csrf
from app.models import AccessPoint, AuditEvent, RadiusClient, RadiusMac, RadiusSettings, RadiusUser, new_id
from app.security import verify_password
from app.services import radius as R
from app.services import radius_store as store
from app.services import settings_jobs
from app.services.audit import record_event
from app.settings import get_settings

router = APIRouter(prefix="/api/v1/radius", tags=["radius"])
_REVEAL_WINDOW = timedelta(minutes=10)
_REVEAL_MAX_REFUSALS = 5
SERVER_NAME = "manager-radius"        # the name of the auth-server profile this manager writes on an AP


class EnableRequest(BaseModel):
    server_name: str = Field(min_length=1, max_length=253)


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    expires_at: datetime | None = None
    notes: str | None = Field(default=None, max_length=200)


class UserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=8, max_length=128)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    clear_vlan: bool = False
    enabled: bool | None = None
    expires_at: datetime | None = None
    clear_expires: bool = False
    notes: str | None = Field(default=None, max_length=200)


class MacCreate(BaseModel):
    mac: str = Field(min_length=12, max_length=17)
    description: str | None = Field(default=None, max_length=100)
    vlan: int | None = Field(default=None, ge=1, le=4094)


class MacUpdate(BaseModel):
    description: str | None = Field(default=None, max_length=100)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    clear_vlan: bool = False
    enabled: bool | None = None


class ClientCreate(BaseModel):
    access_point_id: str = Field(min_length=36, max_length=36)


class RevealRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)


def _fail(exc: Exception, code: int = 422) -> HTTPException:
    return HTTPException(status_code=code, detail=str(exc))


def _user_out(u: RadiusUser) -> dict:
    return {"id": u.id, "username": u.username, "vlan": u.vlan, "enabled": u.enabled, "expires_at": u.expires_at, "notes": u.notes, "created_at": u.created_at, "has_password": True}


def _overview(db: Session) -> dict:
    row = store.settings_row(db)
    cfg = get_settings()
    cert = R.certificate_facts(row.server_cert_pem) if row.server_cert_pem else None
    ca = R.certificate_facts(row.ca_cert_pem) if row.ca_cert_pem else None
    clients = []
    for c in db.scalars(select(RadiusClient).order_by(RadiusClient.name)):
        ap = db.get(AccessPoint, c.access_point_id) if c.access_point_id else None
        clients.append({"id": c.id, "name": c.name, "address": c.address, "access_point_id": c.access_point_id, "access_point_name": ap.name if ap else None, "created_at": c.created_at})
    host = (cfg.radius_public_host or cfg.firmware_public_host).strip()
    return {
        "enabled": row.enabled, "server_name": row.server_name or None, "server": {"host": host or None, "auth_port": cfg.radius_auth_port, "acct_port": cfg.radius_acct_port},
        "certificate": cert, "ca": ca, "status": store.applied_status(db), "counts": store.counts(db),
        "users": [_user_out(u) for u in db.scalars(select(RadiusUser).order_by(RadiusUser.username))],
        "macs": [{"id": m.id, "mac": m.mac, "description": m.description, "vlan": m.vlan, "enabled": m.enabled} for m in db.scalars(select(RadiusMac).order_by(RadiusMac.mac))],
        "clients": clients, "auth_server_name": SERVER_NAME,
        "limits": {"users": store.MAX_USERS, "macs": store.MAX_MACS, "clients": store.MAX_CLIENTS},
    }


def _changed(db: Session, auth: AuthContext, action: str, object_type: str, object_id: str | None, details: dict) -> None:
    store.regenerate(db)
    record_event(db, action=action, actor_user_id=auth.user.id, object_type=object_type, object_id=object_id, details=details)
    db.commit()


@router.get("")
def overview(_: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    out = _overview(db)
    db.commit()
    return out


@router.post("/enable")
def enable_server(body: EnableRequest, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    try:
        name = body.server_name.strip().lower()
        R.clean_server_name(name)
        store.enable(db, name)
    except R.RadiusError as exc:
        db.rollback()
        raise _fail(exc)
    record_event(db, action="radius.enabled", actor_user_id=auth.user.id, object_type="radius", object_id="1", details={"server_name": name})
    db.commit()
    return _overview(db)


@router.post("/disable")
def disable_server(auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    store.disable(db)
    record_event(db, action="radius.disabled", actor_user_id=auth.user.id, object_type="radius", object_id="1", details={})
    db.commit()
    return _overview(db)


@router.post("/rotate-certificate")
def rotate_certificate(auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    row = store.settings_row(db)
    if not row.ca_cert_pem or not row.server_name:
        raise HTTPException(status_code=409, detail="enable the server first")
    store.issue_server_certificate(row, row.server_name, CryptoBox())
    _changed(db, auth, "radius.certificate_rotated", "radius", "1", {"server_name": row.server_name})
    return _overview(db)


@router.get("/ca.pem")
def download_ca(_: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """The CA certificate (public): what a device must trust so that it accepts this server in PEAP."""
    row = store.settings_row(db)
    if not row.ca_cert_pem:
        raise HTTPException(status_code=404, detail="the server has not been enabled yet")
    return PlainTextResponse(row.ca_cert_pem, media_type="application/x-pem-file", headers={"Content-Disposition": 'attachment; filename="aruba-manager-radius-ca.pem"', "Cache-Control": "no-store"})


# ------------------------------------------------------------------------------------------------ users
@router.post("/users", status_code=201)
def create_user(body: UserCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    try:
        username, password, vlan = R.clean_username(body.username), R.clean_password(body.password), R.clean_vlan(body.vlan)
    except R.RadiusError as exc:
        raise _fail(exc)
    if db.scalar(select(func.count(RadiusUser.id))) >= store.MAX_USERS:
        raise HTTPException(status_code=409, detail=f"at most {store.MAX_USERS} users")
    if db.scalar(select(RadiusUser.id).where(func.lower(RadiusUser.username) == username.lower())):
        raise HTTPException(status_code=409, detail="a user with that name already exists")
    user_id = new_id()
    user = RadiusUser(id=user_id, username=username, vlan=vlan, enabled=True, expires_at=body.expires_at, notes=(body.notes or "").strip() or None, created_by=auth.user.id,
                      nt_hash_encrypted=CryptoBox().encrypt(R.nt_hash(password).encode(), purpose="radius-nt-hash", object_id=user_id))
    db.add(user)
    db.flush()
    _changed(db, auth, "radius.user.created", "radius_user", user.id, {"username": username, "vlan": vlan})
    return _user_out(user)


@router.patch("/users/{user_id}")
def update_user(user_id: str, body: UserUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    user = db.get(RadiusUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    changed = []
    try:
        if body.password is not None:
            user.nt_hash_encrypted = CryptoBox().encrypt(R.nt_hash(R.clean_password(body.password)).encode(), purpose="radius-nt-hash", object_id=user.id)
            changed.append("password")
        if body.vlan is not None or body.clear_vlan:
            user.vlan = None if body.clear_vlan else R.clean_vlan(body.vlan)
            changed.append("vlan")
    except R.RadiusError as exc:
        db.rollback()
        raise _fail(exc)
    if body.enabled is not None:
        user.enabled = body.enabled
        changed.append("enabled")
    if body.expires_at is not None or body.clear_expires:
        user.expires_at = None if body.clear_expires else body.expires_at
        changed.append("expires")
    if body.notes is not None:
        user.notes = body.notes.strip() or None
        changed.append("notes")
    _changed(db, auth, "radius.user.updated", "radius_user", user.id, {"username": user.username, "changed": changed})
    return _user_out(user)


@router.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    user = db.get(RadiusUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    name = user.username
    db.delete(user)
    db.flush()
    _changed(db, auth, "radius.user.deleted", "radius_user", user_id, {"username": name})


# ------------------------------------------------------------------------------------------------ MAC list
@router.post("/macs", status_code=201)
def create_mac(body: MacCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    try:
        mac = R.clean_mac(body.mac)
    except R.RadiusError as exc:
        raise _fail(exc)
    if db.scalar(select(func.count(RadiusMac.id))) >= store.MAX_MACS:
        raise HTTPException(status_code=409, detail=f"at most {store.MAX_MACS} MAC addresses")
    if db.scalar(select(RadiusMac.id).where(RadiusMac.mac == mac)):
        raise HTTPException(status_code=409, detail="that MAC address is already listed")
    entry = RadiusMac(mac=mac, description=(body.description or "").strip() or None, vlan=body.vlan, enabled=True)
    db.add(entry)
    db.flush()
    _changed(db, auth, "radius.mac.created", "radius_mac", entry.id, {"mac": mac, "vlan": body.vlan})
    return {"id": entry.id, "mac": entry.mac, "description": entry.description, "vlan": entry.vlan, "enabled": entry.enabled}


@router.patch("/macs/{mac_id}")
def update_mac(mac_id: str, body: MacUpdate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    entry = db.get(RadiusMac, mac_id)
    if not entry:
        raise HTTPException(status_code=404, detail="MAC entry not found")
    if body.description is not None:
        entry.description = body.description.strip() or None
    if body.vlan is not None or body.clear_vlan:
        entry.vlan = None if body.clear_vlan else body.vlan
    if body.enabled is not None:
        entry.enabled = body.enabled
    _changed(db, auth, "radius.mac.updated", "radius_mac", entry.id, {"mac": entry.mac})
    return {"id": entry.id, "mac": entry.mac, "description": entry.description, "vlan": entry.vlan, "enabled": entry.enabled}


@router.delete("/macs/{mac_id}", status_code=204)
def delete_mac(mac_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    entry = db.get(RadiusMac, mac_id)
    if not entry:
        raise HTTPException(status_code=404, detail="MAC entry not found")
    mac = entry.mac
    db.delete(entry)
    db.flush()
    _changed(db, auth, "radius.mac.deleted", "radius_mac", mac_id, {"mac": mac})


# ------------------------------------------------------------------------------------------------ access points as clients
@router.post("/clients", status_code=201)
def create_client(body: ClientCreate, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    ap = db.get(AccessPoint, body.access_point_id)
    if not ap:
        raise HTTPException(status_code=404, detail="access point not found")
    if db.scalar(select(func.count(RadiusClient.id))) >= store.MAX_CLIENTS:
        raise HTTPException(status_code=409, detail=f"at most {store.MAX_CLIENTS} clients")
    try:
        client = store.add_client_for_ap(db, ap)
    except R.RadiusError as exc:
        db.rollback()
        raise _fail(exc, 409)
    _changed(db, auth, "radius.client.created", "radius_client", client.id, {"access_point_id": ap.id, "address": client.address})
    return {"id": client.id, "name": client.name, "address": client.address, "access_point_id": ap.id}


@router.delete("/clients/{client_id}", status_code=204)
def delete_client(client_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    client = db.get(RadiusClient, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="client not found")
    address = client.address
    db.delete(client)
    db.flush()
    _changed(db, auth, "radius.client.deleted", "radius_client", client_id, {"address": address})


@router.post("/clients/{client_id}/reveal")
def reveal_client_secret(client_id: str, body: RevealRequest, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """The shared secret of one access point, to an administrator who types their own password again. Audited, never cached, five wrong passwords in ten minutes lock it."""
    client = db.get(RadiusClient, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="client not found")
    since = datetime.now(timezone.utc) - _REVEAL_WINDOW
    refused = int(db.scalar(select(func.count(AuditEvent.id)).where(AuditEvent.action == "radius.client.reveal_refused", AuditEvent.actor_user_id == auth.user.id, AuditEvent.created_at > since)) or 0)
    if refused >= _REVEAL_MAX_REFUSALS:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="too many wrong passwords; try again in a few minutes")
    if not verify_password(auth.user.password_hash, body.current_password):
        record_event(db, action="radius.client.reveal_refused", actor_user_id=auth.user.id, object_type="radius_client", object_id=client.id, success=False, details={"address": client.address})
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="your password is incorrect")
    secret = store.client_secret(client)
    record_event(db, action="radius.client.revealed", actor_user_id=auth.user.id, object_type="radius_client", object_id=client.id, details={"address": client.address})
    db.commit()
    return JSONResponse({"address": client.address, "secret": secret}, headers={"Cache-Control": "no-store"})


@router.post("/clients/{client_id}/apply", status_code=202)
def apply_client_to_ap(client_id: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)):
    """Write this server into the access point as a RADIUS server (`wlan auth-server manager-radius`), through the same previewed, verified, undoable settings path."""
    client = db.get(RadiusClient, client_id)
    if not client or not client.access_point_id:
        raise HTTPException(status_code=404, detail="client not found")
    cfg = get_settings()
    host = (cfg.radius_public_host or cfg.firmware_public_host).strip()
    if not host:
        raise HTTPException(status_code=409, detail="the address the access points use to reach this server is not configured (RADIUS_PUBLIC_HOST)")
    values = {"add": [{"name": SERVER_NAME, "ip": host, "port": cfg.radius_auth_port, "acctport": cfg.radius_acct_port, "key": store.client_secret(client)}]}
    try:
        job = settings_jobs.queue_apply(db, group="auth_server", ap_ids=[client.access_point_id], values=values, acknowledge=False, actor=auth.user.id)
    except settings_jobs.SettingsRequestError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=exc.message)
    db.commit()
    db.refresh(job)
    from app.schemas import JobOut
    return JobOut.model_validate(job)
