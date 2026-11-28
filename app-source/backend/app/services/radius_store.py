"""The hosted RADIUS server's data: the database rows, the generated files on the shared volume, and the certificates.

The manager is the source of truth. After every change `regenerate()` writes the files FreeRADIUS reads (clients, users, MAC list, certificates) into the managed
directory and then bumps the generation number; the server notices the new number, checks the files with `radiusd -XC` and only then reloads, so a mistake cannot
take the running server down. A secret or hash is never logged, audited or returned by the API: the files on the volume are the only place a NT hash is in the clear
(mode 0640, readable by the RADIUS container), and a client's shared secret is shown only through the audited reveal.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import AccessPoint, RadiusClient, RadiusMac, RadiusSettings, RadiusUser, utcnow
from app.services import radius as R
from app.settings import get_settings

SELF_TEST_CLIENT = "manager-selftest"
TEMP_USER_NOTE = "Temporary first-login user created by the installer. Replace it with real users."   # marks the installer's user; the RADIUS page reminds the administrator about it
MAX_USERS, MAX_MACS, MAX_CLIENTS = 2000, 5000, 500


def managed_dir() -> Path:
    path = get_settings().radius_managed_dir
    path.mkdir(parents=True, exist_ok=True)
    return path


def settings_row(db: Session) -> RadiusSettings:
    row = db.get(RadiusSettings, 1)
    if row is None:
        row = RadiusSettings(id=1, enabled=False, server_name="", generation=0)
        db.add(row)
        db.flush()
    return row


def _write(path: Path, text: str, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def enable(db: Session, server_name: str, box: CryptoBox | None = None) -> RadiusSettings:
    """Turn the server on: generate the CA and the server certificate if they do not exist yet, then write the files."""
    box = box or CryptoBox()
    row = settings_row(db)
    name = server_name.strip().lower()
    if row.ca_cert_pem is None:
        ca_pem, ca_key = R.generate_ca()
        row.ca_cert_pem, row.ca_key_encrypted = ca_pem, box.encrypt(ca_key.encode(), purpose="radius-ca-key", object_id="1")
    if row.server_cert_pem is None or row.server_name != name:
        issue_server_certificate(row, name, box)
    row.enabled = True
    db.flush()
    regenerate(db, box)
    return row


def issue_server_certificate(row: RadiusSettings, server_name: str, box: CryptoBox) -> None:
    ca_key = box.decrypt(row.ca_key_encrypted, purpose="radius-ca-key", object_id="1").decode()
    cert, key = R.generate_server_cert(row.ca_cert_pem, ca_key, server_name)
    row.server_name = server_name
    row.server_cert_pem = cert
    row.server_key_encrypted = box.encrypt(key.encode(), purpose="radius-server-key", object_id="1")


def disable(db: Session, box: CryptoBox | None = None) -> RadiusSettings:
    row = settings_row(db)
    row.enabled = False
    db.flush()
    regenerate(db, box)
    return row


def _active_users(db: Session, box: CryptoBox, now: datetime) -> list[dict]:
    out = []
    for u in db.scalars(select(RadiusUser).where(RadiusUser.enabled.is_(True)).order_by(RadiusUser.username)):
        expires = u.expires_at.replace(tzinfo=timezone.utc) if u.expires_at is not None and u.expires_at.tzinfo is None else u.expires_at
        if expires is not None and expires <= now:
            continue
        out.append({"username": u.username, "nt_hash": box.decrypt(u.nt_hash_encrypted, purpose="radius-nt-hash", object_id=u.id).decode(), "vlan": u.vlan})
    return out


def regenerate(db: Session, box: CryptoBox | None = None) -> int:
    """Write every generated file and bump the generation. While the server is disabled the files hold no users, MACs or access-point clients (only the loopback placeholder), so it answers nobody."""
    box = box or CryptoBox()
    db.flush()                       # the sessions here do not autoflush: the files must reflect the change just made, not the rows as they were
    row = settings_row(db)
    directory = managed_dir()
    now = datetime.now(timezone.utc)
    # FreeRADIUS refuses to start with no client at all, so there is always one placeholder on the container's own loopback address (nothing outside the container can use it,
    # and its secret is new at every generation and kept nowhere): a server that is off or has no access point yet still starts and answers nobody.
    clients: list[R.Client] = [R.Client(SELF_TEST_CLIENT, "127.0.0.1", R.new_shared_secret())]
    users: list[dict] = []
    macs: list[dict] = []
    if row.enabled:
        taken = {c.address for c in db.scalars(select(RadiusClient))}
        for c in db.scalars(select(RadiusClient).order_by(RadiusClient.name)):
            ap = db.get(AccessPoint, c.access_point_id) if c.access_point_id else None
            if ap is not None and ap.address != c.address and ap.address not in taken:
                try:                                  # an access point that got a new address keeps its client (and secret) at the new address
                    taken.discard(c.address)
                    c.address = R.clean_client_address(ap.address)
                    taken.add(c.address)
                    db.flush()
                except R.RadiusError:
                    taken.add(c.address)
            clients.append(R.Client(c.name, c.address, box.decrypt(c.secret_encrypted, purpose="radius-client-secret", object_id=c.id).decode()))
        users = _active_users(db, box, now)
        macs = [{"mac": m.mac, "vlan": m.vlan} for m in db.scalars(select(RadiusMac).where(RadiusMac.enabled.is_(True)).order_by(RadiusMac.mac))]
    _write(directory / "clients.conf", R.render_clients(clients), 0o640)
    _write(directory / "users", R.render_users(users), 0o640)
    _write(directory / "macs", R.render_macs(macs), 0o640)
    if row.enabled and row.server_cert_pem:
        _write(directory / "server.pem", row.server_cert_pem, 0o644)
        _write(directory / "server.key", box.decrypt(row.server_key_encrypted, purpose="radius-server-key", object_id="1").decode(), 0o640)
        _write(directory / "ca.pem", row.ca_cert_pem, 0o644)
    row.generation = (row.generation or 0) + 1
    row.updated_at = utcnow()
    _write(directory / "generation", f"{row.generation}\n", 0o644)           # last: the server reloads when this changes
    return row.generation


class RadiusStoreError(ValueError):
    """A refusal the caller should show as it is (a duplicate name, the limit)."""


def add_user(db: Session, *, username: str, password: str, vlan: int | None = None, expires_at: datetime | None = None, notes: str | None = None,
             created_by: str | None = None, box: CryptoBox | None = None) -> RadiusUser:
    """Create one user: the values are checked by the same rules as the API's, the password is stored only as an encrypted NT hash. The caller regenerates and commits."""
    username, password, vlan = R.clean_username(username), R.clean_password(password), R.clean_vlan(vlan)
    if db.scalar(select(func.count(RadiusUser.id))) >= MAX_USERS:
        raise RadiusStoreError(f"at most {MAX_USERS} users")
    if db.scalar(select(RadiusUser.id).where(func.lower(RadiusUser.username) == username.lower())):
        raise RadiusStoreError("a user with that name already exists")
    user = RadiusUser(username=username, vlan=vlan, enabled=True, expires_at=expires_at, notes=(notes or "").strip() or None, created_by=created_by, nt_hash_encrypted=b"")
    db.add(user)
    db.flush()
    user.nt_hash_encrypted = (box or CryptoBox()).encrypt(R.nt_hash(password).encode(), purpose="radius-nt-hash", object_id=user.id)
    db.flush()
    return user


def applied_status(db: Session) -> dict:
    """What the server last reported: the generation it loaded (or why it kept the old one). Read from the status volume the server writes."""
    row = settings_row(db)
    path = get_settings().radius_status_dir / "applied"
    info = {"generation": row.generation, "applied_generation": None, "message": None, "reported_at": None, "current": False}
    try:
        text = path.read_text(encoding="utf-8").strip()
        stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    except OSError:
        info["message"] = "the server has not reported yet (it may not be running)"
        return info
    head, _, message = text.partition(" ")
    info["applied_generation"] = int(head) if head.isdigit() else None
    info["message"], info["reported_at"] = message or None, stamp
    info["current"] = info["applied_generation"] == row.generation and not (message or "").startswith("failed")
    return info


def counts(db: Session) -> dict:
    return {
        "users": int(db.scalar(select(func.count(RadiusUser.id))) or 0), "macs": int(db.scalar(select(func.count(RadiusMac.id))) or 0),
        "clients": int(db.scalar(select(func.count(RadiusClient.id))) or 0),
    }


def add_client_for_ap(db: Session, ap: AccessPoint, box: CryptoBox | None = None) -> RadiusClient:
    box = box or CryptoBox()
    existing = db.scalar(select(RadiusClient).where(RadiusClient.access_point_id == ap.id))
    if existing is not None:
        return existing
    address = R.clean_client_address(ap.address)
    if db.scalar(select(RadiusClient.id).where(RadiusClient.address == address)):
        raise R.RadiusError("another client already uses that address")
    from app.models import new_id
    client_id = new_id()
    client = RadiusClient(id=client_id, access_point_id=ap.id, name=f"ap-{ap.id[:8]}", address=address,
                          secret_encrypted=box.encrypt(R.new_shared_secret().encode(), purpose="radius-client-secret", object_id=client_id))
    db.add(client)
    db.flush()
    return client


def client_secret(client: RadiusClient, box: CryptoBox | None = None) -> str:
    return (box or CryptoBox()).decrypt(client.secret_encrypted, purpose="radius-client-secret", object_id=client.id).decode()
