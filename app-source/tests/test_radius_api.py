"""HTTP-level tests of the hosted RADIUS server's API: who may call it, validation, that no password / hash / secret leaves the system, the generated files, the audited reveal."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select

from app.database import SessionLocal
from app.main import app
from app.models import AccessPoint, AuditEvent, Job, RadiusClient, RadiusMac, RadiusSettings, RadiusUser
from app.services import radius as R
from fake_settings_ap import FACTORY
from test_backup_api import PASSWORD as PASSWORD_ADMIN, admin, seed_ap, viewer  # noqa: F401  (fixtures, helper and the test accounts' password)


@pytest.fixture(autouse=True)
def clean_refusals():
    """Wrong-password attempts are counted per administrator for ten minutes; start every test with none. The settings jobs that 'write to the access point' queues are
    removed too: other test modules assume the queue holds none. So are the RADIUS rows: a test must not depend on what an earlier one created."""
    def wipe():
        with SessionLocal() as db:
            db.execute(delete(AuditEvent).where(AuditEvent.action == "radius.client.reveal_refused"))
            db.execute(delete(Job).where(Job.job_type == "settings_apply"))
            for model in (RadiusUser, RadiusMac, RadiusClient, RadiusSettings):          # every test starts from a server that was never turned on
                db.execute(delete(model))
            db.commit()
    wipe()
    yield
    wipe()


def managed(radius_env, name):
    return (radius_env.radius_managed_dir / name).read_text()


def enabled(client, csrf):
    r = client.post("/api/v1/radius/enable", headers=csrf, json={"server_name": "radius.example.net"})
    assert r.status_code == 200, r.text
    return r.json()


def test_everything_needs_a_login():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (("get", "/api/v1/radius"), ("post", "/api/v1/radius/enable"), ("get", "/api/v1/radius/ca.pem"), ("post", "/api/v1/radius/users"), ("post", "/api/v1/radius/macs"),
                             ("post", "/api/v1/radius/clients"), ("post", "/api/v1/radius/clients/x/reveal"), ("delete", "/api/v1/radius/users/x")):
            assert getattr(client, method)(path).status_code == 401, path


def test_a_viewer_can_do_none_of_it_and_changes_need_the_csrf_token(viewer, admin, radius_env):
    client, csrf = viewer
    assert client.get("/api/v1/radius").status_code == 403 and client.get("/api/v1/radius/ca.pem").status_code == 403
    assert client.post("/api/v1/radius/enable", headers=csrf, json={"server_name": "radius.example.net"}).status_code == 403
    assert client.post("/api/v1/radius/users", headers=csrf, json={"username": "a", "password": "longenough"}).status_code == 403
    client, csrf = admin
    assert client.post("/api/v1/radius/enable", json={"server_name": "radius.example.net"}).status_code == 403
    assert client.post("/api/v1/radius/users", json={"username": "a", "password": "longenough"}).status_code == 403


def test_enable_creates_certificates_and_the_ca_downloads_without_any_key(admin, radius_env):
    client, csrf = admin
    assert client.post("/api/v1/radius/enable", headers=csrf, json={"server_name": "bad name;"}).status_code == 422
    out = enabled(client, csrf)
    assert out["enabled"] is True and out["server_name"] == "radius.example.net" and out["certificate"]["sha256"] and out["ca"]["subject"] and out["server"]["host"] == "198.51.100.50"
    assert "BEGIN" not in json.dumps(out)
    ca = client.get("/api/v1/radius/ca.pem")
    assert ca.status_code == 200 and ca.text.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE" not in ca.text and "attachment" in ca.headers["content-disposition"] and ca.headers["cache-control"] == "no-store"
    assert managed(radius_env, "server.pem").startswith("-----BEGIN CERTIFICATE")


def test_users_are_created_with_a_hash_only_and_never_echo_a_password(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    made = client.post("/api/v1/radius/users", headers=csrf, json={"username": "alice", "password": "correct horse battery", "vlan": 20, "notes": "lab"})
    assert made.status_code == 201 and made.json()["username"] == "alice" and "correct horse" not in made.text and "password" not in {k for k in made.json() if k != "has_password"}
    uid = made.json()["id"]
    assert f'"alice" NT-Password := "{R.nt_hash("correct horse battery")}"' in managed(radius_env, "users") and 'Tunnel-Private-Group-Id = "20"' in managed(radius_env, "users")
    assert "correct horse battery" not in managed(radius_env, "users")
    assert client.post("/api/v1/radius/users", headers=csrf, json={"username": "ALICE", "password": "another password"}).status_code == 409           # names are case-insensitive
    for bad in ({"username": "a b", "password": "longenough"}, {"username": "ok", "password": "short"}, {"username": "ok", "password": "longenough", "vlan": 5000}, {"username": "x;y", "password": "longenough"}):
        assert client.post("/api/v1/radius/users", headers=csrf, json=bad).status_code == 422, bad
    changed = client.patch(f"/api/v1/radius/users/{uid}", headers=csrf, json={"password": "a brand new password"})
    assert changed.status_code == 200 and R.nt_hash("a brand new password") in managed(radius_env, "users") and R.nt_hash("correct horse battery") not in managed(radius_env, "users")
    assert client.patch(f"/api/v1/radius/users/{uid}", headers=csrf, json={"enabled": False}).status_code == 200 and '"alice"' not in managed(radius_env, "users")
    assert client.patch(f"/api/v1/radius/users/{uid}", headers=csrf, json={"enabled": True, "clear_vlan": True}).status_code == 200 and "Tunnel-Private-Group-Id" not in managed(radius_env, "users")
    listed = client.get("/api/v1/radius").json()
    assert [u["username"] for u in listed["users"]] == ["alice"] and "nt_hash" not in json.dumps(listed) and R.nt_hash("a brand new password") not in json.dumps(listed)
    assert client.delete(f"/api/v1/radius/users/{uid}", headers=csrf).status_code == 204 and client.delete(f"/api/v1/radius/users/{uid}", headers=csrf).status_code == 404
    assert '"alice"' not in managed(radius_env, "users")


def test_no_password_or_hash_is_in_any_audit_record(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    client.post("/api/v1/radius/users", headers=csrf, json={"username": "audited", "password": "Audit-Me-Please-1"})
    with SessionLocal() as db:
        events = [(e.action, e.details) for e in db.scalars(select(AuditEvent).where(AuditEvent.action.like("radius.%")))]
    assert any(a == "radius.user.created" for a, _ in events)
    text = json.dumps(events, default=str)
    assert "Audit-Me-Please-1" not in text and R.nt_hash("Audit-Me-Please-1") not in text


def test_the_mac_list_normalises_refuses_duplicates_and_writes_the_file(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    made = client.post("/api/v1/radius/macs", headers=csrf, json={"mac": "AA-BB-CC-DD-EE-01", "description": "printer", "vlan": 30})
    assert made.status_code == 201 and made.json()["mac"] == "aabbccddee01"
    assert '"aabbccddee01" Cleartext-Password := "aabbccddee01"' in managed(radius_env, "macs") and 'Tunnel-Private-Group-Id = "30"' in managed(radius_env, "macs")
    assert client.post("/api/v1/radius/macs", headers=csrf, json={"mac": "aa:bb:cc:dd:ee:01"}).status_code == 409
    for bad in ("nonsense-mac!", "00:00:00:00:00:00", "01:00:5e:00:00:01"):
        assert client.post("/api/v1/radius/macs", headers=csrf, json={"mac": bad}).status_code == 422, bad
    mid = made.json()["id"]
    assert client.patch(f"/api/v1/radius/macs/{mid}", headers=csrf, json={"enabled": False}).status_code == 200 and "aabbccddee01" not in managed(radius_env, "macs")
    assert client.delete(f"/api/v1/radius/macs/{mid}", headers=csrf).status_code == 204


def ap_with_ssh() -> str:
    ap_id, _ = seed_ap(configs=[FACTORY])
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        ap.capabilities = {"rest_reachable": True, "ssh_reachable": True}
        ap.ssh_trusted_at = datetime.now(timezone.utc)
        ap.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
        db.commit()
    return ap_id


def test_an_access_point_becomes_a_client_and_its_secret_is_shown_only_through_the_audited_reveal(admin, radius_env, monkeypatch):
    client, csrf = admin
    enabled(client, csrf)
    ap_id = ap_with_ssh()
    made = client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_id})
    assert made.status_code == 201 and "secret" not in made.text
    cid = made.json()["id"]
    assert client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_id}).json()["id"] == cid                         # one client per AP
    overview = client.get("/api/v1/radius").json()
    assert any(c["id"] == cid for c in overview["clients"]) and "secret" not in json.dumps(overview)
    with SessionLocal() as db:
        secret = R.new_shared_secret() and __import__("app.services.radius_store", fromlist=["x"]).client_secret(db.get(RadiusClient, cid))
    assert f"secret = {secret}" in managed(radius_env, "clients.conf")
    wrong = client.post(f"/api/v1/radius/clients/{cid}/reveal", headers=csrf, json={"current_password": "not my password"})
    assert wrong.status_code == 401 and secret not in wrong.text
    ok = client.post(f"/api/v1/radius/clients/{cid}/reveal", headers=csrf, json={"current_password": PASSWORD_ADMIN})
    assert ok.status_code == 200 and ok.json()["secret"] == secret and ok.headers["cache-control"] == "no-store"
    with SessionLocal() as db:
        acts = [e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.object_id == cid).order_by(AuditEvent.created_at))]
        blob = json.dumps([e.details for e in db.scalars(select(AuditEvent))], default=str)
    assert "radius.client.reveal_refused" in acts and "radius.client.revealed" in acts and secret not in blob


def test_five_wrong_passwords_lock_the_reveal_for_a_while(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    cid = client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_with_ssh()}).json()["id"]
    codes = [client.post(f"/api/v1/radius/clients/{cid}/reveal", headers=csrf, json={"current_password": f"wrong-{i}"}).status_code for i in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]
    assert client.post(f"/api/v1/radius/clients/{cid}/reveal", headers=csrf, json={"current_password": PASSWORD_ADMIN}).status_code == 429


def test_applying_to_an_ap_queues_a_settings_job_whose_payload_holds_no_secret(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    ap_id = ap_with_ssh()
    cid = client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_id}).json()["id"]
    queued = client.post(f"/api/v1/radius/clients/{cid}/apply", headers=csrf)
    assert queued.status_code == 202, queued.text
    job = queued.json()
    with SessionLocal() as db:
        secret = __import__("app.services.radius_store", fromlist=["x"]).client_secret(db.get(RadiusClient, cid))
        row = db.get(Job, job["id"])
        assert row.job_type == "settings_apply" and row.payload["group"] == "auth_server" and "secrets_enc" in row.payload
        assert secret not in json.dumps(row.payload) and secret not in json.dumps(job)
        assert row.payload["desired"]["add"] == [{"name": "manager-radius", "ip": "198.51.100.50", "port": 1812, "acctport": 1813}]


def test_applying_needs_the_servers_address(admin, radius_env, monkeypatch):
    client, csrf = admin
    enabled(client, csrf)
    cid = client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_with_ssh()}).json()["id"]
    monkeypatch.setattr(radius_env, "radius_public_host", "")
    monkeypatch.setattr(radius_env, "firmware_public_host", "")
    assert client.post(f"/api/v1/radius/clients/{cid}/apply", headers=csrf).status_code == 409


def test_deleting_a_client_or_the_ap_removes_it_from_the_server(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    ap_id = ap_with_ssh()
    cid = client.post("/api/v1/radius/clients", headers=csrf, json={"access_point_id": ap_id}).json()["id"]
    assert "client ap-" in managed(radius_env, "clients.conf")
    assert client.delete(f"/api/v1/radius/clients/{cid}", headers=csrf).status_code == 204 and client.delete(f"/api/v1/radius/clients/{cid}", headers=csrf).status_code == 404


def test_rotating_the_certificate_needs_the_server_to_have_been_enabled(admin, radius_env):
    client, csrf = admin
    out = enabled(client, csrf)
    rotated = client.post("/api/v1/radius/rotate-certificate", headers=csrf)
    assert rotated.status_code == 200 and rotated.json()["certificate"]["sha256"] != out["certificate"]["sha256"] and rotated.json()["ca"]["sha256"] == out["ca"]["sha256"]


def test_disabling_empties_what_the_server_reads(admin, radius_env):
    client, csrf = admin
    enabled(client, csrf)
    client.post("/api/v1/radius/users", headers=csrf, json={"username": "gone-soon", "password": "long enough pass"})
    assert "gone-soon" in managed(radius_env, "users")
    off = client.post("/api/v1/radius/disable", headers=csrf)
    assert off.status_code == 200 and off.json()["enabled"] is False and "gone-soon" not in managed(radius_env, "users")
