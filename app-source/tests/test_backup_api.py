"""HTTP-level tests for backup scheduling, off-host copies, status, and diffs.

Uses its own accounts (created straight in the database) so it never disturbs the bootstrap
administrator that test_api_flow exercises.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.crypto import CryptoBox
from app.database import SessionLocal
from app.main import app
from app.models import AccessPoint, AuditEvent, BackupPolicy, ConfigBackup, Job, User
from app.schemas import CredentialProfileCreate
from app.security import hash_password
from app.services.backups import create_backup
from app.services.credentials import create_profile as create_credential_profile

PASSWORD = "Backup-Api-Tester-2026!"
CONFIG = """version 8.10.0.2
name lab-ap
wlan ssid-profile Corp-WiFi
 enable
 essid Corp-WiFi
 wpa-passphrase CIPHERTEXT-ONE
 vlan 110
"""
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGQ9OX8pD1l6Y8j3mK2eQ1nZyJmV0k7fQe0VQ3b1w2zH"


def _user(role: str) -> str:
    name = f"api-tester-{role}"
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.username == name)) is None:
            db.add(User(username=name, password_hash=hash_password(PASSWORD), role=role, must_change_password=False))
            db.commit()
    return name


def _login(client: TestClient, role: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"username": _user(role), "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


@pytest.fixture
def admin():
    with TestClient(app, base_url="https://localhost") as client:
        yield client, _login(client, "administrator")


@pytest.fixture
def viewer():
    with TestClient(app, base_url="https://localhost") as client:
        yield client, _login(client, "viewer")


@pytest.fixture(autouse=True)
def clean_policy():
    with SessionLocal() as db:
        policy = db.get(BackupPolicy, "default")
        if policy is not None:
            db.delete(policy)
            db.commit()
    yield


def seed_ap(*, configs: list[str]) -> tuple[str, list[str]]:
    """An AP with one backup per given configuration, oldest first. Returns (ap id, backup ids)."""
    unique = uuid.uuid4().int
    address = f"10.{(unique >> 16) % 250 + 1}.{(unique >> 8) % 250 + 1}.{unique % 250 + 1}"
    with SessionLocal() as db:
        credential = create_credential_profile(
            db,
            data=CredentialProfileCreate(
                name=f"cred-{uuid.uuid4().hex[:8]}", username="admin", password="Device-Credential-2026!",
                preferred_protocol="rest", rest_port=4343, ssh_port=22, rest_tls_mode="tofu",
            ),
            created_by=None,
            crypto=CryptoBox(),
        )
        ap = AccessPoint(
            address=address, name=f"api-ap-{address}", model="AP-315", firmware_version="8.10.0.10", status="online",
            active_protocol="rest", credential_profile_id=credential.id, tls_trusted_at=datetime.now(timezone.utc),
            capabilities={"rest_reachable": True}, device_data={},
        )
        db.add(ap)
        db.flush()
        ids = []
        base = datetime.now(timezone.utc) - timedelta(hours=len(configs) * 10)
        for index, text in enumerate(configs):
            item = create_backup(db, ap=ap, configuration=text, source_protocol="rest", reason="scheduled", created_by=None)
            item.created_at = base + timedelta(hours=index * 10)
            db.flush()
            ids.append(item.id)
            ap.last_backup_at = item.created_at  # the worker stamps this after every successful backup
        db.commit()
        return ap.id, ids


def audit_actions() -> list[str]:
    with SessionLocal() as db:
        return list(db.scalars(select(AuditEvent.action).order_by(AuditEvent.created_at)))


# ------------------------------------------------------------------ authentication and authorization


def test_unauthenticated_requests_are_rejected():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (("get", "/api/v1/backup-policy"), ("get", "/api/v1/backup-status"), ("get", "/api/v1/backups/x/diff")):
            assert getattr(client, method)(path).status_code == 401


def test_viewers_can_read_status_but_not_change_or_diff(viewer):
    client, csrf = viewer
    assert client.get("/api/v1/backup-policy").status_code == 200
    assert client.get("/api/v1/backup-status").status_code == 200
    ap_id, ids = seed_ap(configs=[CONFIG, CONFIG.replace("vlan 110", "vlan 5")])
    assert client.get(f"/api/v1/backups/{ids[1]}/diff").status_code == 403
    assert client.put("/api/v1/backup-policy", headers=csrf, json={"schedule_enabled": True, "interval_hours": 6}).status_code == 403
    assert client.put(f"/api/v1/aps/{ap_id}/backup-enabled", headers=csrf, json={"enabled": False}).status_code == 403
    assert client.post("/api/v1/backup-policy/export/test", headers=csrf).status_code == 403
    assert client.delete("/api/v1/backup-policy/export", headers=csrf).status_code == 403


def test_state_changes_require_a_csrf_token(admin):
    client, _ = admin
    assert client.put("/api/v1/backup-policy", json={"schedule_enabled": True, "interval_hours": 6}).status_code == 403
    assert client.put("/api/v1/backup-policy", headers={"X-CSRF-Token": "wrong"}, json={"schedule_enabled": True, "interval_hours": 6}).status_code == 403


# ------------------------------------------------------------------ schedule


def test_policy_defaults_update_validation_and_audit(admin):
    client, csrf = admin
    default = client.get("/api/v1/backup-policy").json()
    assert (default["schedule_enabled"], default["interval_hours"]) == (False, 24)
    assert default["retention_per_ap"] >= 3
    assert default["export"] == {"enabled": False, "kind": None, "settings": {}, "has_secret": False, "last_success_at": None, "last_error": None, "pending": 0, "failed": 0}
    updated = client.put("/api/v1/backup-policy", headers=csrf, json={"schedule_enabled": True, "interval_hours": 6})
    assert updated.status_code == 200 and (updated.json()["schedule_enabled"], updated.json()["interval_hours"]) == (True, 6)
    for hours in (0, 169, -1):
        assert client.put("/api/v1/backup-policy", headers=csrf, json={"schedule_enabled": True, "interval_hours": hours}).status_code == 422
    assert "backup.policy.updated" in audit_actions()


def test_per_ap_switch(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[CONFIG])
    assert client.put(f"/api/v1/aps/{ap_id}/backup-enabled", headers=csrf, json={"enabled": False}).json()["backup_enabled"] is False
    assert client.put(f"/api/v1/aps/{ap_id}/backup-enabled", headers=csrf, json={"enabled": True}).json()["backup_enabled"] is True
    assert client.put("/api/v1/aps/does-not-exist/backup-enabled", headers=csrf, json={"enabled": True}).status_code == 404
    assert "ap.backup_schedule.updated" in audit_actions()


def test_status_and_dashboard_report_backup_health(admin):
    client, _ = admin
    ap_id, _ = seed_ap(configs=[CONFIG])
    rows = {row["access_point_id"]: row for row in client.get("/api/v1/backup-status").json()}
    assert rows[ap_id]["state"] == "ok" and rows[ap_id]["last_success_at"] is not None
    health = client.get("/api/v1/dashboard").json()["backup_health"]
    assert set(health) >= {"last_success_at", "failures_24h", "access_points_failing", "changed_outside_manager_7d", "scheduler", "off_host"}
    assert health["scheduler"]["enabled"] is False and health["scheduler"]["stale"] is False


def test_a_failed_backup_job_shows_up_as_failing(admin):
    client, _ = admin
    ap_id, _ = seed_ap(configs=[CONFIG])
    with SessionLocal() as db:
        db.add(Job(job_type="backup", status="failed", access_point_id=ap_id, payload={}, result={}, attempts=3,
                   error_message="device unreachable", finished_at=datetime.now(timezone.utc) + timedelta(seconds=5)))
        db.commit()
    row = next(r for r in client.get("/api/v1/backup-status").json() if r["access_point_id"] == ap_id)
    assert row["state"] == "failing" and row["last_failure_message"] == "device unreachable"
    assert client.get("/api/v1/dashboard").json()["backup_health"]["failures_24h"] >= 1


# ------------------------------------------------------------------ off-host target


def test_local_target_lifecycle_marks_and_clears_pending_copies(admin, tmp_path):
    client, csrf = admin
    ap_id, ids = seed_ap(configs=[CONFIG, CONFIG.replace("vlan 110", "vlan 5")])
    saved = client.put("/api/v1/backup-policy/export", headers=csrf, json={"kind": "local", "settings": {"path": str(tmp_path / "out")}})
    assert saved.status_code == 200, saved.text
    assert saved.json()["export"]["enabled"] is True and saved.json()["export"]["settings"] == {"path": str(tmp_path / "out")}
    backups = {b["id"]: b for b in client.get(f"/api/v1/backups?ap_id={ap_id}").json()}
    assert backups[ids[1]]["export_status"] == "pending"      # latest backup of each AP is queued for a first copy
    assert backups[ids[0]]["export_status"] is None           # history is not back-filled
    paused = client.put("/api/v1/backup-policy/export", headers=csrf, json={"kind": "local", "enabled": False, "settings": {"path": str(tmp_path / "out")}})
    assert paused.json()["export"]["enabled"] is False
    assert {b["id"]: b["export_status"] for b in client.get(f"/api/v1/backups?ap_id={ap_id}").json()}[ids[1]] is None
    assert client.delete("/api/v1/backup-policy/export", headers=csrf).status_code == 204
    assert client.get("/api/v1/backup-policy").json()["export"]["kind"] is None
    actions = audit_actions()
    assert "backup.export_target.updated" in actions and "backup.export_target.cleared" in actions


def test_sftp_target_never_returns_or_logs_its_secret(admin):
    client, csrf = admin
    secret = "super-secret-sftp-password"
    body = {"kind": "sftp", "secret": secret, "settings": {"host": "backup.example.net", "port": 22, "username": "backup",
            "auth": "password", "remote_dir": "aruba-backups", "host_key_line": _real_host_key()}}
    saved = client.put("/api/v1/backup-policy/export", headers=csrf, json=body)
    assert saved.status_code == 200, saved.text
    export = saved.json()["export"]
    assert export["has_secret"] is True and export["settings"]["host"] == "backup.example.net"
    assert export["settings"]["host_key_fingerprint"].startswith("SHA256:")
    assert secret not in saved.text and secret not in client.get("/api/v1/backup-policy").text
    with SessionLocal() as db:
        stored = db.get(BackupPolicy, "default")
        assert secret.encode() not in stored.export_secret_encrypted
        assert secret not in repr([e.details for e in db.scalars(select(AuditEvent))])
    # editing without re-sending the secret keeps it; switching auth type without a secret is refused
    again = client.put("/api/v1/backup-policy/export", headers=csrf, json={**body, "secret": None, "settings": {**body["settings"], "remote_dir": "other"}})
    assert again.status_code == 200 and again.json()["export"]["has_secret"] is True
    refused = client.put("/api/v1/backup-policy/export", headers=csrf, json={**body, "secret": None, "settings": {**body["settings"], "auth": "key"}})
    assert refused.status_code == 422


def _real_host_key() -> str:
    asyncssh = pytest.importorskip("asyncssh")
    return asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode().strip()


@pytest.mark.parametrize(
    "mutation",
    [
        {"settings": {"host": "127.0.0.1"}},
        {"settings": {"remote_dir": "../escape"}},
        {"settings": {"host_key_line": "garbage"}},
        {"settings": {"port": 0}},
        {"secret": None},
    ],
)
def test_sftp_target_input_is_validated(admin, mutation):
    client, csrf = admin
    body = {"kind": "sftp", "secret": "pw", "settings": {"host": "backup.example.net", "port": 22, "username": "backup",
            "auth": "password", "remote_dir": "x", "host_key_line": _real_host_key()}}
    merged = {**body, **{k: v for k, v in mutation.items() if k != "settings"}}
    merged["settings"] = {**body["settings"], **mutation.get("settings", {})}
    assert client.put("/api/v1/backup-policy/export", headers=csrf, json=merged).status_code == 422


def test_probe_and_test_are_queued_for_the_worker_not_run_by_the_api(admin, tmp_path):
    client, csrf = admin
    for bad_host in ("127.0.0.1", "169.254.169.254", "not a host"):
        assert client.post("/api/v1/backup-policy/export/probe", headers=csrf, json={"host": bad_host}).status_code == 422
    probe = client.post("/api/v1/backup-policy/export/probe", headers=csrf, json={"host": "Backup.Example.Net", "port": 2222})
    assert probe.status_code == 202
    assert (probe.json()["job_type"], probe.json()["payload"]) == ("export_probe", {"host": "backup.example.net", "port": 2222})
    assert client.post("/api/v1/backup-policy/export/test", headers=csrf).status_code == 409  # nothing saved yet
    client.put("/api/v1/backup-policy/export", headers=csrf, json={"kind": "local", "settings": {"path": str(tmp_path)}})
    test = client.post("/api/v1/backup-policy/export/test", headers=csrf)
    assert test.status_code == 202 and test.json()["job_type"] == "export_test"


# ------------------------------------------------------------------ diff


def test_diff_between_consecutive_backups_is_readable_and_masks_secrets(admin):
    client, _ = admin
    changed = CONFIG.replace("vlan 110", "vlan 111").replace("CIPHERTEXT-ONE", "CIPHERTEXT-TWO")
    ap_id, ids = seed_ap(configs=[CONFIG, changed])
    response = client.get(f"/api/v1/backups/{ids[1]}/diff")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["access_point"]["id"] == ap_id
    assert (body["from_backup"]["id"], body["to_backup"]["id"]) == (ids[0], ids[1])
    assert body["change_source"] == "external"
    assert body["diff"]["changed"] is True and (body["diff"]["added"], body["diff"]["removed"]) == (1, 1)
    assert body["diff"]["sections"][0]["section"] == "wlan ssid-profile Corp-WiFi"
    assert "CIPHERTEXT" not in response.text and "masked" in body["notice"]


def test_diff_has_nothing_to_compare_for_a_baseline_and_validates_the_other_backup(admin):
    client, _ = admin
    _, ids = seed_ap(configs=[CONFIG])
    assert client.get(f"/api/v1/backups/{ids[0]}/diff").status_code == 404
    assert client.get("/api/v1/backups/not-a-backup/diff").status_code == 404
    _, other_ids = seed_ap(configs=[CONFIG])
    assert client.get(f"/api/v1/backups/{ids[0]}/diff?against={other_ids[0]}").status_code == 404  # different AP
    _, pair = seed_ap(configs=[CONFIG, CONFIG, CONFIG.replace("vlan 110", "vlan 7")])
    explicit = client.get(f"/api/v1/backups/{pair[2]}/diff?against={pair[0]}")
    assert explicit.status_code == 200 and explicit.json()["from_backup"]["id"] == pair[0]
    assert explicit.json()["diff"]["changed"] is True
    assert client.get(f"/api/v1/backups/{pair[1]}/diff").json()["diff"]["changed"] is False  # unchanged pair


def test_list_backups_exposes_change_attribution(admin):
    client, _ = admin
    ap_id, ids = seed_ap(configs=[CONFIG, CONFIG, CONFIG.replace("vlan 110", "vlan 9")])
    listed = {b["id"]: b for b in client.get(f"/api/v1/backups?ap_id={ap_id}").json()}
    assert [listed[i]["change_source"] for i in ids] == ["baseline", "unchanged", "external"]
    assert (listed[ids[2]]["diff_added"], listed[ids[2]]["diff_removed"]) == (1, 1)


def test_a_single_job_can_be_read_back_for_polling(admin):
    client, csrf = admin
    queued = client.post("/api/v1/backup-policy/export/probe", headers=csrf, json={"host": "backup.example.net"}).json()
    fetched = client.get(f"/api/v1/jobs/{queued['id']}")
    assert fetched.status_code == 200 and fetched.json()["id"] == queued["id"] and fetched.json()["status"] == "queued"
    assert client.get("/api/v1/jobs/does-not-exist").status_code == 404
