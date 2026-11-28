"""HTTP-level tests of the settings endpoints: who may call them, what they refuse, and that no secret leaves the system."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import AccessPoint, AuditEvent, Job
from fake_settings_ap import FACTORY
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

SECRETS = ("PublicComm", "TrapComm", "AuthPass12345", "PrivPass12345")
SNMP_VALUES = {"add_communities": ["PublicComm"], "add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}],
               "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]}


def ssh_ap(config: str = FACTORY) -> str:
    ap_id, _ = seed_ap(configs=[config])
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        ap.capabilities = {"rest_reachable": True, "ssh_reachable": True}
        ap.ssh_trusted_at = datetime.now(timezone.utc)
        ap.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
        db.commit()
    return ap_id


def test_every_settings_endpoint_requires_a_login():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (("get", "/api/v1/settings/catalog"), ("get", "/api/v1/aps/x/settings"), ("post", "/api/v1/settings/preview"),
                             ("post", "/api/v1/settings/apply"), ("post", "/api/v1/settings/jobs/x/undo")):
            assert getattr(client, method)(path).status_code == 401, path


def test_a_viewer_can_read_none_of_it_and_change_nothing(viewer):
    client, csrf = viewer
    ap_id = ssh_ap()
    body = {"group": "ntp", "ap_ids": [ap_id], "values": {"server": "pool.ntp.org"}}
    assert client.get("/api/v1/settings/catalog").status_code == 403
    assert client.get(f"/api/v1/aps/{ap_id}/settings").status_code == 403
    assert client.post("/api/v1/settings/preview", headers=csrf, json=body).status_code == 403
    assert client.post("/api/v1/settings/apply", headers=csrf, json=body).status_code == 403
    assert client.post("/api/v1/settings/jobs/x/undo", headers=csrf).status_code == 403


def test_changing_anything_needs_the_csrf_token(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    body = {"group": "ntp", "ap_ids": [ap_id], "values": {"server": "pool.ntp.org"}}
    assert client.post("/api/v1/settings/apply", json=body).status_code == 403
    assert client.post("/api/v1/settings/preview", json=body).status_code == 403
    assert client.post("/api/v1/settings/jobs/x/undo").status_code == 403


def test_the_catalog_and_the_current_values(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    catalog = client.get("/api/v1/settings/catalog").json()
    assert [g["group"] for g in catalog["groups"]] == ["ntp", "syslog", "proxy", "snmp", "time", "banner", "auth_server", "ap"] and catalog["max_targets"] == 20
    shown = client.get(f"/api/v1/aps/{ap_id}/settings")
    assert shown.status_code == 200
    data = shown.json()
    assert data["eligibility"] == {"writable": True, "reason": None} and data["settings"]["ntp"] == {"server": None}
    assert data["settings"]["syslog"]["levels"]["user"] == "warn"
    assert client.get("/api/v1/aps/missing/settings").status_code == 404


def test_an_ap_without_a_backup_or_without_ssh_says_why(admin):
    client, csrf = admin
    empty, _ = seed_ap(configs=[])
    assert client.get(f"/api/v1/aps/{empty}/settings").status_code == 409
    rest_only, _ = seed_ap(configs=[FACTORY])
    data = client.get(f"/api/v1/aps/{rest_only}/settings").json()
    assert data["eligibility"]["writable"] is False and "SSH" in data["eligibility"]["reason"]
    refused = client.post("/api/v1/settings/apply", headers=csrf, json={"group": "ntp", "ap_ids": [rest_only], "values": {"server": "pool.ntp.org"}})
    assert refused.status_code == 409 and "SSH" in refused.json()["detail"]


def test_bad_values_are_refused_with_a_reason(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    for group, values in (("ntp", {"server": "x;reboot"}), ("ap", {"factory-reset": True}), ("time", {"timezone": "UTC", "hour": 99}), ("snmp", {"add_communities": ["a b c d"]})):
        response = client.post("/api/v1/settings/preview", headers=csrf, json={"group": group, "ap_ids": [ap_id], "values": values})
        assert response.status_code == 422 and response.json()["detail"], (group, values)
    assert client.post("/api/v1/settings/preview", headers=csrf, json={"group": "nope", "ap_ids": [ap_id], "values": {}}).status_code == 422
    assert client.post("/api/v1/settings/preview", headers=csrf, json={"group": "ntp", "ap_ids": [], "values": {}}).status_code == 422
    assert client.post("/api/v1/settings/preview", headers=csrf, json={"group": "ntp", "ap_ids": ["missing"], "values": {"server": "a.example"}}).status_code == 404
    assert client.post("/api/v1/settings/preview", headers=csrf, json={"group": "ntp", "ap_ids": [ap_id] * 25 + [str(i) for i in range(25)], "values": {}}).status_code == 422


def test_the_preview_shows_masked_lines_and_sends_nothing(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    response = client.post("/api/v1/settings/preview", headers=csrf, json={"group": "snmp", "ap_ids": [ap_id], "values": SNMP_VALUES})
    assert response.status_code == 200 and not any(word in response.text for word in SECRETS)
    [row] = response.json()["targets"]
    assert row["changed"] is True and "snmp-server community <redacted>" in row["commands"]
    with SessionLocal() as db:
        assert db.scalar(select(Job).where(Job.job_type == "settings_apply")) is None


def test_apply_queues_one_job_without_secrets_in_the_response_the_queue_or_the_audit_log(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    response = client.post("/api/v1/settings/apply", headers=csrf, json={"group": "snmp", "ap_ids": [ap_id], "values": SNMP_VALUES})
    assert response.status_code == 202, response.text
    job = response.json()
    assert job["job_type"] == "settings_apply" and job["status"] == "queued" and job["access_point_id"] == ap_id
    assert "secrets_enc" not in job["payload"] and not any(word in response.text for word in SECRETS)
    listed = client.get("/api/v1/jobs")
    assert listed.status_code == 200 and "secrets_enc" not in listed.text and not any(word in listed.text for word in SECRETS)
    with SessionLocal() as db:
        row = db.get(Job, job["id"])
        assert "secrets_enc" in row.payload and not any(word in repr(row.payload) for word in SECRETS)
        events = [(e.action, e.details) for e in db.scalars(select(AuditEvent).where(AuditEvent.object_id == job["id"]))]
    assert events and events[0][0] == "settings.queued" and not any(word in repr(events) for word in SECRETS)
    again = client.post("/api/v1/settings/apply", headers=csrf, json={"group": "ntp", "ap_ids": [ap_id], "values": {"server": "pool.ntp.org"}})
    assert again.status_code == 409 and "still queued" in again.json()["detail"]


def test_removing_a_hashed_secret_must_be_acknowledged(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    body = {"group": "snmp", "ap_ids": [ap_id], "values": {"remove_communities": ["OldComm"]}}
    preview = client.post("/api/v1/settings/preview", headers=csrf, json=body).json()
    assert preview["needs_acknowledgement"] is True and any("cannot be restored" in w for w in preview["targets"][0]["warnings"])
    assert client.post("/api/v1/settings/apply", headers=csrf, json=body).status_code == 409
    assert client.post("/api/v1/settings/apply", headers=csrf, json={**body, "acknowledge": True}).status_code == 202


def test_an_ap_name_for_several_aps_is_refused(admin):
    client, csrf = admin
    first, second = ssh_ap(), ssh_ap()
    response = client.post("/api/v1/settings/apply", headers=csrf, json={"group": "ap", "ap_ids": [first, second], "values": {"name": "Lobby"}})
    assert response.status_code == 422


def test_undo_of_something_unknown_or_unfinished(admin):
    client, csrf = admin
    ap_id = ssh_ap()
    assert client.post("/api/v1/settings/jobs/missing/undo", headers=csrf).status_code == 404
    queued = client.post("/api/v1/settings/apply", headers=csrf, json={"group": "ntp", "ap_ids": [ap_id], "values": {"server": "pool.ntp.org"}}).json()
    assert client.post(f"/api/v1/settings/jobs/{queued['id']}/undo", headers=csrf).status_code == 409
