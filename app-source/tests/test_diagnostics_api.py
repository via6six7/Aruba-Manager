"""HTTP-level tests for the diagnostics section: who may do what, conflict guards, what is audited, and
that a bundle's secrets leave the system only through the audited, administrator-only export."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import AccessPoint, AuditEvent, DiagnosticBundle, Job
from app.services import diagnostic_bundles as store
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

SECRET = "SECRETKEYMATERIAL1234567890abcdefABCDEF"
SECTIONS = [
    {"command": "show version", "status": "ok", "output": "ArubaOS (MODEL: 325), Version 8.10.0.24", "bytes": 40, "seconds": 0.3, "message": None},
    {"command": "show summary", "status": "ok", "output": f"Name :lab\nConductor Key :{SECRET}\nSerial Number :CNTESTSER1\nVC IP :198.51.100.20", "bytes": 100, "seconds": 0.5, "message": None},
    {"command": "show fault", "status": "error", "output": "% Invalid input", "bytes": 15, "seconds": 0.1, "message": "the AP refused it: % Invalid input"},
]


def seed_bundle(ap_id: str, sections=None, profile="full") -> str:
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        bundle = store.store_bundle(db, ap=ap, profile=profile, protocol="ssh", sections=sections or SECTIONS, created_by=None)
        db.commit()
        return bundle.id


def actions(object_id: str | None = None) -> list[tuple[str, dict]]:
    with SessionLocal() as db:
        stmt = select(AuditEvent).order_by(AuditEvent.created_at)
        if object_id:
            stmt = stmt.where(AuditEvent.object_id == object_id)
        return [(event.action, event.details) for event in db.scalars(stmt)]


# ------------------------------------------------------------------ authentication, roles, CSRF


def test_everything_requires_a_login():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (
            ("get", "/api/v1/diagnostics"),
            ("get", "/api/v1/diagnostics/bundles"),
            ("get", "/api/v1/diagnostics/bundles/x"),
            ("get", "/api/v1/diagnostics/bundles/x/view?command=show%20version"),
            ("post", "/api/v1/diagnostics/bundles/x/export"),
            ("delete", "/api/v1/diagnostics/bundles/x"),
            ("post", "/api/v1/aps/x/diagnostics"),
        ):
            assert getattr(client, method)(path).status_code == 401, path


def test_a_viewer_can_see_health_and_bundle_metadata_but_never_output(viewer):
    client, csrf = viewer
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    assert client.get("/api/v1/diagnostics").status_code == 200
    assert client.get(f"/api/v1/diagnostics/bundles?ap_id={ap_id}").status_code == 200
    listing = client.get(f"/api/v1/diagnostics/bundles/{bundle_id}")
    assert listing.status_code == 200 and SECRET not in listing.text and "Conductor" not in listing.text
    assert client.get(f"/api/v1/diagnostics/bundles/{bundle_id}/view?command=show%20summary").status_code == 403
    assert client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "masked"}).status_code == 403
    assert client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "raw"}).status_code == 403
    assert client.delete(f"/api/v1/diagnostics/bundles/{bundle_id}", headers=csrf).status_code == 403
    assert client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "snapshot"}).status_code == 403
    assert not any(action.startswith("diagnostics.") for action, _ in actions(bundle_id))


def test_state_changes_require_a_csrf_token(admin):
    client, _ = admin
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    assert client.post(f"/api/v1/aps/{ap_id}/diagnostics", json={"profile": "snapshot"}).status_code == 403
    assert client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", json={"mode": "raw"}).status_code == 403
    assert client.delete(f"/api/v1/diagnostics/bundles/{bundle_id}", headers={"X-CSRF-Token": "wrong"}).status_code == 403


# ------------------------------------------------------------------ starting a collection


def test_collect_queues_a_worker_job_with_only_the_profile_name(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    response = client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "full"})
    assert response.status_code == 202, response.text
    job = response.json()
    assert (job["job_type"], job["status"], job["access_point_id"], job["payload"]) == ("diagnostics", "queued", ap_id, {"profile": "full"})
    assert ("ap.diagnostics.queued", {"profile": "full"}) in actions(ap_id)
    assert job["id"] in {item["id"] for item in client.get("/api/v1/jobs").json()}


def test_collect_defaults_to_the_quick_snapshot(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    assert client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={}).json()["payload"] == {"profile": "snapshot"}


def test_a_second_collection_for_the_same_ap_is_refused_while_one_is_pending(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    assert client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "snapshot"}).status_code == 202
    second = client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "full"})
    assert second.status_code == 409 and "already queued or running" in second.json()["detail"]
    with SessionLocal() as db:
        assert db.query(Job).filter(Job.job_type == "diagnostics", Job.access_point_id == ap_id).count() == 1
    row = next(item for item in client.get("/api/v1/diagnostics").json()["access_points"] if item["access_point_id"] == ap_id)
    assert row["collecting"]["status"] == "queued"


def test_collect_input_validation(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    assert client.post("/api/v1/aps/does-not-exist/diagnostics", headers=csrf, json={"profile": "snapshot"}).status_code == 404
    for bad in ({"profile": "reload"}, {"profile": "show version"}, {"profile": ["full"]}, {"profile": 7}):
        assert client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json=bad).status_code == 422, bad
    # an unknown extra field is not a way to smuggle a command: only "profile" exists
    ok = client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "snapshot", "command": "reload"})
    assert ok.status_code == 202 and ok.json()["payload"] == {"profile": "snapshot"}


def test_an_untrusted_ap_cannot_be_collected_from(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        ap.tls_trusted_at = ap.ssh_trusted_at = None
        db.commit()
    response = client.post(f"/api/v1/aps/{ap_id}/diagnostics", headers=csrf, json={"profile": "snapshot"})
    assert response.status_code == 409 and "trust" in response.json()["detail"]


# ------------------------------------------------------------------ the overview


def test_overview_reports_findings_bundle_summary_and_profiles(admin):
    client, _ = admin
    ap_id, _ = seed_ap(configs=[])
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        ap.device_data = {"identity": {"config_sync": False, "reboot_cause": "kernel panic"}}
        db.commit()
    bundle_id = seed_bundle(ap_id)
    body = client.get("/api/v1/diagnostics").json()
    assert set(body["counts"]) == {"critical", "warning", "info", "ok"} and sum(body["counts"].values()) == len(body["access_points"])
    assert body["retention_per_ap"] >= 1
    assert [item["profile"] for item in body["profiles"]] == ["snapshot", "full"]
    assert "show tech-support" in body["profiles"][1]["commands"] and body["profiles"][1]["slow"] is True
    row = next(item for item in body["access_points"] if item["access_point_id"] == ap_id)
    assert row["worst"] == "warning"
    assert {"config_sync_false", "unexpected_reboot"} <= {item["code"] for item in row["findings"]}
    assert row["last_bundle"]["id"] == bundle_id and row["last_bundle"]["state"] == "partial"
    assert SECRET not in json.dumps(body)


# ------------------------------------------------------------------ viewing, exporting, deleting


def test_view_shows_masked_output_capped_in_length(admin):
    client, _ = admin
    ap_id, _ = seed_ap(configs=[])
    long_output = "\n".join(f"line {i} ok" for i in range(5000))
    bundle_id = seed_bundle(ap_id, [
        {"command": "show summary", "status": "ok", "output": SECTIONS[1]["output"], "bytes": 100, "seconds": 0.5, "message": None},
        {"command": "show tech-support", "status": "ok", "output": long_output, "bytes": len(long_output), "seconds": 1.0, "message": None},
    ])
    summary = client.get(f"/api/v1/diagnostics/bundles/{bundle_id}/view", params={"command": "show summary"}).json()
    assert SECRET not in summary["text"] and "<redacted>" in summary["text"] and "CNTESTSER1" in summary["text"]
    assert summary["masked_lines"] >= 1 and "best effort" in summary["notice"]
    long = client.get(f"/api/v1/diagnostics/bundles/{bundle_id}/view", params={"command": "show tech-support"}).json()
    assert (long["lines_total"], long["lines_shown"], long["truncated_view"]) == (5000, 3000, True)
    assert long["text"].splitlines()[-1] == "line 2999 ok"
    assert client.get(f"/api/v1/diagnostics/bundles/{bundle_id}/view", params={"command": "show clock"}).status_code == 404
    assert client.get("/api/v1/diagnostics/bundles/nope/view", params={"command": "show summary"}).status_code == 404


def test_masked_export_hides_secrets_and_raw_export_does_not_and_both_are_audited(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    masked = client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "masked"})
    assert masked.status_code == 200
    assert SECRET not in masked.text and "<redacted>" in masked.text and "CNTESTSER1" in masked.text
    assert "BEST EFFORT" in masked.text
    assert masked.headers["cache-control"] == "no-store" and masked.headers["x-content-type-options"] == "nosniff"
    disposition = masked.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="') and "-diagnostics-full-" in disposition and disposition.endswith('.txt"')
    assert "-RAW" not in disposition
    raw = client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "raw"})
    assert raw.status_code == 200 and SECRET in raw.text and "NONE. This file contains" in raw.text
    assert "-RAW.txt" in raw.headers["content-disposition"]
    modes = [details["mode"] for action, details in actions(bundle_id) if action == "diagnostics.exported"]
    assert modes == ["masked", "raw"]
    default = client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={})
    assert SECRET not in default.text                                   # masked is the default
    assert client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "everything"}).status_code == 422
    assert client.post("/api/v1/diagnostics/bundles/nope/export", headers=csrf, json={}).status_code == 404


def test_audit_trail_never_contains_bundle_output(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "raw"})
    client.delete(f"/api/v1/diagnostics/bundles/{bundle_id}", headers=csrf)
    assert SECRET not in json.dumps(client.get("/api/v1/audit?limit=1000").json())


def test_delete_removes_the_bundle_and_is_audited(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    assert client.delete(f"/api/v1/diagnostics/bundles/{bundle_id}", headers=csrf).status_code == 204
    assert client.get(f"/api/v1/diagnostics/bundles/{bundle_id}").status_code == 404
    assert client.delete(f"/api/v1/diagnostics/bundles/{bundle_id}", headers=csrf).status_code == 404
    assert [a for a, _ in actions(bundle_id)] == ["diagnostics.deleted"]
    with SessionLocal() as db:
        assert db.get(DiagnosticBundle, bundle_id) is None


def test_a_corrupted_stored_bundle_fails_cleanly_without_leaking(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    bundle_id = seed_bundle(ap_id)
    with SessionLocal() as db:
        bundle = db.get(DiagnosticBundle, bundle_id)
        damaged = bytearray(bundle.payload_encrypted)
        damaged[-1] ^= 1
        bundle.payload_encrypted = bytes(damaged)
        db.commit()
    for response in (
        client.get(f"/api/v1/diagnostics/bundles/{bundle_id}/view", params={"command": "show summary"}),
        client.post(f"/api/v1/diagnostics/bundles/{bundle_id}/export", headers=csrf, json={"mode": "raw"}),
    ):
        assert response.status_code == 500
        assert "decrypted or failed its integrity check" in response.json()["detail"]
        assert SECRET not in response.text and "Traceback" not in response.text
    assert "diagnostics.exported" not in [a for a, _ in actions(bundle_id)]   # a failed export is not recorded as done


def test_bundle_list_filters_by_access_point_and_newest_first(admin):
    client, _ = admin
    one, _ = seed_ap(configs=[])
    two, _ = seed_ap(configs=[])
    first, second, other = seed_bundle(one, profile="snapshot"), seed_bundle(one, profile="full"), seed_bundle(two)
    ids = [item["id"] for item in client.get(f"/api/v1/diagnostics/bundles?ap_id={one}").json()]
    assert ids == [second, first] and other not in ids
