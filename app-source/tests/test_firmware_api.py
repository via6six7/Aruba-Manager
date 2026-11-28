"""HTTP-level tests of the firmware endpoints: who may call them, streaming upload through the real middleware, limits, duplicates, queueing."""
from __future__ import annotations

import asyncio
import hashlib
import os
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.middleware import MaxBodySizeMiddleware
from app.models import AccessPoint, AuditEvent, FirmwareImage, Job
from fake_settings_ap import FACTORY
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

NAME = "ArubaInstant_Hercules_10.6.0.1_95000"
OCTET = {"Content-Type": "application/octet-stream"}


def ssh_ap() -> str:
    ap_id, _ = seed_ap(configs=[FACTORY])
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        ap.capabilities = {"rest_reachable": True, "ssh_reachable": True}
        ap.ssh_trusted_at = datetime.now(timezone.utc)
        ap.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
        db.commit()
    return ap_id


def upload(client, csrf, data: bytes, name=NAME, **params):
    query = "&".join([f"filename={name}"] + [f"{k}={v}" for k, v in params.items()])
    return client.put(f"/api/v1/firmware/images?{query}", content=data, headers={**csrf, **OCTET})


def test_everything_requires_a_login():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (("get", "/api/v1/firmware"), ("put", f"/api/v1/firmware/images?filename={NAME}"), ("patch", "/api/v1/firmware/images/x"), ("delete", "/api/v1/firmware/images/x"),
                             ("post", "/api/v1/firmware/upgrade/preview"), ("post", "/api/v1/firmware/upgrade")):
            assert getattr(client, method)(path).status_code == 401, path


def test_a_viewer_can_do_none_of_it(viewer, fw_env):
    client, csrf = viewer
    assert client.get("/api/v1/firmware").status_code == 403
    assert upload(client, csrf, b"data").status_code == 403
    assert client.delete("/api/v1/firmware/images/x", headers=csrf).status_code == 403
    assert client.post("/api/v1/firmware/upgrade", headers=csrf, json={"image_id": "x" * 36, "ap_ids": ["y"], "acknowledge": True}).status_code == 403


def test_changing_anything_needs_the_csrf_token(admin, fw_env):
    client, csrf = admin
    assert client.put(f"/api/v1/firmware/images?filename={NAME}", content=b"data", headers=OCTET).status_code == 403
    assert client.delete("/api/v1/firmware/images/x").status_code == 403


def test_upload_list_describe_and_delete_through_the_real_stack(admin, fw_env):
    client, csrf = admin
    data = os.urandom(3 * 1024 * 1024 + 123)
    response = upload(client, csrf, data, notes="lab%20build")
    assert response.status_code == 201, response.text
    image = response.json()
    assert image["sha256"] == hashlib.sha256(data).hexdigest() and image["size_bytes"] == len(data) and (image["ap_class"], image["version"], image["build"]) == ("Hercules", "10.6.0.1", "95000")
    assert image["notes"] == "lab build" and image["filename"] == NAME
    listing = client.get("/api/v1/firmware").json()
    assert any(i["id"] == image["id"] for i in listing["images"]) and listing["server"]["ready"] is True and listing["limits"]["max_image_bytes"] == 4 * 1024 * 1024
    patched = client.patch(f"/api/v1/firmware/images/{image['id']}", headers=csrf, json={"notes": "second thoughts", "version": "10.6.0.2"})
    assert patched.status_code == 200 and patched.json()["version"] == "10.6.0.2" and patched.json()["notes"] == "second thoughts"
    assert client.patch(f"/api/v1/firmware/images/{image['id']}", headers=csrf, json={"version": "ten"}).status_code == 422
    assert client.delete(f"/api/v1/firmware/images/{image['id']}", headers=csrf).status_code == 204
    assert client.delete(f"/api/v1/firmware/images/{image['id']}", headers=csrf).status_code == 404
    with SessionLocal() as db:
        actions = [e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.object_id == image["id"]).order_by(AuditEvent.created_at))]
    assert actions == ["firmware.image.uploaded", "firmware.image.updated", "firmware.image.deleted"]


def test_the_same_file_twice_is_a_conflict_that_names_the_first(admin, fw_env):
    client, csrf = admin
    data = os.urandom(50_000)
    first = upload(client, csrf, data, name="ArubaInstant_Hercules_10.6.0.3_95003").json()
    again = upload(client, csrf, data, name="ArubaInstant_Hercules_10.6.0.4_95004")
    assert again.status_code == 409 and again.json()["detail"]["existing_id"] == first["id"]
    client.delete(f"/api/v1/firmware/images/{first['id']}", headers=csrf)


def test_too_big_odd_names_and_missing_details_are_refused_with_a_reason(admin, fw_env):
    client, csrf = admin
    assert upload(client, csrf, os.urandom(4 * 1024 * 1024 + 10), name="ArubaInstant_Hercules_10.6.0.5_95005").status_code == 413
    assert upload(client, csrf, b"data", name="bad%20name%3B.bin", ap_class="Orion", version="8.12.0.2").status_code == 422
    missing = upload(client, csrf, b"data", name="firmware.bin")
    assert missing.status_code == 422 and "AP class" in missing.json()["detail"]
    assert upload(client, csrf, b"", name="ArubaInstant_Hercules_10.6.0.6_95006").status_code == 422
    with SessionLocal() as db:
        assert db.scalar(select(FirmwareImage).where(FirmwareImage.version == "10.6.0.5")) is None


def test_queueing_an_upgrade_needs_a_known_image_a_known_ap_and_confirmation(admin, fw_env):
    client, csrf = admin
    ap_id = ssh_ap()
    image = upload(client, csrf, os.urandom(20_000), name="ArubaInstant_Hercules_10.6.0.7_95007").json()
    body = {"image_id": image["id"], "ap_ids": [ap_id], "acknowledge": False}
    preview = client.post("/api/v1/firmware/upgrade/preview", headers=csrf, json=body)
    assert preview.status_code == 200 and preview.json()["targets"][0]["blocked"] is False and preview.json()["needs_acknowledgement"] is True
    assert any(c["code"] == "unvalidated" for c in preview.json()["targets"][0]["checks"])
    assert client.post("/api/v1/firmware/upgrade", headers=csrf, json=body).status_code == 409
    queued = client.post("/api/v1/firmware/upgrade", headers=csrf, json={**body, "acknowledge": True})
    assert queued.status_code == 202 and queued.json()["job_type"] == "firmware_upgrade" and queued.json()["payload"]["image_id"] == image["id"]
    assert client.post("/api/v1/firmware/upgrade", headers=csrf, json={**body, "acknowledge": True}).status_code == 409           # the AP is busy now
    assert client.delete(f"/api/v1/firmware/images/{image['id']}", headers=csrf).status_code == 409                                # and the image is in use
    missing = client.post("/api/v1/firmware/upgrade/preview", headers=csrf, json={"image_id": "z" * 36, "ap_ids": [ap_id]})
    assert missing.status_code == 404
    assert client.post("/api/v1/firmware/upgrade/preview", headers=csrf, json={"image_id": image["id"], "ap_ids": ["q" * 36]}).status_code == 404
    with SessionLocal() as db:
        job = db.get(Job, queued.json()["id"])
        job.status = "failed"
        db.commit()
    client.delete(f"/api/v1/firmware/images/{image['id']}", headers=csrf)


# ------------------------------------------------------------------ the middleware: the body is streamed, counted, and cut off at the limit
def run_stream(chunks, *, limit, cookie=True, declared=None):
    sent, state = [], {"seen": 0, "reached_app": False}
    headers = [(b"cookie", b"asm_session=abc")] if cookie else []
    if declared is not None:
        headers.append((b"content-length", str(declared).encode()))
    messages = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]

    async def inner(scope, receive, send):
        state["reached_app"] = True
        while True:
            message = await receive()
            state["seen"] += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 201, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    index = 0

    async def receive():
        nonlocal index
        message = messages[index]
        index += 1
        return message

    async def send(message):
        sent.append(message)

    middleware = MaxBodySizeMiddleware(inner, max_bytes=1000, streamed_max_bytes=limit)
    asyncio.run(middleware({"type": "http", "method": "PUT", "path": "/api/v1/firmware/images", "headers": headers}, receive, send))
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    return status, state


def test_a_big_body_passes_through_without_being_buffered_up_to_its_own_limit():
    status, state = run_stream([b"x" * 4000] * 5, limit=50_000)
    assert status == 201 and state["seen"] == 20_000                       # far over the normal 1000-byte limit, under the streaming limit


def test_a_body_that_grows_past_the_limit_is_cut_off_with_413_even_without_a_declared_length():
    status, state = run_stream([b"x" * 4000] * 20, limit=50_000)
    assert status == 413 and state["seen"] <= 50_000 + 4000


def test_a_declared_length_over_the_limit_is_refused_before_the_app_runs():
    status, state = run_stream([b"x"], limit=50_000, declared=10**9)
    assert status == 413 and state["reached_app"] is False


def test_without_a_session_cookie_the_normal_small_limit_applies():
    status, state = run_stream([b"x" * 4000], limit=50_000, cookie=False)
    assert status == 413 and state["reached_app"] is False
