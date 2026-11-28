"""The firmware upgrade job against an imitation AP that really fetches the image over HTTP from the real firmware server, reboots, and comes back
on the new version (or does not). The imitation is built from what a real AP-325 printed for `show image version` / `show upgrade info` and from
`upgrade-image ?`; what a real AP does when an upgrade runs has NOT been seen, so these tests show the manager's side only."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from sqlalchemy import select

import app.worker as worker
from app import fwserver
from app.adapters.base import DeviceAuthenticationError, DeviceProtocolError, FirmwareFailed, NetworkUnavailable
from app.crypto import CryptoBox
from app.models import AccessPoint, AuditEvent, ConfigBackup, FirmwareImage, Job
from app.services import firmware_jobs as FJ
from app.services import firmware_library as lib
from app.services.firmware import parse_image_version
from app.services.observations import store_observation
from test_deployments import _add_ap

FIX = Path(__file__).parent / "fixtures" / "aos10_console"
IMAGE_TEXT = (FIX / "show_image_version.txt").read_text(encoding="utf-8")
INFO_TEXT = (FIX / "show_upgrade_info.txt").read_text(encoding="utf-8")


class FakeUpgradeAP:
    """mode: ok | refuse | no_reply | stuck (never changes version) | wrong (comes back on another version) | auth_after (login refused after reboot)"""

    def __init__(self, server_port: int, *, version="10.4.1.9", classes=("Hercules",), mode="ok", reboot_polls=2):
        self.port, self.version, self.classes, self.mode, self.reboot_polls = server_port, version, list(classes), mode, reboot_polls
        self.started: list[str] = []
        self.downloaded: bytes | None = None
        self.pending: str | None = None
        self.down = 0
        self.config = "version 10.4.1.0-10.4.1\nname Lab\n"

    def _text(self, version: str) -> str:
        return IMAGE_TEXT.replace("10.4.1.9_93201", f"{version}_93201").replace("Hercules", self.classes[0] if self.classes else "Hercules") if self.classes else IMAGE_TEXT.split("AP Images Classes")[0]

    def read_image_info(self) -> str:
        if self.down > 0:
            self.down -= 1
            raise NetworkUnavailable("SSH connection failed: connection refused (rebooting)")
        if self.pending and self.mode == "auth_after":
            raise DeviceAuthenticationError("Aruba SSH authentication failed")
        if self.pending:
            self.version, self.pending = self.pending, None
        return self._text(self.version)

    def read_upgrade_info(self) -> str:
        return INFO_TEXT

    def backup(self) -> str:
        return self.config

    def start_upgrade(self, url: str) -> str:
        self.started.append(url)
        if self.mode == "refuse":
            raise DeviceProtocolError("the AP refused the upgrade command: % Parse error")
        real = url.replace("198.51.100.50:8089", f"127.0.0.1:{self.port}")
        with urllib.request.urlopen(real, timeout=10) as response:
            self.downloaded = response.read()
        if self.mode == "stuck":
            return "accepted"
        self.pending = "10.9.9.9" if self.mode == "wrong" else self.target
        self.down = self.reboot_polls
        return "no-reply" if self.mode == "no_reply" else "accepted"


@pytest.fixture
def lab(isolated_db, fw_env, monkeypatch):
    monkeypatch.setattr(worker.settings, "firmware_poll_seconds", 0.01)
    monkeypatch.setattr(worker.settings, "firmware_upgrade_timeout_minutes", 0.02)      # a little over a second
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    lib.images_dir(), lib.tokens_dir()
    cfg = fwserver.Config(lib.images_dir(), lib.tokens_dir(), fwserver.parse_networks("127.0.0.0/8"))
    http = ThreadingHTTPServer(("127.0.0.1", 0), fwserver.make_handler(cfg))
    http.daemon_threads = True
    threading.Thread(target=lambda: http.serve_forever(poll_interval=0.02), daemon=True).start()
    port = http.server_address[1]
    box = CryptoBox()
    fakes: dict[str, FakeUpgradeAP] = {}
    data = os.urandom(200_000)
    path_holder = {}

    def image(version="10.6.0.1", ap_class="Hercules"):
        row = FirmwareImage(filename=f"ArubaInstant_{ap_class}_{version}_95000", ap_class=ap_class, version=version, size_bytes=len(data), sha256=hashlib.sha256(data + version.encode()).hexdigest())
        isolated_db.add(row)
        isolated_db.flush()
        lib.image_path(row).write_bytes(data)
        path_holder[row.id] = data
        return row

    def ap(address, **kw):
        row = _add_ap(isolated_db, box, address, "hostname x\n")
        row.capabilities = {"rest_reachable": True, "ssh_reachable": True}
        row.ssh_trusted_at = datetime.now(timezone.utc)
        row.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
        isolated_db.commit()
        fake = FakeUpgradeAP(port, **kw)
        fakes[row.id] = fake
        return row

    monkeypatch.setattr(worker, "_adapter", lambda a, p, protocol, pw: fakes[a.id])
    yield isolated_db, image, ap, fakes, data
    http.shutdown()


def queue(db, image_row, aps, *, acknowledge=True):
    for ap_row in aps:
        fake = None
    job = FJ.queue(db, image_id=image_row.id, ap_ids=[a.id for a in aps], acknowledge=acknowledge, actor=None)
    db.commit()
    return job


def run(db, job, fakes, image_row):
    for fake in fakes.values():
        fake.target = image_row.version
    try:
        result = worker._firmware_job(db, job)
    except FirmwareFailed as exc:
        db.rollback()
        worker.finish_failure(db, job.id, exc)
        return exc
    worker.mark_success(job, result)
    db.commit()
    return None


def outcome(db, job, index=0):
    db.expire_all()
    return db.get(Job, job.id).result["targets"][index]


def test_a_good_upgrade_checks_backs_up_fetches_waits_verifies_and_cleans_up(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.1")
    job = queue(db, img, [target])
    assert run(db, job, fakes, img) is None
    t = outcome(db, job)
    fake = fakes[target.id]
    assert t["status"] == "upgraded" and t["before"]["primary"]["version"] == "10.4.1.9" and t["after"]["primary"]["version"] == "10.6.0.1" and t["polls"] >= 3
    assert fake.started[0].startswith("http://198.51.100.50:8089/fw/") and fake.started[0].endswith("/ArubaInstant_Hercules_10.6.0.1_95000")
    assert fake.downloaded == data                                                   # the AP really fetched the whole image from the real server
    assert t["progress"]["served_bytes"] == len(data)
    reasons = {b.reason for b in db.scalars(select(ConfigBackup).where(ConfigBackup.access_point_id == target.id))}
    assert {"pre-upgrade", "post-upgrade"} <= reasons
    assert list(lib.tokens_dir().iterdir()) == []                                     # the token is gone
    db.expire_all()
    assert db.get(AccessPoint, target.id).firmware_version == "10.6.0.1"
    assert db.scalar(select(Job).where(Job.job_type == "discover", Job.access_point_id == target.id)) is not None
    [event] = db.scalars(select(AuditEvent).where(AuditEvent.action == "ap.firmware_upgrade"))
    assert event.success and event.details["sha256"] == img.sha256 and event.details["before"] == "10.4.1.9" and "fw/" not in json.dumps(event.details)


def test_the_token_never_appears_in_a_result_or_an_audit_record(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.2")
    job = queue(db, img, [target])
    run(db, job, fakes, img)
    token = fakes[target.id].started[0].split("/fw/")[1].split("/")[0]
    db.expire_all()
    done = db.get(Job, job.id)
    everything = json.dumps([done.payload, done.result, [e.details for e in db.scalars(select(AuditEvent))]], default=str)
    assert token not in everything


def test_an_image_for_another_class_is_blocked_and_nothing_is_sent(lab):
    db, image, ap, fakes, data = lab
    img, target = image(ap_class="Orion"), ap("10.90.0.3")
    queue_without_reading = FJ.preview(db, img.id, [target.id])["targets"][0]
    assert not queue_without_reading["blocked"] and any(c["code"] == "no_reading" for c in queue_without_reading["checks"])     # unknown until the AP has been read
    store_observation(db, target, "image", parse_image_version(IMAGE_TEXT))
    db.commit()
    with pytest.raises(FJ.FirmwareRequestError, match="class Orion"):
        queue(db, img, [target])                                                      # once it has been read, the preview refuses it
    job = Job(job_type="firmware_upgrade", payload={"image_id": img.id, "targets": [{"ap_id": target.id}]})   # and the worker refuses it again, live
    db.add(job)
    db.commit()
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    t = outcome(db, job)
    assert t["status"] == "blocked" and "class Orion" in t["message"] and fakes[target.id].started == [] and list(lib.tokens_dir().iterdir()) == []


def test_the_same_version_is_blocked(lab):
    db, image, ap, fakes, data = lab
    img, target = image(version="10.4.1.9"), ap("10.90.0.4")
    job = Job(job_type="firmware_upgrade", payload={"image_id": img.id, "targets": [{"ap_id": target.id}]})
    db.add(job)
    db.commit()
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    assert outcome(db, job)["status"] == "blocked" and "already runs 10.4.1.9" in outcome(db, job)["message"] and fakes[target.id].started == []


def test_a_refusal_by_the_ap_fails_without_waiting_and_revokes_the_token(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.5", mode="refuse")
    job = queue(db, img, [target])
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    t = outcome(db, job)
    assert t["status"] == "failed" and "% Parse error" in t["message"] and t["polls"] == 0 and list(lib.tokens_dir().iterdir()) == []


def test_an_ap_that_never_reports_the_new_version_times_out_with_its_state_unknown(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.6", mode="stuck")
    job = queue(db, img, [target])
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    t = outcome(db, job)
    assert t["status"] == "timeout" and "did not report 10.6.0.1" in t["message"] and "state is unknown" in t["message"] and t["upgrade_info"]["rows"][0]["Status"] == "image-ok"
    assert list(lib.tokens_dir().iterdir()) == []
    db.expire_all()
    done = db.get(Job, job.id)
    assert done.status == "failed" and done.error_code == "firmware_failed" and done.finished_at is not None     # failed for good: FirmwareFailed is never retried


def test_an_ap_that_comes_back_on_a_different_version_is_not_called_upgraded(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.7", mode="wrong")
    job = queue(db, img, [target])
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    t = outcome(db, job)
    assert t["status"] == "timeout" and t["after"]["primary"]["version"] == "10.9.9.9"


def test_a_session_that_goes_quiet_when_the_command_is_sent_is_judged_by_the_version_afterwards(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.8", mode="no_reply")
    job = queue(db, img, [target])
    assert run(db, job, fakes, img) is None
    assert outcome(db, job)["start"] == "no-reply" and outcome(db, job)["status"] == "upgraded"


def test_a_login_that_stops_working_after_the_reboot_is_said_plainly(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.0.9", mode="auth_after")
    job = queue(db, img, [target])
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    assert "no longer accepted" in outcome(db, job)["message"] and "re-trust" in outcome(db, job)["message"]


def test_the_canary_decides_and_the_rest_are_left_alone(lab):
    db, image, ap, fakes, data = lab
    img = image()
    canary, second = ap("10.90.1.1", mode="stuck"), ap("10.90.1.2")
    job = queue(db, img, [canary, second])
    assert isinstance(run(db, job, fakes, img), FirmwareFailed)
    first, skipped = outcome(db, job, 0), outcome(db, job, 1)
    assert first["canary"] is True and first["status"] == "timeout" and skipped["status"] == "skipped" and fakes[second.id].started == []


def test_a_batch_of_good_aps_upgrades_them_one_after_another(lab):
    db, image, ap, fakes, data = lab
    img = image()
    aps = [ap(f"10.90.2.{i}") for i in range(1, 4)]
    job = queue(db, img, aps)
    assert run(db, job, fakes, img) is None
    db.expire_all()
    result = db.get(Job, job.id).result
    assert [t["status"] for t in result["targets"]] == ["upgraded"] * 3 and result["ok"] is True and [t["canary"] for t in result["targets"]] == [True, False, False]


def test_an_image_that_was_deleted_after_queueing_fails_the_job_cleanly(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.3.1")
    job = queue(db, img, [target])
    lib.image_path(img).unlink()
    with pytest.raises(DeviceProtocolError, match="file is missing"):
        worker._firmware_job(db, job)


# ------------------------------------------------------------------ queueing rules
def test_it_cannot_be_queued_without_confirmation_or_while_busy(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.4.1")
    with pytest.raises(FJ.FirmwareRequestError, match="confirm"):
        queue(db, img, [target], acknowledge=False)
    first = queue(db, img, [target])
    with pytest.raises(FJ.FirmwareRequestError, match="still queued"):
        queue(db, img, [target])
    assert first.status == "queued"


def test_the_preview_says_what_will_be_checked_and_always_warns_about_the_reboot(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.4.2")
    out = FJ.preview(db, img.id, [target.id])
    row = out["targets"][0]
    assert out["needs_acknowledgement"] is True and out["server"]["ready"] is True
    assert {c["code"] for c in row["checks"]} >= {"unvalidated", "no_reading"} and row["blocked"] is False


def test_without_a_configured_server_address_it_is_blocked(lab, fw_env, monkeypatch):
    db, image, ap, fakes, data = lab
    monkeypatch.setattr(fw_env, "firmware_public_host", "")
    img, target = image(), ap("10.90.4.3")
    with pytest.raises(FJ.FirmwareRequestError, match="FIRMWARE_PUBLIC_HOST"):
        queue(db, img, [target])


def test_an_ap_that_cannot_be_written_to_is_blocked(lab):
    db, image, ap, fakes, data = lab
    img, target = image(), ap("10.90.4.4")
    target.ssh_trusted_at = None
    db.commit()
    with pytest.raises(FJ.FirmwareRequestError, match="SSH"):
        queue(db, img, [target])


# ------------------------------------------------------------------ the worker does not requeue a long upgrade
def test_stale_recovery_leaves_a_running_upgrade_alone_and_never_requeues_an_abandoned_one(lab, monkeypatch):
    db, image, ap, fakes, data = lab
    monkeypatch.setattr(worker.settings, "firmware_upgrade_timeout_minutes", 30)
    now = datetime.now(timezone.utc)
    young = Job(job_type="firmware_upgrade", status="running", started_at=now - timedelta(minutes=20), attempts=1, payload={"targets": []})
    old = Job(job_type="firmware_upgrade", status="running", started_at=now - timedelta(minutes=300), attempts=1, payload={"targets": []})
    plain = Job(job_type="backup", status="running", started_at=now - timedelta(minutes=20), attempts=1, payload={})
    db.add_all([young, old, plain])
    db.commit()
    assert worker.recover_stale_jobs(db, now=now) == 2
    db.expire_all()
    assert db.get(Job, young.id).status == "running"
    gone = db.get(Job, old.id)
    assert gone.status == "failed" and gone.error_code == "worker_interrupted" and "state is unknown" in gone.error_message
    assert db.get(Job, plain.id).status == "queued"


def test_the_preview_warns_when_the_new_release_would_make_the_ap_read_only(lab):
    db, image, ap, fakes, data = lab
    target = ap("10.90.5.1")
    target.model, target.os_family = "AP-325", "aos10"
    target.device_data = {"identity": {"managed_via": "Local", "aruba_central": "Not Set Up"}}
    target.firmware_version = "10.4.1.9"
    db.commit()
    validated = image(version="10.4.1.10")
    unvalidated = image(version="10.6.0.1")
    unvalidated.sha256 = "e" * 64
    ok = {c["code"] for c in FJ.preview(db, validated.id, [target.id])["targets"][0]["checks"]}
    risky = next(c for c in FJ.preview(db, unvalidated.id, [target.id])["targets"][0]["checks"] if c["code"] == "read_only_after")
    assert "read_only_after" not in ok and risky["severity"] == "warn" and "READ-ONLY" in risky["text"] and "until that release has been validated" in risky["text"]
