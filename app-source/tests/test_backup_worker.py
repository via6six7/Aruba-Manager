"""Worker integration: scheduler step, scheduled backups, change attribution through real
deployments, off-host copies, and the export probe/test jobs."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

import app.worker as worker
from app.adapters.base import SSHIdentity
from app.models import AccessPoint, AuditEvent, ConfigBackup, Job
from app.services import exports
from app.services.backup_history import get_policy
from test_backup_operations import configure_export, make_ap
from test_backup_operations import credential  # noqa: F401  (pytest fixture)
from test_deployment_worker import _build_deployment


class FakeDevice:
    def __init__(self, configuration: str) -> None:
        self.configuration = configuration

    def backup(self) -> str:
        return self.configuration


def run_next_job(db, monkeypatch, device: FakeDevice) -> Job:
    monkeypatch.setattr(worker, "_adapter", lambda ap, profile, protocol, password: device)
    monkeypatch.setattr(worker, "decrypt_password", lambda profile, box: "unused")
    job = worker.claim_job(db)
    assert job is not None
    result = worker._HANDLERS[job.job_type](db, job)
    worker.mark_success(job, result)
    db.commit()
    return job


def test_scheduler_step_leaves_no_transaction_open_so_claim_job_still_works(isolated_db, credential):
    """claim_job opens its own transaction; a step that left one open would crash the whole worker loop."""
    worker._scheduler_step(isolated_db)  # schedule disabled: early-return paths
    assert isolated_db.in_transaction() is False
    assert worker.claim_job(isolated_db) is None
    policy = get_policy(isolated_db)
    policy.schedule_enabled = True
    make_ap(isolated_db, credential)
    isolated_db.commit()
    worker._scheduler_step(isolated_db)
    assert isolated_db.in_transaction() is False
    job = worker.claim_job(isolated_db)
    assert job is not None and job.job_type == "backup" and job.payload == {"reason": "scheduled"}


def test_a_scheduler_failure_is_contained_and_does_not_stop_the_worker(isolated_db, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("scheduler bug")

    monkeypatch.setattr(worker, "run_scheduler_tick", boom)
    monkeypatch.setattr(worker, "sweep_exports", boom)
    worker._scheduler_step(isolated_db)  # must not raise
    assert isolated_db.in_transaction() is False
    assert worker.claim_job(isolated_db) is None


def test_scheduled_backup_flow_detects_an_outside_change_and_copies_both_off_host(isolated_db, credential, monkeypatch, tmp_path):
    out = tmp_path / "offhost"
    ap = make_ap(isolated_db, credential)
    policy = get_policy(isolated_db)
    policy.schedule_enabled, policy.interval_hours = True, 1
    configure_export(isolated_db, "local", {"path": str(out)})
    isolated_db.commit()
    base = "name lab-ap\nwlan ssid-profile Corp-WiFi\n vlan 110\n"

    worker._scheduler_step(isolated_db)  # tick 1: enqueues the first scheduled backup
    first = run_next_job(isolated_db, monkeypatch, FakeDevice(base))
    isolated_db.expire_all()
    assert first.status == "succeeded" and first.payload == {"reason": "scheduled"}
    ap = isolated_db.get(AccessPoint, ap.id)
    assert ap.last_backup_at is not None and ap.status == "online"
    stored = isolated_db.scalars(select(ConfigBackup).order_by(ConfigBackup.created_at)).all()
    assert [b.reason for b in stored] == ["scheduled"] and stored[0].change_source == "baseline"
    assert stored[0].export_status == "pending"

    worker._scheduler_step(isolated_db)  # tick 2: copies it off-host; the AP is not due again yet
    isolated_db.expire_all()
    assert isolated_db.get(ConfigBackup, stored[0].id).export_status == "exported"
    assert isolated_db.scalars(select(Job).where(Job.status == "queued")).all() == []

    # an hour later someone changes the VLAN directly on the AP
    ap.last_backup_at = datetime.now(timezone.utc) - timedelta(hours=2)
    ap.backup_attempted_at = ap.last_backup_at - timedelta(minutes=1)  # time passes for both timestamps
    isolated_db.commit()
    worker._scheduler_step(isolated_db)
    run_next_job(isolated_db, monkeypatch, FakeDevice(base.replace("vlan 110", "vlan 999")))
    isolated_db.expire_all()
    second = isolated_db.scalars(select(ConfigBackup).order_by(ConfigBackup.created_at.desc())).first()
    assert (second.change_source, second.diff_added, second.diff_removed) == ("external", 1, 1)
    event = isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.config.changed_outside_manager"))
    assert event is not None and event.details["sections"] == ["wlan ssid-profile Corp-WiFi"]

    worker._scheduler_step(isolated_db)
    isolated_db.expire_all()
    assert isolated_db.get(ConfigBackup, second.id).export_status == "exported"
    files = sorted(p.name for p in out.iterdir() if not p.name.startswith("."))
    assert len(files) == 2
    decrypted = [exports.decrypt_export((out / name).read_bytes()) for name in files]
    assert {d["configuration"] for d in decrypted} == {base, base.replace("vlan 110", "vlan 999")}
    assert all(d["access_point"]["address"] == ap.address for d in decrypted)


def test_a_real_manager_deployment_is_attributed_to_the_manager_not_flagged_external(isolated_db, monkeypatch):
    """Runs the real deployment engine: its pre-change and post-change backups must be labelled correctly."""
    deployment, job, ap, fake = _build_deployment(isolated_db)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "rest", fake))
    worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    backups = isolated_db.scalars(
        select(ConfigBackup).where(ConfigBackup.access_point_id == ap.id).order_by(ConfigBackup.created_at)
    ).all()
    by_reason = {b.reason: b for b in backups}
    assert by_reason["initial"].change_source == "baseline"
    assert by_reason["pre-deployment"].change_source == "unchanged"
    post = [b for b in backups if b.reason not in {"initial", "pre-deployment"}]
    assert post and all(b.change_source == "manager" for b in post), [(b.reason, b.change_source) for b in post]
    assert isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.config.changed_outside_manager")) is None


def test_out_of_band_change_made_before_a_deployment_is_caught_by_its_pre_change_backup(isolated_db, monkeypatch):
    deployment, job, ap, fake = _build_deployment(isolated_db)
    fake.configuration = "hostname test-ap\nsnmp-server contact someone-edited-this\n"  # drift since the initial backup
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "rest", fake))
    worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    pre = isolated_db.scalar(select(ConfigBackup).where(ConfigBackup.reason == "pre-deployment"))
    assert pre.change_source == "external" and (pre.diff_added, pre.diff_removed) == (1, 0)


def test_export_probe_job_returns_the_presented_host_key(isolated_db, monkeypatch):
    monkeypatch.setattr(
        worker, "probe_ssh_identity",
        lambda host, port: SSHIdentity(reachable=True, fingerprint="SHA256:abc", host_key_line="ssh-ed25519 AAAA", algorithm="ssh-ed25519"),
    )
    job = Job(job_type="export_probe", payload={"host": "backup.example.net", "port": 2222}, result={})
    isolated_db.add(job)
    isolated_db.flush()
    assert worker._export_probe_job(isolated_db, job) == {
        "host": "backup.example.net", "port": 2222, "reachable": True, "fingerprint": "SHA256:abc",
        "host_key_line": "ssh-ed25519 AAAA", "algorithm": "ssh-ed25519", "error": None,
    }


def test_export_test_job_succeeds_and_a_bad_target_fails_once_with_a_clear_message(isolated_db, tmp_path):
    configure_export(isolated_db, "local", {"path": str(tmp_path / "ok")})
    job = Job(job_type="export_test", payload={}, result={})
    isolated_db.add(job)
    isolated_db.commit()
    assert worker._export_test_job(isolated_db, job)["ok"] is True

    blocker = tmp_path / "file"
    blocker.write_text("x")
    get_policy(isolated_db).export_settings = {"path": str(blocker / "sub")}
    isolated_db.commit()
    try:
        worker._export_test_job(isolated_db, job)
        raise AssertionError("a bad target must raise")
    except exports.TargetError as exc:
        job.status, job.attempts = "running", 1
        isolated_db.commit()
        worker.finish_failure(isolated_db, job.id, exc)
    isolated_db.expire_all()
    failed = isolated_db.get(Job, job.id)
    assert failed.status == "failed" and failed.error_code == "export_target_error"  # not requeued for retry
    assert "cannot write" in failed.error_message
