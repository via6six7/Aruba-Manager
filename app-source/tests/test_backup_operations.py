"""Scheduler, change attribution, backup status, and encrypted off-host copies.

Configurations here are synthetic Instant-style text, not captures from real hardware.
"""
from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.crypto import CryptoBox
from app.models import AccessPoint, AuditEvent, ConfigBackup, Job
from app.schemas import CredentialProfileCreate, DeploymentCreate, WirelessProfileCreate
from app.services import exports
from app.services.backup_history import (
    backup_status_rows,
    backup_summary,
    get_policy,
    next_due_at,
    run_scheduler_tick,
)
from app.services.backups import create_backup
from app.services.credentials import create_profile as create_credential_profile
from app.services.deployments import create_deployment
from app.services.wireless import create_wireless_profile

NOW = datetime(2026, 11, 21, 12, 0, 0, tzinfo=timezone.utc)
BASE = """version 8.10.0.2
name lab-ap
wlan ssid-profile Corp-WiFi
 enable
 essid Corp-WiFi
 wpa-passphrase CIPHERTEXT-ONE
 vlan 110
"""


@pytest.fixture
def credential(isolated_db):
    profile = create_credential_profile(
        isolated_db,
        data=CredentialProfileCreate(
            name="lab", username="admin", password="Device-Credential-2026!", preferred_protocol="rest",
            rest_port=4343, ssh_port=22, rest_tls_mode="tofu",
        ),
        created_by=None,
        crypto=CryptoBox(),
    )
    isolated_db.flush()
    return profile


def make_ap(db, credential, address="10.60.1.10", **overrides) -> AccessPoint:
    values = dict(
        address=address, name=f"ap-{address}", model="AP-315", firmware_version="8.10.0.10", status="online", active_protocol="rest",
        credential_profile_id=credential.id, tls_trusted_at=NOW - timedelta(days=30),
        capabilities={"rest_reachable": True}, device_data={},
    )
    values.update(overrides)
    ap = AccessPoint(**values)
    db.add(ap)
    db.flush()
    return ap


def backup(db, ap, text, *, at=None, reason="scheduled") -> ConfigBackup:
    item = create_backup(db, ap=ap, configuration=text, source_protocol="rest", reason=reason, created_by=None)
    if at is not None:
        item.created_at = at
        db.flush()
    return item


# ------------------------------------------------------------------ change attribution


def test_first_backup_is_a_baseline_and_identical_one_is_unchanged(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    first = backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=48))
    second = backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=24))
    assert (first.change_source, first.diff_added, first.diff_removed) == ("baseline", 0, 0)
    assert (second.change_source, second.diff_added, second.diff_removed) == ("unchanged", 0, 0)
    assert second.normalized_sha256 == first.normalized_sha256


def test_a_secret_only_change_is_not_a_change(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=48))
    second = backup(isolated_db, ap, BASE.replace("CIPHERTEXT-ONE", "CIPHERTEXT-TWO"), at=NOW - timedelta(hours=24))
    assert second.change_source == "unchanged"


def test_a_change_with_no_deployment_is_external_and_is_audited(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    first = backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=48))
    second = backup(isolated_db, ap, BASE.replace(" vlan 110", " vlan 999"), at=NOW - timedelta(hours=24))
    assert second.change_source == "external"
    assert (second.diff_added, second.diff_removed) == (1, 1)
    event = isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.config.changed_outside_manager"))
    assert event.object_id == second.id and event.actor_user_id is None
    assert event.details["previous_backup_id"] == first.id
    assert event.details["sections"] == ["wlan ssid-profile Corp-WiFi"]
    assert "CIPHERTEXT" not in repr(event.details)


def _profile() -> WirelessProfileCreate:
    return WirelessProfileCreate(
        name="Managed-WiFi", essid="Managed-WiFi", network_type="employee", security_mode="wpa2-personal",
        passphrase="Corp-Secure-2026!", vlan_id=110, rf_band="5", enabled=True, hidden_ssid=False,
        broadcast_filter="arp", dtim_period=1, g_min_tx_rate=12, a_min_tx_rate=12, max_clients=64,
        dot11k=True, dot11v=True, dot11r=False, deny_inter_user_bridging=False, deny_local_routing=False,
    )


def test_a_change_inside_a_manager_deployment_window_is_attributed_to_the_manager(isolated_db, credential):
    box = CryptoBox()
    ap = make_ap(isolated_db, credential)
    backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=48))
    profile = create_wireless_profile(isolated_db, data=_profile(), created_by=None, crypto=box)
    deployment, _ = create_deployment(
        isolated_db,
        request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], batch_size=1, auto_rollback=True),
        requested_by=None,
        crypto=box,
    )
    target = deployment.targets[0]
    target.change_started = True
    target.started_at = NOW - timedelta(hours=30)
    target.finished_at = NOW - timedelta(hours=30) + timedelta(minutes=2)
    isolated_db.flush()
    after = backup(isolated_db, ap, BASE.replace(" vlan 110", " vlan 111"), at=NOW - timedelta(hours=24))
    assert after.change_source == "manager"
    assert isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.config.changed_outside_manager")) is None
    # a later change, after that deployment, with the previous backup taken after it, is external again
    later = backup(isolated_db, ap, BASE.replace(" vlan 110", " vlan 222"), at=NOW - timedelta(hours=1))
    assert later.change_source == "external"


def test_legacy_backup_without_a_digest_is_backfilled_not_misreported(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    legacy = backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=48))
    legacy.normalized_sha256 = None  # as if it were created before this feature existed
    legacy.change_source = None
    isolated_db.flush()
    second = backup(isolated_db, ap, BASE, at=NOW - timedelta(hours=24))
    assert second.change_source == "unchanged"
    assert legacy.normalized_sha256 == second.normalized_sha256


def test_a_failure_in_change_analysis_never_costs_the_backup(isolated_db, credential, monkeypatch):
    import app.services.backup_history as history

    def explode(*args, **kwargs):
        raise RuntimeError("analysis bug")

    monkeypatch.setattr(history, "analyze_new_backup", explode)
    ap = make_ap(isolated_db, credential)
    stored = backup(isolated_db, ap, BASE)
    assert isolated_db.get(ConfigBackup, stored.id) is not None
    assert stored.change_source is None


# ------------------------------------------------------------------ scheduler


def enable(db, hours=24):
    policy = get_policy(db)
    policy.schedule_enabled, policy.interval_hours = True, hours
    db.flush()
    return policy


def queued(db):
    return list(db.scalars(select(Job).where(Job.job_type == "backup", Job.status == "queued")))


def test_disabled_schedule_enqueues_nothing_but_still_reports_a_tick(isolated_db, credential):
    make_ap(isolated_db, credential)
    result = run_scheduler_tick(isolated_db, NOW)
    assert result["enqueued"] == 0 and queued(isolated_db) == []
    assert get_policy(isolated_db).scheduler_last_tick_at is not None


def test_due_backups_are_enqueued_once_and_marked_attempted(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    enable(isolated_db)
    assert run_scheduler_tick(isolated_db, NOW)["enqueued"] == 1
    jobs = queued(isolated_db)
    assert [j.access_point_id for j in jobs] == [ap.id] and jobs[0].payload == {"reason": "scheduled"}
    assert ap.backup_attempted_at is not None
    assert run_scheduler_tick(isolated_db, NOW + timedelta(seconds=30))["enqueued"] == 0  # idempotent
    assert len(queued(isolated_db)) == 1


def test_interval_retry_and_manual_backups_drive_due_time(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    policy = enable(isolated_db, 24)
    ap.last_backup_at = NOW - timedelta(hours=23)
    assert next_due_at(ap, policy, NOW) == NOW + timedelta(hours=1)  # a recent backup of any kind defers the schedule
    ap.last_backup_at = NOW - timedelta(hours=25)
    assert next_due_at(ap, policy, NOW) <= NOW
    # attempt made after the last success and never completed: retry in an hour, not a full interval
    ap.backup_attempted_at = NOW - timedelta(minutes=10)
    assert next_due_at(ap, policy, NOW) == NOW + timedelta(minutes=50)
    ap.backup_attempted_at = NOW - timedelta(minutes=61)
    assert next_due_at(ap, policy, NOW) <= NOW
    # the retry delay never exceeds a short interval
    policy.interval_hours = 1
    ap.backup_attempted_at = NOW - timedelta(minutes=30)
    assert next_due_at(ap, policy, NOW) == NOW + timedelta(minutes=30)


@pytest.mark.parametrize(
    "overrides",
    [
        {"backup_enabled": False},
        {"status": "awaiting_trust", "tls_trusted_at": None},
        {"status": "queued"},
        {"status": "identity_mismatch"},
        {"tls_trusted_at": None},  # never trusted: nothing to authenticate against
    ],
)
def test_aps_that_must_not_be_backed_up_are_skipped(isolated_db, credential, overrides):
    make_ap(isolated_db, credential, **overrides)
    enable(isolated_db)
    assert run_scheduler_tick(isolated_db, NOW)["enqueued"] == 0


def test_busy_aps_are_skipped(isolated_db, credential):
    from app.services.jobs import enqueue_job

    ap = make_ap(isolated_db, credential)
    enable(isolated_db)
    enqueue_job(isolated_db, job_type="probe", access_point_id=ap.id, requested_by=None)
    assert run_scheduler_tick(isolated_db, NOW)["enqueued"] == 0


def test_aps_with_an_active_deployment_are_skipped(isolated_db, credential):
    box = CryptoBox()
    ap = make_ap(isolated_db, credential)
    backup(isolated_db, ap, BASE, at=NOW - timedelta(days=3))
    profile = create_wireless_profile(isolated_db, data=_profile(), created_by=None, crypto=box)
    create_deployment(
        isolated_db,
        request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], batch_size=1, auto_rollback=True),
        requested_by=None,
        crypto=box,
    )
    enable(isolated_db)
    ap.last_backup_at = NOW - timedelta(days=3)
    assert run_scheduler_tick(isolated_db, NOW)["enqueued"] == 0


def test_a_tick_enqueues_at_most_the_cap_and_the_most_overdue_first(isolated_db, credential):
    enable(isolated_db)
    aps = [make_ap(isolated_db, credential, address=f"10.60.2.{i}") for i in range(1, 6)]
    for index, ap in enumerate(aps):
        ap.last_backup_at = NOW - timedelta(hours=30 + index)  # ap[4] is the most overdue
    result = run_scheduler_tick(isolated_db, NOW, max_enqueue=2)
    assert result["access_point_ids"] == [aps[4].id, aps[3].id]
    assert len(queued(isolated_db)) == 2


# ------------------------------------------------------------------ status and summary


def test_status_states_and_summary(isolated_db, credential):
    policy = enable(isolated_db, 24)
    ok = make_ap(isolated_db, credential, address="10.60.3.1")
    ok.last_backup_at = NOW - timedelta(hours=3)
    never = make_ap(isolated_db, credential, address="10.60.3.2")
    overdue = make_ap(isolated_db, credential, address="10.60.3.3")
    overdue.last_backup_at = NOW - timedelta(hours=60)
    failing = make_ap(isolated_db, credential, address="10.60.3.4")
    failing.last_backup_at = NOW - timedelta(hours=30)
    disabled = make_ap(isolated_db, credential, address="10.60.3.5", backup_enabled=False)
    untrusted = make_ap(isolated_db, credential, address="10.60.3.6", tls_trusted_at=None, status="awaiting_trust")
    isolated_db.add(Job(job_type="backup", status="failed", access_point_id=failing.id, finished_at=NOW - timedelta(hours=2),
                        error_message="device unreachable", payload={}, result={}, attempts=3))
    backup(isolated_db, ok, BASE, at=NOW - timedelta(hours=40))
    backup(isolated_db, ok, BASE.replace(" vlan 110", " vlan 5"), at=NOW - timedelta(hours=3))  # external change
    policy.scheduler_last_tick_at = NOW - timedelta(seconds=20)
    isolated_db.flush()

    states = {row["address"]: row["state"] for row in backup_status_rows(isolated_db, NOW)}
    assert states == {
        "10.60.3.1": "ok", "10.60.3.2": "never", "10.60.3.3": "overdue", "10.60.3.4": "failing",
        "10.60.3.5": "disabled", "10.60.3.6": "needs_trust",
    }
    failing_row = next(r for r in backup_status_rows(isolated_db, NOW) if r["address"] == "10.60.3.4")
    assert failing_row["last_failure_message"] == "device unreachable"

    summary = backup_summary(isolated_db, NOW)
    assert summary["failures_24h"] == 1
    assert (summary["access_points_failing"], summary["access_points_overdue"], summary["access_points_never_backed_up"]) == (1, 1, 1)
    assert summary["changed_outside_manager_7d"] == 1
    assert summary["scheduler"]["stale"] is False and summary["scheduler"]["enabled"] is True
    assert summary["last_success_at"] is not None


def test_a_stalled_scheduler_is_reported_stale(isolated_db, credential):
    policy = enable(isolated_db)
    policy.scheduler_last_tick_at = NOW - timedelta(minutes=10)
    isolated_db.flush()
    assert backup_summary(isolated_db, NOW)["scheduler"]["stale"] is True
    policy.schedule_enabled = False  # nothing is expected to tick when scheduling is off
    isolated_db.flush()
    assert backup_summary(isolated_db, NOW)["scheduler"]["stale"] is False


# ------------------------------------------------------------------ export format and validation


def test_export_blob_roundtrip_hides_identity_and_detects_tampering(isolated_db, credential):
    box = CryptoBox()
    ap = make_ap(isolated_db, credential, serial_number="SN12345678")
    item = backup(isolated_db, ap, BASE)
    blob = exports.build_export_blob(item, ap, BASE, box)
    name = exports.export_object_name(item)
    assert name.endswith(f"_{item.id}.arubabak") and ap.address not in name and "lab" not in name
    for secret in (ap.address, "SN12345678", "Corp-WiFi", "CIPHERTEXT-ONE"):
        assert secret.encode() not in blob
    payload = exports.decrypt_export(blob, box)
    assert payload["configuration"] == BASE and payload["access_point"]["serial_number"] == "SN12345678"
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(Exception):
        exports.decrypt_export(tampered, box)
    other = CryptoBox(master_key=b"\x01" * 32)
    with pytest.raises(Exception):
        exports.decrypt_export(blob, other)


@pytest.mark.parametrize(
    "bad",
    [
        {"host": "127.0.0.1"}, {"host": "169.254.1.1"}, {"host": "0.0.0.0"}, {"host": "224.0.0.1"},
        {"host": "bad host!"}, {"host": ""}, {"host": "::1"},
        {"username": "a b"}, {"port": 0}, {"port": 70000}, {"auth": "token"},
        {"remote_dir": "../escape"}, {"remote_dir": "a/../../b"}, {"remote_dir": "bad dir;rm"},
        {"host_key_line": "not a key"}, {"host_key_line": "ssh-dss AAAA"},
    ],
)
def test_export_settings_validation_rejects_unsafe_input(bad):
    asyncssh = pytest.importorskip("asyncssh")
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode().strip()
    good = {"host": "backup.example.net", "port": 22, "username": "backup", "auth": "password",
            "remote_dir": "aruba-backups", "host_key_line": key}
    assert exports.validate_export_settings("sftp", good)["host"] == "backup.example.net"
    with pytest.raises(ValueError):
        exports.validate_export_settings("sftp", {**good, **bad})


def test_local_target_validation():
    assert exports.validate_export_settings("local", {"path": "/mnt/nas/aruba"}) == {"path": "/mnt/nas/aruba"}
    for bad in ("relative/path", "/", "/mnt/../etc", "", "/mnt/bad;path"):
        with pytest.raises(ValueError):
            exports.validate_export_settings("local", {"path": bad})


def test_private_key_secret_must_be_readable_and_unencrypted():
    asyncssh = pytest.importorskip("asyncssh")
    key = asyncssh.generate_private_key("ssh-ed25519")
    assert exports.validate_export_secret("key", key.export_private_key().decode())
    protected = key.export_private_key("pkcs8-pem", passphrase="hunter2").decode()  # openssh-format encryption needs bcrypt
    with pytest.raises(ValueError):
        exports.validate_export_secret("key", protected)
    with pytest.raises(ValueError):
        exports.validate_export_secret("key", "not a key")
    with pytest.raises(ValueError):
        exports.validate_export_secret("password", "")


# ------------------------------------------------------------------ sweep with a local target


def configure_export(db, kind, settings, secret=None):
    policy = get_policy(db)
    policy.export_enabled, policy.export_kind, policy.export_settings = True, kind, settings
    policy.export_secret_encrypted = exports.encrypt_target_secret(secret) if secret else None
    db.flush()
    return policy


def test_only_new_backups_are_marked_when_export_is_enabled(isolated_db, credential, tmp_path):
    ap = make_ap(isolated_db, credential)
    before = backup(isolated_db, ap, BASE, at=NOW - timedelta(days=2))
    configure_export(isolated_db, "local", {"path": str(tmp_path / "out")})
    after = backup(isolated_db, ap, BASE, at=NOW - timedelta(days=1))
    assert before.export_status is None and after.export_status == "pending"


def test_sweep_exports_encrypted_files_and_they_decrypt(isolated_db, credential, tmp_path):
    out = tmp_path / "out"
    ap = make_ap(isolated_db, credential)
    configure_export(isolated_db, "local", {"path": str(out)})
    item = backup(isolated_db, ap, BASE)
    result = exports.sweep_exports(isolated_db, NOW)
    assert result == {"exported": 1, "failed": 0}
    assert (item.export_status, item.export_error, item.export_attempts) == ("exported", None, 1)
    files = [p for p in out.iterdir() if not p.name.startswith(".")]
    assert [p.name for p in files] == [exports.export_object_name(item)]
    assert (files[0].stat().st_mode & 0o777) == 0o600
    assert exports.decrypt_export(files[0].read_bytes())["configuration"] == BASE
    assert get_policy(isolated_db).export_last_success_at is not None
    assert not list(out.glob(".*.part"))
    assert exports.sweep_exports(isolated_db, NOW)["exported"] == 0  # nothing left to do


def test_failed_export_backs_off_then_recovers_and_is_visible(isolated_db, credential, tmp_path):
    blocked = tmp_path / "not-a-directory"
    blocked.write_text("a file where a directory is expected")
    ap = make_ap(isolated_db, credential)
    policy = configure_export(isolated_db, "local", {"path": str(blocked / "sub")})
    item = backup(isolated_db, ap, BASE)
    assert exports.sweep_exports(isolated_db, NOW) == {"exported": 0, "failed": 1}
    assert item.export_status == "failed" and item.export_attempts == 1 and "cannot write" in item.export_error
    assert policy.export_last_error == item.export_error
    assert aware_eq(item.export_next_attempt_at, NOW + timedelta(minutes=5))
    assert backup_summary(isolated_db, NOW)["off_host"]["failed"] == 1
    # not retried before the backoff elapses
    assert exports.sweep_exports(isolated_db, NOW + timedelta(minutes=1)) == {"exported": 0, "failed": 0}
    # operator fixes the target; the next sweep after the backoff succeeds and clears the error
    policy.export_settings = {"path": str(tmp_path / "fixed")}
    isolated_db.flush()
    assert exports.sweep_exports(isolated_db, NOW + timedelta(minutes=6)) == {"exported": 1, "failed": 0}
    assert item.export_status == "exported" and policy.export_last_error is None
    assert backup_summary(isolated_db, NOW)["off_host"]["failed"] == 0


def test_backoff_grows_and_caps():
    delays = [exports._delay(n) for n in range(1, 9)]
    assert delays[0] == timedelta(minutes=5) and delays[-1] == timedelta(hours=12)
    assert delays == sorted(delays)


def test_sweep_does_nothing_when_export_is_disabled(isolated_db, credential, tmp_path):
    ap = make_ap(isolated_db, credential)
    item = backup(isolated_db, ap, BASE)
    assert item.export_status is None
    assert exports.sweep_exports(isolated_db, NOW) == {"exported": 0, "failed": 0}


def aware_eq(value, expected):
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)) == expected


# ------------------------------------------------------------------ SFTP against a real in-process server


@pytest.fixture
def sftp_server(tmp_path):
    asyncssh = pytest.importorskip("asyncssh")
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    root = tmp_path / "sftp-root"
    root.mkdir()

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "backup" and password == "right-password"

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "backup" and key.export_public_key() == client_key.export_public_key()

    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    def sftp_factory(chan):
        return asyncssh.SFTPServer(chan, chroot=str(root).encode())

    async def start():
        return await asyncssh.listen(
            "127.0.0.1", 0, server_factory=Server, server_host_keys=[host_key], sftp_factory=sftp_factory, allow_scp=False
        )

    acceptor = asyncio.run_coroutine_threadsafe(start(), loop).result(10)
    port = acceptor.sockets[0].getsockname()[1]
    info = {
        "port": port,
        "root": root,
        "host_key_line": host_key.export_public_key("openssh").decode().strip().split()[0] + " " + host_key.export_public_key("openssh").decode().split()[1],
        "other_key_line": (lambda k: k.split()[0] + " " + k.split()[1])(asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()),
        "client_private_key": client_key.export_private_key().decode(),
    }
    yield info
    loop.call_soon_threadsafe(acceptor.close)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)


def sftp_cfg(info, **overrides):
    settings = {"host": "127.0.0.1", "port": info["port"], "username": "backup", "auth": "password",
                "remote_dir": "aruba-backups", "host_key_line": info["host_key_line"]}
    settings.update({k: v for k, v in overrides.items() if k != "secret"})
    return exports.TargetConfig(kind="sftp", settings=settings, secret=overrides.get("secret", "right-password"))


def test_sftp_target_end_to_end_with_password(isolated_db, credential, sftp_server):
    info = sftp_server
    ap = make_ap(isolated_db, credential)
    policy = configure_export(isolated_db, "sftp", sftp_cfg(info).settings, secret="right-password")
    item = backup(isolated_db, ap, BASE)
    assert exports.sweep_exports(isolated_db, NOW) == {"exported": 1, "failed": 0}
    stored = info["root"] / "aruba-backups" / exports.export_object_name(item)
    assert exports.decrypt_export(stored.read_bytes())["configuration"] == BASE
    assert item.export_location.startswith("sftp://127.0.0.1:")
    assert not list((info["root"] / "aruba-backups").glob(".*.part"))
    assert policy.export_last_error is None


def test_sftp_target_with_private_key_and_connection_test(sftp_server):
    info = sftp_server
    cfg = sftp_cfg(info, auth="key", secret=info["client_private_key"])
    location = exports.test_target(cfg)
    assert location.startswith("sftp://127.0.0.1:")
    assert list((info["root"] / "aruba-backups").iterdir()) == []  # the test object was removed again


def test_sftp_rejects_a_server_whose_host_key_is_not_the_pinned_one(sftp_server):
    with pytest.raises(exports.TargetError, match="host key does not match"):
        exports.test_target(sftp_cfg(sftp_server, host_key_line=sftp_server["other_key_line"]))


def test_sftp_rejects_wrong_credentials_without_echoing_them(sftp_server):
    with pytest.raises(exports.TargetError, match="rejected") as raised:
        exports.test_target(sftp_cfg(sftp_server, secret="wrong-password"))
    assert "wrong-password" not in str(raised.value)


def test_sftp_reports_an_unreachable_server_clearly():
    cfg = exports.TargetConfig(
        kind="sftp",
        settings={"host": "127.0.0.1", "port": 9, "username": "u", "auth": "password", "remote_dir": "x",
                  "host_key_line": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBogusButSyntacticallySingleLine"},
        secret="pw",
    )
    with pytest.raises(exports.TargetError, match="SFTP transfer failed"):
        exports.test_target(cfg)


# ------------------------------------------------------------------ standalone recovery tool


def test_standalone_decrypt_script_reads_exactly_what_the_app_writes(isolated_db, credential, tmp_path):
    """The disaster-recovery script re-implements the format on purpose (it must run without the app),
    so this test is what keeps the two from drifting apart."""
    import subprocess
    import sys
    from pathlib import Path

    from app.settings import get_settings

    script = Path(exports.__file__).resolve().parents[3] / "scripts" / "decrypt-offhost-backup.py"
    ap = make_ap(isolated_db, credential, serial_number="SN-RECOVER-1")
    item = backup(isolated_db, ap, BASE)
    blob = exports.build_export_blob(item, ap, BASE)
    export = tmp_path / "x.arubabak"
    export.write_bytes(blob)
    master = str(get_settings().master_key_file)

    def run(*args):
        return subprocess.run([sys.executable, "-I", str(script), *args], capture_output=True, text=True, timeout=60)

    out = tmp_path / "recovered.cfg"
    ok = run("--master-key-file", master, str(export), "-o", str(out))
    assert ok.returncode == 0, ok.stderr
    assert out.read_text() == BASE and (out.stat().st_mode & 0o777) == 0o600
    assert "SN-RECOVER-1" in ok.stderr and item.id in ok.stderr
    assert run("--master-key-file", master, str(export), "--print").stdout == BASE
    assert run("--master-key-file", master, str(export), "-o", str(out)).returncode != 0          # refuses to overwrite
    assert run("--master-key-file", master, str(export), "-o", str(out), "--force").returncode == 0

    wrong = tmp_path / "wrong_key"
    wrong.write_text("A" * 43 + "\n")
    assert "wrong master key" in run("--master-key-file", str(wrong), str(export)).stderr
    broken = tmp_path / "bad.arubabak"
    broken.write_bytes(blob[:-3] + b"xyz")
    assert run("--master-key-file", master, str(broken)).returncode != 0
    broken.write_bytes(b"not a backup")
    assert "wrong file header" in run("--master-key-file", master, str(broken)).stderr


# ------------------------------------------------------------------ SSH host-key probe (real server)


def test_ssh_host_key_probe_really_talks_to_a_server(sftp_server):
    """Regression: the probe passed an unsupported keyword to asyncssh, swallowed the TypeError and
    reported every server as unreachable, so SSH host-key trust never worked. All other tests mock it."""
    from app.adapters.ssh import probe_ssh_identity

    identity = probe_ssh_identity("127.0.0.1", sftp_server["port"])
    assert identity.error is None and identity.reachable is True
    assert identity.fingerprint.startswith("SHA256:") and identity.algorithm == "ssh-ed25519"
    assert identity.host_key_line.split()[1] == sftp_server["host_key_line"].split()[1]


def test_ssh_probe_reports_a_closed_port_with_a_real_reason():
    from app.adapters.ssh import probe_ssh_identity

    identity = probe_ssh_identity("127.0.0.1", 9)
    assert identity.reachable is False
    assert identity.error and "unexpected keyword" not in identity.error
