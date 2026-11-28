"""Diagnostics: health findings (checked against the two real AP-325 captures), support-bundle container and
masking, encrypted storage and retention, and the worker job (fake device, and a real SSH session against
an imitation Aruba CLI)."""
from __future__ import annotations

import gzip
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

import app.worker as worker
from app.adapters.base import DeviceProtocolError
from app.adapters.parsers import parse_identity
from app.crypto import CryptoBox, CryptoError
from app.models import AuditEvent, DiagnosticBundle, Job
from app.services import diagnostic_bundles as store
from app.services.credentials import create_profile
from app.services.diagnostics import (
    COLLECTION_PROFILES,
    MAX_BUNDLE_BYTES,
    health_findings,
    pack_bundle,
    profile_catalog,
    profile_commands,
    redact_diagnostic_text,
    render_bundle,
    unpack_bundle,
    uptime_seconds,
    worst_severity,
)
from app.services.jobs import enqueue_job
from app.schemas import CredentialProfileCreate
from aruba_cli_server import aruba_cli  # noqa: F401  (pytest fixture)
from test_backup_operations import credential, make_ap  # noqa: F401  (fixture and helper)

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)


def load(directory: str, name: str) -> str:
    return (FIXTURES / directory / name).read_text(encoding="utf-8")


def real_identity(directory: str) -> dict:
    outputs = {}
    for command, name in (
        ("show version", "show_version.txt"),
        ("show summary", "show_summary.txt"),
        ("show aps", "show_aps.txt"),
        ("show ap-env", "show_ap_env.txt"),
        ("show swarm state", "show_swarm_state.txt"),
    ):
        if (FIXTURES / directory / name).exists():
            outputs[command] = load(directory, name)
    return parse_identity(outputs)


def findings(**overrides):
    values = dict(status="online", last_error=None, last_seen_at=NOW - timedelta(minutes=5), identity={}, now=NOW)
    values.update(overrides)
    return health_findings(**values)


def codes(items):
    return [item.code for item in items]


# ------------------------------------------------------------------ health findings


def test_a_healthy_real_instant_conductor_has_nothing_to_report():
    identity = real_identity("instant_8_10_ap325")
    assert findings(identity=identity) == []


def test_the_real_factory_fresh_aos10_unit_reports_only_information():
    identity = real_identity("aos10_4_ap325_factory_default")
    found = findings(identity=identity)
    assert sorted(codes(found)) == ["image_server_error", "recent_reboot"]
    assert {item.severity for item in found} == {"info"}
    by_code = {item.code: item for item in found}
    assert "payload_empty" in by_code["image_server_error"].evidence          # quotes the AP's own words
    assert "4 minutes" in by_code["recent_reboot"].evidence
    assert "not evidence of a problem" in by_code["image_server_error"].detail  # the honest caveat from the sample
    assert worst_severity(found) == "info"


@pytest.mark.parametrize(
    "cause, expected",
    [
        ("User reboot", []),
        ("AP rebooted caused by cold HW reset(power loss)", []),
        ("Image upgrade", []),
        ("kernel panic - not syncing", ["unexpected_reboot"]),
        ("Watchdog reset", ["unexpected_reboot"]),
        ("Crashed in radio driver", ["unexpected_reboot"]),
        ("Out of memory", ["unexpected_reboot"]),
        ("Mystery cause 0x7f", ["reboot_cause_unrecognized"]),
    ],
)
def test_reboot_cause_wording(cause, expected):
    assert codes(findings(identity={"reboot_cause": cause, "uptime": "3 days 1 hour"})) == expected


def test_an_unexpected_reboot_is_a_warning_that_quotes_the_line_and_points_at_a_bundle():
    (item,) = findings(identity={"reboot_cause": "kernel panic - not syncing"})
    assert item.severity == "warning" and "kernel panic - not syncing" in item.evidence
    assert "support bundle" in item.detail


def test_cluster_not_in_sync_is_a_warning():
    (item,) = findings(identity={"config_sync": False})
    assert (item.code, item.severity) == ("config_sync_false", "warning")


def test_unfamiliar_swarm_state_is_shown_not_judged():
    (item,) = findings(identity={"swarm_state": "swarm_config_sync_in_progress"})
    assert item.severity == "info" and "swarm_config_sync_in_progress" in item.evidence
    assert findings(identity={"swarm_state": "swarm_config_sync_complete"}) == []


@pytest.mark.parametrize(
    "status, severity",
    [("unreachable", "critical"), ("error", "critical"), ("identity_mismatch", "critical"), ("awaiting_trust", "warning")],
)
def test_manager_side_status_findings(status, severity):
    (item,) = findings(status=status, last_error="connect timed out")
    assert item.severity == severity
    if status != "awaiting_trust":
        assert "connect timed out" in item.detail


def test_identity_mismatch_warns_against_re_trusting():
    (item,) = findings(status="identity_mismatch", last_error="SSH host key changed")
    assert "Do not re-trust" in item.detail


def test_freshness_findings_and_naive_timestamps():
    assert codes(findings(last_seen_at=None)) == ["never_seen"]
    stale = findings(last_seen_at=NOW - timedelta(days=3))
    assert codes(stale) == ["stale_data"] and "3 day" in stale[0].title and stale[0].severity == "info"
    naive = findings(last_seen_at=(NOW - timedelta(days=3)).replace(tzinfo=None))  # SQLite returns naive datetimes
    assert codes(naive) == ["stale_data"]


def test_platform_and_backup_findings():
    blocked = findings(assessment_status="firmware_below_minimum", assessment_reason="8.4 is below 8.10")
    assert codes(blocked) == ["platform_firmware_below_minimum"] and blocked[0].severity == "warning"
    assert "8.4 is below 8.10" in blocked[0].detail
    assert findings(assessment_status="supported") == []
    assert codes(findings(backup_state="failing", backup_message="timed out")) == ["backup_failing"]
    assert codes(findings(backup_state="overdue")) == ["backup_overdue"]
    assert codes(findings(backup_state="never")) == ["backup_never"]
    assert findings(backup_state="failing", backup_enabled=False) == []        # an operator turned backups off
    assert codes(findings(has_trusted_protocol=False)) == ["no_trusted_protocol"]


def test_findings_are_sorted_most_severe_first():
    found = findings(status="unreachable", identity={"config_sync": False, "factory_default": True}, backup_state="never")
    assert [item.severity for item in found] == ["critical", "warning", "info", "info"]
    assert worst_severity(found) == "critical" and worst_severity([]) == "ok"


def test_uptime_parser():
    assert uptime_seconds("3 days 7 hours 21 minutes 14 seconds") == 3 * 86400 + 7 * 3600 + 21 * 60 + 14
    assert uptime_seconds("4 minutes 3 seconds") == 243
    assert uptime_seconds("soon") is None and uptime_seconds(None) is None


# ------------------------------------------------------------------ collection profiles (allow-list)


def test_every_collected_command_is_a_plain_read_only_show_command():
    for name, spec in COLLECTION_PROFILES.items():
        commands = [item.command for item in spec["commands"]]
        assert len(commands) == len(set(commands)), name
        for command in commands:
            assert command.startswith("show "), command
            assert not any(ch in command for ch in ";|&><`$\n\r\t"), command
            assert command == command.strip() and "  " not in command


def test_the_full_profile_is_the_snapshot_plus_tech_support():
    snapshot = [item.command for item in profile_commands("snapshot")]
    full = [item.command for item in profile_commands("full")]
    assert full[: len(snapshot)] == snapshot
    assert full[len(snapshot):] == ["show tech-support", "show tech-support supplemental"]
    heavy = {item.command for item in profile_commands("full") if item.heavy}
    assert heavy == {"show tech-support", "show tech-support supplemental"}
    assert [entry["slow"] for entry in profile_catalog()] == [False, True]


def test_unknown_profiles_are_refused():
    for bad in ("", "FULL", "show version", "snapshot; reload", "../full"):
        with pytest.raises(ValueError):
            profile_commands(bad)


# ------------------------------------------------------------------ masking


SECRETY = """Conductor Key       :SGVsbG8gV29ybGQgSGVsbG8gV29ybGQgSGVsbG8gV29ybGQgSGVsbG8=
RADIUS key hash: 5f4dcc3b5aa765d61d8327deb882cf995f4dcc3b5aa765d61d8327deb882cf99
wpa-passphrase hunter2
password = hunter2
mgmt-user admin 5f4dcc3b5aa765d61d8327deb882cf99
snmp-server community public-community
Serial Number       :CNTESTSER1
AP MAC              :aa:bb:cc:dd:ee:01
VC IP Address       :198.51.100.20
SSID                :Corp-WiFi
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAsecretsecretsecret
-----END RSA PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIICcertificatepublic
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
TRUNCATED KEY MATERIAL THAT NEVER ENDS
"""


def test_masking_removes_secrets_and_keeps_what_support_needs():
    masked, changed = redact_diagnostic_text(SECRETY)
    for leaked in ("SGVsbG8", "5f4dcc3b", "hunter2", "public-community", "MIIEowIB", "TRUNCATED KEY"):
        assert leaked not in masked, leaked
    for kept in ("CNTESTSER1", "aa:bb:cc:dd:ee:01", "198.51.100.20", "Corp-WiFi", "MIICcertificatepublic"):
        assert kept in masked, kept
    assert masked.count("<redacted>") >= 7 and changed >= 7


def test_masking_is_idempotent_and_leaves_ordinary_text_alone():
    plain = "ArubaOS (MODEL: 325), Version 8.10.0.24\nAP uptime is 3 days\n<html>\ninterface eth0 state up"
    assert redact_diagnostic_text(plain) == (plain, 0)
    once, _ = redact_diagnostic_text(SECRETY)
    twice, _ = redact_diagnostic_text(once)
    assert once == twice


def test_masking_stays_fast_on_hostile_and_on_big_input():
    hostile = ("a-b_c-" * 30 + "\n") * 8000 + ("x" * 5000 + "\n") * 20 + ("key " + "-" * 30 + " no separator\n") * 8000
    started = time.monotonic()
    redact_diagnostic_text(hostile)
    assert time.monotonic() - started < 15
    big = "\n".join(f"line {i}: interface eth0 rx_packets={i} tx_bytes={i * 7} state up" for i in range(150_000))
    started = time.monotonic()
    redact_diagnostic_text(big)
    assert time.monotonic() - started < 15


# ------------------------------------------------------------------ bundle container


def sample_sections():
    return [
        {"command": "show version", "status": "ok", "output": "ArubaOS (MODEL: 325)\nConductor Key :abcdefabcdefabcdefabcdefabcdefabcdef", "bytes": 60, "seconds": 0.4, "message": None},
        {"command": "show tech-support", "status": "truncated", "output": "x" * 100, "bytes": 100, "seconds": 90.0, "message": "output was longer than 100 bytes and was cut"},
        {"command": "show fault", "status": "error", "output": "% Invalid input", "bytes": 15, "seconds": 0.1, "message": "the AP refused it: % Invalid input"},
    ]


META = {"ap_name": "lab", "ap_address": "10.0.0.5", "model": "AP-325", "firmware_version": "8.10.0.24",
        "collected_at": "2026-11-21T12:00:00+00:00", "profile": "full", "protocol": "ssh"}


def test_bundle_round_trip_and_the_decompression_ceiling():
    packed = pack_bundle(meta=META, sections=sample_sections())
    assert unpack_bundle(packed)["sections"][0]["command"] == "show version"
    bomb = gzip.compress(json.dumps({"format": 1, "meta": {}, "sections": [{"output": "0" * 5_000_000}]}).encode())
    with pytest.raises(ValueError, match="safety limit"):
        unpack_bundle(bomb, max_bytes=1_000_000)
    with pytest.raises(ValueError, match="unsupported"):
        unpack_bundle(gzip.compress(b'{"format": 99, "sections": []}'))


def test_rendered_bundle_states_how_it_was_masked():
    document = unpack_bundle(pack_bundle(meta=META, sections=sample_sections()))
    masked = render_bundle(document, masked=True)
    raw = render_bundle(document, masked=False)
    assert "abcdefabcdef" not in masked and "abcdefabcdef" in raw
    assert "BEST EFFORT" in masked and "NONE. This file contains" in raw
    for text in (masked, raw):
        assert "===== show tech-support  [truncated, 100 bytes - output was longer than 100 bytes and was cut] =====" in text
        assert "AP-325 / 8.10.0.24" in text and "lab (10.0.0.5)" in text


# ------------------------------------------------------------------ encrypted storage


def test_stored_bundle_is_encrypted_and_listings_do_not_carry_output(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    sections = sample_sections()
    bundle = store.store_bundle(isolated_db, ap=ap, profile="full", protocol="ssh", sections=sections, created_by=None)
    isolated_db.commit()
    assert b"abcdefabcdef" not in bundle.payload_encrypted and b"ArubaOS" not in bundle.payload_encrypted
    assert bundle.state == "partial" and bundle.plaintext_size == 175 and bundle.stored_size == len(bundle.payload_encrypted)
    summary = store.bundle_summary(bundle)
    assert "output" not in summary and "payload_encrypted" not in summary
    assert all(set(item) == {"command", "status", "bytes", "seconds", "message"} for item in summary["commands"])
    assert "abcdef" not in json.dumps(summary, default=str)
    assert [item["status"] for item in summary["commands"]] == ["ok", "truncated", "error"]
    assert store.load_document(bundle)["sections"][0]["output"].startswith("ArubaOS")


def test_a_bundle_with_every_command_ok_is_complete(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    ok = [dict(sample_sections()[0])]
    assert store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="rest", sections=ok, created_by=None).state == "complete"


def test_tampering_or_moving_a_bundle_is_detected(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    one = store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
    two = store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
    flipped = bytearray(one.payload_encrypted)
    flipped[-1] ^= 1
    one.payload_encrypted = bytes(flipped)
    with pytest.raises(CryptoError):
        store.load_document(one)
    two.payload_encrypted, one.payload_encrypted = one.payload_encrypted, two.payload_encrypted
    with pytest.raises(CryptoError):   # a valid blob under another bundle's id fails authentication
        store.load_document(two)
    other_key = CryptoBox(master_key=b"\x01" * 32)
    fresh = store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
    with pytest.raises(CryptoError):
        store.load_document(fresh, other_key)


def test_retention_keeps_only_the_newest_per_ap(isolated_db, credential, monkeypatch):
    monkeypatch.setenv("DIAGNOSTIC_RETENTION_PER_AP", "3")
    from app.settings import get_settings
    get_settings.cache_clear()
    try:
        ap = make_ap(isolated_db, credential)
        other = make_ap(isolated_db, credential, address="10.60.1.11")
        for index in range(6):
            item = store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
            item.created_at = NOW - timedelta(hours=10 - index)
        keep_other = store.store_bundle(isolated_db, ap=other, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
        isolated_db.flush()
        store.enforce_bundle_retention(isolated_db, ap.id)
        isolated_db.commit()
        left = list(isolated_db.scalars(select(DiagnosticBundle).where(DiagnosticBundle.access_point_id == ap.id).order_by(DiagnosticBundle.created_at)))
        stamps = [item.created_at.replace(tzinfo=timezone.utc) for item in left]   # SQLite hands back naive datetimes
        assert stamps == [NOW - timedelta(hours=h) for h in (7, 6, 5)]               # the three newest of 10..5 hours ago
        assert isolated_db.get(DiagnosticBundle, keep_other.id) is not None
    finally:
        get_settings.cache_clear()


def test_deleting_an_access_point_deletes_its_bundles(isolated_db, credential):
    ap = make_ap(isolated_db, credential)
    bundle = store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
    isolated_db.commit()
    bundle_id = bundle.id
    isolated_db.delete(ap)
    isolated_db.commit()
    isolated_db.expire_all()  # the session keeps objects after commit; look at what the database really holds
    assert isolated_db.scalar(select(DiagnosticBundle.id).where(DiagnosticBundle.id == bundle_id)) is None


def test_overview_ties_findings_bundle_and_running_collection_together(isolated_db, credential):
    ap = make_ap(isolated_db, credential, status="unreachable", last_error="connect timed out", last_seen_at=NOW - timedelta(minutes=1),
                 device_data={"identity": {"config_sync": False}})
    healthy = make_ap(isolated_db, credential, address="10.60.1.12", last_seen_at=NOW - timedelta(minutes=1), name="healthy")
    store.store_bundle(isolated_db, ap=ap, profile="snapshot", protocol="ssh", sections=sample_sections(), created_by=None)
    enqueue_job(isolated_db, job_type="diagnostics", access_point_id=healthy.id, requested_by=None, payload={"profile": "full"})
    isolated_db.commit()
    rows = {row["access_point_id"]: row for row in store.overview(isolated_db, now=NOW)}
    bad, good = rows[ap.id], rows[healthy.id]
    assert bad["worst"] == "critical" and {"ap_unreachable", "config_sync_false"} <= {f["code"] for f in bad["findings"]}
    assert bad["last_bundle"]["profile"] == "snapshot" and bad["collecting"] is None
    assert good["collecting"]["status"] == "queued" and good["last_bundle"] is None
    assert store.active_collection(isolated_db, healthy.id) is not None and store.active_collection(isolated_db, ap.id) is None


# ------------------------------------------------------------------ worker job: fake device


class FakeDevice:
    def __init__(self, sections):
        self.sections, self.calls = sections, []

    def collect(self, specs, *, total_limit, overall_timeout):
        self.calls.append(([item.command for item in specs], total_limit, overall_timeout))
        return self.sections


def run_job(db, monkeypatch, device, profile="snapshot", ap_id=None):
    monkeypatch.setattr(worker, "_adapter", lambda ap, prof, protocol, password: device)
    monkeypatch.setattr(worker, "decrypt_password", lambda prof, box: "unused")
    enqueue_job(db, job_type="diagnostics", access_point_id=ap_id, requested_by=None, payload={"profile": profile})
    db.commit()
    job = worker.claim_job(db)
    result = worker._HANDLERS[job.job_type](db, job)
    worker.mark_success(job, result)
    db.commit()
    return job


def test_job_stores_an_encrypted_bundle_audits_it_and_marks_the_ap_online(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential, status="unreachable", last_error="old")
    device = FakeDevice(sample_sections())
    job = run_job(isolated_db, monkeypatch, device, "full", ap.id)
    assert job.status == "succeeded" and job.result["state"] == "partial" and job.result["commands_ok"] == 2 and job.result["commands_total"] == 3
    commands, total_limit, overall = device.calls[0]
    assert commands == [item.command for item in profile_commands("full")]
    assert total_limit == MAX_BUNDLE_BYTES and 60 <= overall <= 600
    bundle = isolated_db.get(DiagnosticBundle, job.result["bundle_id"])
    assert bundle.access_point_id == ap.id and bundle.profile == "full" and bundle.source_protocol == "rest"
    isolated_db.refresh(ap)
    assert ap.status == "online" and ap.last_error is None and ap.last_seen_at is not None
    event = isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.diagnostics.collected"))
    assert event.object_id == bundle.id and event.details["commands_ok"] == 2 and "abcdef" not in json.dumps(event.details)


def test_job_fails_and_stores_nothing_when_no_command_produced_output(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    refused = [{"command": "show version", "status": "error", "output": "% Invalid input", "bytes": 15, "seconds": 0.1, "message": "the AP refused it: % Invalid input"},
               {"command": "show clock", "status": "skipped", "output": "", "bytes": 0, "seconds": None, "message": "not run: x"}]
    monkeypatch.setattr(worker, "_adapter", lambda *a: FakeDevice(refused))
    monkeypatch.setattr(worker, "decrypt_password", lambda prof, box: "unused")
    enqueue_job(isolated_db, job_type="diagnostics", access_point_id=ap.id, requested_by=None, payload={"profile": "snapshot"})
    isolated_db.commit()
    job = worker.claim_job(isolated_db)
    with pytest.raises(DeviceProtocolError, match="no diagnostic output.*show version.*refused"):
        worker._HANDLERS["diagnostics"](isolated_db, job)
    assert isolated_db.scalar(select(DiagnosticBundle)) is None


def test_job_with_an_unknown_profile_fails_without_touching_the_device(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    device = FakeDevice(sample_sections())
    monkeypatch.setattr(worker, "_adapter", lambda *a: device)
    enqueue_job(isolated_db, job_type="diagnostics", access_point_id=ap.id, requested_by=None, payload={"profile": "reload"})
    isolated_db.commit()
    job = worker.claim_job(isolated_db)
    with pytest.raises(ValueError):
        worker._HANDLERS["diagnostics"](isolated_db, job)
    assert device.calls == []


# ------------------------------------------------------------------ worker job: real SSH session against an imitation CLI


def test_job_end_to_end_over_real_ssh(isolated_db, aruba_cli, monkeypatch):
    aruba_cli["script"] = {
        "show version": load("aos10_4_ap325_factory_default", "show_version.txt"),
        "show summary": load("aos10_4_ap325_factory_default", "show_summary.txt"),
        "show tech-support": ("big", 600_000),
        "show tech-support supplemental": "supplemental output",
    }
    aruba_cli["password"] = "Device-Credential-2026!"
    credential = create_profile(
        isolated_db,
        data=CredentialProfileCreate(name="ssh-lab", username="admin", password="Device-Credential-2026!", preferred_protocol="ssh",
                                     rest_port=4343, ssh_port=aruba_cli["port"], rest_tls_mode="tofu"),
        created_by=None, crypto=CryptoBox(),
    )
    isolated_db.flush()
    ap = make_ap(isolated_db, credential, address="127.0.0.1", active_protocol="ssh", tls_trusted_at=None, ssh_trusted_at=NOW,
                 ssh_host_key_line=aruba_cli["host_key_line"], capabilities={"ssh_reachable": True})
    enqueue_job(isolated_db, job_type="diagnostics", access_point_id=ap.id, requested_by=None, payload={"profile": "full"})
    isolated_db.commit()
    job = worker.claim_job(isolated_db)
    result = worker._HANDLERS["diagnostics"](isolated_db, job)
    worker.mark_success(job, result)
    isolated_db.commit()
    assert result["profile"] == "full" and result["commands_total"] == len(profile_commands("full"))
    bundle = isolated_db.get(DiagnosticBundle, result["bundle_id"])
    assert bundle.source_protocol == "ssh"
    by_command = {item["command"]: item for item in store.load_document(bundle)["sections"]}
    assert by_command["show version"]["status"] == "ok" and "Version 10.4.1.9 LSR" in by_command["show version"]["output"]
    assert by_command["show tech-support"]["status"] == "ok" and by_command["show tech-support"]["bytes"] > 590_000
    assert by_command["show tech-support supplemental"]["output"] == "supplemental output"
    # a command this fake AP has no script for is refused and recorded, and it does not sink the bundle
    assert by_command["show fault"]["status"] == "error" and bundle.state == "partial"
    assert [item["command"] for item in bundle.commands] == [item.command for item in profile_commands("full")]
