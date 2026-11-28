"""The settings job end to end against an imitation AP: back up, plan from the live configuration, send, read back, verify, roll back; one AP
at a time with the first as canary; secrets never in a result, an audit record, an error or an API response."""
from __future__ import annotations

import pytest
from sqlalchemy import select

import app.worker as worker
from app.adapters.base import SettingsFailed
from app.models import AccessPoint, AuditEvent, ConfigBackup, Job
from app.schemas import JobOut
from app.services import ap_settings as S
from app.services import settings_jobs as SJ
from app.services.backups import decrypt_backup
from app.crypto import CryptoBox
from datetime import datetime, timezone
from fake_settings_ap import FACTORY, FakeSettingsAP
from test_deployments import _add_ap


@pytest.fixture
def lab(isolated_db, monkeypatch):
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    box = CryptoBox()
    fakes: dict[str, FakeSettingsAP] = {}

    def make(address: str, fake: FakeSettingsAP | None = None, *, ssh=True) -> AccessPoint:
        ap = _add_ap(isolated_db, box, address, FACTORY)
        if ssh:
            ap.capabilities = {"rest_reachable": True, "ssh_reachable": True}
            ap.ssh_trusted_at = datetime.now(timezone.utc)
            ap.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
        isolated_db.commit()
        fakes[ap.id] = fake or FakeSettingsAP()
        return ap

    monkeypatch.setattr(worker, "_adapter", lambda ap, profile, protocol, password: fakes[ap.id])
    return isolated_db, make, fakes


def queue(db, group, aps, values, *, acknowledge=False):
    job = SJ.queue_apply(db, group=group, ap_ids=[a.id for a in aps], values=values, acknowledge=acknowledge, actor=None)
    db.commit()
    return job


def run(db, job):
    """What the worker's main loop does around the handler: success marks the job, a failure goes through finish_failure."""
    try:
        result = worker._settings_job(db, job)
    except SettingsFailed as exc:
        db.rollback()
        worker.finish_failure(db, job.id, exc)
        return exc
    worker.mark_success(job, result)
    db.commit()
    return None


def result_of(db, job):
    db.expire_all()
    return db.get(Job, job.id).result


def audit(db, action):
    return [e for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action))]


def test_a_change_is_backed_up_sent_read_back_and_audited(lab):
    db, make, fakes = lab
    ap = make("10.70.0.1")
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    assert run(db, job) is None
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "applied" and target["commands"] == ["ntp-server pool.ntp.org"] and target["differences"] == []
    assert S.parse_current(fakes[ap.id].backup())["ntp"]["server"] == "pool.ntp.org"
    reasons = {b.reason: b for b in db.scalars(select(ConfigBackup).where(ConfigBackup.access_point_id == ap.id))}
    assert "pre-settings" in reasons and "post-settings" in reasons
    assert "ntp-server" not in decrypt_backup(reasons["pre-settings"]) and "ntp-server pool.ntp.org" in decrypt_backup(reasons["post-settings"])
    assert target["pre_backup_id"] == reasons["pre-settings"].id and target["post_backup_id"] == reasons["post-settings"].id
    [event] = audit(db, "ap.settings.apply")
    assert event.success and event.details["group"] == "ntp" and event.details["commands"] == ["ntp-server pool.ntp.org"]


def test_nothing_is_sent_when_the_ap_already_has_the_values(lab):
    db, make, fakes = lab
    ap = make("10.70.0.2")
    fakes[ap.id].apply_settings(["ntp-server pool.ntp.org"])
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    before = len(fakes[ap.id].sent)
    assert run(db, job) is None
    assert result_of(db, job)["targets"][0]["status"] == "unchanged" and len(fakes[ap.id].sent) == before


def test_the_plan_comes_from_the_live_configuration_not_the_stored_backup(lab):
    db, make, fakes = lab
    ap = make("10.70.0.3")
    fakes[ap.id].apply_settings(["ntp-server old.example.net"])        # changed on the AP after the last backup
    job = queue(db, "ntp", [ap], {"server": None})
    assert run(db, job) is None
    assert result_of(db, job)["targets"][0]["commands"] == ["no ntp-server"]      # a stale backup would have said "nothing to remove"
    assert S.parse_current(fakes[ap.id].backup())["ntp"]["server"] is None


def test_an_ap_that_silently_ignores_a_value_is_detected_and_left_as_it_was(lab):
    db, make, fakes = lab
    ap = make("10.70.0.4", FakeSettingsAP(ignore=("ntp-server",)))
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    error = run(db, job)
    assert isinstance(error, SettingsFailed) and error.retryable is False
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "rolled_back" and target["differences"] == ["NTP server is not set, expected pool.ntp.org"]
    assert S.parse_current(fakes[ap.id].backup())["ntp"]["server"] is None
    assert [e.success for e in audit(db, "ap.settings.apply")] == [False]


def test_a_refused_line_commits_nothing_and_needs_no_rollback(lab):
    db, make, fakes = lab
    ap = make("10.70.0.5", FakeSettingsAP(refuse=("syslog-level",)))
    job = queue(db, "syslog", [ap], {"server": "192.0.2.20", "levels": {"network": "notice"}})
    assert isinstance(run(db, job), SettingsFailed)
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "failed" and "nothing was committed" in target["message"] and target.get("rollback_backup_id") is None
    assert S.parse_current(fakes[ap.id].backup())["syslog"]["server"] is None          # the server line was NOT committed either


def test_a_dropped_connection_after_the_commit_is_judged_by_the_read_back(lab):
    db, make, fakes = lab
    ap = make("10.70.0.6", FakeSettingsAP(drop_connection_after_commit=True))
    job = queue(db, "banner", [ap], {"motd": "Authorized use only"})
    assert run(db, job) is None
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "applied" and "matches" in target["warnings"][0]


def test_the_first_ap_is_the_canary_and_a_failure_stops_the_batch(lab):
    db, make, fakes = lab
    canary = make("10.70.1.1", FakeSettingsAP(ignore=("name",)))
    other = make("10.70.1.2")
    job = queue(db, "ap", [canary, other], {"led_off": True})            # the AP name is single-AP only; led-off is the batch change
    assert run(db, job) is None                                          # led-off is stored by both: a successful batch
    fakes[canary.id] = FakeSettingsAP(ignore=("led-off",))
    fakes[other.id] = FakeSettingsAP()
    second = queue(db, "ap", [canary, other], {"led_off": True})
    assert isinstance(run(db, second), SettingsFailed)
    first, skipped = result_of(db, second)["targets"]
    assert first["canary"] is True and first["status"] == "rolled_back"
    assert skipped["status"] == "skipped" and fakes[other.id].sent == [] and S.parse_current(fakes[other.id].backup())["ap"]["led_off"] is False


def test_a_batch_of_good_aps_all_succeed_in_order(lab):
    db, make, fakes = lab
    aps = [make(f"10.70.2.{i}") for i in range(1, 4)]
    job = queue(db, "time", aps, {"timezone": "CET", "hour": 1, "minute": 0})
    assert run(db, job) is None
    result = result_of(db, job)
    assert [t["ap_id"] for t in result["targets"]] == [a.id for a in aps] and {t["status"] for t in result["targets"]} == {"applied"} and result["ok"] is True
    assert [t["canary"] for t in result["targets"]] == [True, False, False]


def test_an_ap_that_cannot_be_written_to_is_blocked_untouched(lab):
    db, make, fakes = lab
    no_ssh = make("10.70.3.1", ssh=False)
    with pytest.raises(SJ.SettingsRequestError) as refused:
        queue(db, "ntp", [no_ssh], {"server": "pool.ntp.org"})
    assert refused.value.status == 409 and "SSH" in refused.value.message and fakes[no_ssh.id].sent == []


def test_undo_restores_the_values_from_the_backup_taken_before(lab):
    db, make, fakes = lab
    ap = make("10.70.4.1", FakeSettingsAP())
    fakes[ap.id].apply_settings(["ntp-server old.example.net", "clock timezone Pacific -8 0"])
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    assert run(db, job) is None
    undo = SJ.queue_undo(db, job_id=job.id, actor=None)
    db.commit()
    assert undo.payload["mode"] == "undo" and undo.payload["targets"][0]["backup_id"] == result_of(db, job)["targets"][0]["pre_backup_id"]
    assert run(db, undo) is None
    state = S.parse_current(fakes[ap.id].backup())
    assert state["ntp"]["server"] == "old.example.net" and state["time"]["timezone"] == "Pacific"
    assert [e.action for e in audit(db, "ap.settings.undo")] == ["ap.settings.undo"]


def test_only_an_applied_change_can_be_undone(lab):
    db, make, fakes = lab
    ap = make("10.70.4.2")
    job = queue(db, "ntp", [ap], {"server": None})                        # nothing to remove: unchanged
    assert run(db, job) is None
    with pytest.raises(SJ.SettingsRequestError) as refused:
        SJ.queue_undo(db, job_id=job.id, actor=None)
    assert refused.value.status == 409
    with pytest.raises(SJ.SettingsRequestError):
        SJ.queue_undo(db, job_id="missing", actor=None)


def test_two_changes_to_the_same_ap_cannot_be_queued_together(lab):
    db, make, fakes = lab
    ap = make("10.70.5.1")
    queue(db, "ntp", [ap], {"server": "a.example.net"})
    with pytest.raises(SJ.SettingsRequestError) as busy:
        queue(db, "banner", [ap], {"motd": "x"})
    assert busy.value.status == 409 and "still queued" in busy.value.message


def test_an_ap_name_cannot_be_given_to_several_aps(lab):
    db, make, fakes = lab
    aps = [make("10.70.6.1"), make("10.70.6.2")]
    with pytest.raises(SJ.SettingsRequestError) as refused:
        queue(db, "ap", aps, {"name": "Lobby"})
    assert refused.value.status == 422 and "one access point" in refused.value.message


def test_removing_a_hashed_secret_needs_an_explicit_acknowledgement(lab):
    db, make, fakes = lab
    ap = make("10.70.7.1")
    with pytest.raises(SJ.SettingsRequestError) as refused:
        queue(db, "snmp", [ap], {"remove_communities": ["OldComm"]})
    assert refused.value.status == 409 and "cannot be restored" in refused.value.message
    assert queue(db, "snmp", [ap], {"remove_communities": ["OldComm"]}, acknowledge=True).status == "queued"


SECRETS = ("PublicComm", "TrapComm", "AuthPass12345", "PrivPass12345", "OldComm")


def test_secrets_are_encrypted_while_queued_and_gone_afterwards(lab):
    db, make, fakes = lab
    ap = make("10.70.8.1")
    values = {"add_communities": ["PublicComm"], "add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}],
              "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]}
    job = queue(db, "snmp", [ap], values)
    stored = repr(job.payload)
    assert "secrets_enc" in job.payload and not any(word in stored for word in SECRETS)           # encrypted in the queue
    assert not any(word in repr(JobOut.model_validate(job).model_dump()) for word in SECRETS) and "secrets_enc" not in JobOut.model_validate(job).payload
    assert run(db, job) is None
    db.expire_all()
    done = db.get(Job, job.id)
    everything = repr(done.payload) + repr(done.result) + repr([(e.action, e.details) for e in db.scalars(select(AuditEvent))])
    leaked = [word for word in SECRETS if word in everything]
    assert "secrets_enc" not in done.payload and not leaked, (leaked, [everything[max(0, everything.find(w) - 150): everything.find(w) + 80] for w in leaked])
    state = S.parse_current(fakes[ap.id].backup(), reveal=True)["snmp"]
    assert state["hosts"][0]["name"] == "TrapComm" and state["users"][0]["name"] == "ops" and state["communities"] == 1


def test_an_error_never_quotes_a_secret(lab):
    db, make, fakes = lab
    ap = make("10.70.8.2", FakeSettingsAP(refuse=("snmp-server",)))
    job = queue(db, "snmp", [ap], {"add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]})
    error = run(db, job)
    assert isinstance(error, SettingsFailed)
    db.expire_all()
    shown = repr(db.get(Job, job.id).result) + str(error)
    assert "AuthPass12345" not in shown and "PrivPass12345" not in shown and "nothing was committed" in shown


def test_the_unknown_group_and_bad_values_are_refused_before_anything_is_queued(lab):
    db, make, fakes = lab
    ap = make("10.70.9.1")
    for group, values in (("nope", {}), ("ntp", {"server": "x;reboot"}), ("ap", {"factory-reset": True})):
        with pytest.raises(SJ.SettingsRequestError) as refused:
            SJ.queue_apply(db, group=group, ap_ids=[ap.id], values=values, acknowledge=False, actor=None)
        assert refused.value.status == 422
    assert db.scalar(select(Job).where(Job.job_type == "settings_apply")) is None


def test_the_preview_uses_the_stored_backup_and_masks_secrets(lab):
    db, make, fakes = lab
    ap = make("10.70.10.1")
    out = SJ.preview(db, "snmp", [ap.id], {"add_communities": ["PublicComm"], "add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}]})
    [row] = out["targets"]
    assert row["changed"] is True and row["commands"] == ["snmp-server community <redacted>", "snmp-server host 192.0.2.9 version 2c <redacted>"]
    assert "PublicComm" not in repr(out) and "TrapComm" not in repr(out) and out["needs_acknowledgement"] is False
    shown = SJ.current_settings(db, ap)
    assert shown["settings"]["snmp"]["hosts"] == [] and shown["eligibility"] == {"writable": True, "reason": None}


def test_a_failed_job_is_never_retried(lab):
    db, make, fakes = lab
    ap = make("10.70.11.1", FakeSettingsAP(ignore=("ntp-server",)))
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    exc = run(db, job)
    assert isinstance(exc, SettingsFailed)
    db.expire_all()
    done = db.get(Job, job.id)
    assert done.status == "failed" and done.error_code == "settings_failed" and done.finished_at is not None


def test_a_failed_settings_change_does_not_mark_the_ap_as_in_error(lab):
    db, make, fakes = lab
    ap = make("10.70.12.1", FakeSettingsAP(ignore=("ntp-server",)))
    job = queue(db, "ntp", [ap], {"server": "pool.ntp.org"})
    assert isinstance(run(db, job), SettingsFailed)
    db.expire_all()
    row = db.get(AccessPoint, ap.id)
    assert row.status == "online" and not row.last_error                       # the job failed; the AP is fine and says nothing is wrong with it


def test_a_radius_server_is_written_verified_and_its_secret_stays_out_of_every_record(lab):
    db, make, fakes = lab
    ap = make("10.70.13.1")
    job = queue(db, "auth_server", [ap], {"add": [{"name": "manager-radius", "ip": "198.51.100.10", "port": 1812, "acctport": 1813, "key": "E2eRadiusKey12345"}]})
    assert "E2eRadiusKey12345" not in repr(job.payload) and "secrets_enc" in job.payload
    assert run(db, job) is None
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "applied" and "key <redacted>" in target["commands"] and "E2eRadiusKey12345" not in repr(target)
    server = S.parse_current(fakes[ap.id].backup())["auth_servers"]["manager-radius"]
    assert (server["ip"], server["port"], server["acctport"], server["has_key"]) == ("198.51.100.10", 1812, 1813, True)
    db.expire_all()
    everything = repr(db.get(Job, job.id).payload) + repr(db.get(Job, job.id).result) + repr([(e.action, e.details) for e in db.scalars(select(AuditEvent))])
    assert "E2eRadiusKey12345" not in everything


def test_a_radius_server_the_ap_silently_ignores_is_detected_and_taken_out_again(lab):
    db, make, fakes = lab
    ap = make("10.70.13.2", FakeSettingsAP(ignore=("ip",)))
    job = queue(db, "auth_server", [ap], {"add": [{"name": "manager-radius", "ip": "198.51.100.10", "key": "E2eRadiusKey12345"}]})
    assert isinstance(run(db, job), SettingsFailed)
    [target] = result_of(db, job)["targets"]
    assert target["status"] == "rolled_back" and "manager-radius" not in S.parse_current(fakes[ap.id].backup())["auth_servers"]
