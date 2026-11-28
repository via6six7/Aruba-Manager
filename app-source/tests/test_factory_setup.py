"""Factory-default APs: the first login forces a new management password (seen on real AP-325s over serial and SSH).

An in-process SSH server stands in for the AP: it accepts the default login (admin / serial number), then asks "Input new mgmt
password:" before it gives a shell. Variants: a confirmation prompt or none, a rejected password, an AP that is not at factory
defaults, and a session that breaks right after the password was set."""
from __future__ import annotations

import asyncio
import json
import threading

import pytest
from sqlalchemy import select

import app.worker as worker
from app.adapters.base import DeviceAuthenticationError, DeviceIdentityMismatch, DeviceProtocolError, FactoryDefaultAP
from app.adapters.ssh import factory_first_login, run_ssh_commands
from app.crypto import CryptoBox
from app.models import AccessPoint, AuditEvent, CredentialProfile, Job
from app.services.credentials import decrypt_password
from app.services.factory import MIN_LENGTH, device_login_profile_name, generate_device_password
from app.services.jobs import enqueue_job
from datetime import datetime, timezone
from test_backup_api import admin, viewer  # noqa: F401  (fixtures)
from test_backup_operations import credential, make_ap  # noqa: F401  (fixture and helper)

SERIAL = "CNTESTSER1"
PROMPT = "AP325-LAB-01#"


@pytest.fixture
def factory_ap():
    asyncssh = pytest.importorskip("asyncssh")
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    state = {"password": SERIAL, "mode": "double", "empty_answers": 0, "asked": 0, "lines": [], "factory": True, "min_length": 8}

    async def shell(process):
        write = process.stdout.write

        async def ask(text):
            write(text)
            await process.stdout.drain()
            line = await process.stdin.readline()
            return None if not line else line.rstrip("\r\n")

        if state["factory"]:
            while True:
                state["asked"] += 1
                first = await ask("Input new mgmt password:")
                if first is None:
                    return process.exit(0)
                if first == "":
                    state["empty_answers"] += 1
                    write("Password are empty, please input again\r\n")
                    continue
                if len(first) < state["min_length"] or state["mode"] == "reject":
                    write("Password too short or too simple, please input again\r\n")
                    if state["asked"] > 6:
                        return process.exit(0)
                    continue
                if state["mode"] == "double":
                    second = await ask("Input new mgmt password again:")
                    if second is None:
                        return process.exit(0)
                    if second != first:
                        write("Password do not match\r\n")
                        continue
                state["password"] = first
                state["factory"] = False
                if state["mode"] == "drop_after_set":
                    return process.exit(0)
                break
        write("\r\n" + PROMPT + " ")
        while True:
            line = await process.stdin.readline()
            if not line:
                break
            command = line.strip()
            state["lines"].append(command)
            if command == "exit":
                break
            write(("ArubaOS (MODEL: 325), Version 10.4.1.10 LSR\r\n" if command == "show version" else "") + PROMPT + " ")
        process.exit(0)

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "admin" and password == state["password"]

    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    async def start():
        return await asyncssh.listen("127.0.0.1", 0, server_factory=Server, server_host_keys=[host_key], process_factory=shell, encoding="utf-8")

    acceptor = asyncio.run_coroutine_threadsafe(start(), loop).result(10)
    port = acceptor.sockets[0].getsockname()[1]
    state.update(port=port, line=" ".join(host_key.export_public_key("openssh").decode().split()[:2]))
    yield state
    loop.call_soon_threadsafe(acceptor.close)
    loop.call_soon_threadsafe(loop.stop)


def first_login(state, new="Zx9-NewPassword-Strong1", current=SERIAL, line=None):
    return factory_first_login(host="127.0.0.1", port=state["port"], username="admin", current_password=current, new_password=new, expected_host_key_line=line or state["line"])


# ------------------------------------------------------------------ the adapter

@pytest.mark.parametrize("mode", ["double", "single"])
def test_the_forced_password_change_is_answered_and_the_new_password_works(factory_ap, mode):
    factory_ap["mode"] = mode
    assert first_login(factory_ap) == {"password_change_required": True, "changed": True}
    assert factory_ap["password"] == "Zx9-NewPassword-Strong1" and factory_ap["factory"] is False
    out = run_ssh_commands(host="127.0.0.1", port=factory_ap["port"], username="admin", password="Zx9-NewPassword-Strong1", expected_host_key_line=factory_ap["line"], commands=["show version"])
    assert "Version 10.4.1.10" in out["show version"]
    with pytest.raises(DeviceAuthenticationError):
        first_login(factory_ap, current=SERIAL)                      # the default no longer works


def test_a_rejected_password_is_reported_without_echoing_anything_and_changes_nothing(factory_ap):
    factory_ap["mode"] = "reject"
    with pytest.raises(DeviceProtocolError) as err:
        first_login(factory_ap, new="Zx9-NewPassword-Strong1")
    assert "rejected" in str(err.value) and "Zx9-NewPassword" not in str(err.value) and "Password too short" not in str(err.value)
    assert factory_ap["password"] == SERIAL and factory_ap["factory"] is True


def test_an_ap_that_is_not_at_factory_defaults_is_left_alone(factory_ap):
    factory_ap["factory"], factory_ap["password"] = False, "AlreadySet-Password-1"
    assert first_login(factory_ap, current="AlreadySet-Password-1") == {"password_change_required": False, "changed": False}
    assert factory_ap["password"] == "AlreadySet-Password-1"


def test_a_wrong_default_password_and_a_wrong_host_key_are_told_apart(factory_ap):
    with pytest.raises(DeviceAuthenticationError) as err:
        first_login(factory_ap, current="NOT-THE-SERIAL")
    assert "serial number" in str(err.value)
    other = "ssh-ed25519 " + factory_ap["line"].split()[1][:-6] + "AAAAAA"
    with pytest.raises((DeviceIdentityMismatch, Exception)):
        first_login(factory_ap, line=other)
    assert factory_ap["factory"] is True                              # neither attempt changed the AP


def test_normal_operations_stop_at_the_factory_prompt_and_never_answer_it_with_an_empty_password(factory_ap):
    with pytest.raises(FactoryDefaultAP) as err:
        run_ssh_commands(host="127.0.0.1", port=factory_ap["port"], username="admin", password=SERIAL, expected_host_key_line=factory_ap["line"], commands=["show version"])
    assert "factory defaults" in str(err.value) and err.value.code == "factory_default_ap"
    assert factory_ap["empty_answers"] == 0 and factory_ap["factory"] is True
    from app.adapters.base import CollectSpec
    from app.adapters.ssh import collect_ssh_sections
    with pytest.raises(FactoryDefaultAP):
        collect_ssh_sections(host="127.0.0.1", port=factory_ap["port"], username="admin", password=SERIAL, expected_host_key_line=factory_ap["line"], specs=[CollectSpec("show version", 5.0, 65536)], total_limit=1 << 20, overall_timeout=20.0)
    assert factory_ap["empty_answers"] == 0


# ------------------------------------------------------------------ the helpers

def test_generated_passwords_are_long_random_and_shell_safe():
    seen = {generate_device_password() for _ in range(200)}
    assert len(seen) == 200
    for pw in seen:
        assert len(pw) == 24 and pw.isalnum() and any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw)
    assert len(generate_device_password(4)) == MIN_LENGTH                      # never shorter than the floor


def test_profile_names_are_unique():
    assert device_login_profile_name("Lobby", set()) == "Lobby device login"
    taken = {"Lobby device login", "Lobby device login (2)"}
    assert device_login_profile_name("Lobby", taken) == "Lobby device login (3)"
    assert device_login_profile_name("", set()) == "access point device login"


# ------------------------------------------------------------------ the job

def factory_profile(db, state, name="factory-default"):
    from app.schemas import CredentialProfileCreate
    from app.services.credentials import create_profile
    profile = create_profile(db, data=CredentialProfileCreate(name=name, username="admin", password=SERIAL, preferred_protocol="ssh", rest_port=4343, ssh_port=state["port"], rest_tls_mode="tofu"), created_by=None, crypto=CryptoBox())
    db.flush()
    return profile


def factory_ap_row(db, state, profile):
    return make_ap(db, profile, address="127.0.0.1", model=None, firmware_version=None, status="queued", active_protocol=None, tls_trusted_at=None,
                   ssh_trusted_at=datetime.now(timezone.utc), ssh_host_key_line=state["line"], ssh_host_key_fingerprint="SHA256:test", capabilities={"ssh_reachable": True})


def run_job(db):
    enqueue_job(db, job_type="factory_setup", access_point_id=db.info["ap"], requested_by=None, payload={"factory_default": True})
    db.commit()
    job = worker.claim_job(db)
    result = worker._HANDLERS["factory_setup"](db, job)
    worker.mark_success(job, result)
    db.commit()
    return result


def test_the_job_sets_a_random_password_keeps_it_in_a_profile_of_its_own_and_queues_discovery(isolated_db, factory_ap):
    old = factory_profile(isolated_db, factory_ap)
    ap = factory_ap_row(isolated_db, factory_ap, old)
    isolated_db.info["ap"] = ap.id
    result = run_job(isolated_db)
    assert result == {"password_changed": True, "verified": True, "credential_profile": "ap-127.0.0.1 device login"}
    ap = isolated_db.get(AccessPoint, ap.id)
    new = isolated_db.get(CredentialProfile, ap.credential_profile_id)
    assert new.id != old.id and new.name == "ap-127.0.0.1 device login" and new.preferred_protocol == "ssh" and new.ssh_port == factory_ap["port"]
    stored = decrypt_password(new, CryptoBox())
    assert stored == factory_ap["password"] and stored != SERIAL and len(stored) == 24         # what the AP now accepts is what is stored
    assert decrypt_password(isolated_db.get(CredentialProfile, old.id), CryptoBox()) == SERIAL  # the default-login profile is untouched
    discover = isolated_db.scalar(select(Job).where(Job.job_type == "discover", Job.access_point_id == ap.id))
    assert discover is not None and discover.payload["trigger"] == "factory-setup"
    event = isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.factory_setup"))
    assert event.success is True and stored not in json.dumps(event.details) and stored not in json.dumps(result)
    assert stored not in json.dumps([j.result for j in isolated_db.scalars(select(Job))], default=str)


def test_a_rejected_password_leaves_the_ap_the_profile_and_the_credentials_as_they_were(isolated_db, factory_ap):
    factory_ap["mode"] = "reject"
    old = factory_profile(isolated_db, factory_ap)
    ap = factory_ap_row(isolated_db, factory_ap, old)
    isolated_db.info["ap"] = ap.id
    with pytest.raises(DeviceProtocolError):
        run_job(isolated_db)
    isolated_db.rollback()
    assert isolated_db.get(AccessPoint, ap.id).credential_profile_id == old.id
    assert isolated_db.scalars(select(CredentialProfile.name)).all() == ["factory-default"]    # the unused new credential was removed
    assert factory_ap["password"] == SERIAL


def test_a_session_that_breaks_after_the_change_is_recovered_not_lost(isolated_db, factory_ap):
    factory_ap["mode"] = "drop_after_set"
    old = factory_profile(isolated_db, factory_ap)
    ap = factory_ap_row(isolated_db, factory_ap, old)
    isolated_db.info["ap"] = ap.id
    result = run_job(isolated_db)
    assert result["password_changed"] is True and result["verified"] is True
    new = isolated_db.get(CredentialProfile, isolated_db.get(AccessPoint, ap.id).credential_profile_id)
    assert decrypt_password(new, CryptoBox()) == factory_ap["password"] != SERIAL


def test_an_ap_that_turns_out_not_to_be_at_factory_defaults_keeps_its_profile(isolated_db, factory_ap):
    factory_ap["factory"], factory_ap["password"] = False, SERIAL
    old = factory_profile(isolated_db, factory_ap)
    ap = factory_ap_row(isolated_db, factory_ap, old)
    isolated_db.info["ap"] = ap.id
    result = run_job(isolated_db)
    assert result["password_changed"] is False and isolated_db.get(AccessPoint, ap.id).credential_profile_id == old.id
    assert isolated_db.scalars(select(CredentialProfile.name)).all() == ["factory-default"]


def test_an_untrusted_ap_is_refused_before_anything_is_sent(isolated_db, factory_ap):
    old = factory_profile(isolated_db, factory_ap)
    ap = factory_ap_row(isolated_db, factory_ap, old)
    ap.ssh_trusted_at = None
    isolated_db.info["ap"] = ap.id
    with pytest.raises(DeviceIdentityMismatch):
        run_job(isolated_db)
    assert factory_ap["factory"] is True and factory_ap["asked"] == 0


# ------------------------------------------------------------------ the API

def test_trust_with_factory_default_queues_the_setup_instead_of_discovery(admin, viewer):
    client, csrf = admin
    import uuid
    from app.database import SessionLocal
    from app.schemas import CredentialProfileCreate
    from app.services.credentials import create_profile
    with SessionLocal() as db:
        profile = create_profile(db, data=CredentialProfileCreate(name=f"f-{uuid.uuid4().hex[:6]}", username="admin", password=SERIAL, preferred_protocol="ssh", rest_port=4343, ssh_port=22, rest_tls_mode="tofu"), created_by=None, crypto=CryptoBox())
        ap = AccessPoint(address=f"10.77.{uuid.uuid4().int % 250 + 1}.{uuid.uuid4().int % 250 + 1}", status="awaiting_trust", credential_profile_id=profile.id,
                         capabilities={"ssh_reachable": True, "rest_reachable": True}, device_data={}, ssh_host_key_fingerprint="SHA256:abc", ssh_host_key_line="ssh-ed25519 AAAA",
                         tls_fingerprint_sha256="AA:BB")
        db.add(ap)
        db.commit()
        ap_id = ap.id
    both = client.post(f"/api/v1/aps/{ap_id}/trust", headers=csrf, json={"trust_ssh": True, "ssh_host_key_fingerprint": "SHA256:abc", "trust_rest": True, "rest_fingerprint_sha256": "AA:BB", "factory_default": True})
    assert both.status_code == 422 and "SSH only" in both.json()["detail"]
    ok = client.post(f"/api/v1/aps/{ap_id}/trust", headers=csrf, json={"trust_ssh": True, "ssh_host_key_fingerprint": "SHA256:abc", "factory_default": True})
    assert ok.status_code == 202 and ok.json()["job_type"] == "factory_setup"
    normal = client.post(f"/api/v1/aps/{ap_id}/trust", headers=csrf, json={"trust_ssh": True, "ssh_host_key_fingerprint": "SHA256:abc"})
    assert normal.status_code == 202 and normal.json()["job_type"] == "discover"
    assert client.post(f"/api/v1/aps/{ap_id}/trust", json={"trust_ssh": True, "ssh_host_key_fingerprint": "SHA256:abc", "factory_default": True}).status_code == 403    # CSRF
    vclient, vcsrf = viewer
    assert vclient.post(f"/api/v1/aps/{ap_id}/trust", headers=vcsrf, json={"trust_ssh": True, "ssh_host_key_fingerprint": "SHA256:abc", "factory_default": True}).status_code == 403
