"""The RADIUS store: database rows to the files FreeRADIUS reads, the generation counter, certificates, and what happens when the server is off."""
from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from app.crypto import CryptoBox
from app.models import AccessPoint, RadiusClient, RadiusMac, RadiusUser
from app.services import radius as R
from app.services import radius_store as store
from test_deployments import _add_ap

BOX = CryptoBox(master_key=b"D" * 32)


def add_user(db, name, password, *, vlan=None, enabled=True, expires=None):
    user = RadiusUser(username=name, vlan=vlan, enabled=enabled, expires_at=expires, nt_hash_encrypted=b"")
    db.add(user)
    db.flush()
    user.nt_hash_encrypted = BOX.encrypt(R.nt_hash(password).encode(), purpose="radius-nt-hash", object_id=user.id)
    return user


def files(directory):
    return {p.name: p.read_text() for p in directory.iterdir() if p.is_file() and not p.name.endswith(".tmp")}


def test_enabling_creates_a_ca_a_server_certificate_and_the_files(isolated_db, radius_env):
    row = store.enable(isolated_db, "radius.example.net", BOX)
    isolated_db.commit()
    assert row.enabled and row.server_name == "radius.example.net" and row.ca_cert_pem.startswith("-----BEGIN CERTIFICATE") and row.generation == 1
    assert b"BEGIN" not in row.ca_key_encrypted and b"BEGIN" not in row.server_key_encrypted                  # the keys are encrypted in the database
    out = files(radius_env.radius_managed_dir)
    assert {"clients.conf", "users", "macs", "server.pem", "server.key", "ca.pem", "generation"} <= set(out) and out["generation"] == "1\n"
    assert "BEGIN PRIVATE KEY" in out["server.key"] and oct(stat.S_IMODE((radius_env.radius_managed_dir / "server.key").stat().st_mode)) == "0o640"
    assert oct(stat.S_IMODE((radius_env.radius_managed_dir / "users").stat().st_mode)) == "0o640"


def test_the_generated_files_hold_hashes_never_passwords_and_only_what_is_active(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    add_user(isolated_db, "alice", "correct horse battery", vlan=20)
    add_user(isolated_db, "bob", "another long password", enabled=False)
    add_user(isolated_db, "carol", "yet another password", expires=datetime.now(timezone.utc) - timedelta(days=1))
    add_user(isolated_db, "dave", "still valid password", expires=datetime.now(timezone.utc) + timedelta(days=1))
    isolated_db.add_all([RadiusMac(mac="aabbccddeeff", vlan=30, enabled=True), RadiusMac(mac="102233445566", enabled=False)])
    isolated_db.flush()
    store.regenerate(isolated_db, BOX)
    out = files(radius_env.radius_managed_dir)
    assert '"alice" NT-Password := "' + R.nt_hash("correct horse battery") + '"' in out["users"] and "Tunnel-Private-Group-Id = \"20\"" in out["users"]
    assert '"dave"' in out["users"] and '"bob"' not in out["users"] and '"carol"' not in out["users"]            # disabled and expired users are not written
    assert "correct horse battery" not in repr(out) and "another long password" not in repr(out)
    assert '"aabbccddeeff" Cleartext-Password := "aabbccddeeff"' in out["macs"] and "102233445566" not in out["macs"]


def test_every_regeneration_bumps_the_generation_last(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    first = store.regenerate(isolated_db, BOX)
    second = store.regenerate(isolated_db, BOX)
    assert second == first + 1 and (radius_env.radius_managed_dir / "generation").read_text() == f"{second}\n"


def test_a_disabled_server_publishes_no_users_macs_or_clients_and_no_certificate(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    ap = _add_ap(isolated_db, BOX, "10.60.9.1")
    store.add_client_for_ap(isolated_db, ap, BOX)
    add_user(isolated_db, "alice", "correct horse battery")
    store.regenerate(isolated_db, BOX)
    assert "alice" in files(radius_env.radius_managed_dir)["users"]
    store.disable(isolated_db, BOX)
    out = files(radius_env.radius_managed_dir)
    assert "alice" not in out["users"] and "client ap-" not in out["clients.conf"] and out["clients.conf"].count("client ") == 1 and "ipaddr = 127.0.0.1" in out["clients.conf"] and out["macs"].count('"') == 0


def test_an_ap_becomes_a_client_with_a_random_secret_that_only_decrypts_with_its_own_identity(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    ap = _add_ap(isolated_db, BOX, "10.60.9.2")
    client = store.add_client_for_ap(isolated_db, ap, BOX)
    secret = store.client_secret(client, BOX)
    assert len(secret) == 24 and secret.isalnum() and client.address == "10.60.9.2" and client.name == f"ap-{ap.id[:8]}"
    assert store.add_client_for_ap(isolated_db, ap, BOX).id == client.id                                 # one client per AP
    store.regenerate(isolated_db, BOX)
    assert f"secret = {secret}" in files(radius_env.radius_managed_dir)["clients.conf"] and secret.encode() not in client.secret_encrypted
    other = RadiusClient(access_point_id=None, name="x", address="10.0.0.1", secret_encrypted=client.secret_encrypted)
    other.id = "different-id"
    with pytest.raises(Exception):
        store.client_secret(other, BOX)                                                                  # bound to its own row: it cannot be swapped between rows


def test_an_address_a_client_already_holds_cannot_be_given_to_another_client_and_a_bad_address_is_refused(isolated_db, radius_env):
    a = _add_ap(isolated_db, BOX, "10.60.9.3")
    store.add_client_for_ap(isolated_db, a, BOX)
    a.address = "10.60.9.6"                                                   # the AP moved; its client still says .3 until the next regeneration
    isolated_db.flush()
    b = _add_ap(isolated_db, BOX, "10.60.9.9")
    b.address = "10.60.9.3"                                                   # b took over the address a used to have
    isolated_db.flush()
    with pytest.raises(R.RadiusError, match="another client"):
        store.add_client_for_ap(isolated_db, b, BOX)
    c = _add_ap(isolated_db, BOX, "10.60.9.5")
    c.address = "not-an-ip"
    with pytest.raises(R.RadiusError):
        store.add_client_for_ap(isolated_db, c, BOX)


def test_an_access_point_that_gets_a_new_address_keeps_its_client_and_secret_at_the_new_address(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    ap = _add_ap(isolated_db, BOX, "10.60.9.7")
    client = store.add_client_for_ap(isolated_db, ap, BOX)
    secret = store.client_secret(client, BOX)
    ap.address = "10.60.9.8"
    store.regenerate(isolated_db, BOX)
    text = files(radius_env.radius_managed_dir)["clients.conf"]
    assert "ipaddr = 10.60.9.8" in text and "10.60.9.7" not in text and f"secret = {secret}" in text and client.address == "10.60.9.8"


def test_the_status_the_server_writes_back(isolated_db, radius_env):
    store.enable(isolated_db, "radius.example.net", BOX)
    gen = store.settings_row(isolated_db).generation
    assert store.applied_status(isolated_db)["current"] is False and "not reported" in store.applied_status(isolated_db)["message"]
    status = radius_env.radius_status_dir / "applied"
    status.write_text(f"{gen} ok: loaded\n")
    assert store.applied_status(isolated_db) | {"reported_at": None} == {"generation": gen, "applied_generation": gen, "message": "ok: loaded", "reported_at": None, "current": True}
    status.write_text(f"{gen} failed: the new configuration did not pass its check\n")
    assert store.applied_status(isolated_db)["current"] is False
    status.write_text(f"{gen - 1} ok: loaded\n")
    assert store.applied_status(isolated_db)["current"] is False                                          # an older generation is not "applied"
    status.write_text("garbage")
    assert store.applied_status(isolated_db)["applied_generation"] is None


def test_rotating_the_certificate_keeps_the_ca_and_changes_the_server_certificate(isolated_db, radius_env):
    row = store.enable(isolated_db, "radius.example.net", BOX)
    ca, old = row.ca_cert_pem, row.server_cert_pem
    store.issue_server_certificate(row, "radius.example.net", BOX)
    assert row.ca_cert_pem == ca and row.server_cert_pem != old
    R.certificate_facts(row.server_cert_pem)


def test_changing_the_server_name_issues_a_new_certificate(isolated_db, radius_env):
    row = store.enable(isolated_db, "radius.example.net", BOX)
    old = row.server_cert_pem
    store.enable(isolated_db, "other.example.net", BOX)
    assert row.server_name == "other.example.net" and row.server_cert_pem != old and "other.example.net" in R.certificate_facts(row.server_cert_pem)["subject"]
