"""Wireless profile v2: WPA3-Personal, WPA2/WPA3-Personal, Enhanced Open and five optional SSID options.

Everything is written from what an AP-325 (AOS 10.4.1.9) actually stored (tests/fixtures/aos10_console/ssid_profile_extras.txt, README batch 6),
including the dangerous part: an unknown security mode is ACCEPTED by that AP and stored as an open network."""
from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

import app.worker as worker
from app.adapters.parsers import get_ssid_profile, parse_wlans
from app.crypto import CryptoBox
from app.models import AccessPoint, ManagedSSIDAssignment
from app.schemas import DeploymentCreate, DeploymentPreviewRequest, WirelessProfileCreate, WirelessProfileUpdate
from app.services.deployments import build_deployment_preview, create_deployment
from app.services.wireless import create_wireless_profile, profile_to_state, update_wireless_profile
from app.wlan import (
    AOS10_LOCAL, INSTANT8, OPTION_KEYS, canonical_state, needs_ssh, opmode_for, render_profile_block, rest_ssid_payload, ssh_ssid_commands,
    state_hash, verify_profile_state,
)
from sqlalchemy import select
from datetime import datetime, timezone
from test_deployment_worker import FakeArubaAdapter
from test_deployments import _add_ap

FIX = Path(__file__).parent / "fixtures" / "aos10_console"
EXTRAS = (FIX / "ssid_profile_extras.txt").read_text(encoding="utf-8")


def state(**over) -> dict:
    base = {"name": "Corp", "essid": "Corp", "network_type": "employee", "security_mode": "wpa3-personal", "auth_server": None, "vlan_id": 110, "rf_band": "5", "enabled": True,
            "hidden_ssid": False, "broadcast_filter": "arp", "dtim_period": 1, "g_min_tx_rate": 12, "a_min_tx_rate": 12, "max_clients": 64, "dot11k": True, "dot11v": False,
            "dot11r": False, "mdid": None, "deny_inter_user_bridging": False, "deny_local_routing": False}
    return {**base, **over}


def payload(**over) -> WirelessProfileCreate:
    return WirelessProfileCreate(**{"name": "Corp", "essid": "Corp", "security_mode": "wpa3-personal", "passphrase": "Corp-Secure-2026!", "vlan_id": 110, **over})


# ------------------------------------------------------------------ what the AP stored
def test_the_real_stanza_reads_as_wpa3_with_every_option_on():
    profile = get_ssid_profile(EXTRAS, "ZZ-extras")
    assert profile["security_mode"] == "wpa3-personal" and profile["has_passphrase"] is True
    assert (profile["mac_authentication"], profile["advertise_ap_name"], profile["dynamic_multicast_optimization"], profile["deny_intra_vlan"]) == (True, True, True, True)
    assert profile["inactivity_timeout"] == 900 and profile["vlan_id"] == 1 and profile["opmode"] == "wpa3-sae-aes"
    assert parse_wlans(EXTRAS)[0]["security"] == "WPA3-Personal"


@pytest.mark.parametrize("opmode,mode", [
    ("opensystem", "open"), ("enhanced-open", "enhanced-open"), ("wpa2-psk-aes", "wpa2-personal"), ("wpa3-sae-aes", "wpa3-personal"),
    ("wpa2-psk-aes,wpa3-sae-aes", "wpa2-wpa3-personal"), ("wpa2-aes", "wpa2-enterprise"), ("wpa-psk-tkip", "wpa2-personal"),
])
def test_every_security_word_maps_to_exactly_one_mode(opmode, mode):
    config = f"wlan ssid-profile X\n essid X\n opmode {opmode}\n vlan 1\n"
    assert get_ssid_profile(config, "X")["security_mode"] == mode


@pytest.mark.parametrize("mode", ["wpa3-personal", "wpa2-wpa3-personal", "enhanced-open", "wpa2-personal", "wpa2-enterprise", "open"])
def test_the_manager_only_ever_sends_words_the_real_ap_stored_as_written(mode):
    assert opmode_for({"security_mode": mode}) == {"wpa3-personal": "wpa3-sae-aes", "wpa2-wpa3-personal": "wpa2-psk-aes,wpa3-sae-aes", "enhanced-open": "enhanced-open",
                                                    "wpa2-personal": "wpa2-psk-aes", "wpa2-enterprise": "wpa2-aes", "open": "opensystem"}[mode]


def test_an_ap_that_stores_an_unknown_mode_as_open_is_caught_by_the_read_back():
    stored_open = "wlan ssid-profile Corp\n essid Corp\n type employee\n opmode opensystem\n vlan 110\n rf-band 5.0\n enable\n"
    actual = get_ssid_profile(stored_open, "Corp")
    result = verify_profile_state(state(), actual, strict=True)
    assert result["matches"] is False and any(d["field"] == "security_mode" and d["expected"] == "wpa3-personal" and d["actual"] == "open" for d in result["differences"])


# ------------------------------------------------------------------ state, hash, verification
def test_options_that_are_off_leave_the_canonical_state_exactly_as_it_was_before_they_existed():
    legacy = state(security_mode="wpa2-personal", vlan_id=110)
    switched_off = {**legacy, "mac_authentication": False, "advertise_ap_name": False, "dynamic_multicast_optimization": False, "deny_intra_vlan": False, "inactivity_timeout": None}
    assert canonical_state(legacy) == canonical_state(switched_off) and state_hash(legacy) == state_hash(switched_off)


def test_the_hash_of_the_alpha6_reference_profile_is_unchanged():
    reference = {"name": "Corp-WiFi", "essid": "Corp-WiFi", "network_type": "employee", "security_mode": "wpa2-personal", "auth_server": None, "vlan_id": 110, "rf_band": "5", "enabled": True,
                 "hidden_ssid": False, "broadcast_filter": "arp", "dtim_period": 1, "g_min_tx_rate": 12, "a_min_tx_rate": 12, "max_clients": 64, "dot11k": True, "dot11v": True,
                 "dot11r": False, "mdid": None, "deny_inter_user_bridging": False, "deny_local_routing": False}
    assert state_hash(reference) == "287d1c4c7001b62b16290bee0dcd0f7ca65979f5643580d39d0d1bee84b20045"       # computed with the alpha.6 code


def test_an_option_is_part_of_the_state_only_while_it_is_on():
    assert not set(OPTION_KEYS) & set(canonical_state(state()))
    on = canonical_state(state(mac_authentication=True, inactivity_timeout=900, advertise_ap_name=False))
    assert on["mac_authentication"] is True and on["inactivity_timeout"] == 900 and "advertise_ap_name" not in on
    assert state_hash(state(mac_authentication=True)) != state_hash(state())


def test_verification_compares_an_option_that_is_on_and_in_strict_mode_also_one_that_must_be_off():
    actual = get_ssid_profile(EXTRAS, "ZZ-extras")
    desired = state(name="ZZ-extras", essid="ZZ-extras", vlan_id=1, rf_band="all", dot11k=False, broadcast_filter="disabled", g_min_tx_rate=1, a_min_tx_rate=6, mac_authentication=True,
                    advertise_ap_name=True, dynamic_multicast_optimization=True, deny_intra_vlan=True, inactivity_timeout=900)
    assert verify_profile_state(desired, actual, strict=True)["matches"] is True
    missing = verify_profile_state({**desired, "inactivity_timeout": 1200}, actual)
    assert missing["matches"] is False and missing["differences"][0]["field"] == "inactivity_timeout"
    off = {k: v for k, v in desired.items() if k not in ("mac_authentication", "inactivity_timeout")}
    assert verify_profile_state(off, actual)["matches"] is True                                    # compliance: an option nobody asked for is not drift
    strict = verify_profile_state(off, actual, strict=True)
    assert {d["field"] for d in strict["differences"]} == {"mac_authentication", "inactivity_timeout"}   # but right after a change it must really be off


def test_a_personal_mode_needs_the_passphrase_to_be_there():
    actual = {**get_ssid_profile(EXTRAS, "ZZ-extras"), "has_passphrase": False}
    desired = state(name="ZZ-extras", essid="ZZ-extras", vlan_id=1, rf_band="all", dot11k=False, broadcast_filter="disabled")
    assert any(d["field"] == "passphrase" for d in verify_profile_state(desired, actual)["differences"])
    assert not any(d["field"] == "passphrase" for d in verify_profile_state({**desired, "security_mode": "enhanced-open"}, actual)["differences"])


# ------------------------------------------------------------------ commands
def test_a_new_wpa3_ssid_is_created_with_the_verified_sequence():
    commands = ssh_ssid_commands(state(mac_authentication=True, inactivity_timeout=900), passphrase="Corp-Secure-2026!", dialect=AOS10_LOCAL)
    assert commands[:6] == ["configure terminal", "wlan ssid-profile Corp", "essid Corp", "type employee", "opmode wpa3-sae-aes", "wpa-passphrase Corp-Secure-2026!"]
    assert "mac-authentication" in commands and "inactivity-timeout 900" in commands and commands[-2:] == ["end", "commit apply"]
    assert not any(c.startswith("no mac-authentication") or c == "no inactivity-timeout" or c == "advertise-ap-name" for c in commands)     # never set, so nothing is sent for them


def test_taking_an_option_back_sends_the_no_form_only_when_the_ap_had_it_on():
    previous = state(mac_authentication=True, advertise_ap_name=True, inactivity_timeout=900)
    commands = ssh_ssid_commands(state(advertise_ap_name=True), passphrase="Corp-Secure-2026!", previous_state=previous)
    assert "no mac-authentication" in commands and "no inactivity-timeout" in commands and "advertise-ap-name" in commands and "no advertise-ap-name" not in commands
    assert not any(c in commands for c in ("no dynamic-multicast-optimization", "no deny-intra-vlan-traffic"))


def test_leaving_a_personal_mode_removes_the_passphrase_and_enhanced_open_sends_none():
    commands = ssh_ssid_commands(state(security_mode="enhanced-open"), previous_state=state(security_mode="wpa3-personal"))
    assert "no wpa-passphrase" in commands and "opmode enhanced-open" in commands and not any(c.startswith("wpa-passphrase") for c in commands)
    assert "no wpa-passphrase" not in ssh_ssid_commands(state(security_mode="wpa3-personal"), passphrase="Corp-Secure-2026!", previous_state=state(security_mode="wpa2-personal"))
    with pytest.raises(ValueError):
        ssh_ssid_commands(state(security_mode="wpa2-wpa3-personal"))              # no passphrase given


def test_the_rendered_block_and_the_redacted_diff_show_options_and_hide_the_passphrase():
    block = render_profile_block(state(mac_authentication=True, inactivity_timeout=600))
    assert " opmode wpa3-sae-aes" in block and " mac-authentication" in block and " inactivity-timeout 600" in block and "<redacted>" in block and "Corp-Secure" not in block


def test_the_rest_path_refuses_what_it_has_no_verified_form_for():
    for over in ({"security_mode": "wpa3-personal"}, {"security_mode": "enhanced-open"}, {"security_mode": "wpa2-personal", "mac_authentication": True}, {"security_mode": "open", "inactivity_timeout": 300}):
        assert needs_ssh(state(**over)) is True
        with pytest.raises(ValueError, match="only written over SSH"):
            rest_ssid_payload(state(**over), passphrase="Corp-Secure-2026!")
    assert needs_ssh(state(security_mode="wpa2-personal")) is False
    assert rest_ssid_payload(state(security_mode="wpa2-personal"), passphrase="Corp-Secure-2026!")["ssid-profile"]["opmode"] == "wpa2-psk-aes"
    assert rest_ssid_payload({"name": "Corp"}, action="delete")["ssid-profile"]["action"] == "delete"


# ------------------------------------------------------------------ schema and service
def test_wpa3_and_transition_need_a_passphrase_and_enhanced_open_refuses_one():
    assert payload().security_mode == "wpa3-personal"
    assert payload(security_mode="wpa2-wpa3-personal").security_mode == "wpa2-wpa3-personal"
    assert payload(security_mode="enhanced-open", passphrase=None).passphrase is None
    for bad in ({"passphrase": None}, {"security_mode": "wpa2-wpa3-personal", "passphrase": None}, {"security_mode": "enhanced-open"}, {"security_mode": "wpa3"}, {"security_mode": "wpa2-enterprise"}):
        with pytest.raises(ValidationError):
            payload(**bad)


@pytest.mark.parametrize("value,ok", [(59, False), (60, True), (900, True), (86400, True), (86401, False), (None, True)])
def test_inactivity_timeout_bounds(value, ok):
    if ok:
        assert payload(inactivity_timeout=value).inactivity_timeout == value
    else:
        with pytest.raises(ValidationError):
            payload(inactivity_timeout=value)


def test_a_profile_with_options_round_trips_through_the_service(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(isolated_db, data=payload(mac_authentication=True, deny_intra_vlan=True, inactivity_timeout=900), created_by=None, crypto=box)
    isolated_db.commit()
    assert profile.mac_authentication is True and profile.advertise_ap_name is False and profile.inactivity_timeout == 900
    shown = profile_to_state(profile)
    assert shown["mac_authentication"] is True and shown["deny_intra_vlan"] is True and shown["inactivity_timeout"] == 900 and "advertise_ap_name" not in shown
    update_wireless_profile(isolated_db, profile=profile, data=WirelessProfileUpdate(mac_authentication=False, clear_inactivity_timeout=True, advertise_ap_name=True), updated_by=None, crypto=box)
    assert (profile.mac_authentication, profile.advertise_ap_name, profile.deny_intra_vlan, profile.inactivity_timeout, profile.revision) == (False, True, True, None, 2)
    update_wireless_profile(isolated_db, profile=profile, data=WirelessProfileUpdate(security_mode="enhanced-open"), updated_by=None, crypto=box)
    assert profile.security_mode == "enhanced-open" and profile.passphrase_encrypted is None


# ------------------------------------------------------------------ deployments
def _ssh_ap(db, box, address, config="hostname ap\n"):
    ap = _add_ap(db, box, address, config)
    ap.capabilities = {"rest_reachable": True, "ssh_reachable": True}
    ap.ssh_trusted_at = datetime.now(timezone.utc)
    ap.ssh_host_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests"
    return ap


def test_the_preview_refuses_an_ap_without_ssh_for_a_wpa3_profile_and_allows_one_with_it(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(isolated_db, data=payload(), created_by=None, crypto=box)
    rest_only = _add_ap(isolated_db, box, "10.80.0.1")
    with_ssh = _ssh_ap(isolated_db, box, "10.80.0.2")
    isolated_db.commit()
    out = build_deployment_preview(isolated_db, DeploymentPreviewRequest(wireless_profile_id=profile.id, operation="apply", access_point_ids=[rest_only.id, with_ssh.id], canary_access_point_id=with_ssh.id, batch_size=1), crypto=box)
    rows = {t["access_point_id"]: t for t in out["targets"]}
    assert rows[rest_only.id]["deployable"] is False and rows[rest_only.id]["blocking_reason"].startswith("needs_ssh:")
    assert rows[with_ssh.id]["deployable"] is True
    assert any("WPA3" in w for w in rows[with_ssh.id]["compatibility_warnings"])


class OpenFallbackAdapter(FakeArubaAdapter):
    """An AP like the real AP-325: it takes any security word and stores an unknown one as an OPEN network."""

    def apply_ssid(self, state, passphrase=None, previous_state=None):
        self.apply_calls += 1
        bad = dict(state, security_mode="open")
        self.configuration = render_profile_block(bad, passphrase=None, redact_secret=False)


def _wpa3_deployment(db, adapter_cls):
    box = CryptoBox()
    ap = _ssh_ap(db, box, "10.81.0.1")
    profile = create_wireless_profile(db, data=payload(mac_authentication=True, inactivity_timeout=900), created_by=None, crypto=box)
    db.commit()
    deployment, job = create_deployment(db, request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], batch_size=1, auto_rollback=True), requested_by=None, crypto=box)
    db.commit()
    return deployment, job, ap, adapter_cls("hostname test-ap\n")


def test_a_wpa3_deployment_is_applied_and_verified_with_the_options(isolated_db, monkeypatch):
    deployment, job, ap, fake = _wpa3_deployment(isolated_db, FakeArubaAdapter)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "ssh", fake))
    assert worker.process_deployment_job(isolated_db, job)["status"] == "succeeded"
    isolated_db.expire_all()
    stored = get_ssid_profile(fake.configuration, "Corp")
    assert stored["security_mode"] == "wpa3-personal" and stored["mac_authentication"] is True and stored["inactivity_timeout"] == 900
    assignment = isolated_db.scalar(select(ManagedSSIDAssignment).where(ManagedSSIDAssignment.access_point_id == ap.id))
    assert assignment.status == "compliant" and assignment.desired_state["security_mode"] == "wpa3-personal"


def test_a_wpa3_deployment_that_the_ap_turned_into_an_open_network_fails_verification_and_is_rolled_back(isolated_db, monkeypatch):
    deployment, job, ap, fake = _wpa3_deployment(isolated_db, OpenFallbackAdapter)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "ssh", fake))
    result = worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    assert result["status"] != "succeeded"
    assert isolated_db.get(type(deployment), deployment.id).targets[0].status in {"rolled_back", "failed", "rollback_failed"}
    assert isolated_db.scalar(select(ManagedSSIDAssignment).where(ManagedSSIDAssignment.access_point_id == ap.id)) is None


def test_the_worker_switches_a_rest_ap_to_ssh_for_these_options_and_refuses_when_it_cannot(isolated_db, monkeypatch):
    box = CryptoBox()
    from app.models import DeploymentTarget

    class T:  # the two attributes _device_context reads besides the access point
        def __init__(self, ap, previous=None):
            self.access_point, self.previous_state = ap, previous

    ap = _ssh_ap(isolated_db, box, "10.82.0.1")
    isolated_db.commit()
    seen = {}
    monkeypatch.setattr(worker, "_select_protocol", lambda a, p: "rest")
    monkeypatch.setattr(worker, "decrypt_password", lambda p, b: "x")
    monkeypatch.setattr(worker, "_adapter", lambda a, p, protocol, pw: seen.setdefault("protocol", protocol) or object())
    worker._device_context(T(ap), {"security_mode": "wpa3-personal"})
    assert seen["protocol"] == "ssh"
    seen.clear()
    worker._device_context(T(ap), {"security_mode": "wpa2-personal"})
    assert seen["protocol"] == "rest"
    ap.ssh_trusted_at = None
    with pytest.raises(worker.DeviceProtocolError, match="only written over SSH"):
        worker._device_context(T(ap), {"mac_authentication": True})
