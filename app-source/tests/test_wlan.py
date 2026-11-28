from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.adapters.parsers import get_ssid_profile, parse_ssid_profiles
from app.schemas import WirelessProfileCreate
from app.wlan import (
    canonical_state,
    redacted_diff,
    render_profile_block,
    rest_ssid_payload,
    ssh_ssid_commands,
    verify_profile_state,
)


def profile_input(**overrides):
    value = {
        "name": "Corp-WiFi",
        "essid": "Corp-WiFi",
        "network_type": "employee",
        "security_mode": "wpa2-personal",
        "passphrase": "Safer-PSK-2026!",
        "auth_server": None,
        "vlan_id": 110,
        "rf_band": "5",
        "enabled": True,
        "hidden_ssid": False,
        "broadcast_filter": "arp",
        "dtim_period": 1,
        "g_min_tx_rate": 12,
        "a_min_tx_rate": 12,
        "max_clients": 64,
        "dot11k": True,
        "dot11v": True,
        "dot11r": False,
        "mdid": None,
        "deny_inter_user_bridging": False,
        "deny_local_routing": False,
    }
    value.update(overrides)
    return value


def state_for(data: WirelessProfileCreate) -> dict:
    return canonical_state(data.model_dump(exclude={"passphrase"}))


def test_structured_profile_rejects_cli_injection_and_unsafe_secrets():
    with pytest.raises(ValidationError):
        WirelessProfileCreate(**profile_input(name="Corp\ncommit apply"))
    with pytest.raises(ValidationError):
        WirelessProfileCreate(**profile_input(essid='Corp"\nno wlan ssid-profile Corp'))
    with pytest.raises(ValidationError):
        WirelessProfileCreate(**profile_input(passphrase="secret with spaces"))


def test_rest_and_ssh_writers_use_validated_state_and_redact_preview():
    data = WirelessProfileCreate(**profile_input())
    state = state_for(data)

    payload = rest_ssid_payload(state, passphrase=data.passphrase)
    ssid = payload["ssid-profile"]
    assert ssid["ssid-profile"] == "Corp-WiFi"
    assert ssid["vlan"]["value"] == "110"
    assert ssid["rf-band"] == "5.0"
    assert ssid["wpa-passphrase"] == "Safer-PSK-2026!"

    commands = ssh_ssid_commands(state, passphrase=data.passphrase)
    assert commands[0] == "configure terminal"
    assert commands[-1] == "commit apply"
    assert "wpa-passphrase Safer-PSK-2026!" in commands
    assert all("\n" not in command and "\r" not in command for command in commands)

    preview = redacted_diff(None, state)
    assert "<redacted>" in preview
    assert data.passphrase not in preview


def test_parser_and_verifier_round_trip_without_disclosing_psk():
    data = WirelessProfileCreate(**profile_input(dot11r=True, mdid=4096))
    state = state_for(data)
    config = render_profile_block(state, passphrase=data.passphrase, redact_secret=False)

    parsed = parse_ssid_profiles(config)
    assert len(parsed) == 1
    assert parsed[0]["name"] == "Corp-WiFi"
    assert parsed[0]["security_mode"] == "wpa2-personal"
    assert parsed[0]["has_passphrase"] is True
    assert data.passphrase not in repr(parsed[0])
    assert verify_profile_state(state, get_ssid_profile(config, "Corp-WiFi"))["matches"] is True


def test_delete_transactions_are_bounded():
    state = state_for(WirelessProfileCreate(**profile_input()))
    assert rest_ssid_payload(state, action="delete") == {
        "ssid-profile": {"action": "delete", "ssid-profile": "Corp-WiFi"}
    }
    assert ssh_ssid_commands(state, action="delete") == [
        "configure terminal",
        "no wlan ssid-profile Corp-WiFi",
        "end",
        "commit apply",
    ]


def test_writers_remove_stale_optional_state_during_updates():
    previous_data = WirelessProfileCreate(
        **profile_input(dot11r=True, mdid=4096)
    )
    previous = state_for(previous_data)
    desired_data = WirelessProfileCreate(
        **profile_input(dot11r=False, mdid=None)
    )
    desired = state_for(desired_data)

    payload = rest_ssid_payload(
        desired,
        passphrase=desired_data.passphrase,
        previous_state=previous,
    )
    assert payload["ssid-profile"]["mdid"] == {
        "action": "delete",
        "value": 4096,
    }

    enterprise_data = WirelessProfileCreate(
        **profile_input(
            security_mode="wpa2-enterprise",
            passphrase=None,
            auth_server="radius-primary",
            dot11r=False,
            mdid=None,
        )
    )
    enterprise = state_for(enterprise_data)
    commands = ssh_ssid_commands(
        enterprise,
        previous_state=previous,
    )
    assert "no wpa-passphrase" in commands
    assert "no mdid" in commands
    assert "auth-server radius-primary" in commands


def test_rest_replacement_is_required_for_security_and_auth_server_transitions():
    from app.wlan import rest_profile_requires_replacement

    personal = state_for(WirelessProfileCreate(**profile_input()))
    enterprise_one = state_for(
        WirelessProfileCreate(
            **profile_input(
                security_mode="wpa2-enterprise",
                passphrase=None,
                auth_server="radius-one",
            )
        )
    )
    enterprise_two = dict(enterprise_one)
    enterprise_two["auth_server"] = "radius-two"

    assert rest_profile_requires_replacement(personal, enterprise_one) is True
    assert rest_profile_requires_replacement(enterprise_one, enterprise_two) is True
    assert rest_profile_requires_replacement(personal, dict(personal)) is False
