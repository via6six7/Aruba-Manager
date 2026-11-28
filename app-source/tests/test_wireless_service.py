from __future__ import annotations

from app.crypto import CryptoBox
from app.schemas import WirelessProfileCreate, WirelessProfileUpdate
from app.services.wireless import (
    create_wireless_profile,
    decrypt_profile_passphrase,
    update_wireless_profile,
)


def create_payload(**overrides) -> WirelessProfileCreate:
    value = {
        "name": "Guest-WiFi",
        "essid": "Guest-WiFi",
        "network_type": "guest",
        "security_mode": "wpa2-personal",
        "passphrase": "Guest-Access-2026!",
        "vlan_id": 120,
        "rf_band": "all",
        "enabled": True,
        "hidden_ssid": False,
        "broadcast_filter": "arp",
        "dtim_period": 1,
        "g_min_tx_rate": 12,
        "a_min_tx_rate": 12,
        "max_clients": 32,
        "dot11k": True,
        "dot11v": True,
        "dot11r": False,
        "deny_inter_user_bridging": True,
        "deny_local_routing": True,
    }
    value.update(overrides)
    return WirelessProfileCreate(**value)


def test_profile_secret_is_encrypted_and_revisioned(isolated_db):
    box = CryptoBox(master_key=b"W" * 32)
    profile = create_wireless_profile(
        isolated_db,
        data=create_payload(),
        created_by=None,
        crypto=box,
    )
    isolated_db.commit()

    assert profile.has_passphrase is True
    assert b"Guest-Access-2026!" not in profile.passphrase_encrypted
    assert decrypt_profile_passphrase(profile, box) == "Guest-Access-2026!"
    assert profile.revision == 1

    update_wireless_profile(
        isolated_db,
        profile=profile,
        data=WirelessProfileUpdate(vlan_id=121, passphrase="Rotated-Guest-2026!"),
        updated_by=None,
        crypto=box,
    )
    isolated_db.commit()
    assert profile.vlan_id == 121
    assert profile.revision == 2
    assert decrypt_profile_passphrase(profile, box) == "Rotated-Guest-2026!"


def test_security_transition_discards_inapplicable_secret(isolated_db):
    box = CryptoBox(master_key=b"X" * 32)
    profile = create_wireless_profile(
        isolated_db,
        data=create_payload(),
        created_by=None,
        crypto=box,
    )
    update_wireless_profile(
        isolated_db,
        profile=profile,
        data=WirelessProfileUpdate(security_mode="open", clear_passphrase=True),
        updated_by=None,
        crypto=box,
    )
    isolated_db.commit()
    assert profile.security_mode == "open"
    assert profile.passphrase_encrypted is None
    assert profile.has_passphrase is False
