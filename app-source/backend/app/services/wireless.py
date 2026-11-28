from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import WirelessProfile, new_id
from app.schemas import WirelessProfileCreate, WirelessProfileUpdate
from app.wlan import PERSONAL_MODES, canonical_state, state_hash


class DuplicateWirelessProfile(RuntimeError):
    pass


class WirelessProfileInUse(RuntimeError):
    pass


def profile_to_state(profile: WirelessProfile) -> dict:
    return canonical_state(
        {
            "name": profile.name,
            "essid": profile.essid,
            "network_type": profile.network_type,
            "security_mode": profile.security_mode,
            "auth_server": profile.auth_server,
            "vlan_id": profile.vlan_id,
            "rf_band": profile.rf_band,
            "enabled": profile.enabled,
            "hidden_ssid": profile.hidden_ssid,
            "broadcast_filter": profile.broadcast_filter,
            "dtim_period": profile.dtim_period,
            "g_min_tx_rate": profile.g_min_tx_rate,
            "a_min_tx_rate": profile.a_min_tx_rate,
            "max_clients": profile.max_clients,
            "dot11k": profile.dot11k,
            "dot11v": profile.dot11v,
            "dot11r": profile.dot11r,
            "mdid": profile.mdid,
            "deny_inter_user_bridging": profile.deny_inter_user_bridging,
            "deny_local_routing": profile.deny_local_routing,
            "mac_authentication": profile.mac_authentication,
            "advertise_ap_name": profile.advertise_ap_name,
            "dynamic_multicast_optimization": profile.dynamic_multicast_optimization,
            "deny_intra_vlan": profile.deny_intra_vlan,
            "inactivity_timeout": profile.inactivity_timeout,
        }
    )


def decrypt_profile_passphrase(profile: WirelessProfile, crypto: CryptoBox | None = None) -> str | None:
    if profile.passphrase_encrypted is None:
        return None
    box = crypto or CryptoBox()
    return box.decrypt(
        profile.passphrase_encrypted,
        purpose="ssid-passphrase",
        object_id=profile.id,
    ).decode("utf-8")


def _encrypt_profile_passphrase(profile_id: str, passphrase: str, crypto: CryptoBox) -> bytes:
    return crypto.encrypt(
        passphrase.encode("utf-8"),
        purpose="ssid-passphrase",
        object_id=profile_id,
    )


def create_wireless_profile(
    db: Session,
    *,
    data: WirelessProfileCreate,
    created_by: str | None,
    crypto: CryptoBox | None = None,
) -> WirelessProfile:
    if db.scalar(select(WirelessProfile.id).where(WirelessProfile.name == data.name)):
        raise DuplicateWirelessProfile("wireless profile name already exists")
    box = crypto or CryptoBox()
    profile_id = new_id()
    values = data.model_dump(exclude={"passphrase"})
    encrypted = None
    if data.passphrase:
        encrypted = _encrypt_profile_passphrase(profile_id, data.passphrase, box)
    profile = WirelessProfile(
        id=profile_id,
        **values,
        passphrase_encrypted=encrypted,
        revision=1,
        created_by=created_by,
        updated_by=created_by,
    )
    db.add(profile)
    db.flush()
    return profile


def update_wireless_profile(
    db: Session,
    *,
    profile: WirelessProfile,
    data: WirelessProfileUpdate,
    updated_by: str | None,
    crypto: CryptoBox | None = None,
) -> WirelessProfile:
    box = crypto or CryptoBox()
    current = profile_to_state(profile)
    current["passphrase"] = decrypt_profile_passphrase(profile, box)
    updates = data.model_dump(exclude_unset=True)
    clear_passphrase = bool(updates.pop("clear_passphrase", False))
    clear_auth_server = bool(updates.pop("clear_auth_server", False))
    clear_mdid = bool(updates.pop("clear_mdid", False))
    clear_inactivity = bool(updates.pop("clear_inactivity_timeout", False))

    if clear_passphrase:
        current["passphrase"] = None
    if clear_auth_server:
        current["auth_server"] = None
    if clear_mdid:
        current["mdid"] = None
    if clear_inactivity:
        current["inactivity_timeout"] = None
    # canonical_state keeps an option only while it is on: bring the others back to explicit values before merging.
    for option in ("mac_authentication", "advertise_ap_name", "dynamic_multicast_optimization", "deny_intra_vlan"):
        current.setdefault(option, False)
    current.setdefault("inactivity_timeout", None)
    current.update(updates)

    # Security-mode transitions discard secrets which are no longer valid.
    if current.get("security_mode") not in PERSONAL_MODES:
        current["passphrase"] = None
    if current.get("security_mode") != "wpa2-enterprise":
        current["auth_server"] = None
    if not current.get("dot11r"):
        current["mdid"] = None

    validated = WirelessProfileCreate(**current)
    validated_values = validated.model_dump(exclude={"passphrase", "name"})
    for key, value in validated_values.items():
        setattr(profile, key, value)
    profile.passphrase_encrypted = (
        _encrypt_profile_passphrase(profile.id, validated.passphrase, box)
        if validated.passphrase
        else None
    )
    profile.revision += 1
    profile.updated_by = updated_by
    db.flush()
    return profile


def profile_state_hash(profile: WirelessProfile) -> str:
    return state_hash(profile_to_state(profile))
