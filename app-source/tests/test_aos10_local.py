"""AOS 10 in local mode (an AP that is not set up in Aruba Central): when writes are allowed, and what is sent.

Everything marked 'real' is taken from an AP-325 on AOS 10.4.1.10 that was written to over SSH on 2026-11-22: its SSID-profile command list
has no `dot11v`, so the Instant command set made it answer `% Parse error`."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.adapters.parsers import clean_raw_output, get_ssid_profile, normalize_cli_output, parse_ssid_profiles
from app.platforms import AOS10_LOCAL_WRITE_VALIDATED, assess_platform, profile_compatibility
from app.schemas import WirelessProfileCreate
from app.wlan import AOS10_LOCAL, INSTANT8, dialect_for, ssh_ssid_commands, verify_profile_state

REAL = Path(__file__).parent / "fixtures" / "aos10_console"
LOCAL = {"managed_via": "Local", "aruba_central": "Not Set Up"}


def desired(**over):
    return WirelessProfileCreate(**{"name": "CtlTest", "essid": "CtlTest-DELETE-ME", "security_mode": "wpa2-personal", "passphrase": "ControllerTest-2026", "vlan_id": 1, "g_min_tx_rate": 12, "a_min_tx_rate": 12, **over}).model_dump()


# ------------------------------------------------------------------ who may be written to

@pytest.mark.parametrize("release", ["10.4.1.10", "10.4.1.9"])
def test_a_validated_aos10_ap_in_local_mode_is_write_eligible(release):
    a = assess_platform("AP-325", release, identity=LOCAL)
    assert a.write_eligible is True and a.os_family == "aos10" and a.management_mode == "aos10_local" and a.compatibility_status == "supported_aos10_local"
    assert "not applied" in a.compatibility_reason


@pytest.mark.parametrize("model,firmware,identity,why", [
    ("AP-325", "10.4.2.0", LOCAL, "a release that has not been written to on hardware"),
    ("AP-325", "10.4.1.1", LOCAL, "a release that has not been written to on hardware"),
    ("AP-315", "10.4.1.10", LOCAL, "a model that has not been written to on hardware"),
    ("AP-325", "10.4.1.10", {"managed_via": "Local", "aruba_central": "Connected"}, "set up in Central"),
    ("AP-325", "10.4.1.10", {"managed_via": "Aruba Central", "aruba_central": "Not Set Up"}, "managed by something else"),
    ("AP-325", "10.4.1.10", {"aruba_central": "Not Set Up"}, "managed-via not reported"),
    ("AP-325", "10.4.1.10", {"managed_via": "Local"}, "Central state not reported"),
    ("AP-325", "10.4.1.10", None, "nothing reported at all"),
])
def test_everything_else_on_aos10_stays_read_only(model, firmware, identity, why):
    a = assess_platform(model, firmware, identity=identity)
    assert a.write_eligible is False and a.compatibility_status == "central_managed", why


def test_the_validated_list_is_exactly_what_was_tested():
    # Each entry was written to on a real AP-325 through the whole deploy / edit / rollback / remove cycle (10.4.1.10 and 10.4.1.9, 2026-11-22).
    assert AOS10_LOCAL_WRITE_VALIDATED == {"AP-325": ("10.4.1.10", "10.4.1.9")}      # extend only after repeating that on the new model or release


def test_instant8_is_unchanged():
    a = assess_platform("AP-315", "8.10.0.10", identity={"managed_via": "Local"})
    assert a.write_eligible is True and a.os_family == "instant8" and a.compatibility_status == "supported"


def test_the_dot11v_difference_is_shown_in_the_preview_warnings():
    a = assess_platform("AP-325", "10.4.1.10", identity=LOCAL)
    assert any("802.11v" in w for w in profile_compatibility(a, desired(dot11v=True)).warnings)
    assert not any("802.11v" in w for w in profile_compatibility(a, desired(dot11v=False)).warnings)
    assert not any("802.11v" in w for w in profile_compatibility(assess_platform("AP-315", "8.10.0.10", identity={"managed_via": "Local"}), desired(dot11v=True)).warnings)


# ------------------------------------------------------------------ what is sent

def test_the_aos10_command_set_leaves_out_dot11v_and_nothing_else():
    instant = ssh_ssid_commands(desired(dot11v=True), passphrase="ControllerTest-2026")
    aos10 = ssh_ssid_commands(desired(dot11v=True), passphrase="ControllerTest-2026", dialect=AOS10_LOCAL)
    assert "dot11v" in instant and "dot11v" not in aos10
    assert [c for c in instant if c != "dot11v"] == aos10
    off = ssh_ssid_commands(desired(dot11v=False), passphrase="ControllerTest-2026", dialect=AOS10_LOCAL)
    assert not any("dot11v" in c for c in off) and off[-2:] == ["end", "commit apply"]
    assert ssh_ssid_commands({"name": "X"}, action="delete", dialect=AOS10_LOCAL) == ["configure terminal", "no wlan ssid-profile X", "end", "commit apply"]


def test_dialect_choice_follows_the_os_family():
    assert dialect_for("aos10") is AOS10_LOCAL and dialect_for("instant8") is INSTANT8 and dialect_for(None) is INSTANT8


def real_commands() -> set[str]:
    return {line.split()[0] for line in (REAL / "ssid_profile_commands.txt").read_text(encoding="utf-8").splitlines() if line.strip()}


def test_every_setting_command_the_aos10_set_sends_exists_on_the_real_ap():
    """The guard that would have caught `dot11v`: compare with the real `?` list of `wlan ssid-profile`."""
    known = real_commands()
    assert "dot11v" not in known and {"essid", "type", "opmode", "wpa-passphrase", "vlan", "rf-band", "dot11k", "dot11r", "mdid"} <= known
    sent = ssh_ssid_commands(desired(dot11v=True, dot11r=True, mdid=7, security_mode="wpa2-personal"), passphrase="ControllerTest-2026", dialect=AOS10_LOCAL)
    structure = {"configure terminal", "end", "commit apply"}
    for command in sent:
        if command in structure or command.startswith("wlan ssid-profile "):
            continue
        word = command.removeprefix("no ").split()[0]
        assert word in known, f"{command!r} is not an SSID-profile command on the real AP"


# ------------------------------------------------------------------ reading back what the AP wrote

def real_block() -> str:
    return (REAL / "ssid_profile_committed.txt").read_text(encoding="utf-8")


def test_the_real_committed_block_is_read_back_and_verifies_without_dot11v():
    actual = get_ssid_profile(real_block(), "CtlTest")
    assert actual["_unsupported"] == ["dot11v"] and actual["has_passphrase"] is True
    assert (actual["essid"], actual["security_mode"], actual["vlan_id"], actual["rf_band"], actual["g_min_tx_rate"], actual["dot11k"]) == ("CtlTest-DELETE-ME", "wpa2-personal", 1, "all", 12, True)
    assert verify_profile_state(desired(dot11v=True), actual) == {"matches": True, "differences": []}
    assert verify_profile_state(desired(dot11v=False), actual)["matches"] is True


def test_a_real_difference_is_still_caught_and_instant_still_compares_dot11v():
    actual = get_ssid_profile(real_block(), "CtlTest")
    assert [d["field"] for d in verify_profile_state(desired(vlan_id=20), actual)["differences"]] == ["vlan_id"]
    instant_config = real_block().replace("version 10.4.1.0-10.4.1", "version 8.10.0.10")
    instant = get_ssid_profile(instant_config, "CtlTest")
    assert "_unsupported" not in instant
    assert [d["field"] for d in verify_profile_state(desired(dot11v=True), instant)["differences"]] == ["dot11v"]


def test_only_aos10_configurations_are_marked():
    assert all("_unsupported" in p for p in parse_ssid_profiles(real_block()))
    assert not any("_unsupported" in p for p in parse_ssid_profiles("version 8.10.0.10\n" + real_block().split("\n", 1)[1]))
    assert not any("_unsupported" in p for p in parse_ssid_profiles(real_block().split("\n", 1)[1]))       # no version line: not guessed


# ------------------------------------------------------------------ the login banner

BANNER = "Please change default password to private ones before any other operator."


def test_the_factory_login_banner_is_not_part_of_a_configuration_or_a_bundle():
    raw = f"{BANNER}\nversion 10.4.1.0-10.4.1\nname AP\n"
    assert normalize_cli_output(raw, "show running-config") == "version 10.4.1.0-10.4.1\nname AP"
    assert clean_raw_output(raw, "show running-config") == "version 10.4.1.0-10.4.1\nname AP"
    # only a leading banner is removed from a bundle: the same sentence further down is content and stays
    inner = f"line one\n{BANNER}\nline three\n"
    assert BANNER in clean_raw_output(inner, "show tech-support")
    assert re.search(re.escape(BANNER), normalize_cli_output(inner, "x")) is None            # configuration-grade cleanup drops it anywhere
