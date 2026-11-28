"""Tests for configuration normalization, secret masking, digests, and readable diffs.

The fixtures are synthetic Instant-style configurations, not captures from real hardware.
"""
from app.services.config_text import (
    SECRET_MASK,
    config_digest,
    diff_configs,
    normalize_lines,
    redact_line,
)

PASSPHRASE = "ENCRYPTED-BLOB-AAAA1111"
VC_KEY = "VC-KEY-ENC-9999"
HASH = "5f4dcc3b5aa765d61d8327deb882cf99"
COMMUNITY = "community-string-xyz"

BASE = f"""version 8.10.0.2-8.10.0.2
virtual-controller-country US
virtual-controller-key {VC_KEY}
name AP-515-lobby
mgmt-user admin {HASH}
snmp-server community {COMMUNITY}
wlan ssid-profile Corp-WiFi
 enable
 index 0
 type employee
 essid Corp-WiFi
 wpa-passphrase {PASSPHRASE}
 opmode wpa2-psk-aes
 max-clients 64
 vlan 110
wlan ssid-profile Guest
 enable
 essid Guest
 type guest
 opmode opensystem
 vlan 200
"""
SECRETS = (PASSPHRASE, VC_KEY, HASH, COMMUNITY)


def test_normalization_drops_noise_but_keeps_structure():
    text = "Building configuration...\r\n\r\n# comment\n! another\nname ap1   \n  vlan 10\t\nUptime: 3 days\nlast configuration change at 12:00\n"
    assert normalize_lines(text) == ["name ap1", "  vlan 10"]


def test_secret_values_are_masked_and_structure_is_kept():
    assert redact_line(f" wpa-passphrase {PASSPHRASE}") == f" wpa-passphrase {SECRET_MASK}"
    assert redact_line(f"virtual-controller-key {VC_KEY}") == f"virtual-controller-key {SECRET_MASK}"
    assert redact_line(f"mgmt-user admin {HASH} extra") == f"mgmt-user admin {SECRET_MASK}"
    assert redact_line(f"snmp-server community {COMMUNITY}") == f"snmp-server community {SECRET_MASK}"
    assert redact_line("radius-server host 10.1.1.1 key hunter2") == f"radius-server host 10.1.1.1 key {SECRET_MASK}"


def test_names_that_merely_contain_a_secret_word_are_not_masked():
    # an SSID called "guest-password" is a name, not a secret-bearing command
    assert redact_line(" essid guest-password") == " essid guest-password"
    assert redact_line("name keepalive-ap") == "name keepalive-ap"
    assert redact_line("wpa-passphrase") == "wpa-passphrase"  # keyword is the last token: nothing to mask


def test_digest_ignores_whitespace_volatile_lines_and_secret_values():
    noisy = BASE.replace("name AP-515-lobby", "name AP-515-lobby   ").replace(
        "version 8.10.0.2-8.10.0.2", "Building configuration...\nUptime: 9 days\nversion 8.10.0.2-8.10.0.2"
    )
    reencrypted = BASE.replace(PASSPHRASE, "A-DIFFERENT-CIPHERTEXT-BLOB").replace(VC_KEY, "OTHER-KEY-ENC")
    assert config_digest(noisy) == config_digest(BASE)
    assert config_digest(reencrypted) == config_digest(BASE)


def test_digest_changes_when_a_real_setting_changes():
    changed = BASE.replace(" vlan 110", " vlan 111")
    assert config_digest(changed) != config_digest(BASE)


def test_identical_configurations_produce_no_diff():
    diff = diff_configs(BASE, BASE)
    assert diff.changed is False
    assert (diff.added, diff.removed, diff.hunks, diff.sections) == (0, 0, [], [])


def test_diff_is_attributed_to_the_block_that_changed():
    new = BASE.replace(" vlan 110", " vlan 111").replace(" max-clients 64", " max-clients 100")
    diff = diff_configs(BASE, new)
    assert (diff.added, diff.removed) == (2, 2)
    assert diff.sections == [{"section": "wlan ssid-profile Corp-WiFi", "added": 2, "removed": 2, "change": "both"}]
    lines = [line for hunk in diff.hunks for line in hunk["lines"]]
    assert {"type": "remove", "text": " vlan 110"} in lines
    assert {"type": "add", "text": " vlan 111"} in lines
    assert all(hunk["section"] == "wlan ssid-profile Corp-WiFi" for hunk in diff.hunks)


def test_added_and_removed_blocks_are_shown_whole_not_misaligned():
    """A line-level diff would match the shared ' enable' line across Guest and Lab and show a
    confusing rename; the block-aware diff reports Lab as added and Guest as removed."""
    guest = "wlan ssid-profile Guest\n enable\n essid Guest\n type guest\n opmode opensystem\n vlan 200\n"
    new = BASE.replace(guest, "") + "wlan ssid-profile Lab\n enable\n essid Lab\n"
    diff = diff_configs(BASE, new)
    by_name = {item["section"]: item for item in diff.sections}
    assert by_name["wlan ssid-profile Lab"] == {"section": "wlan ssid-profile Lab", "added": 3, "removed": 0, "change": "added"}
    assert by_name["wlan ssid-profile Guest"] == {"section": "wlan ssid-profile Guest", "added": 0, "removed": 6, "change": "removed"}
    assert (diff.added, diff.removed) == (3, 6)
    guest_hunk = next(h for h in diff.hunks if h["section"] == "wlan ssid-profile Guest")
    assert [line["type"] for line in guest_hunk["lines"]] == ["remove"] * 6


def test_a_changed_top_level_setting_is_a_remove_and_an_add():
    diff = diff_configs(BASE, BASE.replace("name AP-515-lobby", "name AP-515-lab"))
    assert (diff.added, diff.removed) == (1, 1)
    assert {item["section"] for item in diff.sections} == {"name AP-515-lobby", "name AP-515-lab"}


def test_unrelated_blocks_are_untouched_and_large_blocks_show_gaps():
    old = "wlan ssid-profile Big\n" + "".join(f" opt{i} v\n" for i in range(40))
    new = old.replace(" opt2 v", " opt2 CHANGED").replace(" opt37 v", " opt37 CHANGED")
    diff = diff_configs(old + "name keep\n", new + "name keep\n")
    assert [h["section"] for h in diff.hunks] == ["wlan ssid-profile Big"]
    types = [line["type"] for line in diff.hunks[0]["lines"]]
    assert "gap" in types and types.count("add") == 2 and types.count("remove") == 2


def test_secrets_never_appear_in_any_diff_output():
    new = BASE.replace(" vlan 110", " vlan 111").replace(PASSPHRASE, "NEW-SECRET-BLOB-ZZZ")
    rendered = repr(diff_configs(BASE, new).as_dict())
    for secret in (*SECRETS, "NEW-SECRET-BLOB-ZZZ"):
        assert secret not in rendered
    # a secret-only change is, by design, invisible
    assert diff_configs(BASE, BASE.replace(PASSPHRASE, "NEW-SECRET-BLOB-ZZZ")).changed is False


def test_truncation_caps_displayed_lines_but_not_the_counts():
    old = "".join(f"block-{i}\n opt a\n" for i in range(300))
    new = "".join(f"block-{i}\n opt b\n" for i in range(300))
    diff = diff_configs(old, new, max_lines=50)
    assert diff.truncated is True
    assert (diff.added, diff.removed) == (300, 300)
    assert len(diff.sections) == 300
    assert sum(len(hunk["lines"]) for hunk in diff.hunks) <= 50


def test_snmp_trap_host_community_and_v3_user_lines_are_masked_as_a_real_ap_prints_them():
    """A real AP-325 prints the v2c community of a trap host in clear and the v3 user's hashes after protocol words."""
    from app.services.config_text import comparable_lines, diff_configs

    text = (
        "snmp-server host 192.0.2.60 version 2c TestCommunity123\n"
        "snmp-server user monitor SHA 9df7f14ed6e613d8b82175b248c0d5f832b5e595a77774d4 AES eb51db536484cab594d24ab1be9662c7bcd0aab9f1e3ca50\n"
        "snmp-server community 0000000000000000000000000000000000000000000000000000000000000000\n"
        "snmp-server engine-id 80001234\n"
    )
    shown = "\n".join(comparable_lines(text))
    for secret in ("TestCommunity123", "9df7f14e", "eb51db53", "0000000000000000"):
        assert secret not in shown
    assert "snmp-server host 192.0.2.60 version 2c <redacted>" in shown and "snmp-server user monitor <redacted>" in shown
    assert "snmp-server engine-id 80001234" in shown                       # not a secret, still visible
    changed = diff_configs("hostname a\n", "hostname a\n" + text)
    assert all(secret not in repr(changed.as_dict()) for secret in ("TestCommunity123", "9df7f14e"))
