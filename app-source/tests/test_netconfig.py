"""Security / network-services analysis of a stored configuration.

The configuration below is SYNTHETIC, written from documented Aruba Instant CLI syntax: no real running-config has
been captured yet. These tests prove the parsing rules, the masking, and that nothing is hidden; they cannot prove
the stanza names match real devices.
"""
from __future__ import annotations

import json
import time

import pytest

from app.services.netconfig import analyze, authentication_label
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

SECRETS = ["RADIUS-SHARED-SECRET-1", "PSK-PASSPHRASE-2", "community-string-3", "SnmpAuthPass4", "SnmpPrivPass5", "proxyPass6", "backup-radius-key-7"]

CONFIG = f"""version 8.10.0.24
name lab-ap
wlan auth-server radius1
 ip 198.51.100.10
 port 1812
 acctport 1813
 key {SECRETS[0]}
 nas-ip 198.51.100.20
wlan auth-server radius2
 ip 198.51.100.11
 key {SECRETS[6]}
wlan ssid-profile Corp
 enable
 essid Corp-WiFi
 type employee
 opmode wpa2-enterprise-aes
 auth-server radius1
 auth-server radius2
 l2-auth-failthrough
 vlan 110
 rf-band all
 set-role Staff
wlan ssid-profile Home
 essid HomeNet
 opmode wpa2-psk-aes
 wpa-passphrase {SECRETS[1]}
 mac-authentication
wlan ssid-profile Guest
 essid Guest
 type guest
 opmode opensystem
 captive-portal internal
wlan ssid-profile Weird
 essid Weird
 opmode some-future-mode
wlan access-rule Staff
 rule any any match any any any permit
wlan access-rule Guest
 rule 192.168.0.0 255.255.0.0 match any any any deny
 rule any any match any any any permit
snmp-server community {SECRETS[2]}
snmp-server host 198.51.100.50 2c {SECRETS[2]}
snmp-server user monitor auth sha {SECRETS[3]} priv aes {SECRETS[4]}
snmp-server engine-id 800000000123456789
syslog-server 198.51.100.60
syslog-level ap-debug warning
syslog-facility ap-debug local5
proxy server proxy.example.net 8080
proxy exception 10.0.0.0/8
proxy password {SECRETS[5]}
ntp-server pool.ntp.org
virtual-controller-ip 198.51.100.30
"""


@pytest.fixture(scope="module")
def result():
    return analyze(CONFIG)


def test_no_secret_value_appears_anywhere_in_the_output(result):
    dump = json.dumps(result)
    for secret in SECRETS:
        assert secret not in dump, secret


def test_auth_servers(result):
    one, two = result["auth_servers"]
    assert (one["name"], one["address"], one["port"], one["accounting_port"], one["nas_ip"], one["has_shared_secret"]) == ("radius1", "198.51.100.10", "1812", "1813", "198.51.100.20", True)
    assert (two["name"], two["address"], two["port"]) == ("radius2", "198.51.100.11", None)
    assert any("<redacted>" in line for line in one["settings"]) and not any(SECRETS[0] in line for line in one["settings"])


def test_ssid_authentication_is_reported_with_the_raw_wording(result):
    by = {s["profile"]: s for s in result["ssids"]}
    corp, home, guest, weird = by["Corp"], by["Home"], by["Guest"], by["Weird"]
    assert (corp["authentication"], corp["dot1x"], corp["opmode"], corp["auth_servers"]) == ("802.1X (enterprise)", True, "wpa2-enterprise-aes", ["radius1", "radius2"])
    assert corp["l2_auth_failthrough"] is True and corp["role_derivation"] == ["Staff"] and corp["vlan"] == "110" and corp["essid"] == "Corp-WiFi"
    assert (home["authentication"], home["dot1x"], home["mac_authentication"], home["has_passphrase"]) == ("Pre-shared key", False, True, True)
    assert (guest["authentication"], guest["captive_portal"], guest["type"]) == ("Open (no encryption)", "internal", "guest")
    assert weird["authentication"] is None and weird["opmode"] == "some-future-mode"        # unknown wording: shown, not guessed
    assert weird["dot1x"] is None and (home["dot1x"], guest["dot1x"]) == (False, False)      # "no" only when the wording was recognised
    assert corp["mac_authentication"] is None                                              # absent is "not recognised", not False


def test_access_rules_and_snmp_syslog_proxy(result):
    rules = {r["name"]: r for r in result["access_rules"]}
    assert rules["Staff"]["rule_count"] == 1 and rules["Guest"]["rule_count"] == 2 and rules["Guest"]["rules"][0].endswith("deny")
    snmp = result["snmp"]
    assert snmp["versions"] == ["v1/v2c (community strings)", "v3 (users)"] and snmp["community_count"] == 1
    assert snmp["hosts"][0]["address"] == "198.51.100.50" and snmp["hosts"][0]["version"] == "2c"
    assert snmp["users"] == [{"name": "monitor", "line": "snmp-server user monitor auth sha <redacted> priv aes <redacted>"}]
    assert snmp["engine_id"] == "800000000123456789"
    syslog = result["syslog"]
    assert [s["address"] for s in syslog["servers"]] == ["198.51.100.60"] and syslog["levels"] == ["syslog-level ap-debug warning"] and syslog["facilities"] == ["syslog-facility ap-debug local5"]
    proxy = result["proxy"]
    assert proxy["server"] == {"host": "proxy.example.net", "port": "8080"} and "proxy exception 10.0.0.0/8" in proxy["lines"]
    assert "proxy password <redacted>" in proxy["lines"]


def test_summary_counts_and_nothing_is_hidden(result):
    s = result["summary"]
    assert (s["auth_servers"], s["ssids"], s["ssids_dot1x"], s["ssids_mac_auth"], s["ssids_open"], s["access_rules"]) == (2, 4, 1, 1, 1, 2)
    others = {b["header"] for b in result["other_blocks"]}
    assert {"version 8.10.0.24", "name lab-ap", "ntp-server pool.ntp.org", "virtual-controller-ip 198.51.100.30"} <= others     # unrecognised blocks are listed
    assert s["recognised_blocks"] + len(result["other_blocks"]) == s["total_blocks"]
    assert "does not prove" in result["notice"]


def test_every_line_is_either_recognised_or_listed():
    """Whatever the input, no block may vanish: recognised + listed = total."""
    for text in ("", "   \n\n", "garbage", "wlan ssid-profile\n opmode x", "  indented first\nwlan auth-server a\n ip 1.2.3.4",
                 "snmp-server\nsyslog-\nproxy\nwlan access-rule", "\n".join(f"line {i}" for i in range(50))):
        out = analyze(text)
        assert out["summary"]["recognised_blocks"] + len(out["other_blocks"]) == out["summary"]["total_blocks"], text


def test_malformed_and_odd_lines_do_not_crash_or_leak():
    odd = (f"snmp-server user\nsnmp-server user bob\nsnmp-server user bob auth sha {SECRETS[3]}\nsnmp-server host\nsnmp-server community\n"
           f"snmp-server host 10.0.0.1 3 {SECRETS[4]}\nproxy\nproxy server\nproxy server h 8080 user bob password {SECRETS[5]}\n"
           f"proxy username bob\nproxy passwd {SECRETS[5]}\nsyslog-server\nwlan ssid-profile X\n opmode\n auth-server\n")
    out = analyze(odd)
    dump = json.dumps(out)
    for secret in (SECRETS[3], SECRETS[4], SECRETS[5]):
        assert secret not in dump
    assert out["proxy"]["server"]["host"] == "h"


@pytest.mark.parametrize(
    "opmode, servers, expected",
    [("wpa2-enterprise-aes", False, "802.1X (enterprise)"), ("wpa3-enterprise-ccm-128", False, "802.1X (enterprise)"), ("wpa2-psk-aes", False, "Pre-shared key"),
     ("wpa3-sae-aes", False, "WPA3 personal (SAE)"), ("enhanced-open", False, None), ("owe-aes", False, "Opportunistic Wireless Encryption (OWE)"),
     ("opensystem", False, "Open (no encryption)"), (None, True, "802.1X (an auth server is attached)"), (None, False, None), ("wpa2-aes", True, "802.1X (an auth server is attached)"), ("mystery", False, None)],
)
def test_authentication_label_rules(opmode, servers, expected):
    assert authentication_label(opmode, servers) == expected


def test_large_configuration_is_analysed_quickly_and_the_listing_is_capped():
    big = "\n".join(f"wlan ssid-profile S{i}\n essid S{i}\n opmode wpa2-psk-aes\n wpa-passphrase pass{i}" for i in range(500)) + "\n" + "\n".join(f"thing{i} value" for i in range(2000))
    started = time.monotonic()
    out = analyze(big)
    assert time.monotonic() - started < 5
    assert out["summary"]["ssids"] == 500 and len(out["other_blocks"]) == 300 and out["other_blocks_truncated"] is True
    assert "pass7" not in json.dumps(out)


# ------------------------------------------------------------------ API


def test_endpoint_is_admin_only_and_masks_what_the_backup_holds(admin, viewer):
    ap_id, ids = seed_ap(configs=["version 8.10.0.2\nname old\n", CONFIG])
    client, _ = admin
    body = client.get(f"/api/v1/aps/{ap_id}/network-config")
    assert body.status_code == 200, body.text
    data = body.json()
    assert data["backup"]["id"] == ids[1] and data["analysis"]["summary"]["auth_servers"] == 2        # the NEWEST backup
    for secret in SECRETS:
        assert secret not in body.text
    v_client, _ = viewer
    assert v_client.get(f"/api/v1/aps/{ap_id}/network-config").status_code == 403


def test_endpoint_errors(admin):
    client, _ = admin
    assert client.get("/api/v1/aps/nope/network-config").status_code == 404
    empty_id, _ = seed_ap(configs=[])
    refused = client.get(f"/api/v1/aps/{empty_id}/network-config")
    assert refused.status_code == 409 and "no stored backup" in refused.json()["detail"]
    import fastapi.testclient  # noqa: F401
    from app.database import SessionLocal
    from app.models import ConfigBackup
    ap_id, ids = seed_ap(configs=[CONFIG])
    with SessionLocal() as db:
        row = db.get(ConfigBackup, ids[0])
        damaged = bytearray(row.payload_encrypted); damaged[-1] ^= 1
        row.payload_encrypted = bytes(damaged); db.commit()
    broken = client.get(f"/api/v1/aps/{ap_id}/network-config")
    assert broken.status_code == 500 and "could not be decrypted" in broken.json()["detail"] and "Traceback" not in broken.text


def test_unauthenticated_is_refused():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app, base_url="https://localhost") as client:
        assert client.get("/api/v1/aps/x/network-config").status_code == 401


def test_proxy_credentials_without_a_keyword_are_masked_too():
    """`redact_line` only masks values that follow a secret-sounding word. A positional credential has none."""
    out = analyze("proxy server proxy.example.net 3128 svcuser Hunter2Pass\nproxy auth bob Hunter2Pass\nproxy server other.example.net svcuser2 Hunter3Pass\n")
    dump = json.dumps(out)
    assert "Hunter2Pass" not in dump and "Hunter3Pass" not in dump
    assert out["proxy"]["server"] == {"host": "proxy.example.net", "port": "3128"}
    assert "proxy server proxy.example.net 3128 <redacted> <redacted>" in out["proxy"]["lines"]
    assert "proxy auth <redacted> <redacted>" in out["proxy"]["lines"]


# ------------------------------------------------------------------ the REAL factory running-config (AP-325, AOS 10.4.1.9)

from pathlib import Path as _Path

REAL_CFG = (_Path(__file__).parent / "fixtures" / "aos10_console" / "show_running_config.txt").read_text(encoding="utf-8")


def test_the_real_factory_config_is_read_correctly():
    out = analyze(REAL_CFG)
    s = out["summary"]
    assert (s["auth_servers"], s["ssids"], s["ssids_open"], s["ssids_dot1x"], s["access_rules"]) == (0, 1, 1, 0, 3)
    ssid = out["ssids"][0]
    assert (ssid["profile"], ssid["type"], ssid["opmode"], ssid["authentication"], ssid["dot1x"], ssid["captive_portal"]) == ("SetMeUp", "employee", "opensystem", "Open (no encryption)", False, None)
    assert ssid["captive_portal_off"] is True          # the line says 'captive-portal disable': no portal, and the guest-networks panel must not list this SSID
    assert ssid["essid"] == "SetMeUp$APMAC3" and ssid["vlan"] == "guest" and ssid["rf_band"] == "2.4" and ssid["mac_authentication"] is None
    assert {r["name"]: r["rule_count"] for r in out["access_rules"]} == {"SetMeUp": 4, "default_wired_port_profile": 1, "wired-SetMeUp": 4}
    assert len(out["syslog"]["levels"]) == 7 and out["syslog"]["levels"][0] == "syslog-level warn ap-debug" and out["syslog"]["servers"] == []
    assert out["snmp"]["recognised"] is False and out["proxy"]["recognised"] is False


def test_real_config_secrets_never_surface_and_nothing_is_hidden():
    out = analyze(REAL_CFG)
    dump = json.dumps(out)
    assert "0" * 40 not in dump and "<redacted>" in dump                                  # the (zero-filled) key and password hash lines are masked
    headers = {b["header"] for b in out["other_blocks"]}
    assert {"terminal-access", "web-server", "hash-mgmt-password", "inbound-firewall", "cluster-security"} <= headers
    assert "virtual-controller-key <redacted>" in headers and "hash-mgmt-user admin password <redacted>" in headers
    assert out["summary"]["recognised_blocks"] + len(out["other_blocks"]) == out["summary"]["total_blocks"]


@pytest.mark.parametrize("word", ["disable", "disabled", "off", "no", "none", "DISABLE"])
def test_a_captive_portal_that_is_switched_off_is_not_a_portal(word):
    ssid = analyze(f"wlan ssid-profile P\n essid E\n opmode opensystem\n captive-portal {word}\n")["ssids"][0]
    assert ssid["captive_portal"] is None and ssid["captive_portal_off"] is True


@pytest.mark.parametrize("line,expected", [(" captive-portal internal\n", "internal"), (" captive-portal external\n", "external"), ("", None)])
def test_a_named_captive_portal_is_kept_and_a_missing_line_is_not_off(line, expected):
    ssid = analyze(f"wlan ssid-profile P\n essid E\n opmode opensystem\n{line}")["ssids"][0]
    assert ssid["captive_portal"] == expected and ssid["captive_portal_off"] is False
