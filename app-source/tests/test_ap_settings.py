"""The settings engine: what it reads from a real stored configuration, what it refuses, and the exact lines it generates.

The expected lines are the syntax that was written to and read back from an AP-325 (tests/fixtures/aos10_console/README.txt, batch 5)."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.adapters.ssh import safe_command
from app.services import ap_settings as S
from fake_settings_ap import FACTORY, FakeSettingsAP

FIX = Path(__file__).parent / "fixtures" / "aos10_console"
STORED = (FIX / "settings_as_stored.txt").read_text(encoding="utf-8")


def cur(config=FACTORY, reveal=True):
    return S.parse_current(config, reveal=reveal)


def run(group, values, config=FACTORY):
    desired = S.clean(group, values)
    return desired, S.plan(group, cur(config), desired)


# ------------------------------------------------------------------ reading
def test_the_factory_configuration_reads_as_unset():
    state = cur()
    assert state["ntp"]["server"] is None and state["syslog"]["server"] is None and state["proxy"]["host"] is None
    assert state["syslog"]["levels"] == {c: "warn" for c in S.CATEGORIES}
    assert state["time"] == {"timezone": "none", "hour": 0, "minute": 0}
    assert state["banner"]["motd"] is None and state["snmp"] == {"communities": 0, "hosts": [], "users": []}
    assert state["ap"]["name"].startswith("SetMeUp-") and state["ap"]["led_off"] is False and state["ap"]["telnet"] is False


def test_the_lines_a_real_ap_stored_are_understood():
    state = cur(STORED)
    assert state["ntp"]["server"] == "192.0.2.11" and state["syslog"]["server"] == "192.0.2.21"
    assert state["syslog"]["levels"]["network"] == "notice" and state["syslog"]["levels"]["user"] == "warn"
    assert state["proxy"] == {"host": "proxy.example.net", "port": 8080, "exceptions": ["192.0.2.30", "192.0.2.31"]}
    assert state["time"] == {"timezone": "Pacific", "hour": -8, "minute": 0}
    assert state["banner"]["motd"] == "Authorized use only"
    assert state["ap"] == {"name": "LabAP-189-test", "led_off": True, "telnet": True}
    assert state["snmp"]["communities"] == 1
    assert state["snmp"]["users"] == [{"name": "monitor", "auth": "sha", "priv": "aes"}]
    assert state["snmp"]["hosts"] == [{"address": "192.0.2.60", "version": "2c", "name": "TestCommunity123"}]


def test_the_community_in_a_trap_host_line_is_dropped_unless_asked_for():
    shown = cur(STORED, reveal=False)["snmp"]["hosts"]
    assert shown == [{"address": "192.0.2.60", "version": "2c"}] and "TestCommunity123" not in repr(shown)


def test_only_top_level_lines_count():
    nested = "wlan ssid-profile X\n name Not-The-AP-Name\n banner motd \"nope\"\n led-off\nname Real-Name\n"
    state = cur(nested)
    assert state["ap"] == {"name": "Real-Name", "led_off": False, "telnet": False} and state["banner"]["motd"] is None


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize("value", ["pool.ntp.org", "192.0.2.10", "ntp-1.example.net", "Time.Example.COM"])
def test_hosts_that_are_accepted(value):
    assert S.clean("ntp", {"server": value})["server"] == value.lower() if not value[0].isdigit() else value


@pytest.mark.parametrize("value", ["999.1.1.1", "1.2.3", "a b", "x;reboot", "-bad.example", "bad-.example", "a..b", "host?", '"x"', "x" * 300, "1.2.3.4.5", "::1", "http://x", "x\nreboot"])
def test_hosts_that_are_refused(value):
    with pytest.raises(S.SettingsError):
        S.clean("ntp", {"server": value})


def test_an_empty_value_means_remove():
    assert S.clean("ntp", {"server": ""}) == {"server": None} and S.clean("ntp", {"server": None}) == {"server": None} and S.clean("banner", {"motd": "  "}) == {"motd": None}


def test_unknown_settings_are_refused_not_ignored():
    for group, values in (("ntp", {"server": "a.example", "reboot": True}), ("ap", {"factory-reset": True}), ("snmp", {"enable": True}), ("time", {"timezone": "UTC", "dst": 1})):
        with pytest.raises(S.SettingsError):
            S.clean(group, values)
    with pytest.raises(S.SettingsError):
        S.clean("nope", {})
    with pytest.raises(S.SettingsError):
        S.clean("ntp", "pool.ntp.org")


@pytest.mark.parametrize("hour,minute,ok", [(-12, 0, True), (14, 45, True), (5, 30, True), (-13, 0, False), (15, 0, False), (0, 10, False), (0, 60, False), ("x", 0, False), (True, 0, False)])
def test_time_zone_bounds(hour, minute, ok):
    if ok:
        assert S.clean("time", {"timezone": "UTC", "hour": hour, "minute": minute})["hour"] == int(hour)
    else:
        with pytest.raises(S.SettingsError):
            S.clean("time", {"timezone": "UTC", "hour": hour, "minute": minute})


@pytest.mark.parametrize("name", ["", "1UTC", "Pacific Time", "UTC;", "x" * 40])
def test_bad_time_zone_names(name):
    with pytest.raises(S.SettingsError):
        S.clean("time", {"timezone": name, "hour": 0, "minute": 0})


@pytest.mark.parametrize("text", ['say "hi"', "line1\nline2", "café", "x" * 256, "tab\there"])
def test_bad_banners(text):
    with pytest.raises(S.SettingsError):
        S.clean("banner", {"motd": text})


@pytest.mark.parametrize("name", ["Lobby-AP", "AP_01.floor2", "AP:E1:38", "a"])
def test_good_ap_names(name):
    assert S.clean("ap", {"name": name}) == {"name": name}


@pytest.mark.parametrize("name", ["-x", "has space", "ap;reboot", "x" * 33, "ap\nreboot"])
def test_bad_ap_names(name):
    with pytest.raises(S.SettingsError):
        S.clean("ap", {"name": name})


def test_flags_must_be_booleans():
    assert S.clean("ap", {"led_off": True, "telnet": False}) == {"led_off": True, "telnet": False}
    with pytest.raises(S.SettingsError):
        S.clean("ap", {"telnet": "yes"})


def test_syslog_levels_accept_either_spelling_and_refuse_the_rest():
    assert S.clean("syslog", {"levels": {"user": "warning", "system": "err", "network": "emerg"}})["levels"] == {"user": "warn", "system": "error", "network": "emergency"}
    for bad in ({"levels": {"user": "loud"}}, {"levels": {"kernel": "warn"}}, {"levels": ["warn"]}):
        with pytest.raises(S.SettingsError):
            S.clean("syslog", bad)


def test_proxy_needs_a_valid_port_and_collapses_duplicate_exceptions():
    out = S.clean("proxy", {"host": "Proxy.Example.Net", "port": "3128", "exceptions": ["a.example", "a.example", "10.0.0.1"]})
    assert out == {"host": "proxy.example.net", "port": 3128, "exceptions": ["a.example", "10.0.0.1"]}
    for bad in ({"host": "p.example", "port": 0}, {"host": "p.example", "port": 70000}, {"host": "p.example", "port": "x"}, {"exceptions": ["x y"]}, {"exceptions": ["a.example"] * 33 + ["b.example"] * 0}):
        if bad.get("exceptions") == ["a.example"] * 33:
            continue
        with pytest.raises(S.SettingsError):
            S.clean("proxy", bad)
    assert S.clean("proxy", {"host": "", "port": 99}) == {"host": None, "port": None}


@pytest.mark.parametrize("word", ["abc", "has space", 'quo"te', "ques?tion", "semi;colon", "tab\t", "x" * 33, "café", "Comm1234\n", "Comm1234\nreboot"])
def test_snmp_communities_refuse_characters_the_cli_could_misread(word):
    with pytest.raises(S.SettingsError):
        S.clean("snmp", {"add_communities": [word]})


def test_snmp_v3_user_needs_long_enough_passwords_and_only_verified_choices():
    ok = {"name": "monitor", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}
    assert S.clean("snmp", {"add_users": [ok]})["add_users"] == [ok]
    for bad in ({**ok, "auth_password": "short"}, {**ok, "priv_password": "a b c d e f g h"}, {**ok, "name": "1bad"}, {**ok, "protocol": "md5"}):
        with pytest.raises(S.SettingsError):
            S.clean("snmp", {"add_users": [bad]})
    with pytest.raises(S.SettingsError):
        S.clean("snmp", {"hosts": [{"address": "192.0.2.5", "version": "3", "name": "monitor"}]})         # v3 hosts were not checked on hardware
    with pytest.raises(S.SettingsError):
        S.clean("snmp", {"hosts": [{"address": "192.0.2.5", "version": "2c"}]})                           # a community is required


# ------------------------------------------------------------------ generated lines (the syntax the real AP accepted)
def test_ntp_set_replace_and_remove():
    _, plan = run("ntp", {"server": "pool.ntp.org"})
    assert plan.commands == ["ntp-server pool.ntp.org"] and plan.warnings == []
    _, plan = run("ntp", {"server": "pool.ntp.org"}, STORED)
    assert plan.commands == ["ntp-server pool.ntp.org"] and "replaced" in plan.warnings[0]
    _, plan = run("ntp", {"server": None}, STORED)
    assert plan.commands == ["no ntp-server"]                       # takes NO argument on the real AP
    _, plan = run("ntp", {"server": None})
    assert plan.commands == []                                      # nothing to remove
    _, plan = run("ntp", {"server": "192.0.2.11"}, STORED)
    assert not plan.changed


def test_syslog_lines():
    _, plan = run("syslog", {"server": "192.0.2.20", "levels": {"network": "notice", "user": "warn"}})
    assert plan.commands == ["syslog-server 192.0.2.20", "syslog-level notice network"]    # 'warn' on user is already the factory value
    _, plan = run("syslog", {"server": None}, STORED)
    assert plan.commands == ["no syslog-server"]
    _, plan = run("syslog", {"levels": {"user": "emergency", "system": "critical", "wireless": "error"}})
    assert plan.commands == ["syslog-level crit system", "syslog-level emerg user", "syslog-level err wireless"]


def test_proxy_lines():
    _, plan = run("proxy", {"host": "p.example.net", "port": 3128, "exceptions": ["10.0.0.1"]})
    assert plan.commands == ["proxy server p.example.net 3128", "proxy exception 10.0.0.1"]
    _, plan = run("proxy", {"host": None, "exceptions": ["192.0.2.31", "192.0.2.99"]}, STORED)
    assert plan.commands == ["no proxy server", "no proxy exception 192.0.2.30", "proxy exception 192.0.2.99"]


def test_snmp_lines_mask_every_secret_in_what_is_shown():
    values = {"add_communities": ["PublicComm"], "remove_communities": ["OldComm"], "remove_hosts": ["192.0.2.60"], "add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}],
              "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}], "remove_users": ["monitor"]}
    _, plan = run("snmp", values, STORED)
    assert plan.commands == [
        "no snmp-server community OldComm", "snmp-server community PublicComm",
        "no snmp-server host 192.0.2.60 version 2c TestCommunity123", "snmp-server host 192.0.2.9 version 2c TrapComm",
        "no snmp-server user monitor", "snmp-server user ops sha AuthPass12345 aes PrivPass12345",
    ]
    shown = "\n".join(plan.shown)
    for secret in ("OldComm", "PublicComm", "TrapComm", "TestCommunity123", "AuthPass12345", "PrivPass12345"):
        assert secret not in shown, secret
    assert "snmp-server user ops sha <redacted> aes <redacted>" in plan.shown
    assert "removed SNMP communities" in plan.unrestorable and "SNMPv3 user monitor" in plan.unrestorable


def test_an_existing_snmp_user_is_not_recreated():
    _, plan = run("snmp", {"add_users": [{"name": "monitor", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]}, STORED)
    assert plan.commands == [] and "already exists" in plan.warnings[0]


def test_time_banner_and_ap_lines():
    assert run("time", {"timezone": "Pacific", "hour": -8, "minute": 0})[1].commands == ["clock timezone Pacific -8 0"]
    assert not run("time", {"timezone": "Pacific", "hour": -8, "minute": 0}, STORED)[1].changed
    assert run("banner", {"motd": "Authorized use only"})[1].commands == ['banner motd "Authorized use only"']
    assert run("banner", {"motd": None}, STORED)[1].commands == ["no banner motd"]
    _, plan = run("ap", {"name": "Lobby-1", "led_off": True, "telnet": True})
    assert plan.commands == ["name Lobby-1", "led-off", "telnet-server"] and "clear text" in plan.warnings[0]
    assert run("ap", {"led_off": False, "telnet": False}, STORED)[1].commands == ["no led-off", "no telnet-server"]
    assert run("ap", {"led_off": False, "telnet": False})[1].commands == []


def test_the_plan_never_repeats_a_line():
    _, plan = run("snmp", {"remove_communities": ["SameComm", "SameComm"]})
    assert plan.commands == ["no snmp-server community SameComm"]


# ------------------------------------------------------------------ read-back verification against the imitation AP
@pytest.mark.parametrize("group,values", [
    ("ntp", {"server": "pool.ntp.org"}), ("syslog", {"server": "192.0.2.20", "levels": {"network": "notice", "user": "error"}}),
    ("proxy", {"host": "p.example.net", "port": 3128, "exceptions": ["10.0.0.1", "10.0.0.2"]}), ("time", {"timezone": "CET", "hour": 1, "minute": 0}),
    ("banner", {"motd": "Welcome"}), ("ap", {"name": "Lobby-1", "led_off": True, "telnet": True}),
    ("snmp", {"add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}], "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}], "add_communities": ["PublicComm"]}),
])
def test_what_the_plan_sends_verifies_against_what_the_ap_stores(group, values):
    ap = FakeSettingsAP()
    before = cur(ap.backup())
    desired = S.clean(group, values)
    plan = S.plan(group, before, desired)
    assert plan.changed
    ap.apply_settings(plan.commands)
    assert S.verify(group, cur(ap.backup()), desired, before) == []
    # and it is idempotent: a second run sends nothing. The one exception is an SNMP community: the AP keeps only a hash, so the manager
    # cannot recognise that one is already there and would send it again.
    again = {**desired, "add_communities": []} if group == "snmp" else desired
    assert not S.plan(group, cur(ap.backup()), again).changed


def test_verification_catches_an_ap_that_silently_ignores_a_value():
    ap = FakeSettingsAP(ignore=("ntp-server",))
    before = cur(ap.backup())
    desired = S.clean("ntp", {"server": "pool.ntp.org"})
    ap.apply_settings(S.plan("ntp", before, desired).commands)
    assert S.verify("ntp", cur(ap.backup()), desired, before) == ["NTP server is not set, expected pool.ntp.org"]


def test_verification_for_snmp_users_and_hosts():
    ap = FakeSettingsAP(ignore=("snmp-server user",))
    before = cur(ap.backup())
    desired = S.clean("snmp", {"add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]})
    ap.apply_settings(S.plan("snmp", before, desired).commands)
    assert S.verify("snmp", cur(ap.backup()), desired, before) == ["SNMPv3 user ops is not in the AP's configuration"]


def test_the_community_count_is_the_only_thing_that_can_be_checked():
    ap = FakeSettingsAP()
    before = cur(ap.backup())
    desired = S.clean("snmp", {"add_communities": ["PublicComm"]})
    ap.apply_settings(S.plan("snmp", before, desired).commands)
    assert cur(ap.backup())["snmp"]["communities"] == 1
    ignoring = FakeSettingsAP(ignore=("snmp-server community",))
    b2 = cur(ignoring.backup())
    ignoring.apply_settings(S.plan("snmp", b2, desired).commands)
    assert S.verify("snmp", cur(ignoring.backup()), desired, b2) == []        # a missing add cannot be detected from a hash: the preview says so


# ------------------------------------------------------------------ undo values
def test_rollback_values_restore_the_state_read_before():
    ap = FakeSettingsAP(STORED)
    before = cur(ap.backup())
    desired = S.clean("ntp", {"server": "pool.ntp.org"})
    ap.apply_settings(S.plan("ntp", before, desired).commands)
    after = cur(ap.backup())
    back = S.clean("ntp", S.rollback_desired("ntp", before, desired, after))
    ap.apply_settings(S.plan("ntp", after, back).commands)
    assert cur(ap.backup())["ntp"] == before["ntp"]


def test_snmp_rollback_removes_what_was_added_and_restores_trap_hosts():
    ap = FakeSettingsAP(STORED)
    before = cur(ap.backup())
    desired = S.clean("snmp", {"add_communities": ["PublicComm"], "remove_hosts": ["192.0.2.60"], "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}]})
    ap.apply_settings(S.plan("snmp", before, desired).commands)
    after = cur(ap.backup())
    assert after["snmp"]["hosts"] == [] and after["snmp"]["communities"] == 2
    back = S.clean("snmp", S.rollback_desired("snmp", before, desired, after))
    ap.apply_settings(S.plan("snmp", after, back).commands)
    restored = cur(ap.backup())
    assert restored["snmp"] == before["snmp"]


def test_desired_from_state_round_trips_every_group():
    state = cur(STORED)
    for group in ("ntp", "syslog", "proxy", "time", "banner", "ap"):
        desired = S.clean(group, S.desired_from_state(group, state))
        assert not S.plan(group, state, desired).changed, group


# ------------------------------------------------------------------ secrets
def test_secrets_are_split_out_and_joined_back():
    values = S.clean("snmp", {"add_communities": ["PublicComm"], "remove_communities": ["OldComm"], "add_hosts": [{"address": "192.0.2.9", "version": "2c", "name": "TrapComm"}],
                              "remove_hosts": ["192.0.2.60"], "add_users": [{"name": "ops", "auth_password": "AuthPass12345", "priv_password": "PrivPass12345"}], "remove_users": ["old"]})
    public, secret = S.secrets_of("snmp", values)
    flat = repr(public)
    for word in ("PublicComm", "OldComm", "TrapComm", "AuthPass12345", "PrivPass12345"):
        assert word not in flat and word in repr(secret)
    assert public["add_users"] == [{"name": "ops"}] and public["add_hosts"] == [{"address": "192.0.2.9", "version": "2c"}] and public["remove_hosts"] == ["192.0.2.60"]
    assert S.merge_secrets("snmp", public, secret) == {**values, "remove_users": ["old"]}
    for group in ("ntp", "banner"):
        assert S.secrets_of(group, {"x": 1}) == ({"x": 1}, {})


@pytest.mark.parametrize("command,expected", [
    ("wpa-passphrase Hunter2Hunter2", "wpa-passphrase <redacted>"),
    ("snmp-server community PublicComm", "snmp-server community <redacted>"),
    ("no snmp-server community OldComm", "no snmp-server community <redacted>"),
    ("snmp-server host 192.0.2.9 version 2c TrapComm", "snmp-server host 192.0.2.9 version 2c <redacted>"),
    ("no snmp-server host 192.0.2.9 version 2c TrapComm", "no snmp-server host 192.0.2.9 version 2c <redacted>"),
    ("snmp-server user ops sha AuthPass12345 aes PrivPass12345", "snmp-server user ops <redacted>"),
    ("ntp-server pool.ntp.org", "ntp-server pool.ntp.org"),
])
def test_error_messages_never_carry_a_secret(command, expected):
    assert safe_command(command) == expected


def test_the_catalog_describes_every_group_once():
    groups = [g["group"] for g in S.catalog()]
    assert groups == list(S.GROUPS) and len(set(groups)) == len(groups)
    for group in S.catalog():
        assert group["title"] and group["hint"] and isinstance(group["fields"], list)
        for field in group["fields"]:
            assert field["key"] and field["label"] and field["kind"] and field["hint"]


# ------------------------------------------------------------------ RADIUS servers (wlan auth-server), written to and read back from an AP-325 on 2026-11-22
STANZA = "wlan auth-server ZZ-radius\n ip 198.51.100.77\n port 1812\n acctport 1813\n key SECRETVALUE\nwlan ssid-profile Corp\n essid Corp\n auth-server ZZ-radius\n opmode wpa2-aes\nwlan ssid-profile Guest\n essid Guest\n opmode opensystem\n"


def test_an_auth_server_block_and_the_ssids_that_use_it_are_read():
    state = cur(STANZA)
    assert state["auth_servers"] == {"ZZ-radius": {"ip": "198.51.100.77", "port": 1812, "acctport": 1813, "has_key": True, "used_by": ["Corp"]}}
    assert "SECRETVALUE" not in repr(state) and cur(FACTORY)["auth_servers"] == {}


def test_a_new_server_is_written_as_the_ap_stored_it_and_the_secret_is_masked_where_shown():
    desired, plan = run("auth_server", {"add": [{"name": "manager-radius", "ip": "198.51.100.10", "port": 1812, "acctport": 1813, "key": "Abcdefgh12345678"}]})
    assert plan.commands == ["wlan auth-server manager-radius", "ip 198.51.100.10", "port 1812", "acctport 1813", "key Abcdefgh12345678", "exit"]
    assert "Abcdefgh12345678" not in "\n".join(plan.shown) and "key <redacted>" in plan.shown


def test_two_servers_in_one_change_each_get_their_own_exit():
    _, plan = run("auth_server", {"add": [{"name": "a-one", "ip": "198.51.100.10", "key": "Abcdefgh12345678"}, {"name": "b-two", "ip": "198.51.100.11", "key": "Zyxwvuts87654321"}]})
    assert plan.commands.count("exit") == 2 and plan.commands.index("exit") < plan.commands.index("wlan auth-server b-two")


def test_removal_uses_the_real_form_refuses_a_server_an_ssid_uses_and_warns_it_cannot_be_undone():
    _, plan = run("auth_server", {"remove": ["ZZ-radius"]}, STANZA)
    assert plan.commands == [] and "NOT removed" in plan.warnings[0] and "Corp" in plan.warnings[0]
    unused = "wlan auth-server old-one\n ip 198.51.100.9\n port 1812\n key X\n"
    _, plan = run("auth_server", {"remove": ["old-one", "missing"]}, unused)
    assert plan.commands == ["no wlan auth-server old-one"] and "cannot be restored" in plan.warnings[0] and plan.unrestorable == ["RADIUS server old-one"]


def test_rewriting_an_existing_profile_says_its_secret_is_lost():
    _, plan = run("auth_server", {"add": [{"name": "ZZ-radius", "ip": "198.51.100.77", "key": "Abcdefgh12345678"}]}, STANZA)
    assert "already exists" in plan.warnings[0] and plan.unrestorable == ["previous settings of RADIUS server ZZ-radius"]


@pytest.mark.parametrize("item", [{"name": "1bad", "ip": "198.51.100.1", "key": "Abcdefgh12345678"}, {"name": "ok", "ip": "x;y", "key": "Abcdefgh12345678"}, {"name": "ok", "ip": "198.51.100.1", "key": "short"},
                                  {"name": "ok", "ip": "198.51.100.1", "key": "has space 12345"}, {"name": "ok", "ip": "198.51.100.1", "key": "Abcdefgh12345678", "port": 70000}, {"name": "ok", "ip": "198.51.100.1", "key": "Abcdefgh12345678", "extra": 1},
                                  {"name": "ok", "key": "Abcdefgh12345678"}, {"name": "x" * 40, "ip": "198.51.100.1", "key": "Abcdefgh12345678"}])
def test_bad_servers_are_refused(item):
    with pytest.raises(S.SettingsError):
        S.clean("auth_server", {"add": [item]})


def test_what_the_plan_sends_verifies_and_a_missing_or_wrong_server_is_caught():
    ap = FakeSettingsAP()
    before = cur(ap.backup())
    desired = S.clean("auth_server", {"add": [{"name": "manager-radius", "ip": "198.51.100.10", "key": "Abcdefgh12345678"}]})
    ap.apply_settings(S.plan("auth_server", before, desired).commands)
    assert S.verify("auth_server", cur(ap.backup()), desired, before) == []
    wrong = FakeSettingsAP()
    other = S.clean("auth_server", {"add": [{"name": "manager-radius", "ip": "198.51.100.99", "key": "Abcdefgh12345678"}]})
    wrong.apply_settings(S.plan("auth_server", cur(wrong.backup()), desired).commands)
    assert "stored as 198.51.100.10" in S.verify("auth_server", cur(wrong.backup()), other, cur(FACTORY))[0]
    assert S.verify("auth_server", cur(FACTORY), desired, cur(FACTORY))[0].endswith("is not in the AP's configuration")


def test_rollback_removes_what_the_change_added_and_cannot_restore_a_replaced_secret():
    desired = S.clean("auth_server", {"add": [{"name": "new-one", "ip": "198.51.100.10", "key": "Abcdefgh12345678"}, {"name": "ZZ-radius", "ip": "198.51.100.77", "key": "Abcdefgh12345678"}]})
    rb = S.rollback_desired("auth_server", cur(STANZA), desired, cur(STANZA))
    assert rb == {"add": [], "remove": ["new-one"]} and S.desired_from_state("auth_server", cur(STANZA)) == {"add": [], "remove": []}


def test_the_secret_leaves_the_public_part_of_a_queued_change():
    desired = S.clean("auth_server", {"add": [{"name": "manager-radius", "ip": "198.51.100.10", "key": "Abcdefgh12345678"}], "remove": ["old"]})
    public, secret = S.secrets_of("auth_server", desired)
    assert "Abcdefgh12345678" not in repr(public) and secret == {"keys": {"manager-radius": "Abcdefgh12345678"}}
    assert S.merge_secrets("auth_server", public, secret) == desired


def test_the_key_line_is_masked_in_error_messages():
    assert safe_command("key Abcdefgh12345678") == "key <redacted>" and safe_command("ip 198.51.100.10") == "ip 198.51.100.10"
