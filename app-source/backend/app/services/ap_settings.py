"""Typed, bounded editing of access-point settings: Network Services (NTP, syslog, proxy, SNMP, time zone, banner) and a few AP-wide options.

Nothing here accepts a command from a caller. A caller sends *values* for named settings; each value is validated against a small
grammar, and the command lines are generated from those values with the exact syntax that was written to, read back from and removed
from a real AP-325 (AOS 10.4.1.9, Instant-style CLI, 2026-11-22; see docs/OPERATIONS.md). Four facts shape the design:

* The AP **accepts unknown values silently** (an invalid security mode was stored as an open network), so every change is read back
  from a fresh running-configuration and compared with what was asked for; a mismatch is rolled back.
* NTP and syslog keep **one** server (a second entry replaces the first), so the manager offers one.
* The AP stores SNMP community strings and SNMPv3 passwords as one-way hashes, so they are write-only: they can be added and removed
  but not shown, restored or compared. A change that removes one says so in its preview.
* Removal syntax differs per setting (`no ntp-server` takes no argument; `no snmp-server host` needs the full form), so removals are
  generated from the values read from the AP, not from what the caller typed.

Pure functions only: the worker owns the connection, the backups and the transaction.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from app.services.config_text import SECRET_MASK, normalize_lines

CATEGORIES = ("ap-debug", "network", "security", "system", "user", "user-debug", "wireless")
# stored word -> the word typed on the AP (all eight were committed and read back on an AP-325)
LEVEL_INPUT = {"emergency": "emerg", "alert": "alert", "critical": "crit", "error": "err", "warn": "warn", "notice": "notice", "info": "info", "debug": "debug"}
_LEVEL_ALIASES = {"emerg": "emergency", "crit": "critical", "err": "error", "warning": "warn"}
SNMP_VERSIONS = ("2c",)          # v2c was written and read back; v1 and v3 trap hosts are not offered until they have been
GROUPS = ("ntp", "syslog", "proxy", "snmp", "time", "banner", "auth_server", "ap")

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z")
_DOTTED = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\Z")
_TZNAME = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]{0,31}\Z")
_APNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}\Z")
_USER = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}\Z")
# (Patterns end in \Z, not $: '$' also matches before a trailing newline, which would let a newline into a command.)
# Characters that cannot change what the CLI does with a word: no whitespace, no '?' (help), no quotes, no control characters.
_SECRET_WORD = re.compile(r"^[A-Za-z0-9._~@#%^*+=:/,-]+\Z")
_BANNER = re.compile(r"^[\x20-\x7e]{1,255}\Z")
_SERVER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}\Z")


class SettingsError(ValueError):
    """The values asked for are not acceptable. The message is safe to show: it never contains a secret."""


@dataclass
class Plan:
    commands: list[str] = field(default_factory=list)     # configuration-mode lines, exactly as sent (may hold secrets)
    shown: list[str] = field(default_factory=list)        # the same lines with secrets masked: the only form that is displayed or logged
    warnings: list[str] = field(default_factory=list)
    unrestorable: list[str] = field(default_factory=list)  # what an undo cannot bring back (hashed secrets)

    def add(self, command: str, shown: str | None = None) -> None:
        if command in self.commands and command != "exit":
            return                       # the runner keys results by command line, so a repeat would hide a refusal (a sub-mode's "exit" can repeat)
        self.commands.append(command)
        self.shown.append(shown if shown is not None else command)

    @property
    def changed(self) -> bool:
        return bool(self.commands)


# ------------------------------------------------------------------------------------------------ validation helpers
def _text(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SettingsError("a text value was expected")
    value = value.strip()
    return value or None


def host_value(value: Any, label: str) -> str | None:
    text = _text(value)
    if text is None:
        return None
    if _DOTTED.match(text):
        try:
            ipaddress.IPv4Address(text)
        except ValueError:
            raise SettingsError(f"{label}: '{text[:40]}' is not a valid IPv4 address") from None
        return text
    if not _HOSTNAME.match(text) or text.replace(".", "").isdigit():
        raise SettingsError(f"{label}: use an IPv4 address or a host name (letters, digits, dots and hyphens)")
    return text.lower()


def _int(value: Any, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise SettingsError(f"{label}: a whole number from {low} to {high} is needed")
    try:
        number = int(value)
    except ValueError:
        raise SettingsError(f"{label}: a whole number from {low} to {high} is needed") from None
    if not low <= number <= high:
        raise SettingsError(f"{label}: must be from {low} to {high}")
    return number


def _secret_word(value: Any, label: str, *, low: int, high: int) -> str:
    if not isinstance(value, str) or not low <= len(value) <= high or not _SECRET_WORD.match(value):
        raise SettingsError(f"{label}: {low} to {high} characters from letters, digits and . _ ~ @ # % ^ * + = : / , - (no spaces, quotes or '?')")
    return value


def _flag(value: Any, label: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise SettingsError(f"{label}: true or false was expected")
    return value


def canonical_level(value: Any) -> str:
    word = str(value or "").strip().lower()
    word = _LEVEL_ALIASES.get(word, word)
    if word not in LEVEL_INPUT:
        raise SettingsError(f"unknown syslog level '{str(value)[:20]}': use {', '.join(LEVEL_INPUT)}")
    return word


def _only(desired: dict[str, Any], allowed: set[str], group: str) -> None:
    extra = sorted(set(desired) - allowed)
    if extra:
        raise SettingsError(f"{group}: unknown setting {', '.join(repr(e[:30]) for e in extra)}")


# ------------------------------------------------------------------------------------------------ reading a configuration
def parse_current(configuration: str, *, reveal: bool = False) -> dict[str, Any]:
    """The values of every group as the AP's running-configuration states them.

    ``reveal`` keeps the SNMP v2c community in a trap-host line (the AP prints it in clear); it exists only so the worker can build the
    exact removal command. Without it the community is dropped, so nothing secret reaches an API response.
    """
    state: dict[str, Any] = {
        "ntp": {"server": None},
        "syslog": {"server": None, "levels": {}},
        "proxy": {"host": None, "port": None, "exceptions": []},
        "snmp": {"communities": 0, "hosts": [], "users": []},
        "time": {"timezone": None, "hour": None, "minute": None},
        "banner": {"motd": None},
        "ap": {"name": None, "led_off": False, "telnet": False},
        "auth_servers": {},
        "_ssid_refs": {},
    }
    block: tuple[str, str] | None = None          # (kind, name) of the top-level block the current indented line belongs to
    for line in normalize_lines(configuration or ""):
        if line != line.lstrip():
            # A line inside a block. Only two kinds of block matter here: a RADIUS server definition and an SSID profile (which names the server it uses).
            parts = line.split()
            if block and block[0] == "auth-server":
                entry = state["auth_servers"][block[1]]
                if parts[0] == "ip" and len(parts) > 1:
                    entry["ip"] = parts[1]
                elif parts[0] in ("port", "acctport") and len(parts) > 1 and parts[1].isdigit():
                    entry[parts[0]] = int(parts[1])
                elif parts[0] == "key":
                    entry["has_key"] = True
            elif block and block[0] == "ssid" and parts[0] == "auth-server" and len(parts) > 1:
                state["_ssid_refs"].setdefault(parts[1], []).append(block[1])
            continue                      # only top-level statements below; nested blocks (ssid profiles, rules) have other meanings for these words
        tokens = line.split()
        block = None
        if tokens[:2] == ["wlan", "auth-server"] and len(tokens) > 2:
            block = ("auth-server", tokens[2])
            state["auth_servers"].setdefault(tokens[2], {"ip": None, "port": None, "acctport": None, "has_key": False})
        elif tokens[:2] == ["wlan", "ssid-profile"] and len(tokens) > 2:
            block = ("ssid", tokens[2])
        head = tokens[0].lower()
        rest = len(tokens)
        if head == "ntp-server" and rest >= 2:
            state["ntp"]["server"] = tokens[1]
        elif head == "syslog-server" and rest >= 2:
            state["syslog"]["server"] = tokens[1]
        elif head == "syslog-level" and rest >= 3:
            state["syslog"]["levels"][tokens[2].lower()] = _LEVEL_ALIASES.get(tokens[1].lower(), tokens[1].lower())
        elif head == "proxy" and rest >= 3 and tokens[1].lower() == "server":
            state["proxy"]["host"] = tokens[2]
            state["proxy"]["port"] = int(tokens[3]) if rest >= 4 and tokens[3].isdigit() else None
        elif head == "proxy" and rest >= 3 and tokens[1].lower() == "exception":
            state["proxy"]["exceptions"].append(tokens[2])
        elif head == "snmp-server" and rest >= 3:
            sub = tokens[1].lower()
            if sub == "community":
                state["snmp"]["communities"] += 1
            elif sub == "host" and rest >= 6 and tokens[3].lower() == "version":
                host = {"address": tokens[2], "version": tokens[4].lower()}
                if reveal or host["version"] == "3":
                    host["name"] = tokens[5]
                state["snmp"]["hosts"].append(host)
            elif sub == "user":
                state["snmp"]["users"].append({"name": tokens[2], "auth": tokens[3].lower() if rest > 3 else None, "priv": tokens[5].lower() if rest > 5 else None})
        elif head == "clock" and rest >= 5 and tokens[1].lower() == "timezone":
            try:
                state["time"] = {"timezone": tokens[2], "hour": int(tokens[3]), "minute": int(tokens[4])}
            except ValueError:
                pass
        elif head == "banner" and rest >= 3 and tokens[1].lower() == "motd":
            text = line.split(None, 2)[2].strip()
            state["banner"]["motd"] = text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text
        elif head == "name" and rest >= 2 and line.startswith("name "):
            state["ap"]["name"] = line.split(None, 1)[1].strip()
        elif head == "led-off" and rest == 1:
            state["ap"]["led_off"] = True
        elif head == "telnet-server" and rest == 1:
            state["ap"]["telnet"] = True
    for name, entry in state["auth_servers"].items():
        entry["used_by"] = sorted(state["_ssid_refs"].get(name, []))
    del state["_ssid_refs"]
    return state


# ------------------------------------------------------------------------------------------------ per-group: clean, plan, verify
def _clean_ntp(desired: dict) -> dict:
    _only(desired, {"server"}, "ntp")
    return {"server": host_value(desired.get("server"), "NTP server")}


def _plan_ntp(cur: dict, des: dict, plan: Plan) -> None:
    if des["server"] is None:
        if cur["server"]:
            plan.add("no ntp-server")
    elif (cur["server"] or "").lower() != des["server"]:
        plan.add(f"ntp-server {des['server']}")
        if cur["server"]:
            plan.warnings.append(f"The AP keeps one NTP server: {cur['server']} is replaced.")


def _verify_ntp(after: dict, des: dict) -> list[str]:
    got = (after["server"] or "").lower() or None
    return [] if got == des["server"] else [f"NTP server is {got or 'not set'}, expected {des['server'] or 'not set'}"]


def _clean_syslog(desired: dict) -> dict:
    _only(desired, {"server", "levels"}, "syslog")
    out: dict[str, Any] = {}
    if "server" in desired:
        out["server"] = host_value(desired.get("server"), "Syslog server")
    levels = desired.get("levels")
    if levels is not None:
        if not isinstance(levels, dict):
            raise SettingsError("syslog levels: a category-to-level table was expected")
        clean = {}
        for category, level in levels.items():
            if str(category) not in CATEGORIES:
                raise SettingsError(f"unknown syslog category '{str(category)[:24]}': use {', '.join(CATEGORIES)}")
            clean[str(category)] = canonical_level(level)
        out["levels"] = clean
    return out


def _plan_syslog(cur: dict, des: dict, plan: Plan) -> None:
    if "server" in des:
        if des["server"] is None:
            if cur["server"]:
                plan.add("no syslog-server")
        elif (cur["server"] or "").lower() != des["server"]:
            plan.add(f"syslog-server {des['server']}")
            if cur["server"]:
                plan.warnings.append(f"The AP keeps one syslog server: {cur['server']} is replaced.")
    for category in CATEGORIES:
        level = des.get("levels", {}).get(category)
        if level and cur["levels"].get(category) != level:
            plan.add(f"syslog-level {LEVEL_INPUT[level]} {category}")


def _verify_syslog(after: dict, des: dict) -> list[str]:
    problems = []
    if "server" in des and ((after["server"] or "").lower() or None) != des["server"]:
        problems.append(f"syslog server is {after['server'] or 'not set'}, expected {des['server'] or 'not set'}")
    for category, level in des.get("levels", {}).items():
        if after["levels"].get(category) != level:
            problems.append(f"syslog level for {category} is {after['levels'].get(category, 'not set')}, expected {level}")
    return problems


def _clean_proxy(desired: dict) -> dict:
    _only(desired, {"host", "port", "exceptions"}, "proxy")
    out: dict[str, Any] = {}
    if "host" in desired:
        host = host_value(desired.get("host"), "Proxy host")
        out["host"] = host
        out["port"] = _int(desired.get("port", 8080), "Proxy port", 1, 65535) if host else None
    exceptions = desired.get("exceptions")
    if exceptions is not None:
        if not isinstance(exceptions, list) or len(exceptions) > 32:
            raise SettingsError("proxy exceptions: a list of at most 32 hosts was expected")
        seen: list[str] = []
        for item in exceptions:
            value = host_value(item, "Proxy exception")
            if value and value not in seen:
                seen.append(value)
        out["exceptions"] = seen
    return out


def _plan_proxy(cur: dict, des: dict, plan: Plan) -> None:
    if "host" in des:
        if des["host"] is None:
            if cur["host"]:
                plan.add("no proxy server")
        elif (cur["host"] or "").lower() != des["host"] or cur["port"] != des["port"]:
            plan.add(f"proxy server {des['host']} {des['port']}")
    if "exceptions" in des:
        have = {e.lower() for e in cur["exceptions"]}
        want = set(des["exceptions"])
        for item in cur["exceptions"]:
            if item.lower() not in want:
                plan.add(f"no proxy exception {item}")
        for item in des["exceptions"]:
            if item not in have:
                plan.add(f"proxy exception {item}")


def _verify_proxy(after: dict, des: dict) -> list[str]:
    problems = []
    if "host" in des:
        got = ((after["host"] or "").lower() or None, after["port"] if after["host"] else None)
        if got != (des["host"], des["port"]):
            problems.append(f"proxy server is {got[0] or 'not set'}{':' + str(got[1]) if got[1] else ''}, expected {des['host'] or 'not set'}{':' + str(des['port']) if des['port'] else ''}")
    if "exceptions" in des and {e.lower() for e in after["exceptions"]} != set(des["exceptions"]):
        problems.append("the proxy exception list does not match what was asked for")
    return problems


def _clean_snmp(desired: dict) -> dict:
    _only(desired, {"add_communities", "remove_communities", "hosts", "add_hosts", "remove_hosts", "add_users", "remove_users"}, "snmp")
    out: dict[str, Any] = {}
    for key in ("add_communities", "remove_communities"):
        items = desired.get(key) or []
        if not isinstance(items, list) or len(items) > 16:
            raise SettingsError(f"snmp {key.replace('_', ' ')}: a list of at most 16 community names was expected")
        out[key] = [_secret_word(item, "SNMP community", low=4, high=32) for item in items]
    for key in ("hosts", "add_hosts"):          # `hosts` is the complete list (used by undo); `add_hosts` adds to what the AP has
        hosts = desired.get(key)
        if hosts is None:
            continue
        if not isinstance(hosts, list) or len(hosts) > 16:
            raise SettingsError("snmp hosts: a list of at most 16 hosts was expected")
        clean_hosts = []
        for item in hosts:
            if not isinstance(item, dict) or set(item) - {"address", "version", "name"}:
                raise SettingsError("snmp host: address, version and community are expected")
            version = str(item.get("version") or "2c").lower()
            if version not in SNMP_VERSIONS:
                raise SettingsError(f"snmp host version '{version[:6]}' is not offered (only {', '.join(SNMP_VERSIONS)} has been checked on hardware)")
            address = host_value(item.get("address"), "SNMP host")
            if not address:
                raise SettingsError("snmp host: an address is needed")
            clean_hosts.append({"address": address, "version": version, "name": _secret_word(item.get("name"), "SNMP host community", low=4, high=32)})
        out[key] = clean_hosts
    removed_hosts = desired.get("remove_hosts") or []
    if not isinstance(removed_hosts, list) or len(removed_hosts) > 16:
        raise SettingsError("snmp remove hosts: a list of addresses was expected")
    out["remove_hosts"] = [h for h in (host_value(item, "SNMP host") for item in removed_hosts) if h]
    users = desired.get("add_users") or []
    if not isinstance(users, list) or len(users) > 8:
        raise SettingsError("snmp users: a list of at most 8 users was expected")
    clean_users = []
    for item in users:
        if not isinstance(item, dict) or set(item) - {"name", "auth_password", "priv_password"}:
            raise SettingsError("snmp user: name, authentication password and privacy password are expected")
        name = item.get("name")
        if not isinstance(name, str) or not _USER.match(name):
            raise SettingsError("snmp user name: start with a letter; letters, digits . _ - up to 32 characters")
        clean_users.append({"name": name, "auth_password": _secret_word(item.get("auth_password"), "SNMPv3 authentication password", low=8, high=64),
                            "priv_password": _secret_word(item.get("priv_password"), "SNMPv3 privacy password", low=8, high=64)})
    out["add_users"] = clean_users
    removed = desired.get("remove_users") or []
    if not isinstance(removed, list) or len(removed) > 16 or any(not isinstance(n, str) or not _USER.match(n) for n in removed):
        raise SettingsError("snmp remove users: a list of user names was expected")
    out["remove_users"] = list(removed)
    return out


def _touches_hosts(des: dict) -> bool:
    return "hosts" in des or bool(des.get("add_hosts")) or bool(des.get("remove_hosts"))


def _expected_hosts(current_hosts: list[dict], des: dict) -> set[tuple]:
    """The trap hosts the AP should have after the change: the complete list if one was given, else what it has now; minus the
    addresses to remove; plus the hosts to add (an added host replaces an entry of the same address and version)."""
    if "hosts" in des:
        want = {(h["address"], h["version"], h["name"]) for h in des["hosts"]}
    else:
        want = {(h["address"], h["version"], h.get("name")) for h in current_hosts}
    gone = set(des.get("remove_hosts", []))
    want = {t for t in want if t[0] not in gone}
    for host in des.get("add_hosts", []):
        want = {t for t in want if not (t[0] == host["address"] and t[1] == host["version"])}
        want.add((host["address"], host["version"], host["name"]))
    return want


def _plan_snmp(cur: dict, des: dict, plan: Plan) -> None:
    for name in des.get("remove_communities", []):
        plan.add(f"no snmp-server community {name}", f"no snmp-server community {SECRET_MASK}")
    if des.get("remove_communities"):
        plan.warnings.append("The AP stores communities as one-way hashes: a removed community cannot be restored by an undo, and the manager cannot tell whether the name you typed existed (only the count is checked).")
        plan.unrestorable.append("removed SNMP communities")
    for name in des.get("add_communities", []):
        plan.add(f"snmp-server community {name}", f"snmp-server community {SECRET_MASK}")
    if _touches_hosts(des):
        have = {(h["address"], h["version"], h.get("name")) for h in cur["hosts"]}
        want = _expected_hosts(cur["hosts"], des)
        for address, version, name in sorted(have - want, key=str):
            plan.add(f"no snmp-server host {address} version {version} {name}", f"no snmp-server host {address} version {version} {SECRET_MASK}")
        for address, version, name in sorted(want - have, key=str):
            plan.add(f"snmp-server host {address} version {version} {name}", f"snmp-server host {address} version {version} {SECRET_MASK}")
    existing = {u["name"] for u in cur["users"]}
    for name in des.get("remove_users", []):
        if name in existing:
            plan.add(f"no snmp-server user {name}")
            plan.unrestorable.append(f"SNMPv3 user {name}")
            plan.warnings.append(f"SNMPv3 user {name} is removed; its passwords are not recoverable, so an undo cannot recreate it.")
    for user in des.get("add_users", []):
        if user["name"] in existing:
            plan.warnings.append(f"SNMPv3 user {user['name']} already exists and is left as it is; remove it first to change its passwords.")
            continue
        plan.add(f"snmp-server user {user['name']} sha {user['auth_password']} aes {user['priv_password']}", f"snmp-server user {user['name']} sha {SECRET_MASK} aes {SECRET_MASK}")


def _verify_snmp(after: dict, des: dict, before: dict | None = None) -> list[str]:
    problems = []
    if _touches_hosts(des) and (before is not None or "hosts" in des):
        got = {(h["address"], h["version"], h.get("name")) for h in after["hosts"]}
        if got != _expected_hosts(before["hosts"] if before is not None else [], des):
            problems.append("the SNMP trap host list does not match what was asked for")
    names = {u["name"] for u in after["users"]}
    existing = {u["name"] for u in (before or {"users": []})["users"]}
    for user in des.get("add_users", []):
        if user["name"] not in existing and user["name"] not in names:
            problems.append(f"SNMPv3 user {user['name']} is not in the AP's configuration")
    for name in des.get("remove_users", []):
        if name in names:
            problems.append(f"SNMPv3 user {name} is still in the AP's configuration")
    if before is not None:
        adds, removes = bool(des.get("add_communities")), bool(des.get("remove_communities"))
        if adds and not removes and after["communities"] < before["communities"]:
            problems.append("the SNMP community count went down after adding one")
        if removes and not adds and after["communities"] > before["communities"]:
            problems.append("the SNMP community count went up after removing one")
    return problems


def _clean_time(desired: dict) -> dict:
    _only(desired, {"timezone", "hour", "minute"}, "time")
    name = _text(desired.get("timezone"))
    if not name or not _TZNAME.match(name):
        raise SettingsError("time zone name: a short name such as Pacific or UTC (letters, digits and _ + -, starting with a letter)")
    minute = _int(desired.get("minute", 0), "Time zone minutes", 0, 59)
    if minute not in (0, 15, 30, 45):
        raise SettingsError("time zone minutes: 0, 15, 30 or 45")
    return {"timezone": name, "hour": _int(desired.get("hour", 0), "Time zone hours", -12, 14), "minute": minute}


def _plan_time(cur: dict, des: dict, plan: Plan) -> None:
    if (cur["timezone"], cur["hour"], cur["minute"]) != (des["timezone"], des["hour"], des["minute"]):
        plan.add(f"clock timezone {des['timezone']} {des['hour']} {des['minute']}")


def _verify_time(after: dict, des: dict) -> list[str]:
    got = (after["timezone"], after["hour"], after["minute"])
    want = (des["timezone"], des["hour"], des["minute"])
    return [] if got == want else [f"time zone is {got[0]} {got[1]}:{got[2]:02d}, expected {want[0]} {want[1]}:{want[2]:02d}" if got[0] else "time zone is not set"]


def _clean_banner(desired: dict) -> dict:
    _only(desired, {"motd"}, "banner")
    text = _text(desired.get("motd"))
    if text is not None and (not _BANNER.match(text) or '"' in text):
        raise SettingsError("banner: one line of plain ASCII text up to 255 characters, without double quotes")
    return {"motd": text}


def _plan_banner(cur: dict, des: dict, plan: Plan) -> None:
    if des["motd"] is None:
        if cur["motd"]:
            plan.add("no banner motd")
    elif (cur["motd"] or "") != des["motd"]:
        plan.add(f'banner motd "{des["motd"]}"')


def _verify_banner(after: dict, des: dict) -> list[str]:
    return [] if (after["motd"] or None) == des["motd"] else ["the login banner on the AP does not match what was asked for"]


def _clean_ap(desired: dict) -> dict:
    _only(desired, {"name", "led_off", "telnet"}, "ap")
    out: dict[str, Any] = {}
    if "name" in desired and _text(desired.get("name")) is not None:
        name = _text(desired["name"])
        if not _APNAME.match(name or ""):
            raise SettingsError("AP name: up to 32 characters: letters, digits and . _ : - (starting with a letter or digit)")
        out["name"] = name
    for key, label in (("led_off", "LEDs off"), ("telnet", "Telnet server")):
        value = _flag(desired.get(key), label)
        if value is not None:
            out[key] = value
    return out


def _plan_ap(cur: dict, des: dict, plan: Plan) -> None:
    if "name" in des and cur["name"] != des["name"]:
        plan.add(f"name {des['name']}")
    if "led_off" in des and cur["led_off"] != des["led_off"]:
        plan.add("led-off" if des["led_off"] else "no led-off")
    if "telnet" in des and cur["telnet"] != des["telnet"]:
        plan.add("telnet-server" if des["telnet"] else "no telnet-server")
        if des["telnet"]:
            plan.warnings.append("Telnet sends the management password in clear text. This manager only uses SSH; leave Telnet off unless something else needs it.")


def _verify_ap(after: dict, des: dict) -> list[str]:
    problems = []
    for key in ("name", "led_off", "telnet"):
        if key in des and after[key] != des[key]:
            problems.append(f"{key.replace('_', ' ')} is {after[key]!r}, expected {des[key]!r}")
    return problems


def _clean_auth_server(desired: dict) -> dict:
    _only(desired, {"add", "remove"}, "auth_server")
    out: dict[str, Any] = {"add": [], "remove": []}
    adds = desired.get("add") or []
    if not isinstance(adds, list) or len(adds) > 8:
        raise SettingsError("RADIUS servers to add: a list of at most 8 was expected")
    for item in adds:
        if not isinstance(item, dict) or set(item) - {"name", "ip", "port", "acctport", "key"}:
            raise SettingsError("a RADIUS server needs a name, an address, a port, an accounting port and a shared secret")
        name = _text(item.get("name"))
        if not name or not _SERVER_NAME.match(name):
            raise SettingsError("RADIUS server name: letters, digits . _ - , starting with a letter, up to 32 characters")
        address = host_value(item.get("ip"), "RADIUS server address")
        if not address:
            raise SettingsError("RADIUS server address: an IPv4 address or host name is needed")
        acct = item.get("acctport", 1813)
        out["add"].append({"name": name, "ip": address, "port": _int(item.get("port", 1812), "RADIUS port", 1, 65535),
                           "acctport": None if acct in (None, "") else _int(acct, "RADIUS accounting port", 1, 65535), "key": _secret_word(item.get("key"), "RADIUS shared secret", low=8, high=64)})
    removes = desired.get("remove") or []
    if not isinstance(removes, list) or len(removes) > 8 or any(not isinstance(n, str) or not _SERVER_NAME.match(n) for n in removes):
        raise SettingsError("RADIUS servers to remove: a list of profile names was expected")
    out["remove"] = list(removes)
    return out


def _plan_auth_server(cur: dict, des: dict, plan: Plan) -> None:
    for item in des["add"]:
        existing = cur["auth_servers"].get(item["name"])
        plan.add(f"wlan auth-server {item['name']}")
        plan.add(f"ip {item['ip']}")
        plan.add(f"port {item['port']}")
        if item["acctport"] is not None:
            plan.add(f"acctport {item['acctport']}")
        plan.add(f"key {item['key']}", f"key {SECRET_MASK}")
        plan.add("exit")
        if existing is not None:
            plan.warnings.append(f"The RADIUS server profile {item['name']} already exists and is rewritten; its previous shared secret is not recoverable.")
            plan.unrestorable.append(f"previous settings of RADIUS server {item['name']}")
    for name in des["remove"]:
        existing = cur["auth_servers"].get(name)
        if existing is None:
            continue
        if existing.get("used_by"):
            plan.warnings.append(f"RADIUS server {name} is NOT removed: SSID profile(s) {', '.join(existing['used_by'])} use it. Change those first.")
            continue
        plan.add(f"no wlan auth-server {name}")
        plan.warnings.append(f"RADIUS server {name} is removed; its shared secret cannot be restored by an undo.")
        plan.unrestorable.append(f"RADIUS server {name}")


def _verify_auth_server(after: dict, des: dict, before: dict | None = None) -> list[str]:
    problems = []
    for item in des["add"]:
        got = after["auth_servers"].get(item["name"])
        if got is None:
            problems.append(f"RADIUS server {item['name']} is not in the AP's configuration")
            continue
        if (got["ip"] or "").lower() != item["ip"] or got["port"] != item["port"] or (item["acctport"] is not None and got["acctport"] != item["acctport"]) or not got["has_key"]:
            problems.append(f"RADIUS server {item['name']} is stored as {got['ip']}:{got['port']} (accounting {got['acctport']}, secret {'set' if got['has_key'] else 'missing'}), not as asked")
    for name in des["remove"]:
        was = (before or {}).get("auth_servers", {}).get(name)
        if was is not None and not was.get("used_by") and name in after["auth_servers"]:
            problems.append(f"RADIUS server {name} is still in the AP's configuration")
    return problems


_CLEAN = {"ntp": _clean_ntp, "syslog": _clean_syslog, "proxy": _clean_proxy, "snmp": _clean_snmp, "time": _clean_time, "banner": _clean_banner, "ap": _clean_ap, "auth_server": _clean_auth_server}
_PLAN = {"ntp": _plan_ntp, "syslog": _plan_syslog, "proxy": _plan_proxy, "snmp": _plan_snmp, "time": _plan_time, "banner": _plan_banner, "ap": _plan_ap, "auth_server": _plan_auth_server}
_VERIFY = {"ntp": _verify_ntp, "syslog": _verify_syslog, "proxy": _verify_proxy, "time": _verify_time, "banner": _verify_banner, "ap": _verify_ap, "auth_server": _verify_auth_server}


# ------------------------------------------------------------------------------------------------ the public surface
def clean(group: str, desired: Any) -> dict[str, Any]:
    """Validate and normalise the values for one group. Raises SettingsError; never returns anything the AP could read as a command."""
    if group not in GROUPS:
        raise SettingsError("unknown settings group")
    if not isinstance(desired, dict):
        raise SettingsError("the settings must be an object of values")
    return _CLEAN[group](desired)


def plan(group: str, current: dict[str, Any], desired: dict[str, Any]) -> Plan:
    """The configuration lines that bring ``current`` (from parse_current) to the cleaned ``desired``."""
    result = Plan()
    _PLAN[group](current if group == "auth_server" else current[group], desired, result)
    return result


def verify(group: str, after: dict[str, Any], desired: dict[str, Any], before: dict[str, Any] | None = None) -> list[str]:
    """Differences between what the AP now says and what was asked for; empty means the change is confirmed."""
    if group == "snmp":
        return _verify_snmp(after["snmp"], desired, before["snmp"] if before else None)
    if group == "auth_server":
        return _verify_auth_server(after, desired, before)
    return _VERIFY[group](after[group], desired)


def desired_from_state(group: str, state: dict[str, Any]) -> dict[str, Any]:
    if group == "auth_server":
        return {"add": [], "remove": []}          # a shared secret is never stored in the clear: nothing can be put back
    """Values that would reproduce ``state`` (a parse_current result taken before a change), as input for an undo.

    SNMP communities and v3 users are hashed on the AP and cannot be put back; the trap-host list can (its community is in clear).
    """
    data = state[group]
    if group == "ntp":
        return {"server": data["server"]}
    if group == "syslog":
        return {"server": data["server"], "levels": dict(data["levels"])}
    if group == "proxy":
        return {"host": data["host"], "port": data["port"], "exceptions": list(data["exceptions"])}
    if group == "snmp":
        return {"hosts": [dict(h) for h in data["hosts"]]}
    if group == "time":
        return {"timezone": data["timezone"] or "none", "hour": data["hour"] or 0, "minute": data["minute"] or 0}
    if group == "banner":
        return {"motd": data["motd"]}
    return {"name": data["name"], "led_off": data["led_off"], "telnet": data["telnet"]}


def rollback_desired(group: str, before: dict[str, Any], desired: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Values that undo a change that was applied but failed verification.

    For everything except SNMP that is the state read before the change. For SNMP the trap-host list is restored, and what the change
    *added* is removed again (the manager knows the plain community names and user names it just sent; it cannot restore what it
    removed, because the AP kept only hashes).
    """
    if group == "auth_server":
        return {"add": [], "remove": [i["name"] for i in desired["add"] if i["name"] not in before["auth_servers"]]}      # a new profile goes again; a replaced one cannot be restored
    if group != "snmp":
        return desired_from_state(group, before)
    existing = {u["name"] for u in before["snmp"]["users"]}
    out: dict[str, Any] = {"hosts": [dict(h) for h in before["snmp"]["hosts"]], "remove_users": [u["name"] for u in desired.get("add_users", []) if u["name"] not in existing]}
    if after["snmp"]["communities"] > before["snmp"]["communities"]:
        out["remove_communities"] = list(desired.get("add_communities", []))
    return out


def secrets_of(group: str, desired: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split cleaned values into (public part, secret part). Only SNMP has secrets. The public part keeps shapes (counts, names of
    SNMPv3 users) so a job record can say what was done without holding any password or community."""
    if group == "auth_server":
        public = {"add": [{k: v for k, v in item.items() if k != "key"} for item in desired["add"]], "remove": list(desired["remove"])}
        return public, {"keys": {item["name"]: item["key"] for item in desired["add"]}}
    if group != "snmp":
        return desired, {}
    public = {
        "add_communities": len(desired.get("add_communities", [])),
        "remove_communities": len(desired.get("remove_communities", [])),
        "add_users": [{"name": u["name"]} for u in desired.get("add_users", [])],
        "remove_users": list(desired.get("remove_users", [])),
    }
    secret: dict[str, Any] = {
        "add_communities": desired.get("add_communities", []),
        "remove_communities": desired.get("remove_communities", []),
        "add_users": desired.get("add_users", []),
    }
    for key in ("hosts", "add_hosts"):
        if key in desired:
            public[key] = [{"address": h["address"], "version": h["version"]} for h in desired[key]]
            secret[key] = desired[key]
    if desired.get("remove_hosts"):
        public["remove_hosts"] = list(desired["remove_hosts"])
    return public, secret


def merge_secrets(group: str, public: dict[str, Any], secret: dict[str, Any]) -> dict[str, Any]:
    if group == "auth_server":
        return {"add": [{**item, "key": secret["keys"][item["name"]]} for item in public.get("add", [])], "remove": list(public.get("remove", []))}
    if group != "snmp":
        return public
    merged = {"remove_users": list(public.get("remove_users", [])), "remove_hosts": list(public.get("remove_hosts", [])),
              **{k: secret.get(k, []) for k in ("add_communities", "remove_communities", "add_users", "add_hosts")}}
    if "hosts" in secret:
        merged["hosts"] = secret["hosts"]
    return merged


def catalog() -> list[dict[str, Any]]:
    """What the page needs to draw the forms. The wording of every hint is a statement that was observed or follows from it."""
    levels = list(LEVEL_INPUT)
    return [
        {"group": "ntp", "title": "NTP (time server)", "scope": "ap", "hint": "The AP keeps one NTP server; a new one replaces the old.",
         "fields": [{"key": "server", "label": "NTP server", "kind": "host", "optional": True, "placeholder": "pool.ntp.org or 192.0.2.10", "hint": "IPv4 address or host name. Leave empty to remove it."}]},
        {"group": "syslog", "title": "Syslog", "scope": "ap", "hint": "The AP keeps one syslog server. Each category has its own level; the factory level is warn.",
         "fields": [{"key": "server", "label": "Syslog server", "kind": "host", "optional": True, "placeholder": "192.0.2.20", "hint": "IPv4 address or host name. Leave empty to stop remote logging."},
                    {"key": "levels", "label": "Level per category", "kind": "levels", "categories": list(CATEGORIES), "choices": levels, "hint": "Only the categories you change are sent."}]},
        {"group": "proxy", "title": "HTTP proxy", "scope": "ap", "hint": "Proxy the AP uses to reach the internet. Proxy login credentials are not offered.",
         "fields": [{"key": "host", "label": "Proxy host", "kind": "host", "optional": True, "placeholder": "proxy.example.net", "hint": "Leave empty to remove the proxy."},
                    {"key": "port", "label": "Port", "kind": "int", "min": 1, "max": 65535, "default": 8080, "hint": "1 to 65535."},
                    {"key": "exceptions", "label": "Hosts that bypass the proxy", "kind": "list", "hint": "One host per line (at most 32)."}]},
        {"group": "snmp", "title": "SNMP", "scope": "ap", "hint": "Communities and SNMPv3 passwords are stored by the AP as one-way hashes: they can be added and removed here but never shown.",
         "custom": "snmp", "fields": []},
        {"group": "time", "title": "Time zone", "scope": "ap", "hint": "Name and offset from UTC. Daylight-saving rules are not edited here.",
         "fields": [{"key": "timezone", "label": "Name", "kind": "text", "placeholder": "Pacific", "hint": "A short label (letters, digits, _ + -)."},
                    {"key": "hour", "label": "Hours from UTC", "kind": "int", "min": -12, "max": 14, "default": 0, "hint": "-12 to 14; west of Greenwich is negative."},
                    {"key": "minute", "label": "Minutes", "kind": "choice", "choices": [0, 15, 30, 45], "default": 0, "hint": "Usually 0."}]},
        {"group": "banner", "title": "Login banner", "scope": "ap", "hint": "One line shown to people who log in to the AP.",
         "fields": [{"key": "motd", "label": "Banner text", "kind": "text", "optional": True, "maxlength": 255, "hint": "Plain ASCII, up to 255 characters, no double quotes. Leave empty to remove it."}]},
        {"group": "auth_server", "title": "RADIUS servers", "scope": "ap", "custom": "auth_server", "fields": [],
         "hint": "RADIUS servers the AP can send 802.1X and MAC authentication to. An SSID refers to one by name. The shared secret is write-only; a removed or replaced profile's secret cannot be restored. A server that an SSID still uses is not removed."},
        {"group": "ap", "title": "This AP", "scope": "ap", "hint": "Options of one access point.",
         "fields": [{"key": "name", "label": "AP name", "kind": "text", "single": True, "hint": "Letters, digits and . _ : -, up to 32. Names must differ, so this can only be set for one AP at a time."},
                    {"key": "led_off", "label": "Switch the LEDs off", "kind": "bool", "hint": "Useful in rooms where the lights are a nuisance."},
                    {"key": "telnet", "label": "Telnet server", "kind": "bool", "hint": "Clear-text management. Leave off."}]},
    ]
