"""Read-only security and network-services view of a stored access-point configuration.

Input is one decrypted running-configuration backup; output is what the Security and Network Services
pages show: RADIUS/auth servers, how each SSID authenticates, access rules (roles), SNMP, syslog and the
HTTP proxy.

HONESTY RULES (this module is written from documented Aruba Instant CLI syntax, NOT from a real
running-config: no real one has been captured yet, so every stanza name below is unverified):

* It reports only what it *recognised*. It never says something is "not configured", only that nothing was
  recognised, because an unfamiliar spelling would otherwise look like an absence.
* Every configuration block it did not recognise is returned (``other_blocks``) so nothing is hidden.
* Every value passes the secret-masking rules before it leaves this module; SNMPv3 user lines and proxy
  credentials get stricter masking than the general rule. Secrets are never parsed into fields.
* Derived labels (for example "802.1X") always travel with the raw wording they were derived from.
"""
from __future__ import annotations

import re
from typing import Any

from app.services.config_text import SECRET_MASK, _blocks, normalize_lines, redact_line

MAX_OTHER_BLOCKS = 300
MAX_LINES_PER_BLOCK = 400

_NAME = r"(\S+)"
_AUTH_SERVER = re.compile(r"^wlan\s+auth-server\s+" + _NAME + r"\s*$", re.IGNORECASE)
_SSID = re.compile(r"^wlan\s+ssid-profile\s+" + _NAME + r"\s*$", re.IGNORECASE)
_ACCESS_RULE = re.compile(r"^wlan\s+access-rule\s+" + _NAME + r"\s*$", re.IGNORECASE)

# Protocol/keyword tokens that may stay visible on an SNMPv3 user line; every other token after the user
# name is masked, because passphrases follow these keywords and may look like anything.
_SNMP_KEYWORDS = {"auth", "priv", "md5", "sha", "sha1", "sha-1", "sha256", "sha384", "sha512", "des", "aes", "aes128", "aes192", "aes256", "none", "noauth", "authpriv", "authnopriv"}


def _mask(line: str) -> str:
    return redact_line(line.rstrip())


def _children(body: list[str]) -> list[str]:
    """The indented lines of a block (without the header), masked."""
    return [_mask(line) for line in body[1:MAX_LINES_PER_BLOCK + 1]]


def _pairs(children: list[str]) -> dict[str, list[str]]:
    """key -> every value given for it (a key can repeat), from already-masked child lines."""
    out: dict[str, list[str]] = {}
    for line in children:
        parts = line.strip().split(None, 1)
        if parts:
            out.setdefault(parts[0].lower(), []).append(parts[1] if len(parts) > 1 else "")
    return out


def _first(pairs: dict[str, list[str]], key: str) -> str | None:
    values = pairs.get(key)
    return values[0] if values else None


def _flag(pairs: dict[str, list[str]], key: str) -> bool | None:
    """True if the key is present and not explicitly turned off; None if absent."""
    values = pairs.get(key)
    if not values:
        return None
    return values[-1].strip().lower() not in {"disable", "disabled", "off", "no", "false"}


def authentication_label(opmode: str | None, has_auth_server: bool) -> str | None:
    """A reader-friendly name for the SSID's security mode, from the wording the AP used. Derived, not authoritative."""
    if not opmode:
        return "802.1X (an auth server is attached)" if has_auth_server else None
    low = opmode.lower()
    if "enterprise" in low or "dot1x" in low or "802.1x" in low:
        return "802.1X (enterprise)"
    if "owe" in low:
        return "Opportunistic Wireless Encryption (OWE)"
    if "sae" in low:
        return "WPA3 personal (SAE)"
    if "psk" in low or "personal" in low:
        return "Pre-shared key"
    if low in {"opensystem", "open"}:
        return "Open (no encryption)"
    if low.startswith("wpa") and has_auth_server:
        return "802.1X (an auth server is attached)"
    return None


def _auth_server(header: str, body: list[str]) -> dict[str, Any]:
    kids = _children(body)
    pairs = _pairs(kids)
    return {
        "name": _AUTH_SERVER.match(header).group(1),
        "address": _first(pairs, "ip"),
        "port": _first(pairs, "port"),
        "accounting_port": _first(pairs, "acctport"),
        "nas_ip": _first(pairs, "nas-ip"),
        "has_shared_secret": "key" in pairs,
        "settings": kids,
    }


def _ssid(header: str, body: list[str]) -> dict[str, Any]:
    kids = _children(body)
    pairs = _pairs(kids)
    servers = [value.split()[0] for value in pairs.get("auth-server", []) if value.split()]
    opmode = _first(pairs, "opmode")
    label = authentication_label(opmode, bool(servers))
    portal = _first(pairs, "captive-portal")
    # A real AOS 10.4.1.9 factory SSID carries the line 'captive-portal disable': that is "no portal", not a portal named "disable".
    portal_off = portal is not None and portal.strip().lower() in {"disable", "disabled", "off", "no", "false", "none"}
    return {
        "profile": _SSID.match(header).group(1),
        "essid": _first(pairs, "essid"),
        "type": _first(pairs, "type"),
        "opmode": opmode,
        "authentication": label,
        # True / False only when the wording was recognised; None ("not recognised") otherwise, never a guess.
        "dot1x": None if label is None else label.startswith("802.1X"),
        "auth_servers": servers,
        "mac_authentication": _flag(pairs, "mac-authentication"),
        "l2_auth_failthrough": _flag(pairs, "l2-auth-failthrough"),
        "captive_portal": None if portal_off else portal,
        "captive_portal_off": portal_off,
        "has_passphrase": any(k in pairs for k in ("wpa-passphrase", "psk", "wpa-psk")),
        "role_derivation": [v for k in ("set-role", "set-role-by-ssid", "role-derivation") for v in pairs.get(k, [])],
        "vlan": _first(pairs, "vlan"),
        "rf_band": _first(pairs, "rf-band"),
        "settings": kids,
    }


def _access_rule(header: str, body: list[str]) -> dict[str, Any]:
    kids = _children(body)
    rules = [line.strip() for line in kids if line.strip().lower().startswith("rule ")]
    return {"name": _ACCESS_RULE.match(header).group(1), "rules": rules, "rule_count": len(rules), "settings": kids}


def _snmp(lines: list[str]) -> dict[str, Any]:
    communities: list[str] = []
    hosts: list[dict[str, Any]] = []
    users: list[dict[str, Any]] = []
    engine_id: str | None = None
    other: list[str] = []
    for raw in lines:
        tokens = raw.split()
        sub = tokens[1].lower() if len(tokens) > 1 else ""
        if sub == "community" and len(tokens) > 2:
            communities.append(_mask(raw))
        elif sub == "host" and len(tokens) > 2:
            hosts.append({"address": tokens[2], "version": next((t for t in tokens[3:] if t.lower() in {"1", "2c", "3", "v1", "v2c", "v3"}), None), "line": _mask(" ".join(tokens[:3] + [SECRET_MASK] * (len(tokens) - 3)))})
        elif sub == "user" and len(tokens) > 2:
            rest = [t if t.lower() in _SNMP_KEYWORDS else SECRET_MASK for t in tokens[3:]]
            users.append({"name": tokens[2], "line": " ".join(tokens[:3] + rest)})
        elif sub == "engine-id" and len(tokens) > 2:
            engine_id = tokens[2]
        else:
            other.append(_mask(raw))
    versions = []
    if communities or any(h["version"] in {"1", "2c", "v1", "v2c"} for h in hosts):
        versions.append("v1/v2c (community strings)")
    if users or any(h["version"] in {"3", "v3"} for h in hosts):
        versions.append("v3 (users)")
    return {"recognised": bool(lines), "versions": versions, "community_count": len(communities), "communities": communities, "hosts": hosts, "users": users, "engine_id": engine_id, "other": other}


def _syslog(lines: list[str]) -> dict[str, Any]:
    servers, levels, facilities, other = [], [], [], []
    for raw in lines:
        tokens = raw.split()
        head = tokens[0].lower()
        if head == "syslog-server" and len(tokens) > 1:
            servers.append({"address": tokens[1], "line": _mask(raw)})
        elif head == "syslog-level":
            levels.append(_mask(raw))
        elif head == "syslog-facility":
            facilities.append(_mask(raw))
        else:
            other.append(_mask(raw))
    return {"recognised": bool(lines), "servers": servers, "levels": levels, "facilities": facilities, "other": other}


def _proxy(lines: list[str]) -> dict[str, Any]:
    """Host and port stay visible on `proxy server <host> [<port>]`; the name of an exception list is not secret;
    on every other form everything after the sub-command is masked, because credentials can sit anywhere."""
    entries, server = [], None
    for raw in lines:
        tokens = raw.split()
        sub = tokens[1].lower() if len(tokens) > 1 else ""
        if sub == "server":
            keep = 4 if len(tokens) > 3 and tokens[3].isdigit() else 3
            shown = tokens[:keep] + [SECRET_MASK] * (len(tokens) - keep)
            if len(tokens) >= 3 and server is None:
                server = {"host": tokens[2], "port": tokens[3] if keep == 4 else None}
        elif sub in {"exception", "exceptions", "bypass"}:
            shown = tokens
        else:
            shown = tokens[:2] + [SECRET_MASK] * (len(tokens) - 2)
        entries.append(_mask(" ".join(shown)))
    return {"recognised": bool(lines), "server": server, "lines": entries}


# The AP's own RADIUS server: valid in `auth-server` although the configuration prints no `wlan auth-server` block for it
# (its show summary lists "InternalServer 127.0.0.1:1616" on a factory AP-325).
BUILT_IN_AUTH_SERVERS = ("InternalServer",)


def auth_server_defined(configuration: str, name: str | None) -> tuple[bool, list[str]]:
    """Whether an SSID may reference ``name``: it is the built-in server or has a `wlan auth-server` block in this configuration.

    Returns (defined, the names that are defined). An AP accepts `auth-server <anything>` without checking (seen on real AP-325s:
    a WPA2-Enterprise SSID pointing at a server that does not exist was committed and verified as written), so the manager checks.
    """
    names = sorted({str(s["name"]) for s in analyze(configuration)["auth_servers"]} | set(BUILT_IN_AUTH_SERVERS))
    wanted = (name or "").strip().strip('"').lower()
    return (bool(wanted) and any(n.lower() == wanted for n in names), names)


def analyze(configuration: str) -> dict[str, Any]:
    """Everything the Security and Network Services pages show, from one configuration text."""
    lines = normalize_lines(configuration or "")
    blocks = _blocks(lines)
    auth_servers: list[dict] = []
    ssids: list[dict] = []
    rules: list[dict] = []
    snmp_lines: list[str] = []
    syslog_lines: list[str] = []
    proxy_lines: list[str] = []
    other: list[dict] = []
    recognised = 0
    for (header, _), body in blocks:
        if _AUTH_SERVER.match(header):
            auth_servers.append(_auth_server(header, body)); recognised += 1
        elif _SSID.match(header):
            ssids.append(_ssid(header, body)); recognised += 1
        elif _ACCESS_RULE.match(header):
            rules.append(_access_rule(header, body)); recognised += 1
        elif header.lower().startswith("snmp-server") and len(body) == 1:
            snmp_lines.append(header); recognised += 1
        elif header.lower().startswith("syslog-") and len(body) == 1:
            syslog_lines.append(header); recognised += 1
        elif re.match(r"^proxy\s", header, re.IGNORECASE) and len(body) == 1:
            proxy_lines.append(header); recognised += 1
        elif len(other) < MAX_OTHER_BLOCKS:
            other.append({"header": _mask(header), "lines": len(body)})
    mac_ssids = [s for s in ssids if s["mac_authentication"]]
    return {
        "auth_servers": auth_servers,
        "ssids": ssids,
        "access_rules": rules,
        "snmp": _snmp(snmp_lines),
        "syslog": _syslog(syslog_lines),
        "proxy": _proxy(proxy_lines),
        "summary": {
            "auth_servers": len(auth_servers),
            "ssids": len(ssids),
            "ssids_dot1x": sum(1 for s in ssids if s["dot1x"]),
            "ssids_mac_auth": len(mac_ssids),
            "ssids_open": sum(1 for s in ssids if (s["authentication"] or "").startswith("Open")),
            "access_rules": len(rules),
            "recognised_blocks": recognised,
            "total_blocks": len(blocks),
        },
        "other_blocks": other,
        "other_blocks_truncated": (len(blocks) - recognised) > len(other),
        "notice": (
            "Read from the latest stored backup, with secret values masked. Recognition follows documented Instant CLI "
            "syntax and has not been checked against output from your devices: if something you configured is missing "
            "here, look under 'Other configuration blocks' and report the spelling so it can be added. "
            "Absence in this view does not prove something is not configured."
        ),
    }
