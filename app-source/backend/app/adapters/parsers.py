from __future__ import annotations

import re
from typing import Any

from app.platforms import normalize_model


_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


# Printed at login (and so sometimes as the first line of the first command's output) while an AP still has its default
# management password, seen on real AP-325s. It is not configuration: left in, it makes a backup differ for no reason.
_LOGIN_BANNERS = frozenset({"please change default password to private ones before any other operator."})


def normalize_cli_output(value: str, command: str | None = None) -> str:
    text = _ANSI_RE.sub("", value).replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("cli output:", "", 1).strip()
    lines = text.splitlines()
    cleaned: list[str] = []
    command_lower = command.lower().strip() if command else None
    for line in lines:
        stripped = line.strip()
        if not stripped:
            cleaned.append("")
            continue
        if stripped.startswith("COMMAND="):
            continue
        if stripped.lower() in _LOGIN_BANNERS:
            continue
        if command_lower and stripped.lower() == command_lower:
            continue
        if re.fullmatch(r".{0,100}[#>]", stripped) and len(stripped.split()) <= 4:
            continue
        cleaned.append(line.rstrip())
    return "\n".join(cleaned).strip()


_CLI_REJECTION = re.compile(
    r"(?i)^\s*(?:%\s*(?:invalid|unknown|error|incomplete|ambiguous|parse error)"
    r"|(?:error|invalid input(?: detected)?|unknown command|command not found|command failed|incomplete command"
    r"|ambiguous command|parse error)\b)"
)


def clean_raw_output(value: str, command: str) -> str:
    """Diagnostics-grade cleanup: ANSI codes, CR/LF, and the echo of ``command``; nothing else.

    ``normalize_cli_output`` also drops every short line that ends in ``#`` or ``>`` (it assumes those
    are prompts), which is right for configuration and wrong for a support bundle, where such lines
    are ordinary content. Here only the first echo of the command and a leading REST "COMMAND=" /
    "cli output:" wrapper are removed.
    """
    text = _ANSI_RE.sub("", value).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip().startswith("COMMAND="):
        lines.pop(0)
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip().lower() in {"cli output:", "cli output"}:
        lines.pop(0)
    elif lines and lines[0].strip().lower().startswith("cli output:"):
        lines[0] = lines[0].split(":", 1)[1].lstrip()
    if lines and lines[0].strip().lower() == command.strip().lower():
        lines.pop(0)
    while lines and lines[0].strip().lower() in _LOGIN_BANNERS:
        lines.pop(0)
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def cli_rejection(text: str) -> str | None:
    """The line where the CLI refused the command, if it did. Only the first lines are examined: a
    refusal is printed immediately, and long output legitimately contains lines starting with "Error"."""
    seen = 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        if _CLI_REJECTION.search(line):
            return line.strip()[:200]
        seen += 1
        if seen >= 4:
            break
    return None


def first_match(patterns: list[str], text: str, flags: int = re.IGNORECASE | re.MULTILINE) -> str | None:
    for pattern in patterns:
        match = re.search(pattern, text, flags)
        if match:
            value = match.group(1).strip().strip(",")
            if value:
                return value
    return None


_MODEL_FROM_VERSION_RE = re.compile(r"\(\s*MODEL\s*:\s*(?:(?:IAP|AP)[-_ ]?)?([0-9]{3}[A-Z0-9]{0,8})\s*\)", re.IGNORECASE)


def parse_model_from_version(text: str | None) -> str | None:
    """The authoritative model: the "ArubaOS (MODEL: 325), Version ..." line of `show version`."""
    match = _MODEL_FROM_VERSION_RE.search(text or "")
    return normalize_model(match.group(1)) if match else None


def parse_model(text: str, *, strict: bool = False) -> str | None:
    """Find a model in free text. ``strict`` skips the generic "AP-ddd anywhere" pattern, which also
    matches AP names, hostnames and SSID names, so it must never be trusted for a device's identity."""
    patterns = [
        r"\b(?:IAP|AP)[-_ ]?([0-9]{3}[A-Z0-9]{0,8})\b",
        r"\b(?:AP\s+)?MODEL\s*[:=]\s*(?:(?:IAP|AP)[-_ ]?)?([0-9]{3}[A-Z0-9]{0,8})\b",
        r"\b([0-9]{3}[A-Z0-9]{0,8})\s*\((?:indoor|outdoor|hospitality|remote|hardened)[^)]*\)",
    ]
    if strict:
        patterns = patterns[1:]
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            normalized = normalize_model(match.group(1))
            if normalized:
                return normalized
    return None


def parse_version(text: str) -> str | None:
    return first_match(
        [
            r"^ArubaOS.*?Version\s+([^,\s]+)",
            r"^Software\s+Version\s*[:=]\s*(\S+)",
            r"^Version\s*[:=]\s*(\S+)",
            r"\bVersion\s+(\d+\.\d+(?:\.\d+)*(?:[-_.A-Za-z0-9]+)?)",
        ],
        text,
    )


def parse_hostname(text: str) -> str | None:
    return first_match(
        [
            r"^Name\s*[:=]\s*(\S+)",
            r"^Hostname\s*[:=]\s*(\S+)",
            r"^Virtual Controller Name\s*[:=]\s*(\S+)",
        ],
        text,
    )


def parse_serial(text: str) -> str | None:
    return first_match(
        [
            r"^Serial(?:\s+Number|\s*#)?\s*[:=]\s*(\S+)",
            r"\bSerial\s*#\s+(\S+)",
        ],
        text,
    )


def parse_mac(text: str) -> str | None:
    value = first_match(
        [
            r"^(?:Base\s+)?MAC(?:\s+Address)?\s*[:=]\s*([0-9a-f:.\-]{12,17})",
            r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b",
        ],
        text,
    )
    return value.lower() if value else None


def parse_client_count(text: str) -> int:
    value = first_match(
        [
            r"^Clients?\s*[:=]\s*(\d+)",
            r"^Total\s+Clients?\s*[:=]\s*(\d+)",
            r"\b(\d+)\s+Clients?\b",
        ],
        text,
    )
    return int(value) if value and value.isdigit() else 0


def _default_ssid_state(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "essid": name,
        "network_type": "employee",
        "security_mode": "open",
        "vlan_id": 1,
        "rf_band": "all",
        "enabled": True,
        "hidden_ssid": False,
        "broadcast_filter": "arp",
        "dtim_period": 1,
        "g_min_tx_rate": 1,
        "a_min_tx_rate": 6,
        "max_clients": 64,
        "dot11k": False,
        "dot11v": False,
        "dot11r": False,
        "mdid": None,
        "auth_server": None,
        "deny_inter_user_bridging": False,
        "deny_local_routing": False,
        "mac_authentication": False,
        "advertise_ap_name": False,
        "dynamic_multicast_optimization": False,
        "deny_intra_vlan": False,
        "inactivity_timeout": None,
        "has_passphrase": False,
    }


def _security_from_opmode(value: str) -> str:
    normalized = value.strip().casefold()
    # Exact words first: an AP-325 (AOS 10.4.1.9) stores exactly these, and WPA3 must not be read as WPA2 (or Enhanced Open as open).
    exact = {
        "opensystem": "open", "open": "open", "wpa3-open": "open",
        "enhanced-open": "enhanced-open",
        "wpa3-sae-aes": "wpa3-personal",
        "wpa2-psk-aes,wpa3-sae-aes": "wpa2-wpa3-personal", "wpa3-sae-aes,wpa2-psk-aes": "wpa2-wpa3-personal",
    }
    if normalized in exact:
        return exact[normalized]
    if "psk" in normalized or "sae" in normalized:
        return "wpa2-personal"
    if normalized in {"wpa2-aes", "wpa-aes", "dynamic-wep"} or "802.1x" in normalized:
        return "wpa2-enterprise"
    return normalized


def _config_is_aos10(config: str) -> bool:
    """The first line of an AP's running configuration is "version <release>"; AOS 10 prints 10.x."""
    match = re.search(r"(?m)^\s*version\s+(\d+)\.", config)
    return bool(match) and match.group(1) == "10"


def parse_ssid_profiles(config: str) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    aos10 = _config_is_aos10(config)
    current: dict[str, Any] | None = None
    subordinate = {
        "essid", "type", "opmode", "wpa-passphrase", "vlan", "rf-band", "enable", "disable",
        "hide-ssid", "no", "dtim-period", "broadcast-filter", "g-min-tx-rate", "a-min-tx-rate",
        "max-clients-threshold", "dot11k", "dot11v", "dot11r", "mdid", "auth-server",
        "deny-inter-user-bridging", "deny-local-routing", "captive-portal", "utf8", "index",
        "inactivity-timeout", "dmo-channel-utilization-threshold", "local-probe-req-thresh",
        "mac-authentication", "advertise-ap-name", "dynamic-multicast-optimization", "deny-intra-vlan-traffic", "max-authentication-failures",
    }

    def flush() -> None:
        nonlocal current
        if current:
            if aos10:
                current["_unsupported"] = ["dot11v"]      # AOS 10 has no such setting (observed): never compared
            profiles.append(current)
            current = None

    for raw in config.splitlines():
        stripped = raw.strip()
        match = re.match(r"wlan\s+ssid-profile\s+(.+)$", stripped, re.IGNORECASE)
        if match:
            flush()
            current = _default_ssid_state(match.group(1).strip().strip('"'))
            continue
        if current is None:
            continue
        if not stripped:
            continue
        if stripped.casefold() in {"exit", "end", "!"}:
            flush()
            continue
        first_word = stripped.split(maxsplit=1)[0].casefold()
        if raw == raw.lstrip() and first_word not in subordinate:
            flush()
            continue

        lower = stripped.casefold()
        if match := re.match(r"essid\s+(.+)$", stripped, re.IGNORECASE):
            current["essid"] = match.group(1).strip().strip('"')
        elif match := re.match(r"type\s+(employee|voice|guest)$", stripped, re.IGNORECASE):
            current["network_type"] = match.group(1).casefold()
        elif match := re.match(r"opmode\s+(.+)$", stripped, re.IGNORECASE):
            current["opmode"] = match.group(1).strip().casefold()
            current["security_mode"] = _security_from_opmode(match.group(1))
        elif lower.startswith("wpa-passphrase "):
            current["has_passphrase"] = True
        elif match := re.match(r"vlan\s+(\d+)$", stripped, re.IGNORECASE):
            current["vlan_id"] = int(match.group(1))
        elif match := re.match(r"rf-band\s+(2\.4|5(?:\.0)?|all)$", stripped, re.IGNORECASE):
            band = match.group(1).casefold()
            current["rf_band"] = "5" if band.startswith("5") else band
        elif lower == "enable":
            current["enabled"] = True
        elif lower == "disable":
            current["enabled"] = False
        elif lower == "hide-ssid":
            current["hidden_ssid"] = True
        elif lower == "no hide-ssid":
            current["hidden_ssid"] = False
        elif match := re.match(r"broadcast-filter\s+(.+)$", stripped, re.IGNORECASE):
            value = match.group(1).strip().casefold()
            current["broadcast_filter"] = "disabled" if value in {"none", "disabled"} else value
        elif match := re.match(r"dtim-period\s+(\d+)$", stripped, re.IGNORECASE):
            current["dtim_period"] = int(match.group(1))
        elif match := re.match(r"g-min-tx-rate\s+(\d+)$", stripped, re.IGNORECASE):
            current["g_min_tx_rate"] = int(match.group(1))
        elif match := re.match(r"a-min-tx-rate\s+(\d+)$", stripped, re.IGNORECASE):
            current["a_min_tx_rate"] = int(match.group(1))
        elif match := re.match(r"max-clients-threshold\s+(\d+)$", stripped, re.IGNORECASE):
            current["max_clients"] = int(match.group(1))
        elif lower in {"dot11k", "dot11k enable", "dot11k enabled"}:
            current["dot11k"] = True
        elif lower in {"no dot11k", "dot11k disable", "dot11k disabled"}:
            current["dot11k"] = False
        elif lower in {"dot11v", "dot11v enable", "dot11v enabled"}:
            current["dot11v"] = True
        elif lower in {"no dot11v", "dot11v disable", "dot11v disabled"}:
            current["dot11v"] = False
        elif lower in {"dot11r", "dot11r enable", "dot11r enabled"}:
            current["dot11r"] = True
        elif lower in {"no dot11r", "dot11r disable", "dot11r disabled"}:
            current["dot11r"] = False
        elif match := re.match(r"mdid\s+(\d+)$", stripped, re.IGNORECASE):
            current["mdid"] = int(match.group(1))
        elif match := re.match(r"auth-server\s+(.+)$", stripped, re.IGNORECASE):
            current["auth_server"] = match.group(1).strip().strip('"')
        elif lower == "deny-inter-user-bridging":
            current["deny_inter_user_bridging"] = True
        elif lower == "no deny-inter-user-bridging":
            current["deny_inter_user_bridging"] = False
        elif lower == "deny-local-routing":
            current["deny_local_routing"] = True
        elif lower == "no deny-local-routing":
            current["deny_local_routing"] = False
        elif lower == "mac-authentication":
            current["mac_authentication"] = True
        elif lower == "advertise-ap-name":
            current["advertise_ap_name"] = True
        elif lower == "dynamic-multicast-optimization":
            current["dynamic_multicast_optimization"] = True
        elif lower == "deny-intra-vlan-traffic":
            current["deny_intra_vlan"] = True
        elif match := re.match(r"inactivity-timeout\s+(\d+)$", stripped, re.IGNORECASE):
            current["inactivity_timeout"] = int(match.group(1))
    flush()

    seen: set[str] = set()
    safe: list[dict[str, Any]] = []
    for item in profiles:
        key = str(item.get("name") or "")
        if key and key not in seen:
            seen.add(key)
            safe.append(item)
    return safe


def get_ssid_profile(config: str, profile_name: str) -> dict[str, Any] | None:
    for profile in parse_ssid_profiles(config):
        if str(profile.get("name")) == profile_name:
            return profile
    return None


def parse_wlans(config: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for profile in parse_ssid_profiles(config):
        result.append(
            {
                "profile": profile["name"],
                "ssid": profile["essid"],
                "vlan": str(profile["vlan_id"]),
                "security": {
                    "open": "Open",
                    "wpa2-personal": "WPA2-Personal",
                    "wpa2-enterprise": "WPA2-Enterprise",
                    "wpa3-personal": "WPA3-Personal",
                    "wpa2-wpa3-personal": "WPA2/WPA3-Personal",
                    "enhanced-open": "Enhanced Open (OWE)",
                }.get(str(profile["security_mode"]), str(profile["security_mode"])),
                "enabled": profile["enabled"],
                "band": profile["rf_band"],
            }
        )
    return result


_PAIR_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 _/.\-]*?)\s*:\s*(.*?)\s*$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _pairs(text: str | None) -> dict[str, str]:
    """"Key   :value" lines (the layout of show summary / ap-env / swarm state) as {lower-case key: value}."""
    pairs: dict[str, str] = {}
    for line in (text or "").splitlines():
        match = _PAIR_RE.match(line)
        if match:
            pairs.setdefault(match.group(1).strip().lower(), match.group(2).strip())
    return pairs


def _flag(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in {"1", "yes", "true", "enable", "enabled"}:
        return True
    if lowered in {"0", "no", "false", "disable", "disabled"}:
        return False
    return None


_TABLE_TITLE_RE = re.compile(r"^\s*(\d+)\s+(.+?)\s*$")


def parse_titled_table(text: str | None, title_pattern: str) -> list[dict[str, str]]:
    """Parse a table printed as "<N> <Title>" / rule / header / rule / N rows.

    Columns are cut at the starts of the dash runs under the header, because cells can be blank (an
    empty "Uplink Port" would shift every later value if the row were split on whitespace). The title
    states how many rows follow, which is also how the end of the table is known. Keys are the header
    names lower-cased with non-alphanumerics collapsed to "_" ("Serial #" -> "serial").
    """
    lines = (text or "").splitlines()
    for index, line in enumerate(lines):
        title = _TABLE_TITLE_RE.match(line)
        if not title or not re.fullmatch(title_pattern, title.group(2), re.IGNORECASE):
            continue
        if index + 3 >= len(lines) or not re.fullmatch(r"-+", lines[index + 1].strip()):
            continue
        header, rule = lines[index + 2], lines[index + 3]
        starts = [match.start() for match in re.finditer(r"-+", rule)]
        if not starts or rule.replace("-", "").strip():
            continue
        ends = starts[1:] + [None]
        names = [re.sub(r"[^a-z0-9]+", "_", header[a:b].strip().lower()).strip("_") for a, b in zip(starts, ends)]
        rows = []
        for raw in lines[index + 4 : index + 4 + int(title.group(1))]:
            rows.append({name: raw[a:b].strip() for name, a, b in zip(names, starts, ends)})
        return rows
    return []


def parse_cluster_members(show_aps: str | None) -> list[dict[str, Any]]:
    """The access points `show aps` lists. Layout read from real output of single-AP clusters only:
    multi-AP behaviour (member ordering, which row carries the conductor marker) is unverified."""
    members: list[dict[str, Any]] = []
    for row in parse_titled_table(show_aps, r"Access Points?"):
        ip = row.get("ip_address", "")
        model = re.match(r"^([0-9]{3}[A-Z0-9]{0,8})\s*\(", row.get("type", ""))
        clients = row.get("clients", "")
        member = {
            "name": row.get("name"),
            "ip": ip.rstrip("*") if ip.rstrip("*") not in {"", "0.0.0.0"} else None,
            "ip_starred": ip.endswith("*") or None,
            "mode": row.get("mode"),
            "clients": int(clients) if clients.isdigit() else None,
            "model": normalize_model(model.group(1)) if model else None,
            "serial": row.get("serial"),
            "config_id": row.get("config_id"),
            "config_checksum": row.get("config_csum"),
            "age": row.get("age"),
            "hierarchy_mode": row.get("hierarchy_mode"),
            "crash_info": row.get("crash_info"),
        }
        members.append({key: value for key, value in member.items() if value not in (None, "", "--")})
    return members


def parse_identity(outputs: dict[str, str]) -> dict[str, Any]:
    """Operating-mode and cluster identity facts, read from the command that states each one.

    Written against real output from an AP-325 on Instant 8.10.0.24 (one conductor AP). Fields that
    are absent stay absent; nothing is guessed. ``managed_via`` is the raw "Managed Via" value.
    The "Domain" line of show summary is deliberately NOT read as a regulatory domain: it is
    unclear what it holds, and a wrong country/regulatory value is worse than none.
    """
    version_text = outputs.get("show version", "")
    version, summary = _pairs(version_text), _pairs(outputs.get("show summary"))
    env, swarm = _pairs(outputs.get("show ap-env")), _pairs(outputs.get("show swarm state"))
    uptime = re.search(r"^AP uptime is (.+)$", version_text, re.IGNORECASE | re.MULTILINE)
    vc_ip = summary.get("vc ip address")
    classes = [row["name"] for row in parse_titled_table(outputs.get("show summary"), r"AP Class(?:es)?") if row.get("name")]
    members = parse_cluster_members(outputs.get("show aps"))
    identity: dict[str, Any] = {
        "name": env.get("name") or summary.get("name"),
        "ap_ip": env.get("ipaddr") if _IPV4_RE.match(env.get("ipaddr", "")) else None,
        "vc_ip": vc_ip if vc_ip and _IPV4_RE.match(vc_ip) and vc_ip != "0.0.0.0" else None,
        "managed_via": summary.get("managed via"),
        "aruba_central": summary.get("aruba central"),
        "airwave": summary.get("airwave"),
        "controller_less": _flag(env.get("uap_controller_less")),
        "conductor": _flag(env.get("iap_conductor")),
        "swarm_state": swarm.get("ap swarm state"),
        "factory_default": _flag(swarm.get("factory default status")),
        "config_in_flash": _flag(swarm.get("config in flash")),
        "fips_mode": version.get("fips mode"),
        "uptime": uptime.group(1).strip() if uptime else None,
        "reboot_cause": version.get("reboot cause") or version.get("reboot time and cause"),
        "antenna_type": env.get("antenna type"),
        # AP/image class as `show summary` lists it ("1 AP Class": Hercules). One class means the answer is
        # unambiguous; a mixed cluster lists several and none is singled out.
        "ap_classes": classes or None,
        "ap_class": classes[0] if len(classes) == 1 else None,
        "config_sync": _flag(summary.get("config sync status")),
        "config_dirty": _flag(summary.get("configuration dirty")),
        "factory_ssid": summary.get("factory ssid"),
        "image_server_state": summary.get("image server state"),
        "image_server_message": summary.get("image server message"),
        "cluster_members": members or None,
    }
    return {key: value for key, value in identity.items() if value not in (None, "")}


def parse_discovery(outputs: dict[str, str], protocol: str) -> dict[str, Any]:
    combined = "\n".join(outputs.values())
    configuration = outputs.get("show running-config", "")
    version_text = outputs.get("show version", "")
    # Identity comes from the command that states it. Searching the joined output of every command
    # (including the running configuration, where SSID and AP names live) let a name such as
    # "AP515-LOBBY" override the real "ArubaOS (MODEL: 325)" line.
    model = parse_model_from_version(version_text) or parse_model(
        "\n".join(filter(None, [version_text, outputs.get("show aps", "")])), strict=True
    )
    return {
        "protocol": protocol,
        "name": parse_hostname(outputs.get("show summary", "")) or parse_hostname(combined),
        "model": model,
        "serial_number": parse_serial(combined),
        "mac_address": parse_mac(combined),
        "firmware_version": parse_version(version_text) or parse_version(combined),
        "client_count": parse_client_count(outputs.get("show summary", combined)),
        "wlans": parse_wlans(configuration),
    }
