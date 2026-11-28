from __future__ import annotations

import re
from typing import Any

from app.platforms import normalize_model


_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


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
        if command_lower and stripped.lower() == command_lower:
            continue
        if re.fullmatch(r".{0,100}[#>]", stripped) and len(stripped.split()) <= 4:
            continue
        cleaned.append(line.rstrip())
    return "\n".join(cleaned).strip()


def first_match(patterns: list[str], text: str, flags: int = re.IGNORECASE | re.MULTILINE) -> str | None:
    for pattern in patterns:
        match = re.search(pattern, text, flags)
        if match:
            value = match.group(1).strip().strip(",")
            if value:
                return value
    return None


def parse_model(text: str) -> str | None:
    patterns = [
        r"\b(?:IAP|AP)[-_ ]?([0-9]{3}[A-Z0-9]{0,8})\b",
        r"\b(?:AP\s+)?MODEL\s*[:=]\s*(?:(?:IAP|AP)[-_ ]?)?([0-9]{3}[A-Z0-9]{0,8})\b",
        r"\b([0-9]{3}[A-Z0-9]{0,8})\s*\((?:indoor|outdoor|hospitality|remote|hardened)[^)]*\)",
    ]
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
        "has_passphrase": False,
    }


def _security_from_opmode(value: str) -> str:
    normalized = value.strip().casefold()
    if normalized in {"open", "opensystem", "wpa3-open", "enhanced-open"}:
        return "open"
    if "psk" in normalized or "sae" in normalized:
        return "wpa2-personal"
    if normalized in {"wpa2-aes", "wpa-aes", "dynamic-wep"} or "802.1x" in normalized:
        return "wpa2-enterprise"
    return normalized


def parse_ssid_profiles(config: str) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    subordinate = {
        "essid", "type", "opmode", "wpa-passphrase", "vlan", "rf-band", "enable", "disable",
        "hide-ssid", "no", "dtim-period", "broadcast-filter", "g-min-tx-rate", "a-min-tx-rate",
        "max-clients-threshold", "dot11k", "dot11v", "dot11r", "mdid", "auth-server",
        "deny-inter-user-bridging", "deny-local-routing", "captive-portal", "utf8", "index",
        "inactivity-timeout", "dmo-channel-utilization-threshold", "local-probe-req-thresh",
    }

    def flush() -> None:
        nonlocal current
        if current:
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
                }.get(str(profile["security_mode"]), str(profile["security_mode"])),
                "enabled": profile["enabled"],
                "band": profile["rf_band"],
            }
        )
    return result


def parse_discovery(outputs: dict[str, str], protocol: str) -> dict[str, Any]:
    combined = "\n".join(outputs.values())
    configuration = outputs.get("show running-config", "")
    return {
        "protocol": protocol,
        "name": parse_hostname(combined),
        "model": parse_model(combined),
        "serial_number": parse_serial(combined),
        "mac_address": parse_mac(combined),
        "firmware_version": parse_version(combined),
        "client_count": parse_client_count(outputs.get("show summary", combined)),
        "wlans": parse_wlans(configuration),
    }
