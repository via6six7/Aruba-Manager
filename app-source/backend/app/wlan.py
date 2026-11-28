from __future__ import annotations

import difflib
import hashlib
import json
from typing import Any, NamedTuple


_SECURITY_TO_OPMODE = {
    "open": "opensystem",
    "wpa2-personal": "wpa2-psk-aes",
    "wpa2-enterprise": "wpa2-aes",
}

_STATE_KEYS = (
    "name",
    "essid",
    "network_type",
    "security_mode",
    "auth_server",
    "vlan_id",
    "rf_band",
    "enabled",
    "hidden_ssid",
    "broadcast_filter",
    "dtim_period",
    "g_min_tx_rate",
    "a_min_tx_rate",
    "max_clients",
    "dot11k",
    "dot11v",
    "dot11r",
    "mdid",
    "deny_inter_user_bridging",
    "deny_local_routing",
)


class Dialect(NamedTuple):
    """Which SSID-profile settings an access point's CLI accepts."""

    name: str
    unsupported: frozenset[str]


INSTANT8 = Dialect("instant8", frozenset())
# AOS 10 in local mode (observed on a real AP-325, 10.4.1.10): the SSID profile has no `dot11v` command ("% Parse error"),
# so sending it makes the AP reject the whole transaction. The setting is left out and never compared.
AOS10_LOCAL = Dialect("aos10_local", frozenset({"dot11v"}))


def dialect_for(os_family: str | None) -> Dialect:
    return AOS10_LOCAL if (os_family or "").lower() == "aos10" else INSTANT8


def canonical_state(value: dict[str, Any]) -> dict[str, Any]:
    return {key: value.get(key) for key in _STATE_KEYS}


def state_hash(value: dict[str, Any]) -> str:
    raw = json.dumps(canonical_state(value), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def opmode_for(state: dict[str, Any]) -> str:
    mode = str(state.get("security_mode") or "")
    try:
        return _SECURITY_TO_OPMODE[mode]
    except KeyError as exc:
        raise ValueError(f"unsupported security mode: {mode}") from exc


def render_profile_block(
    state: dict[str, Any],
    *,
    passphrase: str | None = None,
    redact_secret: bool = True,
) -> str:
    value = canonical_state(state)
    lines = [
        f"wlan ssid-profile {value['name']}",
        f" essid {value['essid']}",
        f" type {value['network_type']}",
        f" opmode {opmode_for(value)}",
    ]
    if value["security_mode"] == "wpa2-personal":
        rendered = "<redacted>" if redact_secret else passphrase
        if not rendered:
            raise ValueError("WPA2-Personal rendering requires a passphrase")
        lines.append(f" wpa-passphrase {rendered}")
    elif value["security_mode"] == "wpa2-enterprise":
        if not value.get("auth_server"):
            raise ValueError("WPA2-Enterprise rendering requires auth_server")
        lines.append(f" auth-server {value['auth_server']}")
    lines.extend(
        [
            f" vlan {value['vlan_id']}",
            f" rf-band {value['rf_band']}",
            " enable" if value["enabled"] else " disable",
            " hide-ssid" if value["hidden_ssid"] else " no hide-ssid",
            f" broadcast-filter {value['broadcast_filter']}",
            f" dtim-period {value['dtim_period']}",
            f" g-min-tx-rate {value['g_min_tx_rate']}",
            f" a-min-tx-rate {value['a_min_tx_rate']}",
            f" max-clients-threshold {value['max_clients']}",
            " dot11k" if value["dot11k"] else " no dot11k",
            " dot11v" if value["dot11v"] else " no dot11v",
            " dot11r" if value["dot11r"] else " no dot11r",
        ]
    )
    if value["dot11r"] and value.get("mdid") is not None:
        lines.append(f" mdid {value['mdid']}")
    lines.extend(
        [
            " deny-inter-user-bridging" if value["deny_inter_user_bridging"] else " no deny-inter-user-bridging",
            " deny-local-routing" if value["deny_local_routing"] else " no deny-local-routing",
            " exit",
        ]
    )
    return "\n".join(lines)


def redacted_diff(current: dict[str, Any] | None, desired: dict[str, Any] | None) -> str:
    before = [] if current is None else render_profile_block(current, redact_secret=True).splitlines()
    after = [] if desired is None else render_profile_block(desired, redact_secret=True).splitlines()
    return "\n".join(
        difflib.unified_diff(
            before,
            after,
            fromfile="running",
            tofile="desired",
            lineterm="",
        )
    )


def verify_profile_state(desired: dict[str, Any], actual: dict[str, Any] | None) -> dict[str, Any]:
    if actual is None:
        return {"matches": False, "differences": [{"field": "profile", "expected": "present", "actual": "missing"}]}
    expected = canonical_state(desired)
    differences: list[dict[str, Any]] = []
    not_applicable = set(actual.get("_unsupported") or ())          # settings this AP's CLI does not have (AOS 10: dot11v)
    for key, expected_value in expected.items():
        if key in not_applicable:
            continue
        actual_value = actual.get(key)
        if actual_value != expected_value:
            differences.append({"field": key, "expected": expected_value, "actual": actual_value})
    if expected.get("security_mode") == "wpa2-personal" and not actual.get("has_passphrase"):
        differences.append({"field": "passphrase", "expected": "configured", "actual": "not detected"})
    return {"matches": not differences, "differences": differences}


def rest_profile_requires_replacement(
    previous_state: dict[str, Any] | None,
    desired_state: dict[str, Any],
) -> bool:
    """Return whether REST must delete/recreate a manager-owned SSID profile.

    Aruba documents nested delete actions for MDID and authentication-server
    references, but the SSID REST schema does not expose a corresponding
    delete action for ``wpa-passphrase``.  Security-mode transitions and
    enterprise authentication-server replacement therefore use a documented
    profile delete followed by a create in the same authenticated session.
    The worker has already persisted a pre-change backup and rollback material
    before this path can run.
    """

    if previous_state is None:
        return False
    previous = canonical_state(previous_state)
    desired = canonical_state(desired_state)
    if previous.get("security_mode") != desired.get("security_mode"):
        return True
    if desired.get("security_mode") == "wpa2-enterprise":
        return previous.get("auth_server") != desired.get("auth_server")
    return False


def rest_ssid_payload(
    state: dict[str, Any],
    *,
    passphrase: str | None = None,
    action: str = "create",
    previous_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an Aruba Instant ``/rest/ssid`` payload from validated state.

    The schema layer constrains all string values before they reach this
    function.  The generated structure follows the Instant standalone REST
    API's nested ``ssid-profile`` configuration object.
    """

    value = canonical_state(state)
    if action == "delete":
        return {
            "ssid-profile": {
                "action": "delete",
                "ssid-profile": value["name"],
            }
        }
    if action != "create":
        raise ValueError("SSID REST action must be create or delete")

    profile: dict[str, Any] = {
        "action": "create",
        "ssid-profile": value["name"],
        "essid": {"action": "create", "value": value["essid"]},
        "type": value["network_type"],
        "opmode": opmode_for(value),
        "vlan": {"action": "create", "value": str(value["vlan_id"])},
        "rf-band": "5.0" if value["rf_band"] == "5" else value["rf_band"],
        "enable" if value["enabled"] else "disable": "yes",
        "hide-ssid": "enabled" if value["hidden_ssid"] else "disabled",
        "dtim-period": {"action": "create", "value": value["dtim_period"]},
        "broadcast-filter": {
            "action": "create",
            "value": value["broadcast_filter"],
        },
        "g-min-tx-rate": str(value["g_min_tx_rate"]),
        "a-min-tx-rate": str(value["a_min_tx_rate"]),
        "max-clients-threshold": value["max_clients"],
        "dot11k": "enable" if value["dot11k"] else "disable",
        "dot11r": "enable" if value["dot11r"] else "disable",
        "dot11v": "enable" if value["dot11v"] else "disable",
        "deny-inter-user-bridging": (
            "enable" if value["deny_inter_user_bridging"] else "disable"
        ),
        "deny-local-routing": "enable" if value["deny_local_routing"] else "disable",
    }
    if value["security_mode"] == "wpa2-personal":
        if not passphrase:
            raise ValueError("WPA2-Personal REST payload requires a passphrase")
        profile["wpa-passphrase"] = passphrase
    elif value["security_mode"] == "wpa2-enterprise":
        profile["auth-server"] = {
            "action": "create",
            "value": value["auth_server"],
        }
    previous = canonical_state(previous_state) if previous_state is not None else None
    if value["dot11r"]:
        profile["mdid"] = {"action": "create", "value": value["mdid"]}
    elif previous is not None and previous.get("mdid") is not None:
        profile["mdid"] = {"action": "delete", "value": previous["mdid"]}

    if (
        previous is not None
        and previous.get("auth_server")
        and value["security_mode"] != "wpa2-enterprise"
    ):
        profile["auth-server"] = {
            "action": "delete",
            "value": previous["auth_server"],
        }
    return {"ssid-profile": profile}


def ssh_ssid_commands(
    state: dict[str, Any],
    *,
    passphrase: str | None = None,
    action: str = "create",
    previous_state: dict[str, Any] | None = None,
    dialect: Dialect = INSTANT8,
) -> list[str]:
    """Build a bounded Aruba Instant CLI transaction.

    Values come only from the validated structured wireless profile schema;
    arbitrary CLI fragments are never accepted from API clients.
    """

    value = canonical_state(state)
    if action == "delete":
        return [
            "configure terminal",
            f"no wlan ssid-profile {value['name']}",
            "end",
            "commit apply",
        ]
    if action != "create":
        raise ValueError("SSID CLI action must be create or delete")

    previous = canonical_state(previous_state) if previous_state is not None else None
    commands = [
        "configure terminal",
        f"wlan ssid-profile {value['name']}",
    ]
    if (
        previous is not None
        and previous.get("security_mode") == "wpa2-personal"
        and value["security_mode"] != "wpa2-personal"
    ):
        commands.append("no wpa-passphrase")
    if (
        previous is not None
        and previous.get("auth_server")
        and (
            value["security_mode"] != "wpa2-enterprise"
            or previous.get("auth_server") != value.get("auth_server")
        )
    ):
        commands.append(f"no auth-server {previous['auth_server']}")
    if (
        previous is not None
        and previous.get("mdid") is not None
        and (not value["dot11r"] or previous.get("mdid") != value.get("mdid"))
    ):
        commands.append("no mdid")

    commands.extend(
        [
            f"essid {value['essid']}",
            f"type {value['network_type']}",
            f"opmode {opmode_for(value)}",
        ]
    )
    if value["security_mode"] == "wpa2-personal":
        if not passphrase:
            raise ValueError("WPA2-Personal CLI transaction requires a passphrase")
        commands.append(f"wpa-passphrase {passphrase}")
    elif value["security_mode"] == "wpa2-enterprise":
        commands.append(f"auth-server {value['auth_server']}")

    commands.extend(
        [
            f"vlan {value['vlan_id']}",
            f"rf-band {'5.0' if value['rf_band'] == '5' else value['rf_band']}",
            "enable" if value["enabled"] else "disable",
            "hide-ssid" if value["hidden_ssid"] else "no hide-ssid",
            f"broadcast-filter {value['broadcast_filter']}",
            f"dtim-period {value['dtim_period']}",
            f"g-min-tx-rate {value['g_min_tx_rate']}",
            f"a-min-tx-rate {value['a_min_tx_rate']}",
            f"max-clients-threshold {value['max_clients']}",
            "dot11k" if value["dot11k"] else "no dot11k",
            "dot11v" if value["dot11v"] else "no dot11v",
            "dot11r" if value["dot11r"] else "no dot11r",
        ]
    )
    if value["dot11r"]:
        commands.append(f"mdid {value['mdid']}")
    commands.extend(
        [
            (
                "deny-inter-user-bridging"
                if value["deny_inter_user_bridging"]
                else "no deny-inter-user-bridging"
            ),
            "deny-local-routing" if value["deny_local_routing"] else "no deny-local-routing",
            "end",
            "commit apply",
        ]
    )
    if dialect.unsupported:
        commands = [c for c in commands if _setting_of(c) not in dialect.unsupported]
    return commands


_SETTING_COMMAND = {"dot11v": "dot11v"}


def _setting_of(command: str) -> str | None:
    """The canonical-state setting a configuration command belongs to (only the ones that differ between dialects)."""
    head = command.removeprefix("no ").split(" ", 1)[0]
    return _SETTING_COMMAND.get(head)
