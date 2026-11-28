from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class AdapterError(RuntimeError):
    code = "adapter_error"
    retryable = False


class NetworkUnavailable(AdapterError):
    code = "network_unavailable"
    retryable = True


class DeviceAuthenticationError(AdapterError):
    code = "device_authentication_failed"


class DeviceIdentityMismatch(AdapterError):
    code = "device_identity_mismatch"


class DeviceProtocolError(AdapterError):
    code = "device_protocol_error"


class FactoryDefaultAP(DeviceProtocolError):
    """The AP accepted the login but is still at factory defaults and asks for a new management password first."""

    code = "factory_default_ap"


class SettingsFailed(AdapterError):
    """A settings change did not end in the state that was asked for. The job's result says, per access point, what happened.
    Never retried: a retry could apply a change a second time."""

    code = "settings_failed"
    retryable = False


class FirmwareFailed(SettingsFailed):
    """A firmware upgrade did not end with every AP on the new version. The job's result says, per access point, what happened. Never retried."""

    code = "firmware_failed"


class UnsupportedDevice(AdapterError):
    code = "unsupported_device"


@dataclass(frozen=True, slots=True)
class CollectSpec:
    """One allow-listed read-only command for a diagnostics collection, with its own limits."""

    command: str
    timeout_seconds: float  # how long to wait for this command to finish
    max_bytes: int          # output beyond this is dropped and the section marked truncated
    heavy: bool = False     # slow, large support-bundle commands


def section_result(
    command: str, status: str, output: str = "", seconds: float | None = None, message: str | None = None
) -> dict[str, Any]:
    """One command's outcome in a diagnostics collection. ``status`` is ok | truncated | error | timeout |
    failed | skipped; ``output`` is kept even for a partial result."""
    return {
        "command": command,
        "status": status,
        "output": output,
        "bytes": len(output.encode("utf-8", errors="replace")),
        "seconds": None if seconds is None else round(seconds, 1),
        "message": message,
    }


@dataclass(slots=True)
class RestIdentity:
    reachable: bool = False
    fingerprint_sha256: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    strict_valid: bool = False
    error: str | None = None


@dataclass(slots=True)
class SSHIdentity:
    reachable: bool = False
    fingerprint: str | None = None
    host_key_line: str | None = None
    algorithm: str | None = None
    error: str | None = None


@dataclass(slots=True)
class DiscoveryResult:
    protocol: str
    name: str | None = None
    model: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    firmware_version: str | None = None
    client_count: int = 0
    wlans: list[dict[str, Any]] = field(default_factory=list)
    capabilities: dict[str, Any] = field(default_factory=dict)
    device_data: dict[str, Any] = field(default_factory=dict)
    configuration: str = ""
