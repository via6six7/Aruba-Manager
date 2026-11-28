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


class UnsupportedDevice(AdapterError):
    code = "unsupported_device"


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
