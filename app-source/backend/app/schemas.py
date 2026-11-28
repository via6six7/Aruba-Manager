from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator, model_validator


_PROFILE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_AUTH_SERVER_RE = _PROFILE_TOKEN_RE
_SAFE_PSK_RE = re.compile(r"^[A-Za-z0-9!@#$%^&*()_+=.,:;?\-]{8,63}$")
_G_RATES = {1, 2, 5, 6, 9, 11, 12, 18, 24, 36, 48, 54}
_A_RATES = {6, 9, 12, 18, 24, 36, 48, 54}


class APIModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    user: "UserOut"
    csrf_token: str


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=14, max_length=256)


class UserOut(APIModel):
    id: str
    username: str
    role: str
    must_change_password: bool
    last_login_at: datetime | None


class MeResponse(BaseModel):
    user: UserOut
    csrf_token: str


class CredentialProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)
    preferred_protocol: Literal["auto", "rest", "ssh"] = "auto"
    rest_port: int = Field(default=4343, ge=1, le=65535)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    rest_tls_mode: Literal["strict", "tofu"] = "tofu"

    @field_validator("name", "username")
    @classmethod
    def clean_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value cannot be blank")
        return value


class CredentialProfileOut(APIModel):
    id: str
    name: str
    username: str
    preferred_protocol: str
    rest_port: int
    ssh_port: int
    rest_tls_mode: str
    created_at: datetime
    updated_at: datetime


class AccessPointCreate(BaseModel):
    address: IPvAnyAddress
    name: str | None = Field(default=None, max_length=128)
    credential_profile_id: str = Field(min_length=36, max_length=36)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None


class TrustDeviceRequest(BaseModel):
    trust_rest: bool = False
    rest_fingerprint_sha256: str | None = Field(default=None, max_length=95)
    trust_ssh: bool = False
    ssh_host_key_fingerprint: str | None = Field(default=None, max_length=128)


class AccessPointOut(APIModel):
    id: str
    address: str
    name: str | None
    model: str | None
    serial_number: str | None
    mac_address: str | None
    firmware_version: str | None
    platform_key: str | None
    os_family: str | None
    management_mode: str | None
    compatibility_status: str
    compatibility_reason: str | None
    platform_catalog_version: str | None
    write_eligible: bool
    status: str
    active_protocol: str | None
    credential_profile_id: str
    tls_fingerprint_sha256: str | None
    tls_subject: str | None
    tls_issuer: str | None
    tls_trusted_at: datetime | None
    ssh_host_key_fingerprint: str | None
    ssh_trusted_at: datetime | None
    capabilities: dict[str, Any]
    device_data: dict[str, Any]
    last_seen_at: datetime | None
    last_backup_at: datetime | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class DashboardOut(BaseModel):
    access_points_total: int
    access_points_online: int
    access_points_attention: int
    backups_total: int
    jobs_active: int
    wlan_count: int
    client_count: int
    wireless_profiles_total: int = 0
    deployments_active: int = 0
    deployments_failed: int = 0
    assignments_drifted: int = 0
    access_points_write_eligible: int = 0
    access_points_read_only: int = 0


class PlatformModelOut(BaseModel):
    model: str
    series: str
    family: str
    instant_min: str | None
    instant_max: str | None
    wifi_generation: str
    wlan_bands: list[str]
    form_factor: str
    management_modes: list[str]
    common_wlan_profile: bool
    bridge_bands: list[str]
    notes: list[str]


class PlatformCatalogOut(BaseModel):
    schema_version: int
    catalog_version: str
    effective_instant_release: str
    generated_at: str
    description: str
    model_count: int
    sources: list[dict[str, str]]
    overlay: dict[str, Any] | None
    models: list[PlatformModelOut]


class JobOut(APIModel):
    id: str
    job_type: str
    status: str
    access_point_id: str | None
    requested_by: str | None
    payload: dict[str, Any]
    result: dict[str, Any]
    error_code: str | None
    error_message: str | None
    attempts: int
    not_before: datetime
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class BackupOut(APIModel):
    id: str
    access_point_id: str
    plaintext_sha256: str
    plaintext_size: int
    source_protocol: str
    reason: str
    created_by: str | None
    created_at: datetime


class AuditEventOut(APIModel):
    id: str
    actor_user_id: str | None
    action: str
    object_type: str | None
    object_id: str | None
    success: bool
    details: dict[str, Any]
    created_at: datetime


class WirelessProfileBase(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    essid: str = Field(min_length=1, max_length=64)
    network_type: Literal["employee", "voice", "guest"] = "employee"
    security_mode: Literal["open", "wpa2-personal", "wpa2-enterprise"]
    passphrase: str | None = Field(default=None, min_length=8, max_length=63)
    auth_server: str | None = Field(default=None, max_length=64)
    vlan_id: int = Field(ge=1, le=4094)
    rf_band: Literal["2.4", "5", "all"] = "all"
    enabled: bool = True
    hidden_ssid: bool = False
    broadcast_filter: Literal["all", "arp", "unicast-arp-only", "disabled"] = "arp"
    dtim_period: int = Field(default=1, ge=1, le=10)
    g_min_tx_rate: int = 12
    a_min_tx_rate: int = 12
    max_clients: int = Field(default=64, ge=1, le=100)
    dot11k: bool = True
    dot11v: bool = True
    dot11r: bool = False
    mdid: int | None = Field(default=None, ge=1, le=65535)
    deny_inter_user_bridging: bool = False
    deny_local_routing: bool = False

    @field_validator("name")
    @classmethod
    def validate_profile_name(cls, value: str) -> str:
        value = value.strip()
        if not _PROFILE_TOKEN_RE.fullmatch(value):
            raise ValueError("profile name must use letters, numbers, dot, underscore, or hyphen and cannot contain spaces")
        return value

    @field_validator("essid")
    @classmethod
    def validate_essid(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("ESSID cannot be blank")
        if len(value.encode("utf-8")) > 32:
            raise ValueError("ESSID must be 32 bytes or fewer")
        if any(ord(char) < 32 or ord(char) > 126 for char in value) or '"' in value or "\\" in value:
            raise ValueError("v0.1.4.5 ESSIDs must use printable ASCII and cannot contain quotes or backslashes")
        return value

    @field_validator("passphrase")
    @classmethod
    def validate_passphrase(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _SAFE_PSK_RE.fullmatch(value):
            raise ValueError(
                "WPA2 passphrase must be 8-63 characters using letters, numbers, and approved punctuation without spaces, quotes, or backslashes"
            )
        return value

    @field_validator("auth_server")
    @classmethod
    def validate_auth_server(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _AUTH_SERVER_RE.fullmatch(value):
            raise ValueError("authentication server name contains unsupported characters")
        return value

    @field_validator("g_min_tx_rate")
    @classmethod
    def validate_g_rate(cls, value: int) -> int:
        if value not in _G_RATES:
            raise ValueError(f"2.4 GHz minimum rate must be one of {sorted(_G_RATES)}")
        return value

    @field_validator("a_min_tx_rate")
    @classmethod
    def validate_a_rate(cls, value: int) -> int:
        if value not in _A_RATES:
            raise ValueError(f"5 GHz minimum rate must be one of {sorted(_A_RATES)}")
        return value

    @model_validator(mode="after")
    def validate_security(self):
        if self.security_mode == "wpa2-personal" and not self.passphrase:
            raise ValueError("WPA2-Personal requires a passphrase")
        if self.security_mode == "wpa2-enterprise" and not self.auth_server:
            raise ValueError("WPA2-Enterprise requires an authentication server profile name")
        if self.security_mode != "wpa2-personal" and self.passphrase:
            raise ValueError("passphrase is only valid for WPA2-Personal")
        if self.security_mode != "wpa2-enterprise" and self.auth_server:
            raise ValueError("authentication server is only valid for WPA2-Enterprise")
        if self.dot11r and self.mdid is None:
            raise ValueError("802.11r requires an MDID")
        if not self.dot11r and self.mdid is not None:
            raise ValueError("MDID is only valid when 802.11r is enabled")
        return self


class WirelessProfileCreate(WirelessProfileBase):
    pass


class WirelessProfileUpdate(BaseModel):
    essid: str | None = Field(default=None, min_length=1, max_length=64)
    network_type: Literal["employee", "voice", "guest"] | None = None
    security_mode: Literal["open", "wpa2-personal", "wpa2-enterprise"] | None = None
    passphrase: str | None = Field(default=None, min_length=8, max_length=63)
    clear_passphrase: bool = False
    auth_server: str | None = Field(default=None, max_length=64)
    clear_auth_server: bool = False
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    rf_band: Literal["2.4", "5", "all"] | None = None
    enabled: bool | None = None
    hidden_ssid: bool | None = None
    broadcast_filter: Literal["all", "arp", "unicast-arp-only", "disabled"] | None = None
    dtim_period: int | None = Field(default=None, ge=1, le=10)
    g_min_tx_rate: int | None = None
    a_min_tx_rate: int | None = None
    max_clients: int | None = Field(default=None, ge=1, le=100)
    dot11k: bool | None = None
    dot11v: bool | None = None
    dot11r: bool | None = None
    mdid: int | None = Field(default=None, ge=1, le=65535)
    clear_mdid: bool = False
    deny_inter_user_bridging: bool | None = None
    deny_local_routing: bool | None = None

    @field_validator("essid")
    @classmethod
    def validate_optional_essid(cls, value: str | None) -> str | None:
        return WirelessProfileBase.validate_essid(value) if value is not None else None

    @field_validator("passphrase")
    @classmethod
    def validate_optional_passphrase(cls, value: str | None) -> str | None:
        return WirelessProfileBase.validate_passphrase(value)

    @field_validator("auth_server")
    @classmethod
    def validate_optional_auth_server(cls, value: str | None) -> str | None:
        return WirelessProfileBase.validate_auth_server(value)

    @field_validator("g_min_tx_rate")
    @classmethod
    def validate_optional_g_rate(cls, value: int | None) -> int | None:
        return WirelessProfileBase.validate_g_rate(value) if value is not None else None

    @field_validator("a_min_tx_rate")
    @classmethod
    def validate_optional_a_rate(cls, value: int | None) -> int | None:
        return WirelessProfileBase.validate_a_rate(value) if value is not None else None


class WirelessProfileOut(APIModel):
    id: str
    name: str
    essid: str
    network_type: str
    security_mode: str
    has_passphrase: bool
    auth_server: str | None
    vlan_id: int
    rf_band: str
    enabled: bool
    hidden_ssid: bool
    broadcast_filter: str
    dtim_period: int
    g_min_tx_rate: int
    a_min_tx_rate: int
    max_clients: int
    dot11k: bool
    dot11v: bool
    dot11r: bool
    mdid: int | None
    deny_inter_user_bridging: bool
    deny_local_routing: bool
    revision: int
    created_at: datetime
    updated_at: datetime


class DeploymentPreviewRequest(BaseModel):
    wireless_profile_id: str = Field(min_length=36, max_length=36)
    operation: Literal["apply", "remove"] = "apply"
    access_point_ids: list[str] = Field(min_length=1, max_length=100)
    canary_access_point_id: str | None = Field(default=None, min_length=36, max_length=36)
    batch_size: int = Field(default=5, ge=1, le=25)

    @field_validator("access_point_ids")
    @classmethod
    def unique_targets(cls, value: list[str]) -> list[str]:
        if any(len(item) != 36 for item in value):
            raise ValueError("each access point ID must be a UUID")
        if len(set(value)) != len(value):
            raise ValueError("access point IDs must be unique")
        return value

    @model_validator(mode="after")
    def validate_canary(self):
        if len(self.access_point_ids) > 1 and not self.canary_access_point_id:
            raise ValueError("a canary access point is required for multi-AP deployments")
        if self.canary_access_point_id and self.canary_access_point_id not in self.access_point_ids:
            raise ValueError("canary access point must be one of the selected targets")
        return self


class DeploymentCreate(DeploymentPreviewRequest):
    auto_rollback: bool = True


class DeploymentPreviewTarget(BaseModel):
    access_point_id: str
    access_point_name: str
    address: str
    role: str
    wave: int
    deployable: bool
    blocking_reason: str | None = None
    current_managed: bool = False
    platform_status: str | None = None
    compatibility_warnings: list[str] = Field(default_factory=list)
    diff: str = ""


class DeploymentPreviewOut(BaseModel):
    profile_id: str
    profile_revision: int
    operation: str
    target_count: int
    canary_access_point_id: str | None
    batch_size: int
    targets: list[DeploymentPreviewTarget]


class DeploymentTargetOut(APIModel):
    id: str
    deployment_id: str
    access_point_id: str
    role: str
    wave: int
    order_index: int
    status: str
    protocol: str | None
    pre_backup_id: str | None
    post_backup_id: str | None
    rollback_backup_id: str | None
    previous_profile_existed: bool
    change_started: bool
    desired_state_hash: str | None
    preview_diff: str
    verification: dict[str, Any]
    error_code: str | None
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None


class DeploymentOut(APIModel):
    id: str
    wireless_profile_id: str
    operation: str
    status: str
    profile_revision: int
    plan: dict[str, Any]
    canary_access_point_id: str | None
    batch_size: int
    auto_rollback: bool
    rollback_scope: str
    requested_by: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    last_error: str | None


class DeploymentDetailOut(DeploymentOut):
    targets: list[DeploymentTargetOut]


class ManagedSSIDAssignmentOut(APIModel):
    id: str
    access_point_id: str
    wireless_profile_id: str
    profile_name: str
    profile_revision: int
    desired_state: dict[str, Any]
    state_hash: str
    status: str
    last_verified_at: datetime | None
    created_at: datetime
    updated_at: datetime


LoginResponse.model_rebuild()
