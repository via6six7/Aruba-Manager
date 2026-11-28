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


class CredentialRevealRequest(BaseModel):
    """Re-entering the administrator's own password is required to show a stored device password."""

    current_password: str = Field(min_length=1, max_length=256)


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
    # The AP is at factory defaults (login admin / serial number): after trust, set a new management password first.
    factory_default: bool = False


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
    backup_enabled: bool = True
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class BackupSchedulerOut(BaseModel):
    enabled: bool
    interval_hours: int
    last_tick_at: datetime | None
    stale: bool


class OffHostSummaryOut(BaseModel):
    enabled: bool
    kind: str | None
    pending: int
    failed: int
    last_success_at: datetime | None
    last_error: str | None


class BackupSummaryOut(BaseModel):
    last_success_at: datetime | None
    failures_24h: int
    access_points_failing: int
    access_points_overdue: int
    access_points_never_backed_up: int
    changed_outside_manager_7d: int
    scheduler: BackupSchedulerOut
    off_host: OffHostSummaryOut


class BackupStatusRowOut(BaseModel):
    access_point_id: str
    name: str | None
    address: str
    backup_enabled: bool
    state: Literal["ok", "never", "failing", "overdue", "disabled", "needs_trust"]
    last_success_at: datetime | None
    last_failure_at: datetime | None
    last_failure_message: str | None
    next_due_at: datetime | None


class ExportTargetOut(BaseModel):
    enabled: bool
    kind: Literal["sftp", "local"] | None
    settings: dict[str, Any]
    has_secret: bool
    last_success_at: datetime | None
    last_error: str | None
    pending: int = 0
    failed: int = 0


class BackupPolicyOut(BaseModel):
    schedule_enabled: bool
    interval_hours: int
    scheduler_last_tick_at: datetime | None
    retention_per_ap: int
    export: ExportTargetOut


class BackupPolicyUpdate(BaseModel):
    schedule_enabled: bool
    interval_hours: int = Field(ge=1, le=168)


class ExportTargetUpdate(BaseModel):
    kind: Literal["sftp", "local"]
    enabled: bool = True
    settings: dict[str, Any] = Field(default_factory=dict)
    # Never returned. Omit to keep the stored secret when the target's kind and auth are unchanged.
    secret: str | None = Field(default=None, max_length=16384)


class ExportProbeRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)


class BackupEnabledUpdate(BaseModel):
    enabled: bool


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
    backup_health: BackupSummaryOut | None = None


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

    @field_validator("payload")
    @classmethod
    def _no_secret_blobs(cls, value: dict[str, Any]) -> dict[str, Any]:
        # A settings job carries its secrets encrypted in the payload until it ends; they are never sent to a browser.
        return {k: v for k, v in value.items() if k != "secrets_enc"}


class BackupOut(APIModel):
    id: str
    access_point_id: str
    plaintext_sha256: str
    plaintext_size: int
    source_protocol: str
    reason: str
    created_by: str | None
    created_at: datetime
    change_source: str | None = None
    diff_added: int | None = None
    diff_removed: int | None = None
    export_status: str | None = None
    exported_at: datetime | None = None
    export_error: str | None = None


class AuditEventOut(APIModel):
    id: str
    actor_user_id: str | None
    action: str
    object_type: str | None
    object_id: str | None
    success: bool
    details: dict[str, Any]
    created_at: datetime


_PERSONAL_MODES = {"wpa2-personal", "wpa3-personal", "wpa2-wpa3-personal"}      # the modes that carry a passphrase (same set as app.wlan.PERSONAL_MODES)


class WirelessProfileBase(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    essid: str = Field(min_length=1, max_length=64)
    network_type: Literal["employee", "voice", "guest"] = "employee"
    security_mode: Literal["open", "wpa2-personal", "wpa3-personal", "wpa2-wpa3-personal", "enhanced-open", "wpa2-enterprise"]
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
    mac_authentication: bool = False
    advertise_ap_name: bool = False
    dynamic_multicast_optimization: bool = False
    deny_intra_vlan: bool = False
    inactivity_timeout: int | None = Field(default=None, ge=60, le=86400)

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
        if self.security_mode in _PERSONAL_MODES and not self.passphrase:
            raise ValueError("this security mode requires a passphrase")
        if self.security_mode == "wpa2-enterprise" and not self.auth_server:
            raise ValueError("WPA2-Enterprise requires an authentication server profile name")
        if self.security_mode not in _PERSONAL_MODES and self.passphrase:
            raise ValueError("a passphrase is only valid for the personal (WPA2, WPA3, WPA2/WPA3) modes")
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
    security_mode: Literal["open", "wpa2-personal", "wpa3-personal", "wpa2-wpa3-personal", "enhanced-open", "wpa2-enterprise"] | None = None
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
    mac_authentication: bool | None = None
    advertise_ap_name: bool | None = None
    dynamic_multicast_optimization: bool | None = None
    deny_intra_vlan: bool | None = None
    inactivity_timeout: int | None = Field(default=None, ge=60, le=86400)
    clear_inactivity_timeout: bool = False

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
    mac_authentication: bool
    advertise_ap_name: bool
    dynamic_multicast_optimization: bool
    deny_intra_vlan: bool
    inactivity_timeout: int | None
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


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


class FindingOut(BaseModel):
    code: str
    severity: Literal["critical", "warning", "info"]
    title: str
    detail: str
    evidence: str | None = None


class DiagnosticCommandOut(BaseModel):
    command: str
    status: Literal["ok", "truncated", "error", "timeout", "failed", "skipped"]
    bytes: int
    seconds: float | None = None
    message: str | None = None


class DiagnosticBundleOut(BaseModel):
    id: str
    access_point_id: str
    profile: Literal["snapshot", "full"]
    state: Literal["complete", "partial"]
    source_protocol: Literal["rest", "ssh"]
    model: str | None
    firmware_version: str | None
    commands: list[DiagnosticCommandOut]
    plaintext_size: int
    stored_size: int
    created_by: str | None
    created_at: datetime


class DiagnosticCollectingOut(BaseModel):
    job_id: str
    status: str


class DiagnosticApOut(BaseModel):
    access_point_id: str
    name: str | None
    address: str
    model: str | None
    firmware_version: str | None
    status: str
    last_seen_at: datetime | None
    worst: Literal["critical", "warning", "info", "ok"]
    findings: list[FindingOut]
    last_bundle: DiagnosticBundleOut | None
    collecting: DiagnosticCollectingOut | None


class CollectionProfileOut(BaseModel):
    profile: Literal["snapshot", "full"]
    label: str
    description: str
    commands: list[str]
    slow: bool


class DiagnosticsOverviewOut(BaseModel):
    generated_at: datetime
    retention_per_ap: int
    counts: dict[str, int]
    profiles: list[CollectionProfileOut]
    access_points: list[DiagnosticApOut]


class DiagnosticCollectRequest(BaseModel):
    profile: Literal["snapshot", "full"] = "snapshot"


class SettingsChangeRequest(BaseModel):
    """Values for one group of settings on one or more access points. The values are validated field by field in
    app.services.ap_settings; nothing in them is ever used as a command."""

    group: Literal["ntp", "syslog", "proxy", "snmp", "time", "banner", "ap", "auth_server"]
    ap_ids: list[str] = Field(min_length=1, max_length=20)
    values: dict[str, Any]
    acknowledge: bool = False


class FirmwareImageOut(APIModel):
    id: str
    filename: str
    ap_class: str
    version: str
    build: str | None
    size_bytes: int
    sha256: str
    notes: str | None
    uploaded_by: str | None
    created_at: datetime


class FirmwareImageUpdate(BaseModel):
    ap_class: str | None = Field(default=None, max_length=32)
    version: str | None = Field(default=None, max_length=32)
    notes: str | None = Field(default=None, max_length=500)


class FirmwareUpgradeRequest(BaseModel):
    image_id: str = Field(min_length=36, max_length=36)
    ap_ids: list[str] = Field(min_length=1, max_length=20)
    acknowledge: bool = False


class DiagnosticExportRequest(BaseModel):
    mode: Literal["masked", "raw"] = "masked"


# ---------------------------------------------------------------------------
# Sites, floors and RF planning layouts
# ---------------------------------------------------------------------------


def _clean_name(value: str) -> str:
    value = value.strip()
    if not value or any(ord(ch) < 32 for ch in value):
        raise ValueError("must not be empty or contain control characters")
    return value


class SiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    address: str | None = Field(default=None, max_length=256)
    notes: str | None = Field(default=None, max_length=2000)

    _name = field_validator("name")(_clean_name)


class SiteUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    address: str | None = Field(default=None, max_length=256)
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("name")
    @classmethod
    def _n(cls, value):
        return None if value is None else _clean_name(value)


class BuildingCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=2000)

    _name = field_validator("name")(_clean_name)


class BuildingUpdate(SiteUpdate):
    address: None = None


class FloorCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    level: int = Field(default=0, ge=-20, le=200)
    notes: str | None = Field(default=None, max_length=2000)

    _name = field_validator("name")(_clean_name)


class FloorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    level: int | None = Field(default=None, ge=-20, le=200)
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("name")
    @classmethod
    def _n(cls, value):
        return None if value is None else _clean_name(value)


_ID = Field(min_length=1, max_length=36, pattern=r"^[A-Za-z0-9_-]+$")
_COORD = Field(ge=0, le=16000, allow_inf_nan=False)
_DBM = Field(ge=-120, le=60, allow_inf_nan=False)


class WallIn(BaseModel):
    id: str = _ID
    x1: float = _COORD
    y1: float = _COORD
    x2: float = _COORD
    y2: float = _COORD
    material: str

    @model_validator(mode="after")
    def _check(self):
        from app.services.floorplans import MATERIALS

        if self.material not in MATERIALS:
            raise ValueError(f"unknown wall material: {self.material}")
        if ((self.x1 - self.x2) ** 2 + (self.y1 - self.y2) ** 2) ** 0.5 < 1:
            raise ValueError("a wall must be at least 1 px long")
        return self


class PlacedApIn(BaseModel):
    id: str = _ID
    label: str = Field(min_length=1, max_length=64)
    x: float = _COORD
    y: float = _COORD
    access_point_id: str | None = Field(default=None, max_length=36)
    eirp_24: float = _DBM
    eirp_5: float = _DBM
    eirp_6: float = _DBM
    on_24: bool = True
    on_5: bool = True
    on_6: bool = False
    # Heat map v2: the channel each radio is planned to use (None = not planned yet) and the mounting height in metres (None = not stated).
    channel_24: int | None = None
    channel_5: int | None = None
    channel_6: int | None = None
    height_m: float | None = Field(default=None, ge=0.5, le=30, allow_inf_nan=False)
    # The access point model (from the platform catalog) decides the icon drawn on the plan and which bands a new AP starts with. None = not stated: a generic icon.
    model: str | None = Field(default=None, max_length=32)

    _label = field_validator("label")(_clean_name)

    @field_validator("model")
    @classmethod
    def _model(cls, value):
        if value is None or not str(value).strip():
            return None
        from app.platforms import get_platform_catalog

        definition = get_platform_catalog().get(str(value))
        if definition is None:
            raise ValueError(f"{str(value)[:32]!r} is not an access point model in the platform catalog: choose one from the list")
        return definition.model

    @model_validator(mode="after")
    def _channels(self):
        from app.services.floorplans import CHANNELS

        for band in ("24", "5", "6"):
            value = getattr(self, f"channel_{band}")
            if value is not None and value not in CHANNELS[band]:
                raise ValueError(f"channel {value} is not one of the {band.replace('24', '2.4')} GHz channels this planner offers: {', '.join(str(c) for c in CHANNELS[band])}")
        return self


class MeasurementIn(BaseModel):
    """A signal strength someone measured at one place on the plan (with a phone or a laptop): calibration compares the model with these."""

    id: str = _ID
    x: float = _COORD
    y: float = _COORD
    band: Literal["24", "5", "6"]
    dbm: float = Field(ge=-100, le=-10, allow_inf_nan=False)
    note: str | None = Field(default=None, max_length=80)

    @field_validator("note")
    @classmethod
    def _note(cls, value):
        return None if value is None or not value.strip() else _clean_name(value)


class ZoneIn(BaseModel):
    id: str = _ID
    name: str = Field(min_length=1, max_length=64)
    kind: Literal["coverage", "exclude"] = "coverage"
    min_rssi: float = Field(default=-67.0, ge=-100, le=-30, allow_inf_nan=False)
    band: Literal["any", "24", "5", "6"] = "any"
    points: list[tuple[float, float]] = Field(min_length=3, max_length=64)

    _name = field_validator("name")(_clean_name)

    @field_validator("points")
    @classmethod
    def _points(cls, points):
        for x, y in points:
            if not (0 <= x <= 16000 and 0 <= y <= 16000) or x != x or y != y:
                raise ValueError("zone points must lie on the plan")
        return points


class LayoutParams(BaseModel):
    exponent: float = Field(default=3.0, ge=1.5, le=6.0, allow_inf_nan=False)


class LayoutSave(BaseModel):
    revision: int = Field(ge=1)
    params: LayoutParams = LayoutParams()
    walls: list[WallIn] = Field(default_factory=list, max_length=3000)
    aps: list[PlacedApIn] = Field(default_factory=list, max_length=200)
    zones: list[ZoneIn] = Field(default_factory=list, max_length=100)
    measurements: list[MeasurementIn] = Field(default_factory=list, max_length=300)


class ScaleSet(BaseModel):
    x1: float = _COORD
    y1: float = _COORD
    x2: float = _COORD
    y2: float = _COORD
    meters: float = Field(gt=0, le=2000, allow_inf_nan=False)


class FloorSummaryOut(BaseModel):
    id: str
    name: str
    level: int
    has_plan: bool
    scale_set: bool
    walls: int
    aps: int
    zones: int
    revision: int


class BuildingTreeOut(BaseModel):
    id: str
    name: str
    notes: str | None
    floors: list[FloorSummaryOut]


class SiteTreeOut(BaseModel):
    id: str
    name: str
    address: str | None
    notes: str | None
    buildings: list[BuildingTreeOut]


class FloorOut(BaseModel):
    id: str
    building_id: str
    building_name: str
    site_id: str
    site_name: str
    name: str
    level: int
    notes: str | None
    has_plan: bool
    plan_mime: str | None
    plan_width: int | None
    plan_height: int | None
    plan_size: int | None
    plan_sha256: str | None
    plan_updated_at: datetime | None
    scale_px_per_m: float | None
    layout: dict[str, Any]
    revision: int
    updated_at: datetime
