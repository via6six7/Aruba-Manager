from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    false,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('administrator','operator','auditor','viewer')", name="ck_users_role"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="administrator", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    user_agent_hash: Mapped[str | None] = mapped_column(String(64))

    user: Mapped[User] = relationship()


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    client_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class CredentialProfile(Base, TimestampMixin):
    __tablename__ = "credential_profiles"
    __table_args__ = (
        CheckConstraint("preferred_protocol IN ('auto','rest','ssh')", name="ck_credentials_protocol"),
        CheckConstraint("rest_tls_mode IN ('strict','tofu')", name="ck_credentials_tls_mode"),
        CheckConstraint("rest_port BETWEEN 1 AND 65535", name="ck_credentials_rest_port"),
        CheckConstraint("ssh_port BETWEEN 1 AND 65535", name="ck_credentials_ssh_port"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    password_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    preferred_protocol: Mapped[str] = mapped_column(String(16), default="auto", nullable=False)
    rest_port: Mapped[int] = mapped_column(Integer, default=4343, nullable=False)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    rest_tls_mode: Mapped[str] = mapped_column(String(16), default="tofu", nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class AccessPoint(Base, TimestampMixin):
    __tablename__ = "access_points"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued','retrying','awaiting_trust','identity_mismatch','unreachable','online','error')",
            name="ck_access_points_status",
        ),
        CheckConstraint("active_protocol IS NULL OR active_protocol IN ('rest','ssh')", name="ck_access_points_protocol"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str | None] = mapped_column(String(128))
    model: Mapped[str | None] = mapped_column(String(64))
    serial_number: Mapped[str | None] = mapped_column(String(128), index=True)
    mac_address: Mapped[str | None] = mapped_column(String(32))
    firmware_version: Mapped[str | None] = mapped_column(String(128))
    platform_key: Mapped[str | None] = mapped_column(String(64), index=True)
    os_family: Mapped[str | None] = mapped_column(String(32))
    management_mode: Mapped[str | None] = mapped_column(String(32))
    compatibility_status: Mapped[str] = mapped_column(String(64), default="rediscovery_required", nullable=False, index=True)
    compatibility_reason: Mapped[str | None] = mapped_column(Text)
    platform_catalog_version: Mapped[str | None] = mapped_column(String(128))
    write_eligible: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    active_protocol: Mapped[str | None] = mapped_column(String(16))
    credential_profile_id: Mapped[str] = mapped_column(
        ForeignKey("credential_profiles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    tls_fingerprint_sha256: Mapped[str | None] = mapped_column(String(95))
    tls_subject: Mapped[str | None] = mapped_column(Text)
    tls_issuer: Mapped[str | None] = mapped_column(Text)
    tls_trusted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ssh_host_key_fingerprint: Mapped[str | None] = mapped_column(String(128))
    ssh_host_key_line: Mapped[str | None] = mapped_column(Text)
    ssh_trusted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    capabilities: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    device_data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_backup_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    backup_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, server_default="1")
    backup_attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    imported_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    credential_profile: Mapped[CredentialProfile] = relationship()


class ConfigBackup(Base):
    __tablename__ = "config_backups"
    __table_args__ = (
        CheckConstraint("source_protocol IN ('rest','ssh')", name="ck_backups_protocol"),
        CheckConstraint("plaintext_size >= 0", name="ck_backups_size"),
        CheckConstraint(
            "change_source IS NULL OR change_source IN ('baseline','unchanged','manager','external')",
            name="ck_backups_change_source",
        ),
        CheckConstraint(
            "export_status IS NULL OR export_status IN ('pending','exported','failed')",
            name="ck_backups_export_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    access_point_id: Mapped[str] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False, index=True
    )
    payload_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    plaintext_size: Mapped[int] = mapped_column(Integer, nullable=False)
    source_protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(String(64), default="manual", nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    # Digest of the normalized configuration with secret values removed, so that a device
    # that re-encrypts secrets on every read cannot look "changed" on every backup.
    normalized_sha256: Mapped[str | None] = mapped_column(String(64))
    # baseline = first backup of this AP; unchanged; manager = a manager deployment finished
    # on this AP since the previous backup; external = changed with no manager deployment.
    change_source: Mapped[str | None] = mapped_column(String(16))
    diff_added: Mapped[int | None] = mapped_column(Integer)
    diff_removed: Mapped[int | None] = mapped_column(Integer)
    export_status: Mapped[str | None] = mapped_column(String(16))
    exported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    export_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False, server_default="0")
    export_next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    export_location: Mapped[str | None] = mapped_column(String(512))
    export_error: Mapped[str | None] = mapped_column(Text)

    access_point: Mapped[AccessPoint] = relationship()


class WirelessProfile(Base, TimestampMixin):
    __tablename__ = "wireless_profiles"
    __table_args__ = (
        CheckConstraint("network_type IN ('employee','voice','guest')", name="ck_wireless_profiles_type"),
        CheckConstraint(
            "security_mode IN ('open','wpa2-personal','wpa3-personal','wpa2-wpa3-personal','enhanced-open','wpa2-enterprise')",
            name="ck_wireless_profiles_security",
        ),
        CheckConstraint("rf_band IN ('2.4','5','all')", name="ck_wireless_profiles_band"),
        CheckConstraint(
            "broadcast_filter IN ('all','arp','unicast-arp-only','disabled')",
            name="ck_wireless_profiles_broadcast_filter",
        ),
        CheckConstraint("vlan_id BETWEEN 1 AND 4094", name="ck_wireless_profiles_vlan"),
        CheckConstraint("dtim_period BETWEEN 1 AND 10", name="ck_wireless_profiles_dtim"),
        CheckConstraint("max_clients BETWEEN 1 AND 100", name="ck_wireless_profiles_clients"),
        CheckConstraint("revision >= 1", name="ck_wireless_profiles_revision"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    essid: Mapped[str] = mapped_column(String(64), nullable=False)
    network_type: Mapped[str] = mapped_column(String(16), default="employee", nullable=False)
    security_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    passphrase_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    auth_server: Mapped[str | None] = mapped_column(String(64))
    vlan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    rf_band: Mapped[str] = mapped_column(String(8), default="all", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hidden_ssid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    broadcast_filter: Mapped[str] = mapped_column(String(32), default="arp", nullable=False)
    dtim_period: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    g_min_tx_rate: Mapped[int] = mapped_column(Integer, default=12, nullable=False)
    a_min_tx_rate: Mapped[int] = mapped_column(Integer, default=12, nullable=False)
    max_clients: Mapped[int] = mapped_column(Integer, default=64, nullable=False)
    dot11k: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dot11v: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dot11r: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mdid: Mapped[int | None] = mapped_column(Integer)
    deny_inter_user_bridging: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    deny_local_routing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mac_authentication: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    advertise_ap_name: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    dynamic_multicast_optimization: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    deny_intra_vlan: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    inactivity_timeout: Mapped[int | None] = mapped_column(Integer)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    @property
    def has_passphrase(self) -> bool:
        return self.passphrase_encrypted is not None


class ManagedSSIDAssignment(Base, TimestampMixin):
    __tablename__ = "managed_ssid_assignments"
    __table_args__ = (
        UniqueConstraint("access_point_id", "profile_name", name="uq_managed_ssid_ap_profile"),
        CheckConstraint("status IN ('compliant','drifted','unknown')", name="ck_managed_ssid_status"),
        CheckConstraint("profile_revision >= 1", name="ck_managed_ssid_revision"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    access_point_id: Mapped[str] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False, index=True
    )
    wireless_profile_id: Mapped[str] = mapped_column(
        ForeignKey("wireless_profiles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    profile_name: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    desired_state: Mapped[dict] = mapped_column(JSON, nullable=False)
    secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    state_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    access_point: Mapped[AccessPoint] = relationship()
    wireless_profile: Mapped[WirelessProfile] = relationship()


class Deployment(Base):
    __tablename__ = "deployments"
    __table_args__ = (
        CheckConstraint("operation IN ('apply','remove')", name="ck_deployments_operation"),
        CheckConstraint(
            "status IN ('queued','running','succeeded','failed','rolling_back','rolled_back','partial','cancelled')",
            name="ck_deployments_status",
        ),
        CheckConstraint("batch_size BETWEEN 1 AND 25", name="ck_deployments_batch"),
        CheckConstraint("profile_revision >= 1", name="ck_deployments_revision"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    wireless_profile_id: Mapped[str] = mapped_column(
        ForeignKey("wireless_profiles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    operation: Mapped[str] = mapped_column(String(16), default="apply", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    profile_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    plan: Mapped[dict] = mapped_column(JSON, nullable=False)
    secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    canary_access_point_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_points.id", ondelete="SET NULL"), index=True
    )
    batch_size: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    auto_rollback: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    rollback_scope: Mapped[str] = mapped_column(String(32), default="all_changed", nullable=False)
    requested_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)

    wireless_profile: Mapped[WirelessProfile] = relationship()
    targets: Mapped[list["DeploymentTarget"]] = relationship(
        back_populates="deployment", cascade="all, delete-orphan", order_by="DeploymentTarget.order_index"
    )


class DeploymentTarget(Base):
    __tablename__ = "deployment_targets"
    __table_args__ = (
        UniqueConstraint("deployment_id", "access_point_id", name="uq_deployment_target_ap"),
        CheckConstraint("role IN ('canary','batch')", name="ck_deployment_targets_role"),
        CheckConstraint(
            "status IN ('pending','backing_up','applying','verifying','succeeded','failed','rolling_back','rolled_back','skipped')",
            name="ck_deployment_targets_status",
        ),
        CheckConstraint("wave >= 0", name="ck_deployment_targets_wave"),
        CheckConstraint("order_index >= 0", name="ck_deployment_targets_order"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    deployment_id: Mapped[str] = mapped_column(
        ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_point_id: Mapped[str] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(16), default="batch", nullable=False)
    wave: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    order_index: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    protocol: Mapped[str | None] = mapped_column(String(16))
    pre_backup_id: Mapped[str | None] = mapped_column(ForeignKey("config_backups.id", ondelete="SET NULL"))
    post_backup_id: Mapped[str | None] = mapped_column(ForeignKey("config_backups.id", ondelete="SET NULL"))
    rollback_backup_id: Mapped[str | None] = mapped_column(ForeignKey("config_backups.id", ondelete="SET NULL"))
    previous_profile_existed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    change_started: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    previous_state: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    previous_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    desired_state_hash: Mapped[str | None] = mapped_column(String(64))
    preview_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    verification: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    deployment: Mapped[Deployment] = relationship(back_populates="targets")
    access_point: Mapped[AccessPoint] = relationship()


class BackupPolicy(Base, TimestampMixin):
    """Singleton ('default') holding the backup schedule and the off-host copy target."""

    __tablename__ = "backup_policy"
    __table_args__ = (
        CheckConstraint("interval_hours BETWEEN 1 AND 168", name="ck_backup_policy_interval"),
        CheckConstraint("export_kind IS NULL OR export_kind IN ('sftp','local')", name="ck_backup_policy_export_kind"),
    )

    id: Mapped[str] = mapped_column(String(16), primary_key=True, default="default")
    schedule_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, server_default="0")
    interval_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False, server_default="24")
    scheduler_last_tick_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    export_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, server_default="0")
    export_kind: Mapped[str | None] = mapped_column(String(16))
    # Non-secret target settings (host, port, username, remote_dir, pinned host key, ...).
    export_settings: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # SFTP password or private key, encrypted with the master key (purpose-bound).
    export_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    export_last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    export_last_error: Mapped[str | None] = mapped_column(Text)
    updated_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class Site(Base, TimestampMixin):
    """An office or campus. Buildings (and their floors) hang off a site."""

    __tablename__ = "sites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    address: Mapped[str | None] = mapped_column(String(256))
    notes: Mapped[str | None] = mapped_column(Text)

    buildings: Mapped[list["Building"]] = relationship(
        back_populates="site", cascade="all, delete-orphan", passive_deletes=True, order_by="Building.name"
    )


class Building(Base, TimestampMixin):
    __tablename__ = "buildings"
    __table_args__ = (UniqueConstraint("site_id", "name", name="uq_buildings_site_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)

    site: Mapped[Site] = relationship(back_populates="buildings")
    floors: Mapped[list["Floor"]] = relationship(
        back_populates="building", cascade="all, delete-orphan", passive_deletes=True, order_by="Floor.level"
    )


def _empty_layout() -> dict:
    return {"params": {"exponent": 3.0}, "walls": [], "aps": [], "zones": []}


class Floor(Base, TimestampMixin):
    """One level of a building: an uploaded plan image, its scale, and the planning layout drawn on it.

    ``layout`` (walls, planned/placed APs, RF zones, model parameters) is in image-pixel coordinates and is
    saved as one document guarded by ``revision`` so two editors cannot silently overwrite each other.
    The plan image is a PNG or JPEG kept in the database (``deferred``: loaded only when asked for).
    """

    __tablename__ = "floors"
    __table_args__ = (
        UniqueConstraint("building_id", "name", name="uq_floors_building_name"),
        CheckConstraint("plan_mime IS NULL OR plan_mime IN ('image/png','image/jpeg')", name="ck_floors_plan_mime"),
        CheckConstraint("scale_px_per_m IS NULL OR scale_px_per_m > 0", name="ck_floors_scale"),
        CheckConstraint("revision >= 1", name="ck_floors_revision"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    building_id: Mapped[str] = mapped_column(ForeignKey("buildings.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    level: Mapped[int] = mapped_column(Integer, default=0, nullable=False, server_default="0")
    notes: Mapped[str | None] = mapped_column(Text)
    plan_image: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    plan_mime: Mapped[str | None] = mapped_column(String(16))
    plan_width: Mapped[int | None] = mapped_column(Integer)
    plan_height: Mapped[int | None] = mapped_column(Integer)
    plan_sha256: Mapped[str | None] = mapped_column(String(64))
    plan_size: Mapped[int | None] = mapped_column(Integer)
    plan_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scale_px_per_m: Mapped[float | None] = mapped_column(Float)
    layout: Mapped[dict] = mapped_column(JSON, default=_empty_layout, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False, server_default="1")

    building: Mapped[Building] = relationship(back_populates="floors")


class DiagnosticBundle(Base):
    """A support bundle collected from one access point: allow-listed read-only command output.

    The output can contain secrets (a support bundle is a dump of device state), so it is stored only as
    an encrypted blob (gzip of JSON, AES-GCM with a purpose- and object-bound key). Listings expose the
    per-command summary in ``commands``, never the output.
    """

    __tablename__ = "diagnostic_bundles"
    __table_args__ = (
        CheckConstraint("profile IN ('snapshot','full')", name="ck_diag_bundles_profile"),
        CheckConstraint("state IN ('complete','partial')", name="ck_diag_bundles_state"),
        CheckConstraint("source_protocol IN ('rest','ssh')", name="ck_diag_bundles_protocol"),
        CheckConstraint("plaintext_size >= 0 AND stored_size >= 0", name="ck_diag_bundles_size"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    access_point_id: Mapped[str] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile: Mapped[str] = mapped_column(String(16), nullable=False)
    # complete = every command produced output; partial = something failed, timed out, was cut, or was skipped.
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    source_protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    model: Mapped[str | None] = mapped_column(String(64))
    firmware_version: Mapped[str | None] = mapped_column(String(128))
    commands: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    payload_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    plaintext_size: Mapped[int] = mapped_column(Integer, nullable=False)   # device output, uncompressed
    stored_size: Mapped[int] = mapped_column(Integer, nullable=False)      # encrypted blob
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)  # of the packed (gzip) bytes
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    access_point: Mapped[AccessPoint] = relationship()


class ApObservation(Base):
    """The newest live reading of one kind ('summary' = show summary facts, 'clients' = show clients) from an AP.

    One row per (access point, kind), overwritten on each reading: this is "what the AP says now", not history. The
    data never holds secrets (summary secrets are dropped on parsing) but 'clients' holds client MACs, names and IPs, so
    only administrators can read it.
    """

    __tablename__ = "ap_observations"
    __table_args__ = (
        UniqueConstraint("access_point_id", "kind", name="uq_ap_observations_ap_kind"),
        CheckConstraint("kind IN ('summary','clients','image')", name="ck_ap_observations_kind"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    access_point_id: Mapped[str] = mapped_column(ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class FirmwareImage(Base):
    """One firmware image in the library. The bytes are on the firmware volume as <id>.bin; the SHA-256 is of those bytes, taken while they were being
    received. The class and version are what the uploader (or the file name) said: the AP checks the image's own signature, the manager checks the
    class against what the AP reports before an upgrade."""

    __tablename__ = "firmware_images"
    __table_args__ = (
        UniqueConstraint("sha256", name="uq_firmware_images_sha256"),
        CheckConstraint("size_bytes > 0", name="ck_firmware_images_size"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    ap_class: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    build: Mapped[str | None] = mapped_column(String(16))
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    uploaded_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class RadiusSettings(Base):
    """The hosted RADIUS server's single settings row (id 1): on or off, its certificate authority and server certificate (keys encrypted), and the generation
    number the server compares with to know when to reload."""

    __tablename__ = "radius_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    server_name: Mapped[str] = mapped_column(String(253), default="", nullable=False)
    ca_cert_pem: Mapped[str | None] = mapped_column(Text)
    ca_key_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    server_cert_pem: Mapped[str | None] = mapped_column(Text)
    server_key_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary)
    generation: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RadiusUser(Base):
    """An 802.1X user. Only the NT hash is stored (encrypted); the password cannot be shown or recovered, only replaced."""

    __tablename__ = "radius_users"
    __table_args__ = (CheckConstraint("vlan IS NULL OR vlan BETWEEN 1 AND 4094", name="ck_radius_users_vlan"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    nt_hash_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    vlan: Mapped[int | None] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notes: Mapped[str | None] = mapped_column(String(200))
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class RadiusMac(Base):
    """A device allowed by MAC authentication (12 lower-case hex digits)."""

    __tablename__ = "radius_macs"
    __table_args__ = (UniqueConstraint("mac", name="uq_radius_macs_mac"), CheckConstraint("vlan IS NULL OR vlan BETWEEN 1 AND 4094", name="ck_radius_macs_vlan"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    mac: Mapped[str] = mapped_column(String(12), nullable=False)
    description: Mapped[str | None] = mapped_column(String(100))
    vlan: Mapped[int | None] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RadiusClient(Base):
    """An access point that may ask the server questions, with its own random shared secret (encrypted)."""

    __tablename__ = "radius_clients"
    __table_args__ = (UniqueConstraint("name", name="uq_radius_clients_name"), UniqueConstraint("address", name="uq_radius_clients_address"),
                      UniqueConstraint("access_point_id", name="uq_radius_clients_ap"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    access_point_id: Mapped[str | None] = mapped_column(ForeignKey("access_points.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(48), nullable=False)
    address: Mapped[str] = mapped_column(String(45), nullable=False)
    secret_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(
            "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test',"
            "'diagnostics','observe','factory_setup','settings_apply','firmware_upgrade')",
            name="ck_jobs_type",
        ),
        CheckConstraint("status IN ('queued','running','succeeded','failed')", name="ck_jobs_status"),
        CheckConstraint("attempts >= 0", name="ck_jobs_attempts"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    access_point_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), index=True
    )
    requested_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    object_type: Mapped[str | None] = mapped_column(String(64))
    object_id: Mapped[str | None] = mapped_column(String(128), index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


Index("ix_jobs_queue", Job.status, Job.not_before, Job.created_at)
Index("ix_backups_ap_created", ConfigBackup.access_point_id, ConfigBackup.created_at)
Index("ix_diag_bundles_ap_created", DiagnosticBundle.access_point_id, DiagnosticBundle.created_at)
Index("ix_login_attempt_lookup", LoginAttempt.username, LoginAttempt.client_key, LoginAttempt.created_at)
Index("ix_deployments_status_created", Deployment.status, Deployment.created_at)
Index("ix_deployment_targets_wave", DeploymentTarget.deployment_id, DeploymentTarget.wave, DeploymentTarget.order_index)
