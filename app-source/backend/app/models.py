from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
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
    last_error: Mapped[str | None] = mapped_column(Text)
    imported_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    credential_profile: Mapped[CredentialProfile] = relationship()


class ConfigBackup(Base):
    __tablename__ = "config_backups"
    __table_args__ = (
        CheckConstraint("source_protocol IN ('rest','ssh')", name="ck_backups_protocol"),
        CheckConstraint("plaintext_size >= 0", name="ck_backups_size"),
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

    access_point: Mapped[AccessPoint] = relationship()


class WirelessProfile(Base, TimestampMixin):
    __tablename__ = "wireless_profiles"
    __table_args__ = (
        CheckConstraint("network_type IN ('employee','voice','guest')", name="ck_wireless_profiles_type"),
        CheckConstraint(
            "security_mode IN ('open','wpa2-personal','wpa2-enterprise')",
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


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(
            "job_type IN ('probe','discover','backup','deploy','rollback_deployment')",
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
Index("ix_login_attempt_lookup", LoginAttempt.username, LoginAttempt.client_key, LoginAttempt.created_at)
Index("ix_deployments_status_created", Deployment.status, Deployment.created_at)
Index("ix_deployment_targets_wave", DeploymentTarget.deployment_id, DeploymentTarget.wave, DeploymentTarget.order_index)
