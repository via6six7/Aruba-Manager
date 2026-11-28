"""Aruba Manager v0.1.1 initial schema.

Revision ID: 0001_v011
Revises: None
Create Date: 2026-11-02
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_v011"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("must_change_password", sa.Boolean(), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('administrator','operator','auditor','viewer')", name="ck_users_role"),
        sa.UniqueConstraint("username"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("client_key", sa.String(128), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_login_attempts_username", "login_attempts", ["username"])
    op.create_index("ix_login_attempts_client_key", "login_attempts", ["client_key"])
    op.create_index("ix_login_attempts_created_at", "login_attempts", ["created_at"])
    op.create_index(
        "ix_login_attempt_lookup",
        "login_attempts",
        ["username", "client_key", "created_at"],
    )

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("csrf_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("user_agent_hash", sa.String(64)),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    op.create_index("ix_user_sessions_token_hash", "user_sessions", ["token_hash"], unique=True)
    op.create_index("ix_user_sessions_expires_at", "user_sessions", ["expires_at"])

    op.create_table(
        "credential_profiles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("password_encrypted", sa.LargeBinary(), nullable=False),
        sa.Column("preferred_protocol", sa.String(16), nullable=False),
        sa.Column("rest_port", sa.Integer(), nullable=False),
        sa.Column("ssh_port", sa.Integer(), nullable=False),
        sa.Column("rest_tls_mode", sa.String(16), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("preferred_protocol IN ('auto','rest','ssh')", name="ck_credentials_protocol"),
        sa.CheckConstraint("rest_tls_mode IN ('strict','tofu')", name="ck_credentials_tls_mode"),
        sa.CheckConstraint("rest_port BETWEEN 1 AND 65535", name="ck_credentials_rest_port"),
        sa.CheckConstraint("ssh_port BETWEEN 1 AND 65535", name="ck_credentials_ssh_port"),
        sa.UniqueConstraint("name"),
    )

    op.create_table(
        "access_points",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("address", sa.String(64), nullable=False),
        sa.Column("name", sa.String(128)),
        sa.Column("model", sa.String(64)),
        sa.Column("serial_number", sa.String(128)),
        sa.Column("mac_address", sa.String(32)),
        sa.Column("firmware_version", sa.String(128)),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("active_protocol", sa.String(16)),
        sa.Column("credential_profile_id", sa.String(36), sa.ForeignKey("credential_profiles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("tls_fingerprint_sha256", sa.String(95)),
        sa.Column("tls_subject", sa.Text()),
        sa.Column("tls_issuer", sa.Text()),
        sa.Column("tls_trusted_at", sa.DateTime(timezone=True)),
        sa.Column("ssh_host_key_fingerprint", sa.String(128)),
        sa.Column("ssh_host_key_line", sa.Text()),
        sa.Column("ssh_trusted_at", sa.DateTime(timezone=True)),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("device_data", sa.JSON(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True)),
        sa.Column("last_backup_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text()),
        sa.Column("imported_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('queued','retrying','awaiting_trust','identity_mismatch','unreachable','online','error')", name="ck_access_points_status"),
        sa.CheckConstraint("active_protocol IS NULL OR active_protocol IN ('rest','ssh')", name="ck_access_points_protocol"),
        sa.UniqueConstraint("address"),
    )
    op.create_index("ix_access_points_address", "access_points", ["address"], unique=True)
    op.create_index("ix_access_points_serial_number", "access_points", ["serial_number"])
    op.create_index("ix_access_points_status", "access_points", ["status"])
    op.create_index("ix_access_points_credential_profile_id", "access_points", ["credential_profile_id"])

    op.create_table(
        "config_backups",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False),
        sa.Column("payload_encrypted", sa.LargeBinary(), nullable=False),
        sa.Column("plaintext_sha256", sa.String(64), nullable=False),
        sa.Column("plaintext_size", sa.Integer(), nullable=False),
        sa.Column("source_protocol", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("source_protocol IN ('rest','ssh')", name="ck_backups_protocol"),
        sa.CheckConstraint("plaintext_size >= 0", name="ck_backups_size"),
    )
    op.create_index("ix_config_backups_access_point_id", "config_backups", ["access_point_id"])
    op.create_index("ix_config_backups_created_at", "config_backups", ["created_at"])
    op.create_index("ix_backups_ap_created", "config_backups", ["access_point_id", "created_at"])

    op.create_table(
        "jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE")),
        sa.Column("requested_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error_code", sa.String(64)),
        sa.Column("error_message", sa.Text()),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("job_type IN ('probe','discover','backup')", name="ck_jobs_type"),
        sa.CheckConstraint("status IN ('queued','running','succeeded','failed')", name="ck_jobs_status"),
        sa.CheckConstraint("attempts >= 0", name="ck_jobs_attempts"),
    )
    op.create_index("ix_jobs_job_type", "jobs", ["job_type"])
    op.create_index("ix_jobs_status", "jobs", ["status"])
    op.create_index("ix_jobs_access_point_id", "jobs", ["access_point_id"])
    op.create_index("ix_jobs_not_before", "jobs", ["not_before"])
    op.create_index("ix_jobs_created_at", "jobs", ["created_at"])
    op.create_index("ix_jobs_queue", "jobs", ["status", "not_before", "created_at"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("actor_user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("object_type", sa.String(64)),
        sa.Column("object_id", sa.String(128)),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_events_actor_user_id", "audit_events", ["actor_user_id"])
    op.create_index("ix_audit_events_action", "audit_events", ["action"])
    op.create_index("ix_audit_events_object_id", "audit_events", ["object_id"])
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("jobs")
    op.drop_table("config_backups")
    op.drop_table("access_points")
    op.drop_table("credential_profiles")
    op.drop_table("user_sessions")
    op.drop_table("login_attempts")
    op.drop_table("users")
