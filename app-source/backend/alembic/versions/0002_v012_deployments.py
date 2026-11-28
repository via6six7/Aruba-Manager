"""Aruba Manager v0.1.2 desired state and safe deployments.

Revision ID: 0002_v012
Revises: 0001_v011
Create Date: 2026-11-02
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_v012"
down_revision = "0001_v011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wireless_profiles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("essid", sa.String(64), nullable=False),
        sa.Column("network_type", sa.String(16), nullable=False),
        sa.Column("security_mode", sa.String(32), nullable=False),
        sa.Column("passphrase_encrypted", sa.LargeBinary()),
        sa.Column("auth_server", sa.String(64)),
        sa.Column("vlan_id", sa.Integer(), nullable=False),
        sa.Column("rf_band", sa.String(8), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("hidden_ssid", sa.Boolean(), nullable=False),
        sa.Column("broadcast_filter", sa.String(32), nullable=False),
        sa.Column("dtim_period", sa.Integer(), nullable=False),
        sa.Column("g_min_tx_rate", sa.Integer(), nullable=False),
        sa.Column("a_min_tx_rate", sa.Integer(), nullable=False),
        sa.Column("max_clients", sa.Integer(), nullable=False),
        sa.Column("dot11k", sa.Boolean(), nullable=False),
        sa.Column("dot11v", sa.Boolean(), nullable=False),
        sa.Column("dot11r", sa.Boolean(), nullable=False),
        sa.Column("mdid", sa.Integer()),
        sa.Column("deny_inter_user_bridging", sa.Boolean(), nullable=False),
        sa.Column("deny_local_routing", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("updated_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("network_type IN ('employee','voice','guest')", name="ck_wireless_profiles_type"),
        sa.CheckConstraint(
            "security_mode IN ('open','wpa2-personal','wpa2-enterprise')",
            name="ck_wireless_profiles_security",
        ),
        sa.CheckConstraint("rf_band IN ('2.4','5','all')", name="ck_wireless_profiles_band"),
        sa.CheckConstraint(
            "broadcast_filter IN ('all','arp','unicast-arp-only','disabled')",
            name="ck_wireless_profiles_broadcast_filter",
        ),
        sa.CheckConstraint("vlan_id BETWEEN 1 AND 4094", name="ck_wireless_profiles_vlan"),
        sa.CheckConstraint("dtim_period BETWEEN 1 AND 10", name="ck_wireless_profiles_dtim"),
        sa.CheckConstraint("max_clients BETWEEN 1 AND 100", name="ck_wireless_profiles_clients"),
        sa.CheckConstraint("revision >= 1", name="ck_wireless_profiles_revision"),
        sa.UniqueConstraint("name"),
    )
    op.create_index("ix_wireless_profiles_name", "wireless_profiles", ["name"], unique=True)

    op.create_table(
        "managed_ssid_assignments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False),
        sa.Column("wireless_profile_id", sa.String(36), sa.ForeignKey("wireless_profiles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("profile_name", sa.String(64), nullable=False),
        sa.Column("profile_revision", sa.Integer(), nullable=False),
        sa.Column("desired_state", sa.JSON(), nullable=False),
        sa.Column("secret_encrypted", sa.LargeBinary()),
        sa.Column("state_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('compliant','drifted','unknown')", name="ck_managed_ssid_status"),
        sa.CheckConstraint("profile_revision >= 1", name="ck_managed_ssid_revision"),
        sa.UniqueConstraint("access_point_id", "profile_name", name="uq_managed_ssid_ap_profile"),
    )
    op.create_index("ix_managed_ssid_assignments_access_point_id", "managed_ssid_assignments", ["access_point_id"])
    op.create_index("ix_managed_ssid_assignments_wireless_profile_id", "managed_ssid_assignments", ["wireless_profile_id"])

    op.create_table(
        "deployments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("wireless_profile_id", sa.String(36), sa.ForeignKey("wireless_profiles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("operation", sa.String(16), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("profile_revision", sa.Integer(), nullable=False),
        sa.Column("plan", sa.JSON(), nullable=False),
        sa.Column("secret_encrypted", sa.LargeBinary()),
        sa.Column("canary_access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="SET NULL")),
        sa.Column("batch_size", sa.Integer(), nullable=False),
        sa.Column("auto_rollback", sa.Boolean(), nullable=False),
        sa.Column("rollback_scope", sa.String(32), nullable=False),
        sa.Column("requested_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text()),
        sa.CheckConstraint("operation IN ('apply','remove')", name="ck_deployments_operation"),
        sa.CheckConstraint(
            "status IN ('queued','running','succeeded','failed','rolling_back','rolled_back','partial','cancelled')",
            name="ck_deployments_status",
        ),
        sa.CheckConstraint("batch_size BETWEEN 1 AND 25", name="ck_deployments_batch"),
        sa.CheckConstraint("profile_revision >= 1", name="ck_deployments_revision"),
    )
    op.create_index("ix_deployments_wireless_profile_id", "deployments", ["wireless_profile_id"])
    op.create_index("ix_deployments_status", "deployments", ["status"])
    op.create_index("ix_deployments_canary_access_point_id", "deployments", ["canary_access_point_id"])
    op.create_index("ix_deployments_created_at", "deployments", ["created_at"])
    op.create_index("ix_deployments_status_created", "deployments", ["status", "created_at"])

    op.create_table(
        "deployment_targets",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("deployment_id", sa.String(36), sa.ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("wave", sa.Integer(), nullable=False),
        sa.Column("order_index", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("protocol", sa.String(16)),
        sa.Column("pre_backup_id", sa.String(36), sa.ForeignKey("config_backups.id", ondelete="SET NULL")),
        sa.Column("post_backup_id", sa.String(36), sa.ForeignKey("config_backups.id", ondelete="SET NULL")),
        sa.Column("rollback_backup_id", sa.String(36), sa.ForeignKey("config_backups.id", ondelete="SET NULL")),
        sa.Column("previous_profile_existed", sa.Boolean(), nullable=False),
        sa.Column("change_started", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("previous_state", sa.JSON(), nullable=False),
        sa.Column("previous_secret_encrypted", sa.LargeBinary()),
        sa.Column("desired_state_hash", sa.String(64)),
        sa.Column("preview_diff", sa.Text(), nullable=False),
        sa.Column("verification", sa.JSON(), nullable=False),
        sa.Column("error_code", sa.String(64)),
        sa.Column("error_message", sa.Text()),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("role IN ('canary','batch')", name="ck_deployment_targets_role"),
        sa.CheckConstraint(
            "status IN ('pending','backing_up','applying','verifying','succeeded','failed','rolling_back','rolled_back','skipped')",
            name="ck_deployment_targets_status",
        ),
        sa.CheckConstraint("wave >= 0", name="ck_deployment_targets_wave"),
        sa.CheckConstraint("order_index >= 0", name="ck_deployment_targets_order"),
        sa.UniqueConstraint("deployment_id", "access_point_id", name="uq_deployment_target_ap"),
    )
    op.create_index("ix_deployment_targets_deployment_id", "deployment_targets", ["deployment_id"])
    op.create_index("ix_deployment_targets_access_point_id", "deployment_targets", ["access_point_id"])
    op.create_index("ix_deployment_targets_status", "deployment_targets", ["status"])
    op.create_index("ix_deployment_targets_wave", "deployment_targets", ["deployment_id", "wave", "order_index"])

    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint(
            "ck_jobs_type",
            "job_type IN ('probe','discover','backup','deploy','rollback_deployment')",
        )


def downgrade() -> None:
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", "job_type IN ('probe','discover','backup')")
    op.drop_table("deployment_targets")
    op.drop_table("deployments")
    op.drop_table("managed_ssid_assignments")
    op.drop_table("wireless_profiles")
