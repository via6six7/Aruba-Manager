"""Scheduled backups, change attribution, and encrypted off-host copies.

Revision ID: 0004_backups
Revises: 0003_v013
Create Date: 2026-11-21
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_backups"
down_revision = "0003_v013"
branch_labels = None
depends_on = None

_JOB_TYPES_NEW = "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test')"
_JOB_TYPES_OLD = "job_type IN ('probe','discover','backup','deploy','rollback_deployment')"


def upgrade() -> None:
    op.create_table(
        "backup_policy",
        sa.Column("id", sa.String(16), primary_key=True),
        sa.Column("schedule_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("interval_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("scheduler_last_tick_at", sa.DateTime(timezone=True)),
        sa.Column("export_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("export_kind", sa.String(16)),
        sa.Column("export_settings", sa.JSON(), nullable=False),
        sa.Column("export_secret_encrypted", sa.LargeBinary()),
        sa.Column("export_last_success_at", sa.DateTime(timezone=True)),
        sa.Column("export_last_error", sa.Text()),
        sa.Column("updated_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("interval_hours BETWEEN 1 AND 168", name="ck_backup_policy_interval"),
        sa.CheckConstraint("export_kind IS NULL OR export_kind IN ('sftp','local')", name="ck_backup_policy_export_kind"),
    )

    with op.batch_alter_table("access_points") as batch:
        batch.add_column(sa.Column("backup_enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
        batch.add_column(sa.Column("backup_attempted_at", sa.DateTime(timezone=True)))

    with op.batch_alter_table("config_backups") as batch:
        batch.add_column(sa.Column("normalized_sha256", sa.String(64)))
        batch.add_column(sa.Column("change_source", sa.String(16)))
        batch.add_column(sa.Column("diff_added", sa.Integer()))
        batch.add_column(sa.Column("diff_removed", sa.Integer()))
        batch.add_column(sa.Column("export_status", sa.String(16)))
        batch.add_column(sa.Column("exported_at", sa.DateTime(timezone=True)))
        batch.add_column(sa.Column("export_attempts", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("export_next_attempt_at", sa.DateTime(timezone=True)))
        batch.add_column(sa.Column("export_location", sa.String(512)))
        batch.add_column(sa.Column("export_error", sa.Text()))
        batch.create_check_constraint(
            "ck_backups_change_source",
            "change_source IS NULL OR change_source IN ('baseline','unchanged','manager','external')",
        )
        batch.create_check_constraint(
            "ck_backups_export_status",
            "export_status IS NULL OR export_status IN ('pending','exported','failed')",
        )
    op.create_index("ix_backups_export_status", "config_backups", ["export_status"])
    op.create_index("ix_backups_change_source_created", "config_backups", ["change_source", "created_at"])

    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOB_TYPES_NEW)


def downgrade() -> None:
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOB_TYPES_OLD)
    op.drop_index("ix_backups_change_source_created", table_name="config_backups")
    op.drop_index("ix_backups_export_status", table_name="config_backups")
    with op.batch_alter_table("config_backups") as batch:
        batch.drop_constraint("ck_backups_export_status", type_="check")
        batch.drop_constraint("ck_backups_change_source", type_="check")
        for column in (
            "export_error",
            "export_location",
            "export_next_attempt_at",
            "export_attempts",
            "exported_at",
            "export_status",
            "diff_removed",
            "diff_added",
            "change_source",
            "normalized_sha256",
        ):
            batch.drop_column(column)
    with op.batch_alter_table("access_points") as batch:
        batch.drop_column("backup_attempted_at")
        batch.drop_column("backup_enabled")
    op.drop_table("backup_policy")
