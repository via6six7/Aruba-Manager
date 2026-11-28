"""Diagnostic (support) bundles collected from access points.

Revision ID: 0005_diagnostics
Revises: 0004_backups
Create Date: 2026-11-21
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0005_diagnostics"
down_revision = "0004_backups"
branch_labels = None
depends_on = None

_JOB_TYPES_NEW = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics')"
)
_JOB_TYPES_OLD = "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test')"


def upgrade() -> None:
    op.create_table(
        "diagnostic_bundles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False),
        sa.Column("profile", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("source_protocol", sa.String(16), nullable=False),
        sa.Column("model", sa.String(64)),
        sa.Column("firmware_version", sa.String(128)),
        sa.Column("commands", sa.JSON(), nullable=False),
        sa.Column("payload_encrypted", sa.LargeBinary(), nullable=False),
        sa.Column("plaintext_size", sa.Integer(), nullable=False),
        sa.Column("stored_size", sa.Integer(), nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("profile IN ('snapshot','full')", name="ck_diag_bundles_profile"),
        sa.CheckConstraint("state IN ('complete','partial')", name="ck_diag_bundles_state"),
        sa.CheckConstraint("source_protocol IN ('rest','ssh')", name="ck_diag_bundles_protocol"),
        sa.CheckConstraint("plaintext_size >= 0 AND stored_size >= 0", name="ck_diag_bundles_size"),
    )
    op.create_index("ix_diag_bundles_ap_created", "diagnostic_bundles", ["access_point_id", "created_at"])

    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOB_TYPES_NEW)


def downgrade() -> None:
    # Queued/finished diagnostics jobs would violate the old constraint, so they go with the table.
    op.execute("DELETE FROM jobs WHERE job_type = 'diagnostics'")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOB_TYPES_OLD)
    op.drop_index("ix_diag_bundles_ap_created", table_name="diagnostic_bundles")
    op.drop_table("diagnostic_bundles")
