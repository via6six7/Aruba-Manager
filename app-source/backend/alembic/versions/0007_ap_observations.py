"""Live observations (show summary facts, show clients) per access point, and the 'observe' job type.

Revision ID: 0007_observations
Revises: 0006_sites
Create Date: 2026-11-21
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0007_observations"
down_revision = "0006_sites"
branch_labels = None
depends_on = None

_NEW = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe')"
)
_OLD = "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics')"


def upgrade() -> None:
    op.create_table(
        "ap_observations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.UniqueConstraint("access_point_id", "kind", name="uq_ap_observations_ap_kind"),
        sa.CheckConstraint("kind IN ('summary','clients')", name="ck_ap_observations_kind"),
    )
    op.create_index("ix_ap_observations_access_point_id", "ap_observations", ["access_point_id"])
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _NEW)


def downgrade() -> None:
    op.execute("DELETE FROM jobs WHERE job_type = 'observe'")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _OLD)
    op.drop_index("ix_ap_observations_access_point_id", table_name="ap_observations")
    op.drop_table("ap_observations")
