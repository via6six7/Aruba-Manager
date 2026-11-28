"""Aruba Manager v0.1.3 capability-driven platform catalog.

Revision ID: 0003_v013
Revises: 0002_v012
Create Date: 2026-11-02
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_v013"
down_revision = "0002_v012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("access_points") as batch:
        batch.add_column(sa.Column("platform_key", sa.String(64)))
        batch.add_column(sa.Column("os_family", sa.String(32)))
        batch.add_column(sa.Column("management_mode", sa.String(32)))
        batch.add_column(
            sa.Column(
                "compatibility_status",
                sa.String(64),
                nullable=False,
                server_default="rediscovery_required",
            )
        )
        batch.add_column(sa.Column("compatibility_reason", sa.Text()))
        batch.add_column(sa.Column("platform_catalog_version", sa.String(128)))
        batch.add_column(
            sa.Column("write_eligible", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    op.create_index("ix_access_points_platform_key", "access_points", ["platform_key"])
    op.create_index("ix_access_points_compatibility_status", "access_points", ["compatibility_status"])
    op.create_index("ix_access_points_write_eligible", "access_points", ["write_eligible"])



def downgrade() -> None:
    op.drop_index("ix_access_points_write_eligible", table_name="access_points")
    op.drop_index("ix_access_points_compatibility_status", table_name="access_points")
    op.drop_index("ix_access_points_platform_key", table_name="access_points")
    with op.batch_alter_table("access_points") as batch:
        batch.drop_column("write_eligible")
        batch.drop_column("platform_catalog_version")
        batch.drop_column("compatibility_reason")
        batch.drop_column("compatibility_status")
        batch.drop_column("management_mode")
        batch.drop_column("os_family")
        batch.drop_column("platform_key")
