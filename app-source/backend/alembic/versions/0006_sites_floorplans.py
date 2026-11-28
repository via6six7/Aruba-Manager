"""Sites, buildings, floors with uploaded plans and RF planning layouts.

Revision ID: 0006_sites
Revises: 0005_diagnostics
Create Date: 2026-11-21
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0006_sites"
down_revision = "0005_diagnostics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sites",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("address", sa.String(256)),
        sa.Column("notes", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "buildings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("site_id", sa.String(36), sa.ForeignKey("sites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("notes", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("site_id", "name", name="uq_buildings_site_name"),
    )
    op.create_index("ix_buildings_site_id", "buildings", ["site_id"])
    op.create_table(
        "floors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("building_id", sa.String(36), sa.ForeignKey("buildings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("level", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("notes", sa.Text()),
        sa.Column("plan_image", sa.LargeBinary()),
        sa.Column("plan_mime", sa.String(16)),
        sa.Column("plan_width", sa.Integer()),
        sa.Column("plan_height", sa.Integer()),
        sa.Column("plan_sha256", sa.String(64)),
        sa.Column("plan_size", sa.Integer()),
        sa.Column("plan_updated_at", sa.DateTime(timezone=True)),
        sa.Column("scale_px_per_m", sa.Float()),
        sa.Column("layout", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("building_id", "name", name="uq_floors_building_name"),
        sa.CheckConstraint("plan_mime IS NULL OR plan_mime IN ('image/png','image/jpeg')", name="ck_floors_plan_mime"),
        sa.CheckConstraint("scale_px_per_m IS NULL OR scale_px_per_m > 0", name="ck_floors_scale"),
        sa.CheckConstraint("revision >= 1", name="ck_floors_revision"),
    )
    op.create_index("ix_floors_building_id", "floors", ["building_id"])


def downgrade() -> None:
    op.drop_index("ix_floors_building_id", table_name="floors")
    op.drop_table("floors")
    op.drop_index("ix_buildings_site_id", table_name="buildings")
    op.drop_table("buildings")
    op.drop_table("sites")
