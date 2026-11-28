"""The hosted RADIUS server: settings (certificates), users, MAC allow-list and per-AP clients.

Revision ID: 0012_radius
Revises: 0011_firmware
Create Date: 2026-11-22
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0012_radius"
down_revision = "0011_firmware"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "radius_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("server_name", sa.String(253), nullable=False),
        sa.Column("ca_cert_pem", sa.Text()),
        sa.Column("ca_key_encrypted", sa.LargeBinary()),
        sa.Column("server_cert_pem", sa.Text()),
        sa.Column("server_key_encrypted", sa.LargeBinary()),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "radius_users",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("nt_hash_encrypted", sa.LargeBinary(), nullable=False),
        sa.Column("vlan", sa.Integer()),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("notes", sa.String(200)),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("vlan IS NULL OR vlan BETWEEN 1 AND 4094", name="ck_radius_users_vlan"),
    )
    op.create_index("ix_radius_users_username", "radius_users", ["username"])
    op.create_table(
        "radius_macs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("mac", sa.String(12), nullable=False),
        sa.Column("description", sa.String(100)),
        sa.Column("vlan", sa.Integer()),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("mac", name="uq_radius_macs_mac"),
        sa.CheckConstraint("vlan IS NULL OR vlan BETWEEN 1 AND 4094", name="ck_radius_macs_vlan"),
    )
    op.create_table(
        "radius_clients",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("access_point_id", sa.String(36), sa.ForeignKey("access_points.id", ondelete="CASCADE")),
        sa.Column("name", sa.String(48), nullable=False),
        sa.Column("address", sa.String(45), nullable=False),
        sa.Column("secret_encrypted", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("name", name="uq_radius_clients_name"),
        sa.UniqueConstraint("address", name="uq_radius_clients_address"),
        sa.UniqueConstraint("access_point_id", name="uq_radius_clients_ap"),
    )


def downgrade() -> None:
    op.drop_table("radius_clients")
    op.drop_table("radius_macs")
    op.drop_index("ix_radius_users_username", table_name="radius_users")
    op.drop_table("radius_users")
    op.drop_table("radius_settings")
