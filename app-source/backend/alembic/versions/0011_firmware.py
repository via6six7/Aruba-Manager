"""Firmware image library, the 'firmware_upgrade' job type and the 'image' reading of an AP.

Revision ID: 0011_firmware
Revises: 0010_wireless_options
Create Date: 2026-11-22
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0011_firmware"
down_revision = "0010_wireless_options"
branch_labels = None
depends_on = None

_JOBS_OLD = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe',"
    "'factory_setup','settings_apply')"
)
_JOBS_NEW = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe',"
    "'factory_setup','settings_apply','firmware_upgrade')"
)


def upgrade() -> None:
    op.create_table(
        "firmware_images",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("filename", sa.String(128), nullable=False),
        sa.Column("ap_class", sa.String(32), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("build", sa.String(16)),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("notes", sa.Text()),
        sa.Column("uploaded_by", sa.String(36), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("sha256", name="uq_firmware_images_sha256"),
        sa.CheckConstraint("size_bytes > 0", name="ck_firmware_images_size"),
    )
    op.create_index("ix_firmware_images_ap_class", "firmware_images", ["ap_class"])
    op.create_index("ix_firmware_images_created_at", "firmware_images", ["created_at"])
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOBS_NEW)
    with op.batch_alter_table("ap_observations") as batch:
        batch.drop_constraint("ck_ap_observations_kind", type_="check")
        batch.create_check_constraint("ck_ap_observations_kind", "kind IN ('summary','clients','image')")


def downgrade() -> None:
    op.execute("DELETE FROM ap_observations WHERE kind = 'image'")
    with op.batch_alter_table("ap_observations") as batch:
        batch.drop_constraint("ck_ap_observations_kind", type_="check")
        batch.create_check_constraint("ck_ap_observations_kind", "kind IN ('summary','clients')")
    op.execute("DELETE FROM jobs WHERE job_type = 'firmware_upgrade'")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _JOBS_OLD)
    op.drop_index("ix_firmware_images_created_at", table_name="firmware_images")
    op.drop_index("ix_firmware_images_ap_class", table_name="firmware_images")
    op.drop_table("firmware_images")
