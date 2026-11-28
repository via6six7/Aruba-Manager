"""The 'settings_apply' job type (typed edits of AP settings: Network Services, AP name, LEDs).

Revision ID: 0009_settings_apply
Revises: 0008_factory_setup
Create Date: 2026-11-22
"""
from __future__ import annotations

from alembic import op

revision = "0009_settings_apply"
down_revision = "0008_factory_setup"
branch_labels = None
depends_on = None

_OLD = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe',"
    "'factory_setup')"
)
_NEW = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe',"
    "'factory_setup','settings_apply')"
)


def upgrade() -> None:
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _NEW)


def downgrade() -> None:
    op.execute("DELETE FROM jobs WHERE job_type = 'settings_apply'")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _OLD)
