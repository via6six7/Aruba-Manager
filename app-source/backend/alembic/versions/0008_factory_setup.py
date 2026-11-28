"""The 'factory_setup' job type (first-login management-password change on a factory-default AP).

Revision ID: 0008_factory_setup
Revises: 0007_observations
Create Date: 2026-11-22
"""
from __future__ import annotations

from alembic import op

revision = "0008_factory_setup"
down_revision = "0007_observations"
branch_labels = None
depends_on = None

_NEW = (
    "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe',"
    "'factory_setup')"
)
_OLD = "job_type IN ('probe','discover','backup','deploy','rollback_deployment','export_probe','export_test','diagnostics','observe')"


def upgrade() -> None:
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _NEW)


def downgrade() -> None:
    op.execute("DELETE FROM jobs WHERE job_type = 'factory_setup'")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_constraint("ck_jobs_type", type_="check")
        batch.create_check_constraint("ck_jobs_type", _OLD)
