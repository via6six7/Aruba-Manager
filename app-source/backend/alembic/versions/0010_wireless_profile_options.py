"""Wireless profile v2: WPA3-Personal, WPA2/WPA3-Personal, Enhanced Open (OWE) and five optional SSID options.

Revision ID: 0010_wireless_options
Revises: 0009_settings_apply
Create Date: 2026-11-22
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0010_wireless_options"
down_revision = "0009_settings_apply"
branch_labels = None
depends_on = None

_OLD = "security_mode IN ('open','wpa2-personal','wpa2-enterprise')"
_NEW = "security_mode IN ('open','wpa2-personal','wpa3-personal','wpa2-wpa3-personal','enhanced-open','wpa2-enterprise')"
_FLAGS = ("mac_authentication", "advertise_ap_name", "dynamic_multicast_optimization", "deny_intra_vlan")


def upgrade() -> None:
    with op.batch_alter_table("wireless_profiles") as batch:
        for name in _FLAGS:
            batch.add_column(sa.Column(name, sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("inactivity_timeout", sa.Integer(), nullable=True))
        batch.drop_constraint("ck_wireless_profiles_security", type_="check")
        batch.create_check_constraint("ck_wireless_profiles_security", _NEW)


def downgrade() -> None:
    op.execute("DELETE FROM wireless_profiles WHERE security_mode IN ('wpa3-personal','wpa2-wpa3-personal','enhanced-open')")
    with op.batch_alter_table("wireless_profiles") as batch:
        batch.drop_constraint("ck_wireless_profiles_security", type_="check")
        batch.create_check_constraint("ck_wireless_profiles_security", _OLD)
        batch.drop_column("inactivity_timeout")
        for name in _FLAGS:
            batch.drop_column(name)
