from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

import app.worker as worker
from app.adapters.parsers import get_ssid_profile
from app.crypto import CryptoBox
from app.models import (
    AccessPoint,
    ConfigBackup,
    ManagedSSIDAssignment,
)
from app.schemas import (
    CredentialProfileCreate,
    DeploymentCreate,
    WirelessProfileCreate,
)
from app.services.backups import create_backup
from app.services.credentials import create_profile as create_credential_profile
from app.services.deployments import create_deployment, queue_manual_rollback
from app.services.wireless import create_wireless_profile
from app.wlan import render_profile_block


class FakeArubaAdapter:
    def __init__(self, configuration: str, *, ignore_apply: bool = False) -> None:
        self.configuration = configuration
        self.ignore_apply = ignore_apply
        self.apply_calls = 0
        self.delete_calls = 0

    def backup(self) -> str:
        return self.configuration

    def apply_ssid(
        self,
        state: dict,
        passphrase: str | None = None,
        previous_state: dict | None = None,
    ) -> None:
        self.apply_calls += 1
        if not self.ignore_apply:
            self.configuration = render_profile_block(
                state, passphrase=passphrase, redact_secret=False
            )

    def delete_ssid(self, profile_name: str) -> None:
        self.delete_calls += 1
        existing = get_ssid_profile(self.configuration, profile_name)
        if existing is not None:
            self.configuration = "hostname test-ap\n"


def _profile() -> WirelessProfileCreate:
    return WirelessProfileCreate(
        name="Corp-WiFi",
        essid="Corp-WiFi",
        network_type="employee",
        security_mode="wpa2-personal",
        passphrase="Corp-Secure-2026!",
        vlan_id=110,
        rf_band="5",
        enabled=True,
        hidden_ssid=False,
        broadcast_filter="arp",
        dtim_period=1,
        g_min_tx_rate=12,
        a_min_tx_rate=12,
        max_clients=64,
        dot11k=True,
        dot11v=True,
        dot11r=False,
        deny_inter_user_bridging=False,
        deny_local_routing=False,
    )


def _build_deployment(db, *, ignore_apply: bool = False):
    box = CryptoBox()
    credential = create_credential_profile(
        db,
        data=CredentialProfileCreate(
            name="Aruba test credential",
            username="admin",
            password="Device-Credential-2026!",
            preferred_protocol="rest",
            rest_port=4343,
            ssh_port=22,
            rest_tls_mode="tofu",
        ),
        created_by=None,
        crypto=box,
    )
    ap = AccessPoint(
        address="10.60.1.10",
        name="LAB-AP-01",
        model="AP-315",
        firmware_version="8.10.0.10",
        status="online",
        active_protocol="rest",
        credential_profile_id=credential.id,
        tls_fingerprint_sha256="SHA256:" + "AB:" * 31 + "AB",
        tls_trusted_at=datetime.now(timezone.utc),
        capabilities={"rest_reachable": True, "rest_strict_valid": False},
        device_data={},
    )
    db.add(ap)
    db.flush()
    initial = "hostname test-ap\n"
    create_backup(
        db,
        ap=ap,
        configuration=initial,
        source_protocol="rest",
        reason="initial",
        created_by=None,
        crypto=box,
    )
    profile = create_wireless_profile(
        db, data=_profile(), created_by=None, crypto=box
    )
    db.commit()
    deployment, job = create_deployment(
        db,
        request=DeploymentCreate(
            wireless_profile_id=profile.id,
            operation="apply",
            access_point_ids=[ap.id],
            batch_size=1,
            auto_rollback=True,
        ),
        requested_by=None,
        crypto=box,
    )
    db.commit()
    return deployment, job, ap, FakeArubaAdapter(initial, ignore_apply=ignore_apply)


def test_worker_applies_verifies_and_can_manually_rollback(isolated_db, monkeypatch):
    deployment, job, ap, fake = _build_deployment(isolated_db)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(
        worker,
        "_device_context",
        lambda target, desired=None: (target.access_point, "rest", fake),
    )

    result = worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    deployment = isolated_db.get(type(deployment), deployment.id)
    assert result["status"] == "succeeded"
    assert deployment.status == "succeeded"
    assert deployment.targets[0].status == "succeeded"
    assert deployment.targets[0].change_started is True
    assert deployment.targets[0].pre_backup_id is not None
    assert deployment.targets[0].post_backup_id is not None
    assert fake.apply_calls == 1
    assert get_ssid_profile(fake.configuration, "Corp-WiFi") is not None
    assignment = isolated_db.scalar(
        select(ManagedSSIDAssignment).where(
            ManagedSSIDAssignment.access_point_id == ap.id
        )
    )
    assert assignment is not None
    assert assignment.status == "compliant"
    assert isolated_db.scalar(select(ConfigBackup).where(ConfigBackup.reason == "pre-deployment")) is not None

    rollback_job = queue_manual_rollback(
        isolated_db, deployment=deployment, requested_by=None
    )
    isolated_db.commit()
    result = worker.process_deployment_job(isolated_db, rollback_job)
    isolated_db.expire_all()
    deployment = isolated_db.get(type(deployment), deployment.id)
    assert result["status"] == "rolled_back"
    assert deployment.targets[0].status == "rolled_back"
    assert fake.delete_calls == 1
    assert get_ssid_profile(fake.configuration, "Corp-WiFi") is None
    assert isolated_db.scalar(
        select(ManagedSSIDAssignment).where(
            ManagedSSIDAssignment.access_point_id == ap.id
        )
    ) is None


def test_failed_verification_halts_and_auto_rolls_back(isolated_db, monkeypatch):
    deployment, job, _ap, fake = _build_deployment(isolated_db, ignore_apply=True)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(
        worker,
        "_device_context",
        lambda target, desired=None: (target.access_point, "rest", fake),
    )

    result = worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    deployment = isolated_db.get(type(deployment), deployment.id)
    assert result["status"] == "rolled_back"
    assert deployment.status == "rolled_back"
    assert deployment.targets[0].status == "rolled_back"
    assert deployment.targets[0].change_started is True
    assert deployment.targets[0].pre_backup_id is not None
    assert deployment.targets[0].rollback_backup_id is not None
    assert fake.apply_calls == 1
    # The failed write left the AP in its original state.  Rollback detects
    # that the rollback goal is already satisfied and does not issue a
    # destructive delete command.
    assert fake.delete_calls == 0


def test_manual_rollback_blocks_when_live_ssid_drifted(isolated_db, monkeypatch):
    deployment, job, _ap, fake = _build_deployment(isolated_db)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(
        worker,
        "_device_context",
        lambda target, desired=None: (target.access_point, "rest", fake),
    )

    result = worker.process_deployment_job(isolated_db, job)
    assert result["status"] == "succeeded"

    # Simulate an out-of-band edit after deployment.  Manual rollback must
    # fail closed instead of deleting this newer live configuration.
    drifted = get_ssid_profile(fake.configuration, "Corp-WiFi")
    assert drifted is not None
    drifted["vlan_id"] = 999
    fake.configuration = render_profile_block(
        drifted,
        passphrase="Corp-Secure-2026!",
        redact_secret=False,
    )

    isolated_db.expire_all()
    deployment = isolated_db.get(type(deployment), deployment.id)
    rollback_job = queue_manual_rollback(
        isolated_db, deployment=deployment, requested_by=None
    )
    isolated_db.commit()

    result = worker.process_deployment_job(isolated_db, rollback_job)
    isolated_db.expire_all()
    deployment = isolated_db.get(type(deployment), deployment.id)
    target = deployment.targets[0]
    assert result["status"] == "partial"
    assert deployment.status == "partial"
    assert target.status == "failed"
    assert target.error_code == "device_protocol_error"
    assert "live SSID no longer matches" in (target.error_message or "")
    assert fake.delete_calls == 0
    assert get_ssid_profile(fake.configuration, "Corp-WiFi")["vlan_id"] == 999
