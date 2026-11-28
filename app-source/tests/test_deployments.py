from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.crypto import CryptoBox
from app.models import AccessPoint, CredentialProfile, ManagedSSIDAssignment, new_id
from app.schemas import DeploymentCreate, DeploymentPreviewRequest, WirelessProfileCreate
from app.services.backups import create_backup
from app.services.deployments import (
    DeploymentValidationError,
    build_deployment_preview,
    create_deployment,
)
from app.services.wireless import create_wireless_profile, profile_to_state
from app.wlan import render_profile_block, state_hash


def _profile_payload() -> WirelessProfileCreate:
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


def _add_ap(
    db,
    box: CryptoBox,
    address: str,
    config: str = "hostname ap\n",
    *,
    model: str = "AP-315",
    firmware_version: str = "8.10.0.10",
) -> AccessPoint:
    credential = CredentialProfile(
        id=new_id(),
        name=f"credential-{address}",
        username="admin",
        password_encrypted=box.encrypt(
            b"Device-Credential-2026!", purpose="credential-password", object_id="placeholder"
        ),
        preferred_protocol="rest",
        rest_port=4343,
        ssh_port=22,
        rest_tls_mode="tofu",
    )
    # Re-encrypt with the final object identifier used by the credential service.
    credential.password_encrypted = box.encrypt(
        b"Device-Credential-2026!", purpose="credential-password", object_id=credential.id
    )
    db.add(credential)
    ap = AccessPoint(
        id=new_id(),
        address=address,
        name=f"AP-{address.split('.')[-1]}",
        model=model,
        firmware_version=firmware_version,
        status="online",
        active_protocol="rest",
        credential_profile_id=credential.id,
        tls_fingerprint_sha256="SHA256:" + "AA:" * 31 + "AA",
        tls_trusted_at=datetime.now(timezone.utc),
        capabilities={"rest_reachable": True, "rest_strict_valid": False},
        device_data={},
    )
    db.add(ap)
    db.flush()
    create_backup(
        db,
        ap=ap,
        configuration=config,
        source_protocol="rest",
        reason="test",
        created_by=None,
        crypto=box,
    )
    return ap


def test_preview_builds_canary_and_batches(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    aps = [_add_ap(isolated_db, box, f"10.40.1.{index}") for index in range(10, 14)]
    isolated_db.commit()

    request = DeploymentPreviewRequest(
        wireless_profile_id=profile.id,
        operation="apply",
        access_point_ids=[ap.id for ap in aps],
        canary_access_point_id=aps[2].id,
        batch_size=2,
    )
    preview = build_deployment_preview(isolated_db, request, crypto=box)
    assert preview["targets"][0]["access_point_id"] == aps[2].id
    assert preview["targets"][0]["role"] == "canary"
    assert preview["targets"][0]["wave"] == 0
    assert [target["wave"] for target in preview["targets"]] == [0, 1, 1, 2]
    assert all(target["deployable"] for target in preview["targets"])
    assert all("Corp-Secure-2026!" not in target["diff"] for target in preview["targets"])


def test_preview_blocks_unmanaged_name_collision(isolated_db):
    box = CryptoBox(master_key=b"E" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    existing = render_profile_block(profile_to_state(profile), passphrase="Other-Secret-2026!", redact_secret=False)
    ap = _add_ap(isolated_db, box, "10.40.2.10", existing)
    isolated_db.commit()

    preview = build_deployment_preview(
        isolated_db,
        DeploymentPreviewRequest(
            wireless_profile_id=profile.id,
            operation="apply",
            access_point_ids=[ap.id],
            batch_size=1,
        ),
        crypto=box,
    )
    assert preview["targets"][0]["deployable"] is False
    assert preview["targets"][0]["blocking_reason"].startswith("unmanaged_profile_conflict")


def test_create_deployment_snapshots_secret_and_targets(isolated_db):
    box = CryptoBox(master_key=b"F" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    ap = _add_ap(isolated_db, box, "10.40.3.10")
    isolated_db.commit()

    deployment, job = create_deployment(
        isolated_db,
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
    isolated_db.commit()

    assert deployment.status == "queued"
    assert deployment.plan["profile"]["name"] == "Corp-WiFi"
    assert deployment.secret_encrypted is not None
    assert b"Corp-Secure-2026!" not in deployment.secret_encrypted
    assert len(deployment.targets) == 1
    assert deployment.targets[0].status == "pending"
    assert job.job_type == "deploy"
    assert job.payload == {"deployment_id": deployment.id}


def test_remove_requires_manager_ownership(isolated_db):
    box = CryptoBox(master_key=b"G" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    config = render_profile_block(profile_to_state(profile), passphrase="Corp-Secure-2026!", redact_secret=False)
    ap = _add_ap(isolated_db, box, "10.40.4.10", config)
    isolated_db.commit()

    preview = build_deployment_preview(
        isolated_db,
        DeploymentPreviewRequest(
            wireless_profile_id=profile.id,
            operation="remove",
            access_point_ids=[ap.id],
            batch_size=1,
        ),
        crypto=box,
    )
    assert preview["targets"][0]["blocking_reason"].startswith("not_manager_owned")

    assignment = ManagedSSIDAssignment(
        access_point_id=ap.id,
        wireless_profile_id=profile.id,
        profile_name=profile.name,
        profile_revision=profile.revision,
        desired_state=profile_to_state(profile),
        state_hash=state_hash(profile_to_state(profile)),
        status="compliant",
    )
    isolated_db.add(assignment)
    isolated_db.commit()
    preview = build_deployment_preview(
        isolated_db,
        DeploymentPreviewRequest(
            wireless_profile_id=profile.id,
            operation="remove",
            access_point_ids=[ap.id],
            batch_size=1,
        ),
        crypto=box,
    )
    assert preview["targets"][0]["deployable"] is True



def test_preview_accepts_ap515_through_catalog_policy(isolated_db):
    box = CryptoBox(master_key=b"M" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    ap = _add_ap(
        isolated_db,
        box,
        "10.40.15.15",
        model="IAP-515",
        firmware_version="8.13.3.1",
    )
    isolated_db.commit()

    preview = build_deployment_preview(
        isolated_db,
        DeploymentPreviewRequest(
            wireless_profile_id=profile.id,
            operation="apply",
            access_point_ids=[ap.id],
            batch_size=1,
        ),
        crypto=box,
    )
    assert preview["targets"][0]["deployable"] is True
    assert preview["targets"][0]["platform_status"] == "supported"


def test_preview_blocks_aos10_local_write(isolated_db):
    box = CryptoBox(master_key=b"N" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    ap = _add_ap(
        isolated_db,
        box,
        "10.40.16.16",
        model="AP-635",
        firmware_version="10.7.1.0",
    )
    isolated_db.commit()

    preview = build_deployment_preview(
        isolated_db,
        DeploymentPreviewRequest(
            wireless_profile_id=profile.id,
            operation="apply",
            access_point_ids=[ap.id],
            batch_size=1,
        ),
        crypto=box,
    )
    assert preview["targets"][0]["deployable"] is False
    assert preview["targets"][0]["blocking_reason"].startswith("central_managed")

def test_manual_rollback_requires_a_started_change(isolated_db):
    from app.models import Deployment, DeploymentTarget
    from app.services.deployments import queue_manual_rollback

    box = CryptoBox(master_key=b"R" * 32)
    profile = create_wireless_profile(
        isolated_db, data=_profile_payload(), created_by=None, crypto=box
    )
    ap = _add_ap(isolated_db, box, "10.40.9.10")
    deployment = Deployment(
        id=new_id(),
        wireless_profile_id=profile.id,
        operation="apply",
        status="failed",
        profile_revision=profile.revision,
        plan={"schema_version": 1, "profile": profile_to_state(profile)},
        batch_size=1,
        auto_rollback=True,
        rollback_scope="all_changed",
    )
    isolated_db.add(deployment)
    isolated_db.flush()
    backup = _latest_backup_for_test(isolated_db, ap.id)
    isolated_db.add(
        DeploymentTarget(
            deployment_id=deployment.id,
            access_point_id=ap.id,
            role="batch",
            wave=1,
            order_index=0,
            status="failed",
            pre_backup_id=backup.id,
            change_started=False,
        )
    )
    isolated_db.commit()

    with pytest.raises(DeploymentValidationError, match="no changed targets"):
        queue_manual_rollback(isolated_db, deployment=deployment, requested_by=None)


def _latest_backup_for_test(db, ap_id):
    from sqlalchemy import select
    from app.models import ConfigBackup

    return db.scalar(
        select(ConfigBackup)
        .where(ConfigBackup.access_point_id == ap_id)
        .order_by(ConfigBackup.created_at.desc())
        .limit(1)
    )
