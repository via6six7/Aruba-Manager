from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.adapters.base import DeviceIdentityMismatch, RestIdentity, SSHIdentity
from app.database import Base
from app.models import AccessPoint, CredentialProfile, Job, User
from app.worker import _probe_job, _select_protocol


def make_objects(db: Session):
    user = User(username="operator", password_hash="x", must_change_password=False)
    db.add(user)
    db.flush()
    profile = CredentialProfile(
        name="lab",
        username="admin",
        password_encrypted=b"ciphertext",
        preferred_protocol="auto",
        rest_port=4343,
        ssh_port=22,
        rest_tls_mode="tofu",
        created_by=user.id,
    )
    db.add(profile)
    db.flush()
    ap = AccessPoint(
        address="10.40.1.15",
        credential_profile_id=profile.id,
        imported_by=user.id,
        capabilities={"rest_reachable": True, "ssh_reachable": True},
    )
    db.add(ap)
    db.flush()
    job = Job(job_type="probe", access_point_id=ap.id, requested_by=user.id)
    db.add(job)
    db.flush()
    return user, profile, ap, job


def test_tofu_protocol_cannot_authenticate_before_identity_trust():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        _, profile, ap, _ = make_objects(db)
        with pytest.raises(DeviceIdentityMismatch):
            _select_protocol(ap, profile)
        ap.tls_trusted_at = datetime.now(timezone.utc)
        assert _select_protocol(ap, profile) == "rest"


def test_changed_identity_clears_trust_and_exposes_new_fingerprint(monkeypatch):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as db:
        _, _, ap, job = make_objects(db)
        ap.tls_fingerprint_sha256 = "SHA256:OLD"
        ap.tls_trusted_at = datetime.now(timezone.utc)
        ap.ssh_host_key_fingerprint = "SHA256:SSH-OLD"
        ap.ssh_host_key_line = "ssh-ed25519 AAAAOLD"
        ap.ssh_trusted_at = datetime.now(timezone.utc)
        db.flush()

        monkeypatch.setattr(
            "app.worker.probe_rest_identity",
            lambda *args: RestIdentity(
                reachable=True,
                fingerprint_sha256="SHA256:NEW",
                subject="CN=ap",
                issuer="CN=ap",
                strict_valid=False,
            ),
        )
        monkeypatch.setattr(
            "app.worker.probe_ssh_identity",
            lambda *args: SSHIdentity(
                reachable=True,
                fingerprint="SHA256:SSH-NEW",
                host_key_line="ssh-ed25519 AAAANEW",
                algorithm="ssh-ed25519",
            ),
        )

        result = _probe_job(db, job)
        assert result["status"] == "identity_mismatch"
        assert ap.tls_trusted_at is None
        assert ap.ssh_trusted_at is None
        assert ap.tls_fingerprint_sha256 == "SHA256:NEW"
        assert ap.ssh_host_key_fingerprint == "SHA256:SSH-NEW"
        assert ap.device_data["probe"]["previous_identity"]["rest_fingerprint_sha256"] == "SHA256:OLD"
        assert ap.device_data["probe"]["pending_identity"]["ssh_host_key_fingerprint"] == "SHA256:SSH-NEW"
        queued = list(db.scalars(select(Job).where(Job.job_type == "discover")))
        assert queued == []


def test_unchanged_trusted_identity_requeues_discovery(monkeypatch):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as db:
        _, _, ap, job = make_objects(db)
        trusted_at = datetime.now(timezone.utc)
        ap.tls_fingerprint_sha256 = "SHA256:REST"
        ap.tls_trusted_at = trusted_at
        ap.ssh_host_key_fingerprint = "SHA256:SSH"
        ap.ssh_host_key_line = "ssh-ed25519 AAAATRUSTED"
        ap.ssh_trusted_at = trusted_at
        db.flush()

        monkeypatch.setattr(
            "app.worker.probe_rest_identity",
            lambda *args: RestIdentity(
                reachable=True,
                fingerprint_sha256="SHA256:REST",
                subject="CN=ap",
                issuer="CN=ap",
                strict_valid=False,
            ),
        )
        monkeypatch.setattr(
            "app.worker.probe_ssh_identity",
            lambda *args: SSHIdentity(
                reachable=True,
                fingerprint="SHA256:SSH",
                host_key_line="ssh-ed25519 AAAATRUSTED",
                algorithm="ssh-ed25519",
            ),
        )

        result = _probe_job(db, job)
        assert result["status"] == "queued"
        assert ap.tls_trusted_at == trusted_at
        assert ap.ssh_trusted_at == trusted_at
        queued = list(db.scalars(select(Job).where(Job.job_type == "discover")))
        assert len(queued) == 1
        assert queued[0].payload == {
            "trigger": "trusted-identity-probe",
            "protocol": "rest",
        }


def test_strict_rest_requires_recorded_ca_validation():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        _, profile, ap, _ = make_objects(db)
        profile.rest_tls_mode = "strict"
        ap.capabilities = {"rest_reachable": True, "rest_strict_valid": False, "ssh_reachable": False}
        with pytest.raises(DeviceIdentityMismatch):
            _select_protocol(ap, profile)
        ap.capabilities["rest_strict_valid"] = True
        assert _select_protocol(ap, profile) == "rest"


def test_stale_jobs_are_requeued_or_failed_atomically():
    from datetime import timedelta

    from app.worker import recover_stale_jobs

    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    with Session(engine, expire_on_commit=False) as db:
        user, _, ap, _ = make_objects(db)
        # The helper creates a queued probe; keep it out of this lease test.
        existing = list(db.scalars(select(Job)))
        for item in existing:
            db.delete(item)
        stale_retry = Job(
            job_type="probe",
            status="running",
            access_point_id=ap.id,
            requested_by=user.id,
            attempts=1,
            started_at=now - timedelta(minutes=20),
        )
        stale_exhausted = Job(
            job_type="backup",
            status="running",
            access_point_id=ap.id,
            requested_by=user.id,
            attempts=3,
            started_at=now - timedelta(minutes=20),
        )
        fresh = Job(
            job_type="discover",
            status="running",
            access_point_id=ap.id,
            requested_by=user.id,
            attempts=1,
            started_at=now - timedelta(minutes=2),
        )
        db.add_all([stale_retry, stale_exhausted, fresh])
        db.commit()

        assert recover_stale_jobs(db, now=now, stale_minutes=15, max_attempts=3) == 2
        assert stale_retry.status == "queued"
        assert stale_retry.started_at is None
        assert stale_retry.error_code == "worker_interrupted"
        assert stale_exhausted.status == "failed"
        assert stale_exhausted.finished_at == now
        assert fresh.status == "running"
