import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.database import Base
from app.models import AccessPoint, User
from app.schemas import CredentialProfileCreate
from app.services.backups import create_backup, decrypt_backup
from app.services.credentials import create_profile, decrypt_password


def test_encrypted_credential_and_backup_insert_without_null_window():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    box = CryptoBox(master_key=b"m" * 32)
    with Session(engine, expire_on_commit=False) as db:
        user = User(
            username="admin",
            password_hash="not-used",
            role="administrator",
            is_active=True,
            must_change_password=False,
        )
        db.add(user)
        db.flush()
        profile = create_profile(
            db,
            data=CredentialProfileCreate(
                name="lab",
                username="aruba-admin",
                password="Device-Password-99!",
            ),
            created_by=user.id,
            crypto=box,
        )
        assert profile.password_encrypted
        assert decrypt_password(profile, box) == "Device-Password-99!"

        ap = AccessPoint(
            address="10.40.1.15",
            name="BUF-AP-01",
            credential_profile_id=profile.id,
            imported_by=user.id,
        )
        db.add(ap)
        db.flush()
        backup = create_backup(
            db,
            ap=ap,
            configuration="hostname BUF-AP-01\n",
            source_protocol="ssh",
            reason="unit-test",
            created_by=user.id,
            crypto=box,
        )
        db.commit()
        assert backup.payload_encrypted
        assert decrypt_backup(backup, box) == "hostname BUF-AP-01\n"


def test_database_check_constraints_reject_invalid_job_state():
    from sqlalchemy.exc import IntegrityError
    from app.models import Job

    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(Job(job_type="shell", status="invented", payload={}, result={}))
        with pytest.raises(IntegrityError):
            db.commit()
