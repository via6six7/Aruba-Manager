from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto import CryptoBox
from app.models import CredentialProfile, new_id
from app.schemas import CredentialProfileCreate


class DuplicateCredentialProfile(RuntimeError):
    pass


def create_profile(
    db: Session,
    *,
    data: CredentialProfileCreate,
    created_by: str | None,
    crypto: CryptoBox | None = None,
) -> CredentialProfile:
    if db.scalar(select(CredentialProfile.id).where(CredentialProfile.name == data.name)):
        raise DuplicateCredentialProfile("credential profile name already exists")
    box = crypto or CryptoBox()
    profile_id = new_id()
    encrypted_password = box.encrypt(
        data.password.encode("utf-8"), purpose="credential-password", object_id=profile_id
    )
    profile = CredentialProfile(
        id=profile_id,
        name=data.name,
        username=data.username,
        preferred_protocol=data.preferred_protocol,
        rest_port=data.rest_port,
        ssh_port=data.ssh_port,
        rest_tls_mode=data.rest_tls_mode,
        created_by=created_by,
        password_encrypted=encrypted_password,
    )
    db.add(profile)
    db.flush()
    return profile


def decrypt_password(profile: CredentialProfile, crypto: CryptoBox | None = None) -> str:
    box = crypto or CryptoBox()
    plaintext = box.decrypt(
        profile.password_encrypted, purpose="credential-password", object_id=profile.id
    )
    return plaintext.decode("utf-8")
