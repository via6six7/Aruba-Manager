from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.settings import get_settings


_PREFIX = b"ASM1"
_NONCE_SIZE = 12


class CryptoError(RuntimeError):
    pass


class CryptoBox:
    def __init__(self, master_key: bytes | None = None) -> None:
        self.master_key = master_key or get_settings().master_key

    def _key(self, purpose: str) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"aruba-manager-v0.1.1",
            info=purpose.encode("utf-8"),
        ).derive(self.master_key)

    @staticmethod
    def _aad(purpose: str, object_id: str) -> bytes:
        return f"aruba-manager|0.1.1|{purpose}|{object_id}".encode("utf-8")

    def encrypt(self, plaintext: bytes, *, purpose: str, object_id: str) -> bytes:
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = AESGCM(self._key(purpose)).encrypt(
            nonce, plaintext, self._aad(purpose, object_id)
        )
        return _PREFIX + nonce + ciphertext

    def decrypt(self, envelope: bytes, *, purpose: str, object_id: str) -> bytes:
        if not envelope.startswith(_PREFIX) or len(envelope) <= len(_PREFIX) + _NONCE_SIZE:
            raise CryptoError("unsupported or corrupt encrypted envelope")
        nonce = envelope[len(_PREFIX) : len(_PREFIX) + _NONCE_SIZE]
        ciphertext = envelope[len(_PREFIX) + _NONCE_SIZE :]
        try:
            return AESGCM(self._key(purpose)).decrypt(
                nonce, ciphertext, self._aad(purpose, object_id)
            )
        except Exception as exc:
            raise CryptoError("encrypted value failed authentication") from exc


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()
