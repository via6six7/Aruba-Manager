import pytest

from app.crypto import CryptoBox, CryptoError


def test_crypto_round_trip_and_aad_binding():
    box = CryptoBox(master_key=b"k" * 32)
    encrypted = box.encrypt(b"super-secret", purpose="credential-password", object_id="object-1")
    assert encrypted != b"super-secret"
    assert box.decrypt(encrypted, purpose="credential-password", object_id="object-1") == b"super-secret"
    with pytest.raises(CryptoError):
        box.decrypt(encrypted, purpose="configuration-backup", object_id="object-1")
    with pytest.raises(CryptoError):
        box.decrypt(encrypted, purpose="credential-password", object_id="object-2")


def test_crypto_detects_tamper():
    box = CryptoBox(master_key=b"z" * 32)
    encrypted = bytearray(box.encrypt(b"config", purpose="configuration-backup", object_id="b1"))
    encrypted[-1] ^= 1
    with pytest.raises(CryptoError):
        box.decrypt(bytes(encrypted), purpose="configuration-backup", object_id="b1")
