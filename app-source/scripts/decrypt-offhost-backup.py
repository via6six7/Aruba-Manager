#!/usr/bin/env python3
"""Decrypt an Aruba Manager off-host backup (*.arubabak) without running the application.

This is the disaster-recovery tool: it needs only Python 3 and the `cryptography` package
(Ubuntu: `sudo apt install python3-cryptography`) plus the appliance master key file, so a copy
can be read on any machine after the original VM is lost.

    decrypt-offhost-backup.py --master-key-file secrets/master_key FILE            # show details only
    decrypt-offhost-backup.py --master-key-file secrets/master_key FILE -o ap.cfg  # write the configuration
    decrypt-offhost-backup.py --master-key-file secrets/master_key FILE --print    # print it

The configuration is a device running-configuration and contains secret values. Treat the output
file like the master key itself. The master key is NOT stored with the off-host copies: keep it
backed up separately (see docs/OPERATIONS.md).

File format: "ARUBAMGR-OFFHOST-1\\n" + "<backup id>\\n" + envelope, where the envelope is
b"ASM1" + 12-byte nonce + AES-256-GCM ciphertext. The key is HKDF-SHA256 of the master key
(salt b"aruba-manager-v0.1.1", info b"offhost-backup-export"); the backup id is authenticated data.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:  # pragma: no cover
    sys.exit("This tool needs the 'cryptography' package: sudo apt install python3-cryptography")

MAGIC = b"ARUBAMGR-OFFHOST-1\n"
PREFIX = b"ASM1"
NONCE_SIZE = 12
PURPOSE = "offhost-backup-export"


def load_master_key(path: Path) -> bytes:
    raw = path.read_text(encoding="utf-8").strip()
    try:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception:
        sys.exit(f"{path} is not a valid master key file (expected URL-safe base64).")
    if len(key) != 32:
        sys.exit(f"{path} is not a valid master key file (it must decode to exactly 32 bytes).")
    return key


def decrypt(blob: bytes, master_key: bytes) -> dict:
    if not blob.startswith(MAGIC):
        sys.exit("This is not an Aruba Manager off-host backup (wrong file header).")
    backup_id, _, envelope = blob[len(MAGIC):].partition(b"\n")
    if not envelope.startswith(PREFIX) or len(envelope) <= len(PREFIX) + NONCE_SIZE:
        sys.exit("The file is truncated or corrupt.")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"aruba-manager-v0.1.1", info=PURPOSE.encode()).derive(master_key)
    aad = f"aruba-manager|0.1.1|{PURPOSE}|{backup_id.decode('ascii', 'replace')}".encode()
    nonce = envelope[len(PREFIX):len(PREFIX) + NONCE_SIZE]
    try:
        plaintext = AESGCM(key).decrypt(nonce, envelope[len(PREFIX) + NONCE_SIZE:], aad)
    except Exception:
        sys.exit("Decryption failed: this is the wrong master key, or the file was modified.")
    payload = json.loads(plaintext)
    if hashlib.sha256(payload["configuration"].encode("utf-8")).hexdigest() != payload["plaintext_sha256"]:
        sys.exit("The configuration failed its integrity check.")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("file", type=Path, help="an .arubabak file copied off the appliance")
    parser.add_argument("--master-key-file", type=Path, required=True, help="the appliance's secrets/master_key file")
    parser.add_argument("-o", "--output", type=Path, help="write the device configuration here (mode 0600)")
    parser.add_argument("--force", action="store_true", help="overwrite the output file if it exists")
    parser.add_argument("--print", dest="show", action="store_true", help="print the configuration to standard output")
    args = parser.parse_args()

    payload = decrypt(args.file.read_bytes(), load_master_key(args.master_key_file))
    ap = payload["access_point"]
    print(f"Backup {payload['backup_id']} taken {payload['created_at']} ({payload['reason']})", file=sys.stderr)
    print(f"Access point: {ap.get('name') or '(unnamed)'}  {ap['address']}  {ap.get('model') or ''}  serial {ap.get('serial_number') or '-'}", file=sys.stderr)
    if args.output:
        if args.output.exists() and not args.force:
            sys.exit(f"{args.output} already exists; use --force to overwrite it.")
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload["configuration"])
        print(f"Configuration written to {args.output}", file=sys.stderr)
    if args.show:
        sys.stdout.write(payload["configuration"])


if __name__ == "__main__":
    main()
