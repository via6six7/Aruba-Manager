"""The hosted RADIUS server: what the manager decides, and the files it generates for FreeRADIUS.

FreeRADIUS does the RADIUS and EAP work (it is a mature server; this application does not reimplement EAP). The manager owns the DATA and the POLICY:

* users (an NT password hash, never the password, so a stolen database does not hand out working passwords for other systems and the manager cannot show one),
  a MAC allow-list, and one shared secret per access point (generated, random, shown only on request and audited);
* a certificate authority and a server certificate generated here, so PEAP works without anyone opening openssl; the CA certificate is what client devices must trust;
* the generated files (clients, users, MAC list) which the server picks up when the generation number changes, after checking them with `radiusd -XC`.

Pure functions only: the API and worker own the database and the files.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import string
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}\Z")
_MAC_HEX = re.compile(r"^[0-9a-f]{12}\Z")
_SECRET_ALPHABET = string.ascii_letters + string.digits


class RadiusError(ValueError):
    """Not acceptable; the message is safe to show and never contains a password or secret."""


# ------------------------------------------------------------------------------------------------------------- MD4 and the NT hash
def _md4(message: bytes) -> bytes:
    """MD4 (RFC 1320). hashlib's md4 is missing on OpenSSL 3, and the NT hash needs it; this is the whole algorithm, tested against the RFC's vectors."""
    def rol(x: int, n: int) -> int:
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    length = len(message) * 8
    message += b"\x80"
    message += b"\x00" * ((56 - len(message) % 64) % 64)
    message += struct.pack("<Q", length)
    for offset in range(0, len(message), 64):
        x = struct.unpack("<16I", message[offset:offset + 64])
        aa, bb, cc, dd = a, b, c, d
        f = lambda x_, y_, z_: (x_ & y_) | (~x_ & z_)
        for i in range(16):
            k, s = i, (3, 7, 11, 19)[i % 4]
            a, b, c, d = d, rol(a + f(b, c, d) + x[k], s), b, c
        g = lambda x_, y_, z_: (x_ & y_) | (x_ & z_) | (y_ & z_)
        for i in range(16):
            k, s = (i % 4) * 4 + i // 4, (3, 5, 9, 13)[i % 4]
            a, b, c, d = d, rol(a + g(b, c, d) + x[k] + 0x5A827999, s), b, c
        h = lambda x_, y_, z_: x_ ^ y_ ^ z_
        for i in range(16):
            k, s = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[i], (3, 9, 11, 15)[i % 4]
            a, b, c, d = d, rol(a + h(b, c, d) + x[k] + 0x6ED9EBA1, s), b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> str:
    """The NT hash (MD4 of the UTF-16LE password) as 32 upper-case hex characters: what MS-CHAPv2, and so PEAP, needs on the server side."""
    return _md4(password.encode("utf-16-le")).hex().upper()


# ------------------------------------------------------------------------------------------------------------- validation
def clean_username(value: Any) -> str:
    text = str(value or "").strip()
    if not _USERNAME.match(text):
        raise RadiusError("user name: 1 to 64 characters, letters, digits and . _ @ - (starting with a letter or digit)")
    return text


def clean_password(value: Any) -> str:
    text = value if isinstance(value, str) else ""
    if not 8 <= len(text) <= 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise RadiusError("password: 8 to 128 characters, no control characters")
    return text


def clean_mac(value: Any) -> str:
    """Any usual spelling of a MAC address (aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff, aabbccddeeff) as 12 lower-case hex digits."""
    text = re.sub(r"[:\-.\s]", "", str(value or "")).lower()
    if not _MAC_HEX.match(text):
        raise RadiusError("MAC address: 12 hexadecimal digits, for example aa:bb:cc:dd:ee:ff")
    if text == "000000000000" or int(text[1], 16) & 1:
        raise RadiusError("that is not a device MAC address (all zeros, or a multicast address)")
    return text


def clean_vlan(value: Any) -> int | None:
    if value in (None, "", 0):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise RadiusError("VLAN: a whole number from 1 to 4094") from None
    if not 1 <= number <= 4094:
        raise RadiusError("VLAN: a whole number from 1 to 4094")
    return number


def clean_client_address(value: Any) -> str:
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        raise RadiusError("client address: an IPv4 address") from None
    if address.version != 4 or address.is_unspecified or address.is_multicast or address.is_loopback:
        raise RadiusError("client address: an ordinary IPv4 address of an access point")
    return str(address)


def clean_server_name(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", text) or ".." in text or text.endswith((".", "-")):
        raise RadiusError("server name: the host name devices will see in the certificate (letters, digits, dots and hyphens)")
    return text


def new_shared_secret() -> str:
    """24 random letters and digits: long enough that guessing is hopeless, and nothing the RADIUS config format or an AP's CLI could misread."""
    return "".join(secrets.choice(_SECRET_ALPHABET) for _ in range(24))


# ------------------------------------------------------------------------------------------------------------- generated files
@dataclass
class Client:
    name: str
    address: str
    secret: str


def render_clients(clients: list[Client]) -> str:
    """clients.conf: one `client` block per access point, plus whatever internal clients the caller passes (the manager's own self-test)."""
    lines = ["# Generated by Aruba Manager. Do not edit: changes are overwritten.", ""]
    for c in clients:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,48}", c.name) or not re.fullmatch(r"[A-Za-z0-9]{8,64}", c.secret):
            raise RadiusError("a client name or secret has characters the RADIUS configuration cannot carry safely")
        ipaddress.IPv4Address(c.address)
        lines += [f"client {c.name} {{", f"    ipaddr = {c.address}", f"    secret = {c.secret}", "    require_message_authenticator = yes", "    nas_type = other", "}", ""]
    return "\n".join(lines)


def _vlan_reply(vlan: int | None) -> str:
    return f'\n    Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "{vlan}"' if vlan else ""


def render_users(users: list[dict[str, Any]]) -> str:
    """The `files` module's authorize file for 802.1X users: user name, NT hash, optional VLAN. Disabled or expired users are simply not written."""
    lines = ["# Generated by Aruba Manager. Do not edit: changes are overwritten.", ""]
    for u in users:
        clean_username(u["username"])
        if not re.fullmatch(r"[0-9A-F]{32}", u["nt_hash"]):
            raise RadiusError("a stored password hash is not valid; set the password again")
        lines.append(f'"{u["username"]}" NT-Password := "{u["nt_hash"]}"{_vlan_reply(u.get("vlan"))}')
    return "\n".join(lines) + "\n"


def render_macs(entries: list[dict[str, Any]]) -> str:
    """MAC authentication: the AP sends the MAC address as user name and password (lower-case, no separators); each allowed device is listed so."""
    lines = ["# Generated by Aruba Manager. Do not edit: changes are overwritten.", ""]
    for e in entries:
        mac = clean_mac(e["mac"])
        lines.append(f'"{mac}" Cleartext-Password := "{mac}"{_vlan_reply(e.get("vlan"))}')
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------------------------------- certificates
def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aruba Manager"), x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def generate_ca(now: datetime | None = None) -> tuple[str, str]:
    """A private certificate authority (RSA 3072, 10 years). Returns (certificate PEM, private key PEM)."""
    now = now or datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = (x509.CertificateBuilder().subject_name(_name("Aruba Manager RADIUS CA")).issuer_name(_name("Aruba Manager RADIUS CA")).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def generate_server_cert(ca_cert_pem: str, ca_key_pem: str, server_name: str, now: datetime | None = None) -> tuple[str, str]:
    """The RADIUS server's certificate (RSA 2048, 2 years) signed by the CA, with the server-auth extended key usage that supplicants check."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", server_name or ""):
        raise RadiusError("the server name is not a plain host name")
    now = now or datetime.now(timezone.utc)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode())
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (x509.CertificateBuilder().subject_name(_name(server_name)).issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False, data_encipherment=False, key_agreement=False,
                                         key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_name)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def certificate_facts(pem: str) -> dict[str, Any]:
    cert = x509.load_pem_x509_certificate(pem.encode())
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(), "not_before": cert.not_valid_before_utc, "not_after": cert.not_valid_after_utc,
            "sha256": cert.fingerprint(hashes.SHA256()).hex().upper()}
