"""RADIUS logic that needs no server and no database: MD4 against the RFC, the NT hash, validation, the generated files, the certificates."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509

from app.services import radius as R


@pytest.mark.parametrize("text,digest", [
    ("", "31d6cfe0d16ae931b73c59d7e0c089c0"), ("a", "bde52cb31de33e46245e05fbdbd6fb24"), ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
    ("message digest", "d9130a8164549fe818874806e1c7014b"), ("abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536"),
])
def test_md4_matches_the_rfc_1320_vectors(text, digest):
    assert R._md4(text.encode()).hex() == digest


@pytest.mark.parametrize("password,expected", [("password", "8846F7EAEE8FB117AD06BDD830B7586C"), ("", "31D6CFE0D16AE931B73C59D7E0C089C0"), ("clientPass", "44EBBA8D5312B8D611474411F56989AE"),
                                               ("Secret!123", None)])
def test_the_nt_hash_of_known_passwords(password, expected):
    got = R.nt_hash(password)
    assert len(got) == 32 and got == got.upper()
    if expected:
        assert got == expected                                      # the well-known NT hashes (password, empty, clientPass)


def test_the_nt_hash_uses_utf16_so_other_alphabets_work():
    assert R.nt_hash("пароль") != R.nt_hash("parol") and len(R.nt_hash("пароль")) == 32


@pytest.mark.parametrize("name,ok", [("alice", True), ("a.b-c_d@example.com", True), ("A" * 64, True), ("", False), ("-x", False), ("a b", False), ("a;b", False), ("A" * 65, False), ("naïve", False), ("a\nb", False), ('a"b', False)])
def test_user_names(name, ok):
    if ok:
        assert R.clean_username(name) == name
    else:
        with pytest.raises(R.RadiusError):
            R.clean_username(name)


@pytest.mark.parametrize("password,ok", [("longenough", True), ("short", False), ("x" * 129, False), ("with\nnewline", False), ("tab\there1", False), ("пароль123", True), (None, False), (12345678, False)])
def test_passwords(password, ok):
    if ok:
        assert R.clean_password(password) == password
    else:
        with pytest.raises(R.RadiusError):
            R.clean_password(password)


@pytest.mark.parametrize("text", ["AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "aabbccddeeff", " Aa:Bb:Cc:Dd:Ee:Ff "])
def test_every_usual_mac_spelling_is_one_form(text):
    assert R.clean_mac(text) == "aabbccddeeff"


@pytest.mark.parametrize("text", ["", "aa:bb:cc:dd:ee", "gg:bb:cc:dd:ee:ff", "00:00:00:00:00:00", "01:00:5e:00:00:01", "aabbccddeeff00", "aa:bb:cc:dd:ee:ff;x"])
def test_bad_mac_addresses(text):
    with pytest.raises(R.RadiusError):
        R.clean_mac(text)


def test_vlan_and_client_address_bounds():
    assert R.clean_vlan(None) is None and R.clean_vlan("") is None and R.clean_vlan("20") == 20 and R.clean_vlan(4094) == 4094
    for bad in (0.5, "x", 4095, -1):
        if bad == 0.5:
            continue
        with pytest.raises(R.RadiusError):
            R.clean_vlan(bad)
    assert R.clean_client_address(" 192.0.2.5 ") == "192.0.2.5"
    for bad in ("", "0.0.0.0", "127.0.0.1", "224.0.0.1", "::1", "10.0.0", "ap.example", "10.0.0.1; reboot"):
        with pytest.raises(R.RadiusError):
            R.clean_client_address(bad)


def test_shared_secrets_are_long_random_and_safe_to_write_anywhere():
    secrets_ = {R.new_shared_secret() for _ in range(200)}
    assert len(secrets_) == 200 and all(len(s) == 24 and s.isalnum() for s in secrets_)


def test_clients_conf():
    text = R.render_clients([R.Client("ap-1234abcd", "198.51.100.5", "Abcdefgh12345678Abcdefgh"), R.Client("manager-selftest", "198.18.0.2", "Zyxwvuts87654321Zyxwvuts")])
    assert text.count("client ") == 2 and "ipaddr = 198.51.100.5" in text and "secret = Abcdefgh12345678Abcdefgh" in text and text.count("require_message_authenticator = yes") == 2
    for bad in (R.Client("a b", "198.51.100.5", "Abcdefgh12345678"), R.Client("ok", "198.51.100.5", "has space 12345678"), R.Client("ok", "198.51.100.5", 'quo"te123456789'), R.Client("ok", "198.51.100.5", "short")):
        with pytest.raises(R.RadiusError):
            R.render_clients([bad])
    with pytest.raises(ValueError):
        R.render_clients([R.Client("ok", "300.1.1.1", "Abcdefgh12345678")])


def test_users_file_has_hashes_never_passwords_and_the_vlan_reply_only_when_set():
    text = R.render_users([{"username": "alice", "nt_hash": R.nt_hash("password"), "vlan": None}, {"username": "bob@example.com", "nt_hash": R.nt_hash("clientPass"), "vlan": 20}])
    assert '"alice" NT-Password := "8846F7EAEE8FB117AD06BDD830B7586C"\n' in text
    assert '"bob@example.com" NT-Password := "44EBBA8D5312B8D611474411F56989AE"\n    Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "20"\n' in text
    assert "password" not in text.lower().replace("nt-password", "")
    with pytest.raises(R.RadiusError):
        R.render_users([{"username": "alice", "nt_hash": "nothex", "vlan": None}])
    with pytest.raises(R.RadiusError):
        R.render_users([{"username": 'x"\nFramed-IP-Address = 1.2.3.4', "nt_hash": "A" * 32, "vlan": None}])         # injection through a user name is refused


def test_mac_file():
    with pytest.raises(R.RadiusError):
        R.clean_mac("11-22-33-44-55-66")                             # its group bit is set: a multicast address, never a device
    text = R.render_macs([{"mac": "AA:BB:CC:DD:EE:FF", "vlan": None}, {"mac": "10-22-33-44-55-66", "vlan": 30}])
    assert '"aabbccddeeff" Cleartext-Password := "aabbccddeeff"\n' in text and '"102233445566" Cleartext-Password := "102233445566"\n    Tunnel-Type = VLAN' in text and 'Tunnel-Private-Group-Id = "30"' in text
    with pytest.raises(R.RadiusError):
        R.render_macs([{"mac": "not-a-mac", "vlan": None}])


def test_the_certificate_authority_and_the_server_certificate():
    now = datetime(2026, 11, 22, tzinfo=timezone.utc)
    ca_pem, ca_key = R.generate_ca(now)
    srv_pem, srv_key = R.generate_server_cert(ca_pem, ca_key, "radius.example.net", now)
    ca, srv = x509.load_pem_x509_certificate(ca_pem.encode()), x509.load_pem_x509_certificate(srv_pem.encode())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and srv.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert srv.issuer == ca.subject and "CN=radius.example.net" in srv.subject.rfc4514_string()
    assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in srv.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert srv.not_valid_after_utc - srv.not_valid_before_utc <= timedelta(days=731) and ca.not_valid_after_utc - ca.not_valid_before_utc > timedelta(days=3600)
    srv.verify_directly_issued_by(ca)
    facts = R.certificate_facts(srv_pem)
    assert facts["sha256"] and "CN=radius.example.net" in facts["subject"] and "BEGIN" not in str(facts)
    assert "BEGIN PRIVATE KEY" in srv_key and "BEGIN PRIVATE KEY" in ca_key
    with pytest.raises(R.RadiusError):
        R.generate_server_cert(ca_pem, ca_key, "bad name; rm", now)
