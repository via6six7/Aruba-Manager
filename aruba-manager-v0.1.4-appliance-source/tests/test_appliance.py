from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    import sys
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


iso9660 = load_module("iso9660", ROOT / "deployer/common/iso9660.py")
validator = load_module(
    "validate_appliance_config", ROOT / "appliance/files/validate_appliance_config.py"
)
proxmox_api = load_module("proxmox_api", ROOT / "deployer/common/proxmox_api.py")


class IsoTests(unittest.TestCase):
    def test_minimal_iso_contains_config(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.iso"
            payload = b'{"schema_version":1}\n'
            iso9660.create_iso(path, [("ARUBA.CFG", payload)])
            data = path.read_bytes()
            self.assertEqual(data[16 * 2048], 1)
            self.assertEqual(data[16 * 2048 + 1 : 16 * 2048 + 6], b"CD001")
            self.assertEqual(data[17 * 2048], 255)
            self.assertIn(b"ARUBA.CFG;1", data[20 * 2048 : 21 * 2048])
            self.assertEqual(data[21 * 2048 : 21 * 2048 + len(payload)], payload)
            self.assertEqual(len(data) % 2048, 0)

    def test_iso_rejects_long_filename(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                iso9660.create_iso(Path(temp) / "bad.iso", [("TOO-LONG-NAME.TXT", b"x")])


class ConfigTests(unittest.TestCase):
    def valid(self):
        return {
            "schema_version": 1,
            "release": "0.1.4",
            "instance_id": "11111111-1111-1111-1111-111111111111",
            "hostname": "aruba-manager",
            "fqdn": "aruba-manager.example.net",
            "bind_address": "10.20.30.40",
            "https_port": 8443,
            "allowed_hosts": ["aruba-manager.example.net", "10.20.30.40"],
            "ap_allowed_cidrs": ["10.50.20.0/24"],
            "admin_username": "admin",
            "bootstrap_admin_password": "Complex!Password-2026-Example",
            "timezone": "UTC",
        }

    def test_valid_config(self):
        normalized = validator.validate_document(self.valid())
        self.assertEqual(normalized["ap_allowed_cidrs"], ["10.50.20.0/24"])
        self.assertEqual(normalized["https_port"], 8443)

    def test_public_ap_network_rejected(self):
        doc = self.valid()
        doc["ap_allowed_cidrs"] = ["8.8.8.0/24"]
        with self.assertRaisesRegex(ValueError, "RFC1918"):
            validator.validate_document(doc)

    def test_non_rfc1918_private_range_rejected(self):
        doc = self.valid()
        doc["ap_allowed_cidrs"] = ["100.64.0.0/10"]
        with self.assertRaisesRegex(ValueError, "RFC1918"):
            validator.validate_document(doc)

    def test_weak_password_rejected(self):
        doc = self.valid()
        doc["bootstrap_admin_password"] = "weak"
        with self.assertRaisesRegex(ValueError, "complexity"):
            validator.validate_document(doc)

    def test_broad_ap_network_rejected(self):
        doc = self.valid()
        doc["ap_allowed_cidrs"] = ["10.0.0.0/8"]
        with self.assertRaisesRegex(ValueError, "broader"):
            validator.validate_document(doc)


class ApiHandler(BaseHTTPRequestHandler):
    authorization = None
    upload_body = b""

    def log_message(self, *_args):
        pass

    def _json(self, data, status=200):
        body = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).authorization = self.headers.get("Authorization")
        if self.path.endswith("/version"):
            self._json({"version": "9.0"})
        elif "/tasks/" in self.path and self.path.endswith("/status"):
            self._json({"status": "stopped", "exitstatus": "OK"})
        elif "/tasks/" in self.path and "/log" in self.path:
            self._json([{"n": 1, "t": "OK"}])
        else:
            self._json(None, 404)

    def do_POST(self):
        type(self).authorization = self.headers.get("Authorization")
        length = int(self.headers.get("Content-Length", "0"))
        type(self).upload_body = self.rfile.read(length)
        if self.path.endswith("/upload"):
            self._json("UPID:pve:1:test:")
        else:
            self._json("UPID:pve:2:test:")


class QuietHttpsServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        temp = Path(cls.temp.name)
        cls.key = temp / "key.pem"
        cls.cert = temp / "cert.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout",
                str(cls.key),
                "-out",
                str(cls.cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, cls.key)
        cls.server = QuietHttpsServer(("127.0.0.1", 0), ApiHandler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        der = ssl.PEM_cert_to_DER_cert(cls.cert.read_text())
        cls.fingerprint = hashlib.sha256(der).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.server_close()
        cls.temp.cleanup()

    def client(self, fingerprint=None):
        return proxmox_api.ProxmoxClient(
            "127.0.0.1",
            "aruba-installer@pve!deploy",
            "secret-value",
            port=self.server.server_port,
            verify_tls=False,
            certificate_sha256=fingerprint or self.fingerprint,
        )

    def test_certificate_pin_and_authorization(self):
        data = self.client().request("GET", "/version")
        self.assertEqual(data["version"], "9.0")
        self.assertEqual(
            ApiHandler.authorization,
            "PVEAPIToken=aruba-installer@pve!deploy=secret-value",
        )

    def test_bad_certificate_pin_fails_before_token_transmission(self):
        ApiHandler.authorization = None
        with self.assertRaises(proxmox_api.ProxmoxError):
            self.client("0" * 64).request("GET", "/version")
        self.assertIsNone(ApiHandler.authorization)

    def test_streaming_upload(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.qcow2"
            path.write_bytes(b"QFI\xfb" + os.urandom(4096))
            upid = self.client().upload(
                node="pve", storage="aruba-stage", content="import", file_path=path
            )
            self.assertTrue(upid.startswith("UPID:"))
            self.assertIn(b'name="content"', ApiHandler.upload_body)
            self.assertIn(b"import", ApiHandler.upload_body)
            self.assertIn(b"QFI\xfb", ApiHandler.upload_body)


security_policy = load_module(
    "security_policy", ROOT / "deployer/common/security_policy.py"
)
deploy_linux = load_module(
    "deploy_appliance", ROOT / "deployer/linux/deploy_appliance.py"
)


class HostPolicyTests(unittest.TestCase):
    def policy(self):
        return {
            "schema_version": 1,
            "reviewed_on": "2026-11-02",
            "review_after": "2026-12-02",
            "proxmox_major_minimum": 9,
            "proxmox_major_maximum_reviewed": 9,
            "require_core_packages_current": True,
            "packages": {
                "pve-manager": {
                    "minimum_installed_version": "9.2.25",
                    "require_running_version_match": True,
                },
                "qemu-server": {"minimum_installed_version": "9.2.14"},
                "pve-qemu-kvm": {"minimum_installed_version": "11.1.3-1"},
            },
        }

    def inventory(self):
        return [
            {
                "Package": "pve-manager",
                "CurrentState": "Installed",
                "OldVersion": "9.2.25",
                "Version": "9.2.25",
                "ManagerVersion": "9.2.25/abc123",
            },
            {
                "Package": "qemu-server",
                "CurrentState": "Installed",
                "OldVersion": "9.2.14",
                "Version": "9.2.14",
            },
            {
                "Package": "pve-qemu-kvm",
                "CurrentState": "Installed",
                "OldVersion": "11.1.3-1",
                "Version": "11.1.3-1",
            },
        ]

    def test_exact_minimum_passes(self):
        result = security_policy.validate_proxmox_host(
            {"version": "9.2.0"}, self.inventory(), self.policy(),
            today=date(2026, 11, 3),
        )
        self.assertEqual(result["qemu-server"], "9.2.14")

    def test_newer_numeric_versions_pass(self):
        inventory = self.inventory()
        inventory[0]["OldVersion"] = inventory[0]["Version"] = "9.3.1"
        inventory[0]["ManagerVersion"] = "9.3.1/current"
        inventory[1]["OldVersion"] = inventory[1]["Version"] = "9.3.0"
        inventory[2]["OldVersion"] = inventory[2]["Version"] = "11.2.0-2"
        security_policy.validate_proxmox_host(
            {"version": "9.3"}, inventory, self.policy(),
            today=date(2026, 11, 3),
        )

    def test_newer_unreviewed_major_fails(self):
        with self.assertRaisesRegex(security_policy.HostPolicyError, "reviewed maximum"):
            security_policy.validate_proxmox_host(
                {"version": "10.0"}, self.inventory(), self.policy(),
                today=date(2026, 11, 3),
            )

    def test_below_minimum_fails(self):
        inventory = self.inventory()
        inventory[1]["OldVersion"] = inventory[1]["Version"] = "9.2.13"
        with self.assertRaisesRegex(security_policy.HostPolicyError, "9.2.14"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"}, inventory, self.policy(),
                today=date(2026, 11, 3),
            )

    def test_pending_update_fails_closed(self):
        inventory = self.inventory()
        inventory[1]["Version"] = "9.2.15"
        with self.assertRaisesRegex(security_policy.HostPolicyError, "unapplied update"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"}, inventory, self.policy(),
                today=date(2026, 11, 3),
            )
        security_policy.validate_proxmox_host(
            {"version": "9.2"},
            inventory,
            self.policy(),
            allow_pending_core_updates=True,
            today=date(2026, 11, 3),
        )

    def test_running_manager_mismatch_fails(self):
        inventory = self.inventory()
        inventory[0]["ManagerVersion"] = "9.2.24/old"
        with self.assertRaisesRegex(security_policy.HostPolicyError, "does not match"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"}, inventory, self.policy(),
                today=date(2026, 11, 3),
            )


    def test_expired_review_window_fails_closed(self):
        with self.assertRaisesRegex(security_policy.HostPolicyError, "review expired"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"},
                self.inventory(),
                self.policy(),
                today=date(2026, 12, 3),
            )
        security_policy.validate_proxmox_host(
            {"version": "9.2"},
            self.inventory(),
            self.policy(),
            allow_expired_policy=True,
            today=date(2026, 12, 3),
        )

    def test_future_or_invalid_review_window_fails(self):
        policy = self.policy()
        with self.assertRaisesRegex(security_policy.HostPolicyError, "not effective"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"},
                self.inventory(),
                policy,
                today=date(2026, 11, 1),
            )
        policy["review_after"] = "2026-10-01"
        with self.assertRaisesRegex(security_policy.HostPolicyError, "predates"):
            security_policy.validate_proxmox_host(
                {"version": "9.2"},
                self.inventory(),
                policy,
                today=date(2026, 11, 3),
            )



class ReleaseSignatureTests(unittest.TestCase):
    def test_external_pin_and_signed_policy(self):
        with tempfile.TemporaryDirectory() as temp_name:
            temp = Path(temp_name)
            release = temp / "release"
            release.mkdir()
            qcow = release / "aruba-manager-v0.1.4-amd64.qcow2"
            qcow.write_bytes(b"QFI\xfb" + os.urandom(8192))
            policy = ROOT / "security/proxmox-host-policy.json"
            (release / policy.name).write_bytes(policy.read_bytes())
            metadata = release / "aruba-manager-v0.1.4-build-metadata.json"
            metadata.write_text(
                json.dumps(
                    {
                        "release": "0.1.4",
                        "architecture": "amd64",
                        "security_gate_executed": True,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            evidence_names = (
                "aruba-manager-v0.1.4-app-security-reports.tar.gz",
                "aruba-manager-v0.1.4-rootfs-scan.json",
                "aruba-manager-v0.1.4-rootfs-all-vulnerabilities.json",
                "aruba-manager-v0.1.4-rootfs-sbom.cdx.json",
            )
            for name in evidence_names:
                (release / name).write_bytes(b"test-evidence\n")
            key = temp / "key.pem"
            cert = temp / "cert.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256",
                    "-nodes", "-days", "2", "-subj", "/CN=Aruba Manager Test Signing/",
                    "-addext", "keyUsage=digitalSignature", "-keyout", str(key),
                    "-out", str(cert),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    str(ROOT / "signing/sign-release.sh"),
                    "--release-dir", str(release),
                    "--private-key", str(key),
                    "--certificate", str(cert),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            der = subprocess.check_output(
                ["openssl", "x509", "-in", str(cert), "-outform", "DER"]
            )
            pin = hashlib.sha256(der).hexdigest()
            manifest = deploy_linux.verify_release(
                release,
                qcow,
                trusted_certificate_sha256=pin,
            )
            loaded = security_policy.load_signed_host_policy(release, manifest)
            self.assertEqual(loaded["schema_version"], 1)
            external_evidence = temp / "external-evidence.bin"
            external_evidence.write_bytes((release / evidence_names[0]).read_bytes())
            (release / evidence_names[0]).unlink()
            (release / evidence_names[0]).symlink_to(external_evidence)
            with self.assertRaisesRegex(RuntimeError, "ymbolic-link"):
                deploy_linux.verify_release(
                    release,
                    qcow,
                    trusted_certificate_sha256=pin,
                )
            (release / evidence_names[0]).unlink()
            (release / evidence_names[0]).write_bytes(external_evidence.read_bytes())
            with self.assertRaisesRegex(RuntimeError, "fingerprint mismatch"):
                deploy_linux.verify_release(
                    release,
                    qcow,
                    trusted_certificate_sha256="0" * 64,
                )
            with (release / evidence_names[0]).open("ab") as handle:
                handle.write(b"tampered\n")
            with self.assertRaisesRegex(RuntimeError, "artifact (?:size|SHA-256) mismatch"):
                deploy_linux.verify_release(
                    release,
                    qcow,
                    trusted_certificate_sha256=pin,
                )
            (release / evidence_names[0]).write_bytes(b"test-evidence\n")
            # A modified signed artifact is rejected even when the manifest
            # signature itself remains valid.
            with (release / policy.name).open("ab") as handle:
                handle.write(b"\n")
            with self.assertRaises(security_policy.HostPolicyError):
                security_policy.load_signed_host_policy(release, manifest)

if __name__ == "__main__":
    unittest.main()
