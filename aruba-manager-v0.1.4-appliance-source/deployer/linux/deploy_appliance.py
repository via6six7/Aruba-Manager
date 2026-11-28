#!/usr/bin/env python3
"""Deploy the signed Aruba Manager QCOW2 appliance through the Proxmox REST API."""
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
COMMON = HERE.parent / "common"
sys.path.insert(0, str(COMMON))
from iso9660 import create_iso  # noqa: E402
from proxmox_api import ProxmoxClient, ProxmoxError  # noqa: E402
from security_policy import (  # noqa: E402
    HostPolicyError,
    artifact_from_manifest,
    load_signed_host_policy,
    validate_proxmox_host,
)

VERSION = "0.1.4"
HOST_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$")
USER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def secure_password(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(
            (
                any(c.islower() for c in value),
                any(c.isupper() for c in value),
                any(c.isdigit() for c in value),
                any(c in "!@#$%^&*()-_=+" for c in value),
            )
        ):
            return value


def run_checked(command: list[str], *, input_data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(command, input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            + result.stderr.decode("utf-8", "replace")
        )
    return result


def verify_release(
    bundle: Path,
    appliance: Path,
    *,
    trusted_certificate_sha256: str,
    allow_unsigned: bool = False,
    allow_unscanned: bool = False,
) -> dict[str, Any]:
    manifest_path = bundle / "release-manifest.json"
    signature_path = bundle / "release-manifest.sig"
    certificate_path = bundle / "release-signing-certificate.pem"
    fingerprint_path = bundle / "TRUSTED-SIGNING-CERTIFICATE-SHA256"
    required = (manifest_path, signature_path, certificate_path)
    missing = [str(path) for path in required if not path.is_file()]
    if missing and not allow_unsigned:
        raise RuntimeError("signed release metadata is missing: " + ", ".join(missing))
    if not missing:
        expected_cert = trusted_certificate_sha256.strip().lower().replace(":", "").replace(" ", "")
        if len(expected_cert) != 64 or any(c not in "0123456789abcdef" for c in expected_cert):
            raise RuntimeError(
                "a trusted out-of-band release signing certificate SHA-256 fingerprint is required"
            )
        cert_der = run_checked(
            ["openssl", "x509", "-in", str(certificate_path), "-outform", "DER"]
        ).stdout
        actual_cert = hashlib.sha256(cert_der).hexdigest()
        if actual_cert != expected_cert:
            raise RuntimeError(
                f"release signing certificate fingerprint mismatch: expected {expected_cert}, got {actual_cert}"
            )
        if fingerprint_path.is_file():
            bundled = fingerprint_path.read_text(encoding="ascii").strip().lower().replace(":", "")
            if bundled != expected_cert:
                raise RuntimeError("bundled signing-certificate fingerprint does not match the trusted pin")
        with tempfile.TemporaryDirectory(prefix="aruba-release-verify-") as temp_dir:
            public_key = Path(temp_dir) / "public.pem"
            public_key.write_bytes(
                run_checked(
                    ["openssl", "x509", "-in", str(certificate_path), "-pubkey", "-noout"]
                ).stdout
            )
            run_checked(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(public_key),
                    "-signature",
                    str(signature_path),
                    str(manifest_path),
                ]
            )
    elif allow_unsigned:
        eprint("WARNING: release signature verification was explicitly disabled")

    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    else:
        artifacts = [
            {"name": appliance.name, "sha256": sha256_file(appliance), "size": appliance.stat().st_size}
        ]
        policy_path = bundle / "proxmox-host-policy.json"
        if policy_path.is_file():
            artifacts.append(
                {"name": policy_path.name, "sha256": sha256_file(policy_path), "size": policy_path.stat().st_size}
            )
        manifest = {"release": VERSION, "artifacts": artifacts}
    if manifest.get("release") != VERSION:
        raise RuntimeError(f"release manifest is not for v{VERSION}")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise RuntimeError("release manifest contains no artifacts")
    seen: set[str] = set()
    for item in artifacts:
        if not isinstance(item, dict):
            raise RuntimeError("release manifest contains an invalid artifact record")
        name = str(item.get("name") or "")
        if not name or Path(name).name != name or name in seen:
            raise RuntimeError(f"invalid or duplicate release artifact name: {name!r}")
        seen.add(name)
        path = bundle / name
        if path.is_symlink():
            raise RuntimeError(f"symbolic-link release artifact is prohibited: {name}")
        if not path.is_file():
            raise RuntimeError(f"signed release artifact is missing: {name}")
        if path.stat().st_size != int(item.get("size", -1)):
            raise RuntimeError(f"signed release artifact size mismatch: {name}")
        if sha256_file(path) != str(item.get("sha256", "")).lower():
            raise RuntimeError(f"signed release artifact SHA-256 mismatch: {name}")
    artifact = next(
        (item for item in artifacts if item.get("name") == appliance.name), None
    )
    if artifact is None:
        raise RuntimeError(f"{appliance.name} is absent from the signed release manifest")
    actual_hash = sha256_file(appliance)
    if actual_hash != str(artifact.get("sha256", "")).lower():
        raise RuntimeError(
            f"appliance SHA-256 mismatch: expected {artifact.get('sha256')}, got {actual_hash}"
        )
    if int(artifact.get("size", -1)) != appliance.stat().st_size:
        raise RuntimeError("appliance size does not match the release manifest")
    with appliance.open("rb") as handle:
        magic = handle.read(4)
    if magic != b"QFI\xfb":
        raise RuntimeError("appliance does not have a QCOW2 header")

    metadata_name = f"aruba-manager-v{VERSION}-build-metadata.json"
    metadata_artifact = next(
        (item for item in artifacts if item.get("name") == metadata_name), None
    )
    if metadata_artifact is None:
        if not (allow_unsigned or allow_unscanned):
            raise RuntimeError("signed release does not contain appliance build metadata")
    else:
        try:
            metadata = json.loads((bundle / metadata_name).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("appliance build metadata is invalid") from exc
        if metadata.get("release") != VERSION or metadata.get("architecture") != "amd64":
            raise RuntimeError("appliance build metadata does not match this release")
        security_gate = metadata.get("security_gate_executed") is True
        if not security_gate and not (allow_unsigned or allow_unscanned):
            raise RuntimeError(
                "appliance was built without the production security gate; "
                "use --allow-unscanned only for an isolated laboratory"
            )
        if security_gate:
            required_evidence = {
                f"aruba-manager-v{VERSION}-app-security-reports.tar.gz",
                f"aruba-manager-v{VERSION}-rootfs-scan.json",
                f"aruba-manager-v{VERSION}-rootfs-all-vulnerabilities.json",
                f"aruba-manager-v{VERSION}-rootfs-sbom.cdx.json",
            }
            absent = sorted(required_evidence - seen)
            if absent:
                raise RuntimeError(
                    "security-gated release is missing signed evidence: " + ", ".join(absent)
                )
    return manifest


def ask(prompt: str, default: str | None = None, *, required: bool = True) -> str:
    label = f"{prompt} [{default}]" if default is not None else prompt
    while True:
        value = input(label + ": ").strip()
        if value:
            return value
        if default is not None:
            return default
        if not required:
            return ""


def parse_cidrs(raw: str) -> list[str]:
    result: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        network = ipaddress.ip_network(item, strict=True)
        if network.version != 4 or not any(network.subnet_of(parent) for parent in RFC1918):
            raise ValueError(f"AP management CIDR must be RFC1918 IPv4 space: {network}")
        if network.prefixlen < 16:
            raise ValueError(f"AP management CIDR is broader than permitted: {network}")
        result.append(str(network))
    if not result:
        raise ValueError("at least one AP management CIDR is required")
    return result


def observed_tls_fingerprint(host: str, port: int) -> str:
    pem = ssl.get_server_certificate((host, port))
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest()


def wait_https(ip: str, port: int, timeout: int, expected_instance_id: str) -> None:
    deadline = time.monotonic() + timeout
    context = ssl._create_unverified_context()
    url = f"https://{ip}:{port}/healthz"
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, context=context, timeout=5) as response:
                body = response.read(4096)
                document = json.loads(body.decode("utf-8"))
                if (
                    response.status == 200
                    and document.get("status") == "ok"
                    and document.get("instance_id") == expected_instance_id
                    and document.get("version") == VERSION
                ):
                    return
        except Exception as exc:  # network readiness polling
            last_error = str(exc)
        time.sleep(5)
    raise RuntimeError(f"appliance health check did not become ready: {last_error}")


def progress(label: str):
    last = {"pct": -1}

    def callback(sent: int, total: int) -> None:
        pct = int((sent * 100) / max(total, 1))
        if pct >= last["pct"] + 5 or pct == 100:
            print(f"{label}: {pct}% ({sent}/{total} bytes)")
            last["pct"] = pct

    return callback


def task_or_none(client: ProxmoxClient, node: str, value: Any) -> None:
    if isinstance(value, str) and value.startswith("UPID:"):
        client.wait_for_task(node, value)


def cleanup_content(client: ProxmoxClient, node: str, storage: str, volume: str) -> None:
    try:
        value = client.request(
            "DELETE",
            f"/nodes/{urllib.parse.quote(node, safe='')}/storage/{urllib.parse.quote(storage, safe='')}/content/{urllib.parse.quote(volume, safe='')}",
        )
        task_or_none(client, node, value)
    except Exception as exc:
        eprint(f"warning: unable to remove staging content {volume}: {exc}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answers", type=Path, help="JSON answer file")
    parser.add_argument("--bundle", type=Path, default=HERE.parent.parent / "release")
    parser.add_argument("--appliance", type=Path)
    parser.add_argument("--allow-unsigned", action="store_true", help="laboratory use only")
    parser.add_argument(
        "--allow-unscanned",
        action="store_true",
        help="permit a signed laboratory appliance whose production security gate was skipped",
    )
    parser.add_argument(
        "--trusted-release-certificate-sha256",
        help="out-of-band SHA-256 fingerprint of the release signing certificate",
    )
    parser.add_argument(
        "--allow-pending-core-updates",
        action="store_true",
        help="override the signed policy's current-package requirement (not recommended)",
    )
    parser.add_argument(
        "--allow-expired-host-policy",
        action="store_true",
        help="override an expired signed Proxmox host review window (isolated laboratory only)",
    )
    parser.add_argument(
        "--allow-non-rfc1918-management-address",
        action="store_true",
        help="allow a non-RFC1918 appliance address after an explicit network-security review",
    )
    parser.add_argument("--non-interactive", action="store_true")
    parser.add_argument("--show-proxmox-fingerprint", action="store_true")
    parser.add_argument("--cleanup-vm-on-failure", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    answers: dict[str, Any] = {}
    if args.answers:
        answers = json.loads(args.answers.read_text(encoding="utf-8"))

    def value(name: str, prompt: str, default: str | None = None) -> str:
        raw = answers.get(name)
        if raw is not None and str(raw).strip():
            return str(raw).strip()
        if args.non_interactive:
            if default is not None:
                return default
            raise RuntimeError(f"missing required answer: {name}")
        return ask(prompt, default)

    pve_host = value("proxmox_host", "Proxmox hostname or IP")
    try:
        ipaddress.ip_address(pve_host.strip("[]"))
    except ValueError:
        if not HOST_RE.fullmatch(pve_host):
            raise ValueError("invalid Proxmox hostname or IP address")
    pve_port = int(value("proxmox_port", "Proxmox API port", "8006"))
    if not 1 <= pve_port <= 65535:
        raise ValueError("Proxmox API port must be 1-65535")
    if args.show_proxmox_fingerprint:
        print(observed_tls_fingerprint(pve_host, pve_port))
        return 0

    token_id = value("token_id", "Proxmox API token ID (user@realm!token)")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+", token_id):
        raise ValueError("token_id must have the form user@realm!token")
    if answers.get("token_secret"):
        raise ValueError("token_secret must not be stored in an answer file; use PVE_TOKEN_SECRET")
    token_secret = os.environ.get("PVE_TOKEN_SECRET") or ""
    if not token_secret:
        if args.non_interactive:
            raise RuntimeError("PVE_TOKEN_SECRET is required in non-interactive mode")
        token_secret = getpass.getpass("Proxmox API token secret: ")
    pve_fingerprint = str(answers.get("proxmox_certificate_sha256") or "").strip()
    ca_file = str(answers.get("proxmox_ca_file") or "").strip() or None
    verify_tls = not bool(pve_fingerprint)

    node = value("node", "Proxmox node")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", node):
        raise ValueError("invalid Proxmox node name")
    pool = value("pool", "Dedicated Proxmox resource pool", "ArubaManager")
    staging_storage = value("staging_storage", "Staging storage supporting import and ISO", "local")
    vm_storage = value("vm_storage", "VM disk storage", "local-lvm")
    bridge = value("bridge", "Proxmox bridge", "vmbr0")
    for label, identifier in (
        ("pool", pool),
        ("staging storage", staging_storage),
        ("VM storage", vm_storage),
        ("bridge", bridge),
    ):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", identifier):
            raise ValueError(f"invalid {label} identifier")
    vlan_raw = str(answers.get("vlan_tag") or "").strip()
    if not vlan_raw and not args.non_interactive:
        vlan_raw = ask("VLAN tag (blank for untagged)", "", required=False)
    vlan = int(vlan_raw) if vlan_raw else None
    if vlan is not None and not 1 <= vlan <= 4094:
        raise ValueError("VLAN tag must be 1-4094")
    vmid_raw = str(answers.get("vmid") or "").strip()
    if vmid_raw:
        vmid_value = int(vmid_raw)
        if not 100 <= vmid_value <= 999_999_999:
            raise ValueError("VMID must be 100-999999999")
    vm_name = value("vm_name", "VM name", "aruba-manager")
    if not NAME_RE.fullmatch(vm_name):
        raise ValueError("VM name may contain letters, numbers, underscore and hyphen")

    ip_cidr = value("vm_ip_cidr", "Static VM IPv4 CIDR, for example 10.20.30.40/24")
    interface = ipaddress.ip_interface(ip_cidr)
    if interface.version != 4:
        raise ValueError("v0.1.4 supports an IPv4 management address")
    if interface.ip.is_unspecified or interface.ip.is_multicast or interface.ip.is_loopback or interface.ip.is_link_local:
        raise ValueError("VM management address must be a usable unicast IPv4 address")
    if interface.network.prefixlen <= 30 and interface.ip in {interface.network.network_address, interface.network.broadcast_address}:
        raise ValueError("VM management address cannot be the subnet network or broadcast address")
    allow_non_rfc1918 = args.allow_non_rfc1918_management_address or bool(
        answers.get("allow_non_rfc1918_management_address", False)
    )
    if not allow_non_rfc1918 and not any(interface.network.subnet_of(parent) for parent in RFC1918):
        raise ValueError(
            "VM management address must be RFC1918 IPv4 space; "
            "use --allow-non-rfc1918-management-address only after an explicit security review"
        )
    gateway = ipaddress.ip_address(value("gateway", "Default gateway"))
    if gateway.version != 4:
        raise ValueError("gateway must be IPv4")
    if gateway not in interface.network:
        raise ValueError("gateway is outside the VM management subnet")
    dns_servers = value("dns_servers", "DNS servers separated by spaces", str(gateway))
    parsed_dns = [str(ipaddress.ip_address(item)) for item in dns_servers.split() if item]
    if not parsed_dns or any(ipaddress.ip_address(item).version != 4 for item in parsed_dns):
        raise ValueError("dns_servers must contain one or more IPv4 addresses separated by spaces")
    dns_servers = " ".join(parsed_dns)
    hostname = value("app_hostname", "Application DNS hostname", "aruba-manager.local").lower()
    if not HOST_RE.fullmatch(hostname):
        raise ValueError("invalid application hostname")
    search_domain = str(answers.get("search_domain") or "").strip().lower()
    if search_domain and not HOST_RE.fullmatch(search_domain):
        raise ValueError("invalid DNS search domain")
    https_port = int(value("https_port", "HTTPS port", "8443"))
    if not 1024 <= https_port <= 65535:
        raise ValueError("HTTPS port must be 1024-65535")
    cidr_value = answers.get("ap_allowed_cidrs")
    if isinstance(cidr_value, list):
        ap_cidrs = parse_cidrs(",".join(str(item) for item in cidr_value))
    else:
        ap_cidrs = parse_cidrs(
            str(cidr_value or value("ap_allowed_cidrs_text", "AP management CIDRs", "10.50.20.0/24"))
        )
    admin_username = value("admin_username", "Application administrator", "admin")
    if not USER_RE.fullmatch(admin_username):
        raise ValueError("invalid application administrator username")
    timezone_name = value("timezone", "VM time zone", "UTC")
    if not re.fullmatch(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*", timezone_name) or timezone_name.startswith("-"):
        raise ValueError("invalid time-zone name")
    cores = int(value("cores", "vCPU count", "4"))
    memory_mb = int(value("memory_mb", "Memory in MB", "8192"))
    disk_gb = int(value("disk_gb", "Disk size in GB", "64"))
    if not 2 <= cores <= 64:
        raise ValueError("vCPU count must be 2-64")
    if not 4096 <= memory_mb <= 262144:
        raise ValueError("memory must be 4096-262144 MB")
    if not 32 <= disk_gb <= 2048:
        raise ValueError("disk size must be 32-2048 GB")
    cpu_type = str(answers.get("cpu_type") or "x86-64-v2-AES").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", cpu_type):
        raise ValueError("invalid CPU type")
    health_timeout = int(answers.get("health_timeout_seconds") or 1800)
    if not 300 <= health_timeout <= 7200:
        raise ValueError("health_timeout_seconds must be 300-7200")
    ci_user = value("linux_admin_user", "Linux administrator", "arubaadmin")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", ci_user) or ci_user == "root":
        raise ValueError("invalid Linux administrator username; root is not permitted")
    ssh_public_key_path = Path(
        value("ssh_public_key", "SSH public key", str(Path.home() / ".ssh/id_ed25519.pub"))
    ).expanduser()
    key_lines = [line.strip() for line in ssh_public_key_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(key_lines) != 1 or len(key_lines[0]) > 8192:
        raise ValueError("SSH public-key file must contain exactly one reasonably sized key")
    ssh_public_key = key_lines[0]
    key_parts = ssh_public_key.split(None, 2)
    allowed_key_type = (
        len(key_parts) >= 2
        and (
            key_parts[0] in {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}
            or key_parts[0].startswith("ecdsa-sha2-")
        )
    )
    if not allowed_key_type:
        raise ValueError("use an Ed25519, security-key Ed25519, or ECDSA SSH public key")
    try:
        decoded_key = base64.b64decode(key_parts[1], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("SSH public key contains invalid base64 data") from exc
    if len(decoded_key) < 32 or len(decoded_key) > 4096:
        raise ValueError("SSH public key blob has an invalid size")

    bundle = args.bundle.resolve()
    appliance = (args.appliance or (bundle / f"aruba-manager-v{VERSION}-amd64.qcow2")).resolve()
    if not appliance.is_file():
        raise FileNotFoundError(f"QCOW2 appliance not found: {appliance}")
    trusted_release_fingerprint = (
        args.trusted_release_certificate_sha256
        or str(answers.get("trusted_release_certificate_sha256") or "")
        or os.environ.get("ARUBA_RELEASE_CERT_SHA256", "")
    ).strip()
    if not trusted_release_fingerprint and not args.allow_unsigned:
        if args.non_interactive:
            raise RuntimeError("trusted_release_certificate_sha256 is required")
        trusted_release_fingerprint = ask(
            "Trusted release signing certificate SHA-256 fingerprint"
        )
    manifest = verify_release(
        bundle,
        appliance,
        trusted_certificate_sha256=trusted_release_fingerprint,
        allow_unsigned=args.allow_unsigned,
        allow_unscanned=args.allow_unscanned,
    )
    qcow_artifact = artifact_from_manifest(manifest, appliance.name)
    app_password = secure_password()

    client = ProxmoxClient(
        pve_host,
        token_id,
        token_secret,
        port=pve_port,
        verify_tls=verify_tls,
        ca_file=ca_file,
        certificate_sha256=pve_fingerprint or None,
        timeout=120,
    )
    version_info = client.request("GET", "/version")
    print(f"Connected to Proxmox: {version_info}")
    host_policy = load_signed_host_policy(bundle, manifest)
    package_inventory = client.request(
        "GET", f"/nodes/{urllib.parse.quote(node, safe='')}/apt/versions"
    )
    validated_packages = validate_proxmox_host(
        version_info,
        package_inventory,
        host_policy,
        allow_pending_core_updates=(
            args.allow_pending_core_updates
            or bool(answers.get("allow_pending_core_updates", False))
        ),
        allow_expired_policy=(
            args.allow_expired_host_policy
            or bool(answers.get("allow_expired_host_policy", False))
        ),
    )
    print(
        "Validated Proxmox host security baseline: "
        + ", ".join(f"{name}={version}" for name, version in validated_packages.items())
    )
    vmid = int(vmid_raw) if vmid_raw else int(client.request("GET", "/cluster/nextid"))
    if not 100 <= vmid <= 999_999_999:
        raise RuntimeError(f"Proxmox returned an invalid VMID: {vmid}")

    nonce = secrets.token_hex(6)
    qcow_name = f"aruba-manager-v014-{str(qcow_artifact['sha256'])[:12]}.qcow2"
    iso_name = f"aruba-manager-config-{vmid}-{nonce}.iso"
    import_volume = f"{staging_storage}:import/{qcow_name}"
    iso_volume = f"{staging_storage}:iso/{iso_name}"

    instance_id = str(uuid.uuid4())
    config = {
        "schema_version": 1,
        "release": VERSION,
        "instance_id": instance_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname.split(".", 1)[0],
        "fqdn": hostname,
        "bind_address": str(interface.ip),
        "https_port": https_port,
        "allowed_hosts": [hostname, str(interface.ip), "localhost", "127.0.0.1"],
        "ap_allowed_cidrs": ap_cidrs,
        "admin_username": admin_username,
        "bootstrap_admin_password": app_password,
        "timezone": timezone_name,
    }

    created_vm = False
    with tempfile.TemporaryDirectory(prefix="aruba-manager-deploy-") as temp_dir:
        temp = Path(temp_dir)
        config_iso = temp / iso_name
        create_iso(
            config_iso,
            [("ARUBA.CFG", json.dumps(config, sort_keys=True, separators=(",", ":")).encode() + b"\n")],
        )
        try:
            print("Uploading signed QCOW2 appliance...")
            upload_task = client.upload(
                node=node,
                storage=staging_storage,
                content="import",
                file_path=appliance,
                progress=progress("QCOW2 upload"),
            )
            client.wait_for_task(node, upload_task, timeout=7200)

            print("Uploading one-time configuration ISO...")
            iso_task = client.upload(
                node=node,
                storage=staging_storage,
                content="iso",
                file_path=config_iso,
                progress=progress("Config ISO upload"),
            )
            client.wait_for_task(node, iso_task)

            net0 = f"virtio,bridge={bridge},firewall=1"
            if vlan is not None:
                net0 += f",tag={vlan}"
            create_fields = {
                "vmid": vmid,
                "name": vm_name,
                "pool": pool,
                "description": f"Aruba Manager v{VERSION} signed appliance",
                "ostype": "l26",
                "cores": cores,
                "sockets": 1,
                "memory": memory_mb,
                "balloon": 0,
                "cpu": cpu_type,
                "machine": "q35",
                "scsihw": "virtio-scsi-single",
                "scsi0": f"{vm_storage}:0,import-from={import_volume},discard=on,ssd=1,iothread=1",
                "ide2": f"{vm_storage}:cloudinit",
                "ide3": f"{iso_volume},media=cdrom",
                "boot": "order=scsi0;ide2",
                "net0": net0,
                "ipconfig0": f"ip={interface},gw={gateway}",
                "nameserver": dns_servers,
                "searchdomain": search_domain or None,
                "ciuser": ci_user,
                "sshkeys": ssh_public_key + "\n",
                "ciupgrade": 0,
                "agent": "enabled=1,fstrim_cloned_disks=1",
                "serial0": "socket",
                "vga": "serial0",
                "onboot": 1,
                "startup": "order=30,up=60,down=60",
                "tablet": 0,
            }
            print(f"Creating VM {vmid} in pool {pool}...")
            create_task = client.request("POST", f"/nodes/{node}/qemu", fields=create_fields)
            task_or_none(client, node, create_task)
            created_vm = True

            if disk_gb > 10:
                resize = client.request(
                    "PUT",
                    f"/nodes/{node}/qemu/{vmid}/resize",
                    fields={"disk": "scsi0", "size": f"{disk_gb}G"},
                )
                task_or_none(client, node, resize)

            print("Starting appliance...")
            start_task = client.request("POST", f"/nodes/{node}/qemu/{vmid}/status/start")
            task_or_none(client, node, start_task)
            print("Waiting for first-boot initialization and HTTPS health...")
            wait_https(str(interface.ip), https_port, health_timeout, instance_id)

            print("Detaching the one-time configuration ISO...")
            update_task = client.request(
                "PUT",
                f"/nodes/{node}/qemu/{vmid}/config",
                fields={"delete": "ide3", "protection": 1},
            )
            task_or_none(client, node, update_task)

            cleanup_content(client, node, staging_storage, iso_volume)
            cleanup_content(client, node, staging_storage, import_volume)

        except Exception:
            eprint("Deployment failed. The temporary token secret was never written to disk.")
            if created_vm and (args.cleanup_vm_on_failure or args.non_interactive and answers.get("cleanup_vm_on_failure")):
                try:
                    task_or_none(
                        client,
                        node,
                        client.request("POST", f"/nodes/{node}/qemu/{vmid}/status/stop"),
                    )
                except Exception:
                    pass
                try:
                    task_or_none(client, node, client.request("DELETE", f"/nodes/{node}/qemu/{vmid}"))
                except Exception as cleanup_exc:
                    eprint(f"warning: VM cleanup failed: {cleanup_exc}")
            cleanup_content(client, node, staging_storage, iso_volume)
            cleanup_content(client, node, staging_storage, import_volume)
            raise

    print("\nDeployment completed successfully.")
    print(f"GUI: https://{hostname}:{https_port}/")
    print(f"Fallback URL: https://{interface.ip}:{https_port}/")
    print(f"Application administrator: {admin_username}")
    print(f"One-time application password: {app_password}")
    print(f"Linux administrator: {ci_user}")
    print(f"VMID: {vmid}")
    print("\nChange the application password at first login, then revoke the temporary Proxmox token.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ProxmoxError, HostPolicyError, RuntimeError, ValueError, OSError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        raise SystemExit(1)
