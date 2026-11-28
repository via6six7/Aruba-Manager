#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

[[ -f .env ]] || { echo "preflight failed: .env is missing" >&2; exit 1; }
command -v openssl >/dev/null || { echo "preflight failed: openssl is required" >&2; exit 1; }

python3 - <<'PY'
from __future__ import annotations

import ipaddress
import os
import stat
from pathlib import Path


def load_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise SystemExit(f"preflight failed: malformed .env line {number}")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key] = value
    return values


def enabled(values: dict[str, str], key: str) -> bool:
    return values.get(key, "false").strip().lower() in {"1", "true", "yes", "on"}


def private_mode(path: Path) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise SystemExit(f"preflight failed: {path} permissions are {mode:04o}; require 0600 or stricter")


def number_in_range(values: dict[str, str], key: str, default: str, minimum: float, maximum: float) -> float:
    raw = values.get(key, default).strip()
    try:
        value = float(raw)
    except ValueError as exc:
        raise SystemExit(f"preflight failed: {key} must be numeric") from exc
    if value < minimum or value > maximum:
        raise SystemExit(f"preflight failed: {key} must be between {minimum:g} and {maximum:g}")
    return value


root = Path(".")
env_path = root / ".env"
private_mode(env_path)
values = load_env(env_path)

if values.get("APP_ENV", "production").strip().lower() != "production":
    raise SystemExit("preflight failed: APP_ENV must be production for the production release gate")

bind_raw = values.get("HTTPS_BIND_ADDRESS", "127.0.0.1").strip()
try:
    bind = ipaddress.ip_address(bind_raw)
except ValueError as exc:
    raise SystemExit("preflight failed: HTTPS_BIND_ADDRESS must be a literal IP address") from exc
if bind.is_unspecified and not enabled(values, "ALLOW_WILDCARD_BIND"):
    raise SystemExit(
        "preflight failed: wildcard HTTPS bind requires an explicit ALLOW_WILDCARD_BIND=true risk decision"
    )
if bind.is_multicast:
    raise SystemExit("preflight failed: HTTPS_BIND_ADDRESS cannot be multicast")

fw_raw = values.get("FW_BIND_ADDRESS", "127.0.0.1").strip()
try:
    fw_bind = ipaddress.ip_address(fw_raw)
except ValueError as exc:
    raise SystemExit("preflight failed: FW_BIND_ADDRESS must be a literal IP address") from exc
if fw_bind.is_unspecified and not enabled(values, "ALLOW_WILDCARD_BIND"):
    raise SystemExit("preflight failed: wildcard firmware-server bind requires an explicit ALLOW_WILDCARD_BIND=true risk decision")
if fw_bind.is_multicast:
    raise SystemExit("preflight failed: FW_BIND_ADDRESS cannot be multicast")
fw_port = values.get("FW_PORT", "8089").strip()
if not fw_port.isdigit() or not (1024 <= int(fw_port) <= 65535) or fw_port == values.get("HTTPS_PORT", "8443").strip():
    raise SystemExit("preflight failed: FW_PORT must be 1024-65535 and different from HTTPS_PORT")

radius_raw = values.get("RADIUS_BIND_ADDRESS", "127.0.0.1").strip()
try:
    radius_bind = ipaddress.ip_address(radius_raw)
except ValueError as exc:
    raise SystemExit("preflight failed: RADIUS_BIND_ADDRESS must be a literal IP address") from exc
if radius_bind.is_unspecified and not enabled(values, "ALLOW_WILDCARD_BIND"):
    raise SystemExit("preflight failed: wildcard RADIUS bind requires an explicit ALLOW_WILDCARD_BIND=true risk decision")
if radius_bind.is_multicast:
    raise SystemExit("preflight failed: RADIUS_BIND_ADDRESS cannot be multicast")
for radius_name, radius_default in (("RADIUS_AUTH_PORT", "1812"), ("RADIUS_ACCT_PORT", "1813")):
    radius_port = values.get(radius_name, radius_default).strip()
    if not radius_port.isdigit() or not (1024 <= int(radius_port) <= 65535):
        raise SystemExit(f"preflight failed: {radius_name} must be 1024-65535")
if values.get("RADIUS_AUTH_PORT", "1812").strip() == values.get("RADIUS_ACCT_PORT", "1813").strip():
    raise SystemExit("preflight failed: RADIUS_AUTH_PORT and RADIUS_ACCT_PORT must differ")

hosts = [item.strip() for item in values.get("ALLOWED_HOSTS", "").split(",") if item.strip()]
if not hosts:
    raise SystemExit("preflight failed: ALLOWED_HOSTS cannot be empty")
if "*" in hosts:
    raise SystemExit("preflight failed: wildcard ALLOWED_HOSTS is prohibited")
if not bind.is_loopback and all(item in {"localhost", "127.0.0.1", "::1"} for item in hosts):
    raise SystemExit("preflight failed: ALLOWED_HOSTS must include the deployed management DNS name or IP")
tls_expected_name = values.get("TLS_EXPECTED_NAME", "").strip()
if not tls_expected_name:
    raise SystemExit("preflight failed: TLS_EXPECTED_NAME must identify the certificate DNS name or IP")
if any(character.isspace() for character in tls_expected_name):
    raise SystemExit("preflight failed: TLS_EXPECTED_NAME cannot contain whitespace")

cidr_raw = values.get("AP_ALLOWED_CIDRS", "").strip()
if not cidr_raw:
    raise SystemExit("preflight failed: AP_ALLOWED_CIDRS cannot be empty")
try:
    networks = [ipaddress.ip_network(item.strip(), strict=False) for item in cidr_raw.split(",") if item.strip()]
except ValueError as exc:
    raise SystemExit(f"preflight failed: invalid AP_ALLOWED_CIDRS entry: {exc}") from exc
if not networks:
    raise SystemExit("preflight failed: AP_ALLOWED_CIDRS must contain at least one network")
if any(network.version != 4 for network in networks):
    raise SystemExit("preflight failed: v0.1.4.5 supports IPv4 AP management CIDRs only")
placeholder = ipaddress.ip_network("192.0.2.0/24")
if networks == [placeholder]:
    raise SystemExit("preflight failed: replace the documentation-only AP_ALLOWED_CIDRS placeholder")
for network in networks:
    address = network.network_address
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise SystemExit(f"preflight failed: invalid AP management network: {network}")
if not enabled(values, "ALLOW_PUBLIC_AP_CIDRS"):
    public = [str(network) for network in networks if network.network_address.is_global]
    if public:
        raise SystemExit(
            "preflight failed: public AP CIDRs require ALLOW_PUBLIC_AP_CIDRS=true after routing and firewall review: "
            + ", ".join(public)
        )
if not enabled(values, "ALLOW_BROAD_AP_CIDRS"):
    broad = [str(network) for network in networks if network.prefixlen < 16]
    if broad:
        raise SystemExit(
            "preflight failed: broad AP CIDRs require ALLOW_BROAD_AP_CIDRS=true after firewall review: "
            + ", ".join(broad)
        )

number_in_range(values, "SESSION_TTL_MINUTES", "480", 15, 1440)
number_in_range(values, "SESSION_IDLE_MINUTES", "60", 5, 480)
number_in_range(values, "LOGIN_MAX_FAILURES", "5", 1, 20)
number_in_range(values, "LOGIN_MAX_FAILURES_PER_USERNAME", "20", 1, 100)
number_in_range(values, "BACKUP_RETENTION_PER_AP", "30", 3, 10000)
number_in_range(values, "WORKER_STALE_MINUTES", "15", 2, 1440)
number_in_range(values, "WORKER_MAX_ATTEMPTS", "3", 1, 10)
number_in_range(values, "WORKER_POLL_SECONDS", "2", 0.25, 60)
number_in_range(values, "DEPLOYMENT_VERIFY_DELAY_SECONDS", "3", 1, 300)
number_in_range(values, "DEPLOYMENT_MAX_TARGETS", "100", 1, 100)
number_in_range(values, "NETWORK_CONNECT_TIMEOUT_SECONDS", "8", 1, 120)
number_in_range(values, "NETWORK_COMMAND_TIMEOUT_SECONDS", "20", 2, 600)

overlay_file = values.get("PLATFORM_CATALOG_OVERLAY_FILE", "").strip()
overlay_sha256 = values.get("PLATFORM_CATALOG_OVERLAY_SHA256", "").strip().lower()
if bool(overlay_file) != bool(overlay_sha256):
    raise SystemExit(
        "preflight failed: PLATFORM_CATALOG_OVERLAY_FILE and PLATFORM_CATALOG_OVERLAY_SHA256 must be configured together"
    )
if overlay_file:
    import hashlib
    import json
    import re

    prefix = "/etc/aruba-manager/platforms/"
    if not overlay_file.startswith(prefix) or Path(overlay_file).name != overlay_file.removeprefix(prefix):
        raise SystemExit(
            "preflight failed: catalog overlay must be a direct file under /etc/aruba-manager/platforms/"
        )
    local_overlay = Path("platforms") / Path(overlay_file).name
    if not local_overlay.is_file():
        raise SystemExit(f"preflight failed: catalog overlay is missing: {local_overlay}")
    if not re.fullmatch(r"[0-9a-f]{64}", overlay_sha256):
        raise SystemExit("preflight failed: platform overlay SHA-256 must be 64 lowercase hexadecimal characters")
    actual = hashlib.sha256(local_overlay.read_bytes()).hexdigest()
    if actual != overlay_sha256:
        raise SystemExit(
            f"preflight failed: platform overlay SHA-256 mismatch: expected {overlay_sha256}, got {actual}"
        )
    try:
        document = json.loads(local_overlay.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"preflight failed: invalid platform overlay JSON: {exc}") from exc
    if document.get("schema_version") != 1 or not isinstance(document.get("models"), list):
        raise SystemExit("preflight failed: platform overlay must use schema_version 1 and contain a models array")
    if not str(document.get("catalog_version") or "").strip():
        raise SystemExit("preflight failed: platform overlay must define catalog_version")
    if not document["models"]:
        raise SystemExit("preflight failed: platform overlay models array cannot be empty")

required = [
    Path("secrets/postgres_admin_password"),
    Path("secrets/postgres_password"),
    Path("secrets/master_key"),
    Path("secrets/bootstrap_admin_password"),
    Path("secrets/tls.crt"),
    Path("secrets/tls.key"),
]
CONTAINER_UID = 65532
for path in required:
    if not path.is_file() or path.stat().st_size == 0:
        raise SystemExit(f"preflight failed: required secret is missing or empty: {path}")
    private_mode(path)
    # Compose bind-mounts file secrets with host ownership; containers run as
    # UID 65532 and cannot read root-owned 0600 files. Enforced on the appliance
    # (root) path; developer verification runs unprivileged and cannot chown.
    if os.geteuid() == 0 and path.stat().st_uid != CONTAINER_UID:
        raise SystemExit(
            f"preflight failed: {path} is owned by UID {path.stat().st_uid}; containers run as "
            f"UID {CONTAINER_UID} and cannot read it. Run: chown {CONTAINER_UID}:{CONTAINER_UID} secrets/*"
        )

print("environment and secret-permission preflight: passed")
PY

# Require a certificate which remains valid for at least 30 days.
openssl x509 -in secrets/tls.crt -noout -checkend 2592000 >/dev/null \
  || { echo "preflight failed: TLS certificate expires within 30 days or is invalid" >&2; exit 1; }

tls_expected_name="$(python3 - <<'PY'
from pathlib import Path
for raw in Path('.env').read_text(encoding='utf-8').splitlines():
    line = raw.strip()
    if line.startswith('TLS_EXPECTED_NAME='):
        value = line.split('=', 1)[1].strip().strip('"').strip("'")
        print(value)
        break
PY
)"
python3 - "$tls_expected_name" <<'PY'
import ipaddress
import subprocess
import sys
name = sys.argv[1]
try:
    ipaddress.ip_address(name)
except ValueError:
    option = '-checkhost'
else:
    option = '-checkip'
result = subprocess.run(
    ['openssl', 'x509', '-in', 'secrets/tls.crt', '-noout', option, name],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
if result.returncode != 0:
    raise SystemExit(f'preflight failed: TLS certificate does not cover TLS_EXPECTED_NAME={name}')
PY

cert_pub="$(mktemp /tmp/aruba-manager-cert-pub.XXXXXX)"
key_pub="$(mktemp /tmp/aruba-manager-key-pub.XXXXXX)"
trap 'rm -f "$cert_pub" "$key_pub"' EXIT
openssl x509 -in secrets/tls.crt -pubkey -noout \
  | openssl pkey -pubin -outform DER > "$cert_pub"
openssl pkey -in secrets/tls.key -pubout -outform DER > "$key_pub"
cmp -s "$cert_pub" "$key_pub" \
  || { echo "preflight failed: TLS certificate does not match TLS private key" >&2; exit 1; }

openssl x509 -in secrets/tls.crt -noout -subject -issuer -dates -ext subjectAltName
echo "TLS certificate/key preflight: passed"
