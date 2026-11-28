#!/usr/bin/env bash
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELEASE=0.1.4
SOURCE_DATE_EPOCH=1793577600 # 2026-11-02T00:00:00Z
UBUNTU_URL_DEFAULT=https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-amd64.img
UBUNTU_SUMS_URL_DEFAULT=https://cloud-images.ubuntu.com/releases/noble/release/SHA256SUMS
UBUNTU_SIG_URL_DEFAULT=https://cloud-images.ubuntu.com/releases/noble/release/SHA256SUMS.gpg
UBUNTU_KEY_FINGERPRINT=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
output_dir="$ROOT/build/release"
private_key=""
certificate=""
base_image=""
base_image_sha256=""
skip_scan=false
keep_work=false

usage() {
  cat <<EOF
Usage: sudo appliance/build-appliance.sh OPTIONS

Required for a signed production build:
  --private-key PATH       Release signing private key (never copied to output)
  --certificate PATH       Matching X.509 release signing certificate

Options:
  --output-dir DIR         Output directory (default: build/release)
  --base-image PATH        Use a pre-downloaded Ubuntu 24.04 QCOW2
  --base-image-sha256 HEX  Required with --base-image
  --skip-security-scan     Laboratory build only; marked in build metadata
  --keep-work              Preserve temporary build directory
EOF
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) output_dir="$2"; shift 2 ;;
    --private-key) private_key="$2"; shift 2 ;;
    --certificate) certificate="$2"; shift 2 ;;
    --base-image) base_image="$2"; shift 2 ;;
    --base-image-sha256) base_image_sha256="$2"; shift 2 ;;
    --skip-security-scan) skip_scan=true; shift ;;
    --keep-work) keep_work=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root; libguestfs customization requires it" >&2; exit 1; }
[[ -s "$private_key" && -s "$certificate" ]] || { echo "--private-key and --certificate are required" >&2; exit 2; }
[[ "$(uname -m)" == x86_64 ]] || { echo "x86-64 build host required" >&2; exit 1; }
for cmd in curl gpg gpgv sha256sum qemu-img virt-customize virt-sparsify docker zstd openssl python3 jq node; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }
done
if [[ "$skip_scan" == false ]]; then
  for cmd in trivy cosign guestmount guestunmount; do
    command -v "$cmd" >/dev/null || { echo "missing production security command: $cmd" >&2; exit 1; }
  done
fi
[[ -r /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg ]] || {
  echo "install ubuntu-cloudimage-keyring before building" >&2; exit 1;
}
if [[ -n "$base_image" && ! "$base_image_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "--base-image-sha256 is required with --base-image" >&2
  exit 2
fi

work="$(mktemp -d /var/tmp/aruba-manager-appliance.XXXXXX)"
mount_dir=""
cleanup() {
  if [[ -n "$mount_dir" && -d "$mount_dir" ]]; then guestunmount "$mount_dir" 2>/dev/null || true; fi
  [[ "$keep_work" == true ]] || rm -rf "$work"
}
trap cleanup EXIT INT TERM
mkdir -p "$output_dir" "$work/download" "$work/app" "$work/archive-root" "$work/reports"
output_dir="$(cd "$output_dir" && pwd)"
find "$output_dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +

if [[ -z "$base_image" ]]; then
  image_name="${UBUNTU_URL_DEFAULT##*/}"
  echo "Downloading Ubuntu 24.04 LTS cloud image and signed checksums..."
  curl --fail --show-error --location --proto '=https' --tlsv1.2 \
    "$UBUNTU_SUMS_URL_DEFAULT" -o "$work/download/SHA256SUMS"
  curl --fail --show-error --location --proto '=https' --tlsv1.2 \
    "$UBUNTU_SIG_URL_DEFAULT" -o "$work/download/SHA256SUMS.gpg"
  gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg \
    "$work/download/SHA256SUMS.gpg" "$work/download/SHA256SUMS"
  gpg --no-default-keyring --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg \
    --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10}' | grep -qx "$UBUNTU_KEY_FINGERPRINT" \
    || { echo "Ubuntu cloud-image signing fingerprint is absent from the trusted keyring" >&2; exit 1; }
  grep -E "[ *]${image_name//./\\.}$" "$work/download/SHA256SUMS" > "$work/download/IMAGE.sha256"
  [[ -s "$work/download/IMAGE.sha256" ]] || { echo "cloud image is absent from Canonical SHA256SUMS" >&2; exit 1; }
  curl --fail --show-error --location --proto '=https' --tlsv1.2 \
    "$UBUNTU_URL_DEFAULT" -o "$work/download/$image_name"
  (cd "$work/download" && sha256sum -c IMAGE.sha256)
  base_image="$work/download/$image_name"
  base_image_sha256="$(sha256sum "$base_image" | awk '{print $1}')"
else
  base_image="$(readlink -f "$base_image")"
  [[ -s "$base_image" ]] || { echo "base image not found" >&2; exit 1; }
  actual="$(sha256sum "$base_image" | awk '{print $1}')"
  [[ "${base_image_sha256,,}" == "$actual" ]] || { echo "base-image SHA-256 mismatch" >&2; exit 1; }
  base_image_sha256="$actual"
fi
qemu-img check "$base_image"
qemu-img info --output=json "$base_image" | jq -e '.format=="qcow2"' >/dev/null

APP_SOURCE="$ROOT/app/source"
[[ -d "$APP_SOURCE" ]] || { echo "application source is missing" >&2; exit 1; }
cp -a "$APP_SOURCE/." "$work/app/"
find "$work/app" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$work/app" -type f -name '*.pyc' -delete

python3 -m venv "$work/venv"
# shellcheck disable=SC1091
source "$work/venv/bin/activate"
python -m pip install --disable-pip-version-check --upgrade pip >/dev/null
python -m pip install --disable-pip-version-check -r "$work/app/backend/requirements.lock" >/dev/null
(
  cd "$work/app"
  ./scripts/verify.sh
  APP_HOSTNAME=aruba-manager.local APP_IP=127.0.0.1 ./scripts/bootstrap.sh >/dev/null
  sed -i 's#^AP_ALLOWED_CIDRS=.*#AP_ALLOWED_CIDRS=10.50.20.0/24#' .env
  if [[ "$skip_scan" == false ]]; then
    ./scripts/lock-images.sh
    ./scripts/security-scan.sh
  else
    docker compose build --pull
  fi
)
deactivate

# Rebuild the clean application source manifest before archiving it.
python3 - "$APP_SOURCE" <<'PY'
import hashlib
from pathlib import Path
import sys
root=Path(sys.argv[1])
exclude_names={'SOURCE-MANIFEST.sha256','.env'}
exclude_parts={'secrets','__pycache__','security/reports','.pytest_cache'}
items=[]
for path in sorted(root.rglob('*')):
    if not path.is_file() or path.name in exclude_names or path.suffix=='.pyc':
        continue
    rel=path.relative_to(root)
    rel_s=rel.as_posix()
    if any(part in rel.parts for part in ('secrets','__pycache__','.pytest_cache')) or rel_s.startswith('security/reports/'):
        continue
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    items.append(f'{digest}  {rel_s}')
(root/'SOURCE-MANIFEST.sha256').write_text('\n'.join(items)+'\n',encoding='utf-8')
PY
mkdir -p "$work/archive-root/aruba-manager-v${RELEASE}"
cp -a "$APP_SOURCE/." "$work/archive-root/aruba-manager-v${RELEASE}/"
find "$work/archive-root" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$work/archive-root" -type f -name '*.pyc' -delete
TAR_OPTIONS=(--sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner)
tar "${TAR_OPTIONS[@]}" -czf "$work/aruba-manager-v${RELEASE}.tar.gz" \
  -C "$work/archive-root" "aruba-manager-v${RELEASE}"
(
  cd "$work"
  sha256sum "aruba-manager-v${RELEASE}.tar.gz" > "aruba-manager-v${RELEASE}.sha256"
)

for tag in "aruba-manager-app:${RELEASE}" "aruba-manager-db:${RELEASE}"; do
  docker image inspect "$tag" >/dev/null || { echo "expected image is missing after build: $tag" >&2; exit 1; }
done
echo "Exporting scanned OCI images for offline first boot..."
docker save "aruba-manager-app:${RELEASE}" "aruba-manager-db:${RELEASE}" \
  | zstd -T0 -19 -o "$work/aruba-manager-v${RELEASE}-oci-images.tar.zst"
(
  cd "$work"
  sha256sum "aruba-manager-v${RELEASE}-oci-images.tar.zst" \
    > "aruba-manager-v${RELEASE}-oci-images.sha256"
)

if [[ "$skip_scan" == false ]]; then
  # Preserve the exact image/source scan evidence and the KEV snapshot used by
  # the application security gate. The archive is signed as a release artifact.
  tar "${TAR_OPTIONS[@]}" -czf "$work/aruba-manager-v${RELEASE}-app-security-reports.tar.gz" \
    -C "$work/app/security" reports
fi

image_work="$work/aruba-manager-v${RELEASE}-amd64.qcow2"
cp --reflink=auto "$base_image" "$image_work"
qemu-img resize "$image_work" 12G

release_json="$work/appliance-release.json"
python3 - "$release_json" "$base_image_sha256" "$skip_scan" \
  "$APP_SOURCE/SOURCE-MANIFEST.sha256" \
  "$work/aruba-manager-v${RELEASE}-oci-images.tar.zst" <<'PY'
import json,subprocess,sys
import hashlib
from datetime import datetime,timezone
from pathlib import Path

def version(command):
    try:
        return subprocess.check_output(command,stderr=subprocess.STDOUT,text=True).splitlines()[0][:300]
    except Exception as exc:
        return f'unavailable: {exc}'

doc={
 'product':'Aruba Standalone Manager Appliance',
 'release':'0.1.4',
 'architecture':'amd64',
 'base':'Ubuntu 24.04 LTS cloud image',
 'base_image_sha256':sys.argv[2],
 'security_gate_executed':sys.argv[3].lower()!='true',
 'minimum_virtual_disk_gb':12,
 'application_source_manifest_sha256':hashlib.sha256(Path(sys.argv[4]).read_bytes()).hexdigest(),
 'embedded_oci_bundle_sha256':hashlib.sha256(Path(sys.argv[5]).read_bytes()).hexdigest(),
 'built_at':datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
 'build_tools':{
   'qemu_img':version(['qemu-img','--version']),
   'virt_customize':version(['virt-customize','--version']),
   'docker':version(['docker','--version']),
   'trivy':version(['trivy','--version']) if sys.argv[3].lower()!='true' else 'skipped',
   'cosign':version(['cosign','version']) if sys.argv[3].lower()!='true' else 'skipped',
 },
}
Path(sys.argv[1]).write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n',encoding='utf-8')
PY

virt-customize -a "$image_work" \
  --update \
  --install docker.io,docker-compose-v2,qemu-guest-agent,cloud-init,curl,jq,openssl,ca-certificates,python3,zstd,unattended-upgrades,nftables,tzdata,openssh-server,util-linux,iproute2 \
  --mkdir /opt/aruba-manager/release \
  --mkdir /opt/aruba-manager/releases \
  --mkdir /var/lib/aruba-manager \
  --mkdir /var/log/aruba-manager \
  --mkdir /etc/aruba-manager \
  --mkdir /etc/docker \
  --mkdir /usr/local/lib/aruba-manager \
  --copy-in "$work/aruba-manager-v${RELEASE}.tar.gz":/opt/aruba-manager/release \
  --copy-in "$work/aruba-manager-v${RELEASE}.sha256":/opt/aruba-manager/release \
  --copy-in "$work/aruba-manager-v${RELEASE}-oci-images.tar.zst":/opt/aruba-manager/release \
  --copy-in "$work/aruba-manager-v${RELEASE}-oci-images.sha256":/opt/aruba-manager/release \
  --copy-in "$release_json":/etc/aruba-manager \
  --copy-in "$ROOT/appliance/files/docker-daemon.json":/etc/docker \
  --copy-in "$ROOT/appliance/files/aruba-manager-firstboot":/usr/local/sbin \
  --copy-in "$ROOT/appliance/files/aruba-managerctl":/usr/local/sbin \
  --copy-in "$ROOT/appliance/files/validate_appliance_config.py":/usr/local/lib/aruba-manager \
  --copy-in "$ROOT/appliance/files/60-aruba-manager-sshd.conf":/etc/ssh/sshd_config.d \
  --copy-in "$ROOT/appliance/files/20auto-upgrades":/etc/apt/apt.conf.d \
  --copy-in "$ROOT/appliance/files/52aruba-manager-unattended-upgrades":/etc/apt/apt.conf.d \
  --copy-in "$ROOT/appliance/etc/systemd/system/aruba-manager-firstboot.service":/etc/systemd/system \
  --copy-in "$ROOT/appliance/etc/systemd/system/aruba-manager.service":/etc/systemd/system \
  --run-command 'chmod 0755 /usr/local/sbin/aruba-manager-firstboot /usr/local/sbin/aruba-managerctl /usr/local/lib/aruba-manager/validate_appliance_config.py' \
  --run-command 'chmod 0644 /etc/systemd/system/aruba-manager*.service /etc/ssh/sshd_config.d/60-aruba-manager-sshd.conf /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/52aruba-manager-unattended-upgrades /etc/docker/docker-daemon.json /etc/aruba-manager/appliance-release.json' \
  --run-command 'chmod 0700 /var/lib/aruba-manager /var/log/aruba-manager /opt/aruba-manager/releases' \
  --run-command 'systemctl enable qemu-guest-agent.service docker.service aruba-manager-firstboot.service unattended-upgrades.service' \
  --run-command 'passwd -l root' \
  --run-command 'rm -f /etc/ssh/ssh_host_*' \
  --run-command 'truncate -s 0 /etc/machine-id; rm -f /var/lib/dbus/machine-id; ln -s /etc/machine-id /var/lib/dbus/machine-id' \
  --run-command 'cloud-init clean --logs --seed || true' \
  --run-command 'apt-get clean; rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*'

final_qcow="$output_dir/aruba-manager-v${RELEASE}-amd64.qcow2"
virt-sparsify --compress "$image_work" "$final_qcow"
qemu-img check "$final_qcow"
qemu-img info --output=json "$final_qcow" > "$output_dir/aruba-manager-v${RELEASE}-amd64.qcow2.info.json"
cp "$work/aruba-manager-v${RELEASE}.tar.gz" "$output_dir/"
cp "$work/aruba-manager-v${RELEASE}.sha256" "$output_dir/"
cp "$work/aruba-manager-v${RELEASE}-oci-images.tar.zst" "$output_dir/"
cp "$work/aruba-manager-v${RELEASE}-oci-images.sha256" "$output_dir/"
cp "$release_json" "$output_dir/aruba-manager-v${RELEASE}-build-metadata.json"
cp "$ROOT/security/proxmox-host-policy.json" "$output_dir/proxmox-host-policy.json"
if [[ "$skip_scan" == false ]]; then
  cp "$work/aruba-manager-v${RELEASE}-app-security-reports.tar.gz" "$output_dir/"
fi

if [[ "$skip_scan" == false ]]; then
  mount_dir="$work/mount"
  mkdir -p "$mount_dir"
  guestmount -a "$final_qcow" -i --ro "$mount_dir"
  trivy rootfs --scanners vuln,secret --severity HIGH,CRITICAL --exit-code 1 --exit-on-eol 1 \
    --format json --output "$output_dir/aruba-manager-v${RELEASE}-rootfs-scan.json" "$mount_dir"
  trivy rootfs --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
    --exit-code 0 --exit-on-eol 1 --format json \
    --output "$output_dir/aruba-manager-v${RELEASE}-rootfs-all-vulnerabilities.json" "$mount_dir"
  trivy rootfs --format cyclonedx \
    --output "$output_dir/aruba-manager-v${RELEASE}-rootfs-sbom.cdx.json" "$mount_dir"
  python3 "$work/app/tools/check_kev.py" \
    "$work/app/security/reports/cisa-known-exploited-vulnerabilities.json" \
    "$output_dir/aruba-manager-v${RELEASE}-rootfs-all-vulnerabilities.json"
  guestunmount "$mount_dir"
  mount_dir=""
fi

"$ROOT/signing/sign-release.sh" --release-dir "$output_dir" \
  --private-key "$private_key" --certificate "$certificate"
"$ROOT/signing/verify-release.sh" "$output_dir" \
  --trusted-certificate-sha256 "$(cat "$output_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256")"

# The production private key must never enter the release tree.
if find "$output_dir" -type f \( -name '*private*key*' -o -name '*.key' \) -print -quit | grep -q .; then
  echo "private key material was detected in the release output" >&2
  exit 1
fi
printf 'Appliance release built: %s\n' "$final_qcow"
printf 'Out-of-band signing certificate pin: %s\n' "$(cat "$output_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256")"
