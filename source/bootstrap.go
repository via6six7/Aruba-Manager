package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
)

type bootstrapConfig struct {
	SchemaVersion         int      `json:"schema_version"`
	Release               string   `json:"release"`
	InstanceID            string   `json:"instance_id"`
	AppHostname           string   `json:"app_hostname"`
	AppIP                 string   `json:"app_ip"`
	HTTPSPort             int      `json:"https_port"`
	APAllowedCIDRs        []string `json:"ap_allowed_cidrs"`
	AdminAccessCIDR       string   `json:"admin_access_cidr"`
	AdminUsername         string   `json:"admin_username"`
	BootstrapPassword     string   `json:"bootstrap_password"`
	Timezone              string   `json:"timezone"`
	GeneratedAt           string   `json:"generated_at"`
	StatusPort            int      `json:"status_port"`
	StatusToken           string   `json:"status_token"`
	PrebuiltImagesSHA256  string   `json:"prebuilt_images_sha256,omitempty"`
	PrebuiltImagesSize    int64    `json:"prebuilt_images_size,omitempty"`
	PrebuiltImagesArchive string   `json:"prebuilt_images_archive,omitempty"`
	RadiusImageSHA256     string   `json:"radius_image_sha256,omitempty"`
	RadiusImageSize       int64    `json:"radius_image_size,omitempty"`
	RadiusTempUsername    string   `json:"radius_temp_username,omitempty"`
	RadiusTempPassword    string   `json:"radius_temp_password,omitempty"`
	RadiusTempDays        int      `json:"radius_temp_days,omitempty"`
	HTTPProxy             string   `json:"http_proxy,omitempty"`
	NoProxy               []string `json:"no_proxy,omitempty"`
	CABundlePEM           string   `json:"ca_bundle_pem,omitempty"`
}

func randomAlphabetString(n int, alphabet string) (string, error) {
	if n < 1 || len(alphabet) < 2 {
		return "", fmt.Errorf("invalid random string parameters")
	}
	// Rejection through crypto/rand.Int avoids modulo bias.
	limit := big.NewInt(int64(len(alphabet)))
	value := make([]byte, n)
	for i := range value {
		index, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		value[i] = alphabet[index.Int64()]
	}
	return string(value), nil
}

func randomPassword(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_=+"
	return randomAlphabetString(n, alphabet)
}

// The hosted RADIUS server's defaults: the standard RADIUS ports, and the temporary user the installer creates for a first 802.1X test (typed on a phone, so no punctuation and no look-alike characters).
const (
	radiusAuthPort     = 1812
	radiusAcctPort     = 1813
	radiusTempUsername = "wifi-test"
	radiusTempDays     = 14
)

func randomRadiusTempPassword() (string, error) {
	return randomAlphabetString(14, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789")
}

func randomConsolePassword() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	value, err := randomAlphabetString(24, alphabet)
	if err != nil {
		return "", err
	}
	groups := make([]string, 0, 4)
	for offset := 0; offset < len(value); offset += 6 {
		groups = append(groups, value[offset:offset+6])
	}
	return strings.Join(groups, "-"), nil
}

func yamlSingle(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }

func bootstrapStatusServerPython() string {
	return `#!/usr/bin/env python3
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TOKEN = sys.argv[1]
STATUS_FILE = Path(sys.argv[2])
PORT = int(sys.argv[3])
BIND = sys.argv[4]

class Handler(BaseHTTPRequestHandler):
    server_version = "ArubaBootstrapStatus/1.0"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_GET(self):
        if self.path != f"/status/{TOKEN}":
            self.send_error(404)
            return
        try:
            raw = STATUS_FILE.read_bytes()
            if len(raw) > 65536:
                raise ValueError("status file is too large")
            json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raw = json.dumps({"stage": "starting", "message": "Bootstrap status is initializing", "detail": str(exc)}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        return

HTTPServer((BIND, PORT), Handler).serve_forever()
`
}

func cloudInitUserData(req InstallRequest, publicKey, linuxPassword string, cfg bootstrapConfig) []byte {
	short := strings.Split(req.AppHostname, ".")[0]
	script := guestBootstrapScript(cfg.InstanceID, cfg.StatusToken, cfg.StatusPort, cfg.AppIP)
	statusServer := bootstrapStatusServerPython()
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	b.WriteString("hostname: " + yamlSingle(short) + "\n")
	b.WriteString("fqdn: " + yamlSingle(req.AppHostname) + "\n")
	b.WriteString("manage_etc_hosts: true\n")
	b.WriteString("disable_root: true\nssh_pwauth: false\n")
	b.WriteString("output: {all: '| tee -a /var/log/cloud-init-output.log'}\n")
	b.WriteString("timezone: " + yamlSingle(req.Timezone) + "\n")
	b.WriteString("users:\n  - default\n  - name: " + yamlSingle(req.LinuxAdminUser) + "\n    gecos: Aruba Manager Administrator\n    groups: [adm, sudo]\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    lock_passwd: false\n    ssh_authorized_keys:\n      - " + yamlSingle(strings.TrimSpace(publicKey)) + "\n")
	b.WriteString("chpasswd:\n  expire: false\n  users:\n    - name: " + yamlSingle(req.LinuxAdminUser) + "\n      password: " + yamlSingle(linuxPassword) + "\n      type: text\n")
	b.WriteString("write_files:\n")
	b.WriteString("  - path: /usr/local/sbin/aruba-manager-bootstrap\n    owner: root:root\n    permissions: '0750'\n    content: |\n")
	for _, line := range strings.Split(script, "\n") {
		b.WriteString("      " + line + "\n")
	}
	b.WriteString("  - path: /usr/local/lib/aruba-manager/bootstrap_status_server.py\n    owner: root:root\n    permissions: '0750'\n    content: |\n")
	for _, line := range strings.Split(statusServer, "\n") {
		b.WriteString("      " + line + "\n")
	}
	b.WriteString("runcmd:\n  - [ bash, -lc, '/usr/local/sbin/aruba-manager-bootstrap' ]\n")
	b.WriteString("final_message: 'Aruba Manager bootstrap completed after $UPTIME seconds'\n")
	return []byte(b.String())
}

func guestBootstrapScript(instanceID, statusToken string, statusPort int, statusBindIP string) string {
	template := `#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
log_file=/var/log/aruba-manager-bootstrap.log
exec >>"$log_file" 2>&1
export DEBIAN_FRONTEND=noninteractive

instance_id='__INSTANCE_ID__'
status_token='__STATUS_TOKEN__'
status_port='__STATUS_PORT__'
status_bind_ip='__STATUS_BIND_IP__'
status_file=/var/lib/aruba-manager-installer/status.json
status_server_pid=/run/aruba-manager-bootstrap-status.pid
mkdir -p /var/lib/aruba-manager-installer /usr/local/lib/aruba-manager

console_note() {
  printf '\n[Aruba Manager] %s\n' "$1" >/dev/tty1 2>/dev/null || true
}

current_stage="starting"
current_message="Bootstrap status is initializing"

write_status() {
  local stage="$1" message="$2" line="${3:-0}" detail="${4:-}"
  STATUS_FILE="$status_file" STATUS_STAGE="$stage" STATUS_MESSAGE="$message" \
  STATUS_LINE="$line" STATUS_DETAIL="$detail" STATUS_INSTANCE="$instance_id" python3 - <<'PYSTATUS'
import json, os
from pathlib import Path
path = Path(os.environ['STATUS_FILE'])
payload = {
    'stage': os.environ['STATUS_STAGE'],
    'message': os.environ['STATUS_MESSAGE'],
    'updated': __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace('+00:00', 'Z'),
    'line': int(os.environ.get('STATUS_LINE', '0') or 0),
    'detail': os.environ.get('STATUS_DETAIL', ''),
    'instance_id': os.environ['STATUS_INSTANCE'],
}
tmp = path.with_suffix('.tmp')
tmp.write_text(json.dumps(payload, separators=(',', ':')) + '\n', encoding='utf-8')
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PYSTATUS
}

status() {
  local stage="$1" message="$2" line="${3:-0}" detail="${4:-}"
  current_stage="$stage"
  current_message="$message"
  write_status "$stage" "$message" "$line" "$detail"
  console_note "$message"
  logger -t aruba-manager-bootstrap -- "$stage: $message" 2>/dev/null || true
}

heartbeat_status() {
  write_status "$current_stage" "$current_message" 0 ""
}

start_status_server() {
  nohup python3 /usr/local/lib/aruba-manager/bootstrap_status_server.py \
    "$status_token" "$status_file" "$status_port" "$status_bind_ip" \
    >/var/log/aruba-manager-bootstrap-status.log 2>&1 &
  echo $! >"$status_server_pid"
  chmod 600 "$status_server_pid"
  sleep 1
  kill -0 "$(cat "$status_server_pid")" 2>/dev/null || {
    echo "bootstrap status server failed to start" >&2
    cat /var/log/aruba-manager-bootstrap-status.log >&2 || true
    return 1
  }
}

collect_failure_diagnostics() {
  local diagnostics=/var/log/aruba-manager-bootstrap-diagnostics.log
  {
    echo "=== Aruba Manager bootstrap diagnostics ==="
    date --iso-8601=seconds 2>/dev/null || date
    echo
    echo "=== Disk and memory ==="
    df -h || true
    df -i || true
    free -m || true
    echo
    echo "=== Failed systemd units ==="
    systemctl --failed --no-pager || true
    if command -v docker >/dev/null 2>&1; then
      echo
      echo "=== Docker engine ==="
      timeout 20s docker info 2>&1 || true
      if [[ -f /opt/aruba-manager/compose.yaml ]]; then
        echo
        echo "=== Compose state ==="
        (cd /opt/aruba-manager && timeout 30s docker compose ps -a 2>&1) || true
        echo
        echo "=== Compose logs (last 250 lines per service) ==="
        (cd /opt/aruba-manager && timeout 45s docker compose logs --no-color --timestamps --tail=250 2>&1) || true
        echo
        echo "=== Container health ==="
        while IFS= read -r container_id; do
          [[ -n "$container_id" ]] || continue
          docker inspect "$container_id"             --format 'name={{.Name}} image={{.Config.Image}} state={{.State.Status}} exit={{.State.ExitCode}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} error={{.State.Error}}'             2>&1 || true
          docker inspect "$container_id" --format '{{json .State.Health}}' 2>&1 || true
        done < <(cd /opt/aruba-manager && docker compose ps -aq 2>/dev/null || true)
      fi
    fi
  } >"$diagnostics" 2>&1
  chmod 600 "$diagnostics" || true
}

on_error() {
  local rc="$1" failed_line="$2"
  trap - ERR
  collect_failure_diagnostics || true
  local detail
  detail="$({
    tail -n 100 "$log_file" 2>/dev/null || true
    tail -n 160 /var/log/aruba-manager-bootstrap-diagnostics.log 2>/dev/null || true
  } | tail -c 14000)"
  status failed "First-boot installation failed" "$failed_line" "$detail" || true
  console_note "Installation failed. Detailed diagnostics were published to the installer and local log."
  echo "Bootstrap failed at line $failed_line (exit $rc)" >&2
  exit "$rc"
}
trap 'on_error $? $LINENO' ERR

status boot "Ubuntu booted; waiting for the configured static address"
network_ready=false
for attempt in $(seq 1 90); do
  if ip -4 address show scope global | grep -Fq "inet ${status_bind_ip}/"; then
    network_ready=true
    break
  fi
  (( attempt % 8 == 0 )) && heartbeat_status
  sleep 2
done
if [[ "$network_ready" != "true" ]]; then
  echo "Configured static address ${status_bind_ip} was not present after 3 minutes" >&2
  ip -4 address show >&2 || true
  exit 1
fi
status boot "Ubuntu networking is ready; starting Aruba Manager first-boot automation"
start_status_server

retry() {
  local attempts="$1" delay="$2"; shift 2
  local count=1
  until "$@"; do
    if (( count >= attempts )); then
      echo "Command failed after ${attempts} attempts: $*" >&2
      return 1
    fi
    echo "Command failed (attempt ${count}/${attempts}); retrying in ${delay}s: $*" >&2
    sleep "$delay"
    count=$((count + 1))
  done
}

run_with_heartbeat() {
  local label="$1" limit="$2"; shift 2
  timeout --signal=TERM --kill-after=30s "$limit" "$@" &
  local pid=$! elapsed=0 rc=0
  while kill -0 "$pid" 2>/dev/null; do
    sleep 5
    elapsed=$((elapsed + 5))
    if kill -0 "$pid" 2>/dev/null && (( elapsed % 30 == 0 )); then
      heartbeat_status
      console_note "$label is still running ($((elapsed / 60)) minute(s))"
    fi
  done
  if wait "$pid"; then
    return 0
  else
    rc=$?
  fi
  if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
    echo "$label exceeded its $limit safety timeout (exit $rc)" >&2
  fi
  return "$rc"
}

APT_OPTIONS=(
  -o Acquire::Retries=3
  -o Acquire::http::Timeout=30
  -o Acquire::https::Timeout=30
  -o Acquire::ForceIPv4=true
  -o DPkg::Lock::Timeout=180
)

status payload "Locating and verifying the attached Aruba Manager payload"
mkdir -p /mnt/aruba-payload /var/lib/aruba-manager-installer
payload_device=""
payload_root="/mnt/aruba-payload"
for attempt in $(seq 1 60); do
  payload_device="$(blkid -L CIDATA 2>/dev/null || true)"
  if [[ -n "$payload_device" ]]; then break; fi
  for dev in /dev/sr0 /dev/sr1 /dev/sr2; do
    if [[ -b "$dev" ]]; then
      existing_mount="$(findmnt -rn -S "$dev" -o TARGET 2>/dev/null | head -n1 || true)"
      if [[ -n "$existing_mount" && -f "$existing_mount/APP.TGZ" && -f "$existing_mount/APP.CFG" ]]; then payload_device="$dev"; payload_root="$existing_mount"; break 2; fi
      if mount -o ro "$dev" /mnt/aruba-payload 2>/dev/null; then
        if [[ -f /mnt/aruba-payload/APP.TGZ && -f /mnt/aruba-payload/APP.CFG ]]; then payload_device="$dev"; payload_root="/mnt/aruba-payload"; break 2; fi
        umount /mnt/aruba-payload || true
      fi
    fi
  done
  sleep 2
done
if [[ -n "$payload_device" && ! -f "$payload_root/APP.TGZ" ]]; then
  existing_mount="$(findmnt -rn -S "$payload_device" -o TARGET 2>/dev/null | head -n1 || true)"
  if [[ -n "$existing_mount" ]]; then payload_root="$existing_mount"; else mount -o ro "$payload_device" /mnt/aruba-payload; payload_root="/mnt/aruba-payload"; fi
fi
[[ -f "$payload_root/APP.TGZ" ]] || { echo "APP.TGZ not found on payload media"; exit 1; }
[[ -f "$payload_root/APP.CFG" ]] || { echo "APP.CFG not found on payload media"; exit 1; }
install -m 0600 "$payload_root/APP.CFG" /var/lib/aruba-manager-installer/APP.CFG
install -m 0600 "$payload_root/APP.TGZ" /var/lib/aruba-manager-installer/APP.TGZ
image_bundle_path=""
if [[ -f "$payload_root/IMAGES.TGZ" ]]; then
  image_bundle_path="$payload_root/IMAGES.TGZ"
fi
radius_image_path=""
if [[ -f "$payload_root/RADIUS.TGZ" ]]; then
  radius_image_path="$payload_root/RADIUS.TGZ"
fi

# Outbound proxy and corporate trust must be configured before the first
# apt-get: many enterprise networks reach the internet only through an HTTP
# proxy that re-signs TLS with an internal CA. Settings apply to apt, curl,
# the Docker daemon, and image builds only -- never to application containers.
status network_proxy "Configuring outbound proxy and trusted certificate authorities"
proxy_env="$(python3 - /var/lib/aruba-manager-installer/APP.CFG <<'PYPROXY'
import json
import re
import shlex
import sys
from pathlib import Path

cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
proxy = cfg.get("http_proxy") or ""
no_proxy = cfg.get("no_proxy") or []
bundle = cfg.get("ca_bundle_pem") or ""
if not isinstance(proxy, str) or (proxy and not re.fullmatch(r"https?://[a-z0-9.-]+(:[0-9]{1,5})?", proxy)):
    raise SystemExit("APP.CFG http_proxy is invalid")
if not isinstance(no_proxy, list) or len(no_proxy) > 40 or any(
    not isinstance(item, str) or not re.fullmatch(r"[a-z0-9.*:/-]{1,253}", item) for item in no_proxy
):
    raise SystemExit("APP.CFG no_proxy is invalid")
if not isinstance(bundle, str):
    raise SystemExit("APP.CFG ca_bundle_pem is invalid")
certs = re.findall(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+?-----END CERTIFICATE-----", bundle)
if (bundle and not certs) or len(certs) > 500:
    raise SystemExit("APP.CFG ca_bundle_pem is invalid")
ca_dir = Path("/usr/local/share/ca-certificates/aruba-manager")
if certs:
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_dir.chmod(0o755)
    for old in ca_dir.glob("*.crt"):
        old.unlink()
    for index, pem in enumerate(certs, 1):
        target = ca_dir / f"corporate-ca-{index:02d}.crt"
        target.write_text(pem + "\n", encoding="ascii")
        target.chmod(0o644)
print(f"proxy_url={shlex.quote(proxy)}")
print(f"no_proxy_csv={shlex.quote(','.join(no_proxy))}")
print(f"ca_count={len(certs)}")
PYPROXY
)"
eval "$proxy_env"
corporate_ca_bundle=/var/lib/aruba-manager-installer/corporate-ca.pem
if (( ca_count > 0 )); then
  update-ca-certificates
  cat /usr/local/share/ca-certificates/aruba-manager/*.crt >"$corporate_ca_bundle"
  chmod 0644 "$corporate_ca_bundle"
  echo "Installed ${ca_count} corporate CA certificate(s) into the system trust store"
fi
if [[ -n "$proxy_url" ]]; then
  export http_proxy="$proxy_url" https_proxy="$proxy_url" HTTP_PROXY="$proxy_url" HTTPS_PROXY="$proxy_url"
  export no_proxy="$no_proxy_csv" NO_PROXY="$no_proxy_csv"
  printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "$proxy_url" "$proxy_url" \
    >/etc/apt/apt.conf.d/95aruba-manager-proxy
  chmod 0644 /etc/apt/apt.conf.d/95aruba-manager-proxy
  install -d -m 0755 /etc/systemd/system/docker.service.d
  printf '[Service]\nEnvironment="HTTP_PROXY=%s"\nEnvironment="HTTPS_PROXY=%s"\nEnvironment="NO_PROXY=%s"\n' \
    "$proxy_url" "$proxy_url" "$no_proxy_csv" >/etc/systemd/system/docker.service.d/aruba-manager-proxy.conf
  chmod 0644 /etc/systemd/system/docker.service.d/aruba-manager-proxy.conf
  systemctl daemon-reload
  printf 'export http_proxy=%q https_proxy=%q HTTP_PROXY=%q HTTPS_PROXY=%q no_proxy=%q NO_PROXY=%q\n' \
    "$proxy_url" "$proxy_url" "$proxy_url" "$proxy_url" "$no_proxy_csv" "$no_proxy_csv" \
    >/etc/profile.d/aruba-manager-proxy.sh
  chmod 0644 /etc/profile.d/aruba-manager-proxy.sh
  echo "Outbound proxy configured for apt, curl, Docker Engine, and image builds: ${proxy_url}"
fi

status apt_update "Updating Ubuntu package metadata"
retry 3 15 run_with_heartbeat "Ubuntu package metadata update" 12m apt-get "${APT_OPTIONS[@]}" update
status base_packages "Installing base packages and QEMU guest agent"
base_packages=(ca-certificates curl gnupg jq openssl python3 qemu-guest-agent ufw tar iptables)
# Resolve package policy before mutating the guest. In particular, do not install
# legacy persistent-netfilter packages alongside UFW on Ubuntu 24.04; that
# combination can be rejected by APT and is unnecessary because this appliance
# installs its own idempotent Docker firewall systemd unit.
run_with_heartbeat "Base package dependency simulation" 5m apt-get "${APT_OPTIONS[@]}" --simulate install -y --no-install-recommends "${base_packages[@]}"
retry 3 20 run_with_heartbeat "Base package installation" 15m apt-get "${APT_OPTIONS[@]}" install -y --no-install-recommends "${base_packages[@]}"
systemctl enable --now qemu-guest-agent

status connectivity "Checking required outbound DNS and HTTPS access"
check_https() {
  local url="$1" code
  code="$(curl --silent --show-error --location --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 15 --max-time 60 --proto '=https' --tlsv1.2 "$url")"
  [[ "$code" != "000" ]] || { echo "Unable to reach $url" >&2; return 1; }
}
retry 3 10 check_https https://download.docker.com/


cfg=/var/lib/aruba-manager-installer/APP.CFG
release="$(jq -r '.release' "$cfg")"
[[ "$release" == "0.1.4.5" ]] || { echo "Unexpected application release: $release"; exit 1; }
app_hostname="$(jq -r '.app_hostname' "$cfg")"
app_ip="$(jq -r '.app_ip' "$cfg")"
https_port="$(jq -r '.https_port' "$cfg")"
admin_user="$(jq -r '.admin_username' "$cfg")"
admin_cidr="$(jq -r '.admin_access_cidr' "$cfg")"
instance_id_from_cfg="$(jq -r '.instance_id' "$cfg")"
[[ "$instance_id_from_cfg" == "$instance_id" ]] || { echo "Bootstrap instance ID mismatch"; exit 1; }
bootstrap_password="$(jq -r '.bootstrap_password' "$cfg")"
ap_cidrs="$(jq -r '.ap_allowed_cidrs | join(",")' "$cfg")"
fw_port=8089
radius_auth_port=1812
radius_acct_port=1813
[[ "$fw_port" != "$https_port" ]] || { echo "The GUI port must differ from the firmware port ($fw_port)" >&2; exit 1; }
radius_image_sha256="$(jq -r '.radius_image_sha256 // empty' "$cfg")"
radius_image_size="$(jq -r '.radius_image_size // 0' "$cfg")"
radius_temp_username="$(jq -r '.radius_temp_username // empty' "$cfg")"
radius_temp_password="$(jq -r '.radius_temp_password // empty' "$cfg")"
radius_temp_days="$(jq -r '.radius_temp_days // 14' "$cfg")"
prebuilt_images_sha256="$(jq -r '.prebuilt_images_sha256 // empty' "$cfg")"
prebuilt_images_size="$(jq -r '.prebuilt_images_size // 0' "$cfg")"
if [[ -n "$prebuilt_images_sha256" ]]; then
  [[ "$prebuilt_images_sha256" =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid prebuilt image archive digest" >&2; exit 1; }
  [[ "$prebuilt_images_size" =~ ^[0-9]+$ ]] || { echo "Invalid prebuilt image archive size" >&2; exit 1; }
  [[ -n "$image_bundle_path" && -f "$image_bundle_path" ]] || { echo "Prebuilt image archive is missing from payload media" >&2; exit 1; }
  actual_images_size="$(stat -c '%s' "$image_bundle_path")"
  [[ "$actual_images_size" == "$prebuilt_images_size" ]] || { echo "Prebuilt image archive size mismatch" >&2; exit 1; }
  run_with_heartbeat "Prebuilt image archive verification" 20m \
    env EXPECTED_IMAGE_SHA="$prebuilt_images_sha256" IMAGE_BUNDLE_PATH="$image_bundle_path" \
    bash -c 'printf "%s  %s\\n" "$EXPECTED_IMAGE_SHA" "$IMAGE_BUNDLE_PATH" | sha256sum -c -'
elif [[ -n "$image_bundle_path" ]]; then
  echo "Ignoring unreferenced prebuilt image archive" >&2
  image_bundle_path=""
fi

status host_firewall "Applying host management firewall policy"
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$admin_cidr" to any port 22 proto tcp comment 'Aruba Manager SSH'
ufw allow from "$admin_cidr" to any port "$https_port" proto tcp comment 'Aruba Manager GUI'
ufw allow from "$admin_cidr" to any port "$status_port" proto tcp comment 'Aruba bootstrap status'
# The access points download firmware from this VM (the only connection they make TO it): the firmware port is open to the AP networks only.
IFS=',' read -r -a ap_cidr_list <<<"$ap_cidrs"
for ap_cidr in "${ap_cidr_list[@]}"; do
  ufw allow from "$ap_cidr" to any port "$fw_port" proto tcp comment 'Aruba Manager firmware download'
  # The optional hosted RADIUS server: the APs ask it questions (UDP), from the AP networks only.
  ufw allow from "$ap_cidr" to any port "$radius_auth_port" proto udp comment 'Aruba Manager RADIUS authentication'
  ufw allow from "$ap_cidr" to any port "$radius_acct_port" proto udp comment 'Aruba Manager RADIUS accounting'
done
ufw --force enable

status docker_repository "Configuring Docker's signed Ubuntu repository"
install -m 0755 -d /etc/apt/keyrings
retry 4 15 curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 \
  --connect-timeout 15 --max-time 120 \
  https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
cat >/etc/apt/sources.list.d/docker.sources <<DOCKERREPO
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
DOCKERREPO
retry 3 15 run_with_heartbeat "Docker repository metadata update" 12m apt-get "${APT_OPTIONS[@]}" update
status docker_install "Installing Docker Engine and Compose"
retry 3 20 run_with_heartbeat "Docker Engine installation" 15m apt-get "${APT_OPTIONS[@]}" install -y \
  docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
timeout --foreground 2m docker info >/dev/null

status source "Validating, extracting, and verifying the embedded Aruba Manager source"
run_with_heartbeat "Application payload safety validation" 5m \
  python3 - /var/lib/aruba-manager-installer/APP.TGZ <<'PYARCHIVE'
import sys
import tarfile
from pathlib import PurePosixPath

archive = sys.argv[1]
with tarfile.open(archive, mode="r:gz") as source:
    members = source.getmembers()
    if not members or len(members) > 10000:
        raise SystemExit("application archive has an invalid member count")
    total = 0
    seen = set()
    for member in members:
        name = member.name
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or "\x00" in name:
            raise SystemExit(f"unsafe application archive path: {name!r}")
        if name in seen:
            raise SystemExit(f"duplicate application archive path: {name!r}")
        seen.add(name)
        if not (member.isfile() or member.isdir()):
            raise SystemExit(f"unsupported application archive member type: {name!r}")
        if member.isfile():
            total += member.size
            if member.size < 0 or member.size > 64 * 1024 * 1024:
                raise SystemExit(f"application archive member is too large: {name!r}")
    if total > 256 * 1024 * 1024:
        raise SystemExit("application archive expands beyond the 256 MiB safety limit")
PYARCHIVE
rm -rf /opt/aruba-manager
install -d -m 0750 /opt/aruba-manager
run_with_heartbeat "Application payload extraction" 10m \
  tar --extract --gzip --file /var/lib/aruba-manager-installer/APP.TGZ \
      --directory /opt/aruba-manager --no-same-owner --no-same-permissions
cd /opt/aruba-manager
run_with_heartbeat "Application payload verification" 10m sha256sum -c SOURCE-MANIFEST.sha256
chmod 750 scripts/*.sh db/entrypoint.sh
status secrets "Generating deployment secrets and TLS material"
APP_HOSTNAME="$app_hostname" APP_IP="$app_ip" ./scripts/bootstrap.sh
if (( ca_count > 0 )); then
  install -m 0600 "$corporate_ca_bundle" secrets/build_ca.pem
fi

python3 - "$app_hostname" "$app_ip" "$https_port" "$ap_cidrs" "$admin_user" "$instance_id" "$fw_port" <<'PYENV'
from pathlib import Path
import sys
path=Path('/opt/aruba-manager/.env')
values={
 'HTTPS_BIND_ADDRESS':sys.argv[2],
 'HTTPS_PORT':sys.argv[3],
 'ALLOWED_HOSTS':','.join([sys.argv[1],sys.argv[2],'localhost','127.0.0.1']),
 'TLS_EXPECTED_NAME':sys.argv[1],
 'AP_ALLOWED_CIDRS':sys.argv[4],
 'BOOTSTRAP_ADMIN_USERNAME':sys.argv[5],
 'APPLIANCE_INSTANCE_ID':sys.argv[6],
 'FW_BIND_ADDRESS':sys.argv[2],
 'FW_PORT':sys.argv[7],
 'FIRMWARE_PUBLIC_HOST':sys.argv[2],
 'RADIUS_BIND_ADDRESS':sys.argv[2],
 'RADIUS_PUBLIC_HOST':sys.argv[2],
 'ALLOW_WILDCARD_BIND':'false',
 'ALLOW_BROAD_AP_CIDRS':'false',
 'ALLOW_PUBLIC_AP_CIDRS':'false',
}
lines=path.read_text(encoding='utf-8').splitlines()
out=[];seen=set()
for line in lines:
    key=line.split('=',1)[0] if '=' in line and not line.lstrip().startswith('#') else None
    if key in values: out.append(f'{key}={values[key]}');seen.add(key)
    else: out.append(line)
for key,value in values.items():
    if key not in seen: out.append(f'{key}={value}')
path.write_text('\n'.join(out)+'\n',encoding='utf-8')
PYENV
printf '%s\n' "$bootstrap_password" >/opt/aruba-manager/secrets/bootstrap_admin_password
chmod 600 /opt/aruba-manager/.env /opt/aruba-manager/secrets/*

status preflight "Running security and configuration preflight checks"
run_with_heartbeat "Security and configuration preflight" 5m ./scripts/preflight.sh
run_with_heartbeat "Compose configuration validation" 2m docker compose config --quiet

if [[ -n "$prebuilt_images_sha256" ]]; then
  status images "Loading verified prebuilt Aruba Manager container images"
  run_with_heartbeat "Prebuilt container image load" 30m \
    docker load --input "$image_bundle_path"
  run_with_heartbeat "Prebuilt container image verification" 3m \
    ./scripts/verify-runtime-images.sh
else
  status connectivity "Checking container registry and Python package access for source build fallback"
  retry 3 10 check_https https://cgr.dev/v2/
  retry 3 10 check_https https://pypi.org/simple/
  retry 3 10 check_https https://files.pythonhosted.org/
  status images "Resolving immutable container image digests without downloading duplicate layers"
  retry 3 15 run_with_heartbeat "Container digest resolution" 8m ./scripts/lock-images.sh
  status build "Building Aruba Manager application containers from verified source"
  export DOCKER_BUILDKIT=1
  build_proxy_args=()
  if [[ -n "$proxy_url" ]]; then
    for proxy_variable in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
      build_proxy_args+=(--build-arg "${proxy_variable}=${proxy_url}")
    done
    build_proxy_args+=(--build-arg "NO_PROXY=${no_proxy_csv}" --build-arg "no_proxy=${no_proxy_csv}")
  fi
  retry 2 30 run_with_heartbeat "Container build" 60m docker compose --progress plain build "${build_proxy_args[@]}"
  run_with_heartbeat "Built container image verification" 3m \
    ./scripts/verify-runtime-images.sh
fi
status radius "Preparing the hosted RADIUS server image"
radius_ready=false
if [[ -n "$radius_image_sha256" ]]; then
  if [[ "$radius_image_sha256" =~ ^[0-9a-f]{64}$ && -n "$radius_image_path" && -f "$radius_image_path" && "$(stat -c '%s' "$radius_image_path")" == "$radius_image_size" ]] \
      && printf '%s  %s\n' "$radius_image_sha256" "$radius_image_path" | sha256sum -c - >/dev/null 2>&1; then
    if run_with_heartbeat "Hosted RADIUS server image load" 10m docker load --input "$radius_image_path" \
        && docker image inspect aruba-manager-radius:0.1.4.5 >/dev/null 2>&1; then
      radius_ready=true
      echo "The hosted RADIUS server image shipped with this package was loaded (no registry access was needed)."
    else
      echo "The shipped RADIUS server image could not be loaded; trying to build it instead." >&2
    fi
  else
    echo "The shipped RADIUS server image failed its size or checksum check and was NOT used; trying to build it instead." >&2
  fi
fi
if [[ "$radius_ready" != "true" ]]; then
status radius "Building the hosted RADIUS server image (best effort: the manager works without it)"
radius_proxy_args=()
if [[ -n "${proxy_url:-}" ]]; then
  for proxy_variable in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
    radius_proxy_args+=(--build-arg "${proxy_variable}=${proxy_url}")
  done
  radius_proxy_args+=(--build-arg "NO_PROXY=${no_proxy_csv:-}" --build-arg "no_proxy=${no_proxy_csv:-}")
fi
if DOCKER_BUILDKIT=1 run_with_heartbeat "Hosted RADIUS server image build (optional)" 10m docker compose --profile radius --progress plain build "${radius_proxy_args[@]}" radius; then
  echo "The hosted RADIUS server image was built."
else
  echo "The hosted RADIUS server image could NOT be built (Docker Hub unreachable from this VM?). Everything else works; the RADIUS page will say the server is not running." >&2
fi
fi

cat >/usr/local/sbin/aruba-manager-up <<'UP'
#!/usr/bin/env bash
# Start the stack. The hosted RADIUS server is optional: it is started only when its image exists, and a failure to start it never affects the rest.
set -Eeuo pipefail
cd /opt/aruba-manager
docker compose up -d --remove-orphans --no-build
if docker image inspect aruba-manager-radius:0.1.4.5 >/dev/null 2>&1; then
  docker compose --profile radius up -d --no-build radius || echo "the optional RADIUS server did not start" >&2
fi
UP
chmod 0750 /usr/local/sbin/aruba-manager-up

cat >/usr/local/sbin/aruba-manager-firewall <<FIREWALL
#!/usr/bin/env bash
set -Eeuo pipefail
admin_cidr='$admin_cidr'
https_port='$https_port'
fw_port='$fw_port'
radius_auth_port='$radius_auth_port'
radius_acct_port='$radius_acct_port'
ap_cidrs='$ap_cidrs'
for attempt in \$(seq 1 30); do
  if iptables -w 5 -nL DOCKER-USER >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
iptables -w 5 -nL DOCKER-USER >/dev/null
iptables -w 5 -N ARUBA-MANAGER 2>/dev/null || true
iptables -w 5 -F ARUBA-MANAGER
iptables -w 5 -A ARUBA-MANAGER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w 5 -A ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "\$https_port" -s "\$admin_cidr" -j ACCEPT
iptables -w 5 -A ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "\$https_port" -j DROP
IFS=',' read -r -a ap_cidr_list <<<"\$ap_cidrs"
for ap_cidr in "\${ap_cidr_list[@]}"; do
  iptables -w 5 -A ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "\$fw_port" -s "\$ap_cidr" -j ACCEPT
done
iptables -w 5 -A ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "\$fw_port" -j DROP
for ap_cidr in "\${ap_cidr_list[@]}"; do
  iptables -w 5 -A ARUBA-MANAGER -p udp -m conntrack --ctorigdstport "\$radius_auth_port" -s "\$ap_cidr" -j ACCEPT
  iptables -w 5 -A ARUBA-MANAGER -p udp -m conntrack --ctorigdstport "\$radius_acct_port" -s "\$ap_cidr" -j ACCEPT
done
iptables -w 5 -A ARUBA-MANAGER -p udp -m conntrack --ctorigdstport "\$radius_auth_port" -j DROP
iptables -w 5 -A ARUBA-MANAGER -p udp -m conntrack --ctorigdstport "\$radius_acct_port" -j DROP
iptables -w 5 -C DOCKER-USER -j ARUBA-MANAGER 2>/dev/null || \
  iptables -w 5 -I DOCKER-USER 1 -j ARUBA-MANAGER
FIREWALL
chmod 0750 /usr/local/sbin/aruba-manager-firewall

cat >/etc/systemd/system/aruba-manager-firewall.service <<'UNIT'
[Unit]
Description=Aruba Manager Docker ingress policy
Requires=docker.service
After=docker.service network-online.target
PartOf=docker.service
Wants=network-online.target
Before=aruba-manager.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/aruba-manager-firewall

[Install]
WantedBy=docker.service
UNIT

cat >/etc/systemd/system/aruba-manager.service <<'UNIT'
[Unit]
Description=Aruba Standalone Manager Docker Compose stack
Requires=docker.service aruba-manager-firewall.service
After=docker.service aruba-manager-firewall.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/opt/aruba-manager
ExecStart=/usr/local/sbin/aruba-manager-up
ExecStop=/usr/bin/docker compose --profile radius stop
TimeoutStartSec=15min
TimeoutStopSec=5min

[Install]
WantedBy=multi-user.target
UNIT

status firewall "Applying Docker management-access firewall rules"
systemctl daemon-reload
systemctl enable --now aruba-manager-firewall.service
systemctl enable aruba-manager.service
systemctl is-active --quiet aruba-manager-firewall.service
iptables -w 5 -C DOCKER-USER -j ARUBA-MANAGER
iptables -w 5 -C ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "$https_port" -s "$admin_cidr" -j ACCEPT
iptables -w 5 -C ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "$https_port" -j DROP
iptables -w 5 -C ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport "$fw_port" -j DROP
iptables -w 5 -C ARUBA-MANAGER -p udp -m conntrack --ctorigdstport "$radius_auth_port" -j DROP

status services "Starting PostgreSQL and waiting for database readiness"
run_with_heartbeat "PostgreSQL container creation and startup" 12m \
  docker compose up -d --no-build db
db_id="$(docker compose ps -q db)"
[[ -n "$db_id" ]] || { echo "PostgreSQL container was not created" >&2; exit 1; }
db_ready=false
for attempt in $(seq 1 180); do
  db_state="$(docker inspect -f '{{.State.Status}}' "$db_id" 2>/dev/null || true)"
  db_health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$db_id" 2>/dev/null || true)"
  if [[ "$db_state" == "running" && "$db_health" == "healthy" ]]; then
    db_ready=true
    break
  fi
  if [[ "$db_state" == "exited" || "$db_state" == "dead" ]]; then
    break
  fi
  (( attempt % 6 == 0 )) && heartbeat_status
  sleep 3
done
if [[ "$db_ready" != "true" ]]; then
  echo "PostgreSQL did not become healthy; container diagnostics follow" >&2
  docker inspect "$db_id" --format '{{json .State.Health}}' >&2 || true
  docker compose logs --no-color --timestamps --tail=300 db >&2 || true
  exit 1
fi
status services "Database is healthy; starting migrations, API, and worker"
run_with_heartbeat "Application migration and service startup" 15m \
  /usr/local/sbin/aruba-manager-up

status health "Waiting for Aruba Manager health checks"
ready=false
gui_problem=""
for attempt in $(seq 1 120); do
  if readiness_json="$(curl --insecure --noproxy '*' --fail --silent --max-time 5 "https://${app_ip}:${https_port}/readyz" 2>/dev/null)" \
      && jq -e --arg release "$release" --arg instance "$instance_id" \
          '.status == "ready" and .version == $release and .instance_id == $instance' \
          >/dev/null <<<"$readiness_json"; then
    # /readyz is plain JSON. The GUI is served through a different code path (static
    # files) which, in v0.1.4.14, froze the whole API on its first request while
    # /readyz kept passing. Readiness therefore also requires the GUI page to be
    # served and /readyz to still answer afterwards.
    if gui_page="$(curl --insecure --noproxy '*' --fail --silent --max-time 10 "https://${app_ip}:${https_port}/" 2>/dev/null)" \
        && grep -q 'Aruba Standalone Manager' <<<"$gui_page" \
        && curl --insecure --noproxy '*' --fail --silent --max-time 5 --output /dev/null "https://${app_ip}:${https_port}/readyz" 2>/dev/null; then
      ready=true
      break
    fi
    gui_problem="/readyz answers but the web GUI page (GET /) is not served correctly"
  fi
  (( attempt % 6 == 0 )) && heartbeat_status
  sleep 5
done
if [[ "$ready" != "true" ]]; then
  if [[ -n "$gui_problem" ]]; then
    echo "Aruba Manager did not become ready: ${gui_problem}" >&2
  else
    echo "Aruba Manager readiness endpoint did not become ready" >&2
  fi
  docker compose ps -a >&2 || true
  docker compose logs --no-color --timestamps --tail=250 api migrate worker db >&2 || true
  exit 1
fi
if [[ -n "${radius_temp_username:-}" && -n "${radius_temp_password:-}" ]]; then
  status radius_user "Turning on the hosted RADIUS server and creating the temporary first-login user"
  if seed_out="$(printf '%s\n' "$radius_temp_password" | docker compose exec -T api /venv/bin/python -m app.radius_seed "$app_hostname" "$radius_temp_username" "$radius_temp_days" 2>&1)"; then
    echo "RADIUS: ${seed_out//$'\n'/; }"
  else
    echo "The RADIUS first-login user could not be created (the rest of the installation is unaffected): ${seed_out}" >&2
  fi
fi
printf '%s\n' "$readiness_json" >/var/lib/aruba-manager-installer/health.json
jq -n --arg release "$release" --arg instance_id "$instance_id" --arg url "https://${app_hostname}:${https_port}/" \
  '{status:"ready",release:$release,instance_id:$instance_id,url:$url}' >/var/lib/aruba-manager-installer/result.json
chmod 600 /var/lib/aruba-manager-installer/result.json /var/lib/aruba-manager-installer/health.json
radius_temp_password=""
shred -u /var/lib/aruba-manager-installer/APP.CFG || rm -f /var/lib/aruba-manager-installer/APP.CFG
rm -f /var/lib/aruba-manager-installer/APP.TGZ
docker compose ps -a
if mountpoint -q /mnt/aruba-payload; then umount /mnt/aruba-payload 2>/dev/null || true; fi

status complete "Aruba Manager is ready"
console_note "Installation complete. Open https://${app_hostname}:${https_port}/"
if [[ -f "$status_server_pid" ]]; then
  (sleep 600; kill "$(cat "$status_server_pid")" 2>/dev/null || true; \
    ufw --force delete allow from "$admin_cidr" to any port "$status_port" proto tcp >/dev/null 2>&1 || true; \
    rm -f "$status_server_pid") >/dev/null 2>&1 &
fi
echo "[Aruba Manager] bootstrap complete"
`
	template = strings.ReplaceAll(template, "__INSTANCE_ID__", instanceID)
	template = strings.ReplaceAll(template, "__STATUS_TOKEN__", statusToken)
	template = strings.ReplaceAll(template, "__STATUS_PORT__", strconv.Itoa(statusPort))
	template = strings.ReplaceAll(template, "__STATUS_BIND_IP__", statusBindIP)
	return template
}

func cloudInitMetaData(req InstallRequest, instanceID string) []byte {
	short := strings.Split(req.AppHostname, ".")[0]
	return []byte(fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", instanceID, short))
}

func cloudInitNetworkConfig(req InstallRequest, mac string) ([]byte, error) {
	_, ipNet, err := net.ParseCIDR(req.VMIPCIDR)
	if err != nil {
		return nil, err
	}
	_ = ipNet
	var b strings.Builder
	b.WriteString("version: 2\n")
	b.WriteString("ethernets:\n")
	b.WriteString("  aruba0:\n")
	b.WriteString("    match:\n")
	b.WriteString("      macaddress: " + yamlSingle(strings.ToLower(mac)) + "\n")
	b.WriteString("    set-name: eth0\n")
	b.WriteString("    dhcp4: false\n")
	b.WriteString("    dhcp6: false\n")
	b.WriteString("    addresses:\n")
	b.WriteString("      - " + yamlSingle(req.VMIPCIDR) + "\n")
	b.WriteString("    routes:\n")
	b.WriteString("      - to: default\n")
	b.WriteString("        via: " + yamlSingle(req.Gateway) + "\n")
	b.WriteString("    nameservers:\n")
	b.WriteString("      addresses:\n")
	for _, dns := range req.DNSServers {
		b.WriteString("        - " + yamlSingle(strings.TrimSpace(dns)) + "\n")
	}
	if strings.TrimSpace(req.SearchDomain) != "" {
		b.WriteString("      search:\n")
		b.WriteString("        - " + yamlSingle(req.SearchDomain) + "\n")
	}
	return []byte(b.String()), nil
}

func buildBootstrapISO(path, appSourceDir string, cfg bootstrapConfig, req InstallRequest, publicKey, linuxPassword, mac string) error {
	bundle, err := locatePrebuiltImageBundle(appSourceDir)
	if err != nil {
		return err
	}
	if bundle != nil {
		cfg.PrebuiltImagesSHA256 = bundle.SHA256
		cfg.PrebuiltImagesSize = bundle.Size
		cfg.PrebuiltImagesArchive = "docker-save-gzip-v1"
	}

	radiusImage, err := locatePrebuiltRadiusImage(appSourceDir)
	if err != nil {
		return err
	}
	if radiusImage != nil {
		cfg.RadiusImageSHA256 = radiusImage.SHA256
		cfg.RadiusImageSize = radiusImage.Size
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	prebuiltApp, err := locatePrebuiltAppArchive(appSourceDir)
	if err != nil {
		return err
	}
	var app []byte
	if prebuiltApp == nil {
		app, err = buildAppSourceArchive(appSourceDir)
		if err != nil {
			return fmt.Errorf("package application source: %w", err)
		}
	}
	networkConfig, err := cloudInitNetworkConfig(req, mac)
	if err != nil {
		return err
	}
	entries := []isoEntry{
		{Name: "user-data", Alias: "USERDATA", Data: cloudInitUserData(req, publicKey, linuxPassword, cfg)},
		{Name: "meta-data", Alias: "METADATA", Data: cloudInitMetaData(req, cfg.InstanceID)},
		{Name: "network-config", Alias: "NETCFG", Data: networkConfig},
		{Name: "APP.CFG", Alias: "APP.CFG", Data: raw},
	}
	if prebuiltApp != nil {
		entries = append(entries, isoEntry{Name: "APP.TGZ", Alias: "APP.TGZ", Path: prebuiltApp.Path})
	} else {
		entries = append(entries, isoEntry{Name: "APP.TGZ", Alias: "APP.TGZ", Data: app})
	}
	if bundle != nil {
		entries = append(entries, isoEntry{Name: "IMAGES.TGZ", Alias: "IMAGES.TGZ", Path: bundle.Path})
	}
	if radiusImage != nil {
		entries = append(entries, isoEntry{Name: "RADIUS.TGZ", Alias: "RADIUS.TGZ", Path: radiusImage.Path})
	}
	return createRockRidgeISO(path, "CIDATA", entries)
}

func readPublicKey(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(raw))
	if line == "" || strings.ContainsAny(line, "\r\n\x00") || len(line) > 8192 {
		return "", fmt.Errorf("SSH public key must contain one non-empty line")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", fmt.Errorf("SSH public key is incomplete")
	}
	allowed := map[string]bool{
		"ssh-ed25519":                        true,
		"ecdsa-sha2-nistp256":                true,
		"ecdsa-sha2-nistp384":                true,
		"ecdsa-sha2-nistp521":                true,
		"sk-ssh-ed25519@openssh.com":         true,
		"sk-ecdsa-sha2-nistp256@openssh.com": true,
		"ssh-rsa":                            true,
	}
	if !allowed[fields[0]] {
		return "", fmt.Errorf("unsupported SSH public-key algorithm %q", fields[0])
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) < 32 || len(decoded) > 16384 {
		return "", fmt.Errorf("SSH public-key payload is invalid")
	}
	// Drop leading authorized_keys options by requiring the key algorithm first,
	// while retaining a harmless comment for operator identification.
	normalized := fields[0] + " " + fields[1]
	if len(fields) > 2 {
		comment := strings.Join(fields[2:], " ")
		if len(comment) > 256 || strings.ContainsAny(comment, "\r\n\x00") {
			return "", fmt.Errorf("SSH public-key comment is invalid")
		}
		normalized += " " + comment
	}
	return normalized, nil
}

func encodeBasic(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }
