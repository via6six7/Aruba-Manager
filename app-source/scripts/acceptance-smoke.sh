#!/usr/bin/env bash
# Read-only acceptance smoke test to run inside an isolated Aruba Manager VM.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
command -v docker >/dev/null || fail "Docker CLI is absent"
command -v jq >/dev/null || fail "jq is absent"
command -v curl >/dev/null || fail "curl is absent"
[[ -f .env && -d secrets ]] || fail "Aruba Manager not installed in this directory"

printf 'Inspecting systemd and Docker without printing passwords...\n'
systemctl is-active --quiet docker || fail "docker.service is not active"
systemctl is-active --quiet aruba-manager-firewall || fail "firewall service is not active"
for file in postgres_admin_password postgres_password bootstrap_admin_password master_key tls.crt tls.key; do
  path="secrets/$file"
  [[ -f "$path" && ! -L "$path" && -s "$path" ]] || fail "missing/unsafe $file"
  [[ "$(stat -c '%u:%g:%a' "$path")" == '65532:65532:600' ]] || fail "incorrect owner or mode for $file"
done
[[ "$(stat -c '%u:%g:%a' secrets)" == '0:0:700' ]] || fail "secrets directory not private"
[[ "$(stat -c '%u:%g:%a' .env)" == '0:0:600' ]] || fail "environment file not private"

for svc in db api worker; do
  cid="$(docker compose ps -q "$svc")"
  [[ -n "$cid" ]] || fail "container $svc missing"
  state="$(docker inspect --format '{{.State.Status}}' "$cid")"
  [[ "$state" == running ]] || fail "container $svc is $state"
  health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid")"
  [[ "$health" != unhealthy && "$health" != starting ]] || fail "container $svc health=$health"
  echo "OK: $svc status=$state health=$health"
done

# Verify migrations were completed successfully, not left in an infinite loop.
mid="$(docker compose ps -aq migrate)"
[[ -n "$mid" ]] || fail "migration container missing"
[[ "$(docker inspect --format '{{.State.ExitCode}}' "$mid")" == 0 ]] || fail "migrations did not exit successfully"

# Read the nonsecret URL parameters only; connect to the configured IP because
# the appliance may intentionally refuse 127.0.0.1 on its HTTPS listener.
get_env() { sed -n "s/^$1=//p" .env | head -1; }
app_ip="$(get_env HTTPS_BIND_ADDRESS)"
app_port="$(get_env HTTPS_PORT)"
instance="$(get_env APPLIANCE_INSTANCE_ID)"
[[ -n "$app_ip" && -n "$app_port" && -n "$instance" ]] || fail "missing expected deployment identity"
# The appliance ships a staging self-signed certificate. -k is scoped to the
# local VM readiness probe and must not be used for remote management clients.
body="$(curl -ksSf --max-time 10 "https://${app_ip}:${app_port}/readyz")" || fail "application readiness HTTP failed"
printf '%s' "$body" | jq -e --arg id "$instance" --arg release '0.1.4.5' \
  '.status == "ready" and .instance_id == $id and .version == $release' >/dev/null \
  || fail "version, readiness status, or instance ID does not match"
echo 'PASS: Services, secrets, migration, and instance-bound HTTPS readiness.'
echo 'Next: verify first-login password rotation and backup/restore manually.'
