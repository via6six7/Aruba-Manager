#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v trivy >/dev/null || { echo "trivy is required" >&2; exit 1; }
command -v cosign >/dev/null || { echo "cosign is required to verify base-image signatures" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required to retrieve the CISA KEV catalog" >&2; exit 1; }
[[ -f .env ]] || { echo ".env is missing; run ./scripts/bootstrap.sh first" >&2; exit 1; }
./scripts/preflight.sh
mkdir -p security/reports
export TRIVY_DISABLE_TELEMETRY=true

# A production scan must be tied to immutable, signed base-image digests. This
# prevents a clean report from becoming detached from what is later built.
declare -a base_images=()
for variable in PYTHON_BUILD_IMAGE PYTHON_RUNTIME_IMAGE POSTGRES_IMAGE; do
  value="$(grep -E "^${variable}=" .env | tail -n 1 | cut -d= -f2-)"
  if [[ -z "$value" || "$value" != *@sha256:* ]]; then
    echo "$variable is not digest-pinned; run ./scripts/lock-images.sh" >&2
    exit 1
  fi
  base_images+=("$value")
done

for image in "${base_images[@]}"; do
  cosign verify \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
    --certificate-identity=https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main \
    "$image" >/dev/null
  echo "Verified base-image signature: $image"
done

rm -f security/reports/*.json security/reports/built-images.txt

docker compose build --pull
for image in aruba-manager-app:0.1.4.5 aruba-manager-db:0.1.4.5; do
  safe="${image//[:\/]/_}"
  docker image inspect "$image" --format '{{.Id}} {{index .RepoTags 0}}' >> security/reports/built-images.txt
  trivy image --scanners vuln,secret --severity HIGH,CRITICAL \
    --exit-code 1 --exit-on-eol 1 --format json \
    --output "security/reports/${safe}.json" "$image"
  trivy image --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
    --exit-code 0 --exit-on-eol 1 --format json \
    --output "security/reports/${safe}.all-vulnerabilities.json" "$image"
  trivy image --format cyclonedx --output "security/reports/${safe}.cdx.json" "$image"
done

trivy config --severity HIGH,CRITICAL --exit-code 1 --format json \
  --skip-dirs security/reports --skip-dirs secrets \
  --output security/reports/compose-misconfiguration.json .

# Runtime-generated secrets and the local .env are intentionally excluded from
# source scanning; they are never copied into an image or release archive.
trivy fs --scanners vuln,secret --severity HIGH,CRITICAL \
  --exit-code 1 --format json \
  --skip-dirs secrets --skip-dirs security/reports --skip-files .env \
  --output security/reports/source.json .
trivy fs --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
  --exit-code 0 --format json \
  --skip-dirs secrets --skip-dirs security/reports --skip-files .env \
  --output security/reports/source.all-vulnerabilities.json .
trivy fs --format cyclonedx --skip-dirs secrets --skip-dirs security/reports \
  --skip-files .env --output security/reports/source.cdx.json .

kev_catalog="security/reports/cisa-known-exploited-vulnerabilities.json"
curl --fail --show-error --silent --location \
  --proto '=https' --tlsv1.2 --max-time 60 \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  --output "$kev_catalog"
mapfile -t kev_reports < <(find security/reports -maxdepth 1 \
  -type f -name '*.all-vulnerabilities.json' -print | LC_ALL=C sort)
[[ ${#kev_reports[@]} -gt 0 ]] || { echo "no all-vulnerability reports were produced" >&2; exit 1; }
python3 tools/check_kev.py "$kev_catalog" "${kev_reports[@]}"

echo "Security gate passed: no HIGH/CRITICAL findings, EOL base OS, or CISA KEV matches."
