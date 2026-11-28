#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

output="${1:-../prebuilt/aruba-manager-images-amd64.tar.gz}"
output="$(python3 - "$output" <<'PY'
from pathlib import Path
import sys
print(Path(sys.argv[1]).expanduser().resolve())
PY
)"
checksum="${output}.sha256"
mkdir -p "$(dirname "$output")"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
docker info >/dev/null
docker buildx version >/dev/null

temporary_env=false
env_backup=""
if [[ -f .env ]]; then
  env_backup="$(mktemp /tmp/aruba-manager-env.XXXXXX)"
  cp -p .env "$env_backup"
else
  cp .env.example .env
  chmod 600 .env
  temporary_env=true
fi
cleanup() {
  if [[ -n "$env_backup" && -f "$env_backup" ]]; then
    cp -p "$env_backup" .env
    rm -f "$env_backup"
  elif [[ "$temporary_env" == true ]]; then
    rm -f .env
  fi
  rm -f "${output}.tmp"
}
trap cleanup EXIT

# Optional corporate CA for building behind a TLS-inspecting proxy:
#   BUILD_CA_FILE=/path/to/corporate-ca.pem ./scripts/build-prebuilt-images.sh
mkdir -p secrets
if [[ -n "${BUILD_CA_FILE:-}" ]]; then
  install -m 0600 "$BUILD_CA_FILE" secrets/build_ca.pem
elif [[ ! -e secrets/build_ca.pem ]]; then
  install -m 0600 /dev/null secrets/build_ca.pem
fi

./scripts/lock-images.sh
docker compose config --quiet
DOCKER_BUILDKIT=1 docker compose --progress plain build --pull db migrate
./scripts/verify-runtime-images.sh

# A production release host should have Trivy available. Fail closed unless the
# operator explicitly marks this as a development-only bundle.
if command -v trivy >/dev/null; then
  trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed \
    aruba-manager-app:0.1.4.5
  trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed \
    aruba-manager-db:0.1.4.5
elif [[ "${ALLOW_UNSCANNED_PREBUILT_IMAGES:-false}" != "true" ]]; then
  echo "Trivy is required for a production prebuilt image bundle." >&2
  echo "Set ALLOW_UNSCANNED_PREBUILT_IMAGES=true only for non-production testing." >&2
  exit 1
fi

docker save aruba-manager-app:0.1.4.5 aruba-manager-db:0.1.4.5 \
  | gzip -n -9 > "${output}.tmp"
mv -f "${output}.tmp" "$output"
(
  cd "$(dirname "$output")"
  sha256sum "$(basename "$output")" > "$(basename "$checksum")"
)
chmod 0644 "$output" "$checksum"
printf 'Created %s\nCreated %s\n' "$output" "$checksum"
