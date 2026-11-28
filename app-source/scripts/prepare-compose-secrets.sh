#!/usr/bin/env bash
# Docker Compose file-backed secrets are bind mounts. Compose does not remap
# their uid/gid/mode, so the on-disk owner must match the container UID.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

[[ "$(id -u)" == 0 ]] || {
  echo "secret preparation requires root: sudo ./scripts/prepare-compose-secrets.sh" >&2
  exit 1
}
[[ -d secrets && ! -L secrets ]] || {
  echo "secrets directory is absent or is a symlink; aborting" >&2
  exit 1
}

# All application and DB containers deliberately run as UID 65532 without
# user-namespace remapping. Keep private files 0600 (not world-readable).
# The host secret directory stays root-only; Docker bind-mounts files into
# /run/secrets, where the named UID can read its own files.
files=(
  secrets/postgres_admin_password
  secrets/postgres_password
  secrets/bootstrap_admin_password
  secrets/master_key
  secrets/tls.crt
  secrets/tls.key
)
for file in "${files[@]}"; do
  [[ ! -L "$file" && -f "$file" && -s "$file" ]] || {
    echo "missing, empty or unsafe Compose secret: $file" >&2
    exit 1
  }
done

chown 0:0 secrets
chmod 0700 secrets
for file in "${files[@]}"; do
  chown 65532:65532 "$file"
  chmod 0600 "$file"
  [[ "$(stat -c '%u:%g:%a' "$file")" == "65532:65532:600" ]] || {
    echo "Compose secret ownership validation failed: $file" >&2
    exit 1
  }
done
[[ ! -L .env && -f .env ]] || {
  echo "missing or unsafe .env" >&2
  exit 1
}
chown 0:0 .env
chmod 0600 .env
printf 'Private Docker Compose secrets prepared for container UID 65532.\n'
