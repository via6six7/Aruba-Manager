#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="0.1.4.5"
name="aruba-manager-v${version}"
out_dir="${1:-$(dirname "$root")}" 
work="$(mktemp -d /tmp/aruba-manager-release.XXXXXX)"
trap 'rm -rf "$work"' EXIT

cd "$root"
./scripts/verify.sh

stage="$work/$name"
mkdir -p "$stage"
rsync -a ./ "$stage/" \
  --exclude '.env' \
  --exclude '.git/' \
  --exclude '.pytest_cache/' \
  --exclude '.venv/' \
  --exclude '**/__pycache__/' \
  --exclude '*.pyc' \
  --exclude '*.pyo' \
  --exclude 'secrets/*' \
  --exclude 'security/reports/*' \
  --exclude '*.tar.gz' \
  --exclude '*.zip' \
  --exclude '*.sha256'
mkdir -p "$stage/secrets" "$stage/security/reports"
touch "$stage/secrets/.gitkeep" "$stage/security/reports/.gitkeep"

# Fail if deployment-local material leaked into the staged source tree.
for forbidden in '.env' 'secrets/master_key' 'secrets/postgres_password' \
                 'secrets/postgres_admin_password' 'secrets/bootstrap_admin_password' \
                 'secrets/tls.key' 'secrets/tls.crt'; do
  if [[ -e "$stage/$forbidden" ]]; then
    echo "release packaging refused: $forbidden is present" >&2
    exit 1
  fi
done

(
  cd "$stage"
  find . -type f ! -name SOURCE-MANIFEST.sha256 -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > SOURCE-MANIFEST.sha256
)

mkdir -p "$out_dir"
tarball="$out_dir/${name}.tar.gz"
zipfile="$out_dir/${name}.zip"
checksum="$out_dir/${name}.sha256"
rm -f "$tarball" "$zipfile" "$checksum"

tar --sort=name --mtime='UTC 2026-11-02' --owner=0 --group=0 --numeric-owner \
  -C "$work" -czf "$tarball" "$name"
(
  cd "$work"
  TZ=UTC zip -q -X -r "$zipfile" "$name"
)
(
  cd "$out_dir"
  sha256sum "${name}.tar.gz" "${name}.zip" > "${name}.sha256"
)

# Last archive-content assertion.
if tar -tzf "$tarball" | grep -E '/(\.env|master_key|postgres_password|postgres_admin_password|bootstrap_admin_password|tls\.(key|crt))$' >/dev/null; then
  echo "release packaging refused: forbidden deployment material found in archive" >&2
  exit 1
fi

echo "$tarball"
echo "$zipfile"
echo "$checksum"
