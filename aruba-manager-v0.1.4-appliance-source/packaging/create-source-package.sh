#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_DIR="${1:-$ROOT/build/source-artifacts}"
PACKAGE_NAME="aruba-manager-v0.1.4-appliance-source"
SOURCE_DATE_EPOCH=1793577600

for cmd in tar zip unzip sha256sum find awk grep python3; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }
done

# A source package must never silently omit an externally referenced symlink.
if find "$ROOT" -path "$ROOT/build" -prune -o -type l -print -quit | grep -q .; then
  echo "source tree contains a symbolic link; source packaging is refused" >&2
  find "$ROOT" -path "$ROOT/build" -prune -o -type l -print >&2
  exit 1
fi

# Runtime secrets and private signing keys are prohibited. .env.example and
# public certificates are allowed; a PEM private-key header is not.
if find "$ROOT" -path "$ROOT/build" -prune -o -type f \
    \( -name '.env' -o -name '*.key' -o -iname '*private*key*.pem' \
       -o -name 'master_key' -o -name 'postgres_password' \
       -o -name 'bootstrap_admin_password' \) -print -quit | grep -q .; then
  echo "source tree contains a prohibited runtime secret/private-key filename" >&2
  find "$ROOT" -path "$ROOT/build" -prune -o -type f \
    \( -name '.env' -o -name '*.key' -o -iname '*private*key*.pem' \
       -o -name 'master_key' -o -name 'postgres_password' \
       -o -name 'bootstrap_admin_password' \) -print >&2
  exit 1
fi
if grep -RIl --exclude-dir=build --exclude-dir=.git \
    -E -e '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----' "$ROOT" | grep -q .; then
  echo "source tree contains PEM private-key material" >&2
  grep -RIl --exclude-dir=build --exclude-dir=.git \
    -E -e '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----' "$ROOT" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
stage="$work/$PACKAGE_NAME"
mkdir -p "$stage" "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

# Copy only reviewed source material. Build outputs, caches, VCS metadata,
# runtime reports, and deployment-local secrets are excluded.
tar -C "$ROOT" -cf - \
  --exclude='./.git' \
  --exclude='./build' \
  --exclude='*/__pycache__' \
  --exclude='*/.pytest_cache' \
  --exclude='*.pyc' \
  --exclude='./SOURCE-MANIFEST.sha256' \
  --exclude='./app/source/.env' \
  --exclude='./app/source/secrets' \
  --exclude='./app/source/security/reports' \
  . | tar -C "$stage" -xf -

find "$stage" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$stage" -type d -name .pytest_cache -prune -exec rm -rf {} +
find "$stage" -type f -name '*.pyc' -delete

# Generate the manifest from staged bytes so it describes exactly what is in the
# archive, not a mutable development tree.
(
  cd "$stage"
  find . -type f ! -path './SOURCE-MANIFEST.sha256' -print0 \
    | LC_ALL=C sort -z \
    | while IFS= read -r -d '' file; do
        printf '%s  %s\n' "$(sha256sum "$file" | awk '{print $1}')" "${file#./}"
      done > SOURCE-MANIFEST.sha256
)
chmod 0644 "$stage/SOURCE-MANIFEST.sha256"

# Source archives must be path-safe and contain only regular files/directories.
python3 - "$stage" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
for path in root.rglob('*'):
    rel=path.relative_to(root)
    if path.is_symlink():
        raise SystemExit(f'symbolic link is prohibited: {rel}')
    if not path.is_file() and not path.is_dir():
        raise SystemExit(f'non-regular source entry is prohibited: {rel}')
    if '..' in rel.parts or rel.is_absolute():
        raise SystemExit(f'unsafe source path: {rel}')
PY

# Verify the staged manifest before creating archives.
(
  cd "$stage"
  sha256sum -c SOURCE-MANIFEST.sha256 >/dev/null
)

rm -f "$OUTPUT_DIR/${PACKAGE_NAME}.tar.gz" "$OUTPUT_DIR/${PACKAGE_NAME}.zip" \
      "$OUTPUT_DIR/${PACKAGE_NAME}.sha256"

tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
  -czf "$OUTPUT_DIR/${PACKAGE_NAME}.tar.gz" -C "$work" "$PACKAGE_NAME"
(
  cd "$work"
  TZ=UTC zip -q -r -X "$OUTPUT_DIR/${PACKAGE_NAME}.zip" "$PACKAGE_NAME"
)
(
  cd "$OUTPUT_DIR"
  sha256sum "${PACKAGE_NAME}.tar.gz" "${PACKAGE_NAME}.zip" \
    > "${PACKAGE_NAME}.sha256"
)
chmod 0644 "$OUTPUT_DIR/${PACKAGE_NAME}.tar.gz" \
  "$OUTPUT_DIR/${PACKAGE_NAME}.zip" \
  "$OUTPUT_DIR/${PACKAGE_NAME}.sha256"

# Independently reject archive path traversal/absolute paths and verify the
# embedded source manifest from both formats.
python3 - "$OUTPUT_DIR/${PACKAGE_NAME}.tar.gz" "$OUTPUT_DIR/${PACKAGE_NAME}.zip" "$PACKAGE_NAME" <<'PY'
from pathlib import Path, PurePosixPath
import sys, tarfile, zipfile, tempfile, subprocess

tar_path=Path(sys.argv[1]); zip_path=Path(sys.argv[2]); root_name=sys.argv[3]

def safe(name: str) -> bool:
    p=PurePosixPath(name)
    return not p.is_absolute() and '..' not in p.parts and p.parts and p.parts[0]==root_name

with tarfile.open(tar_path,'r:gz') as tf:
    for member in tf.getmembers():
        if not safe(member.name): raise SystemExit(f'unsafe tar path: {member.name}')
        if member.issym() or member.islnk(): raise SystemExit(f'link in tar: {member.name}')
with zipfile.ZipFile(zip_path) as zf:
    for info in zf.infolist():
        if not safe(info.filename): raise SystemExit(f'unsafe zip path: {info.filename}')
        # Unix symlink mode, when present.
        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
            raise SystemExit(f'link in zip: {info.filename}')

for archive,kind in ((tar_path,'tar'),(zip_path,'zip')):
    with tempfile.TemporaryDirectory() as temp:
        temp=Path(temp)
        if kind=='tar':
            with tarfile.open(archive,'r:gz') as tf: tf.extractall(temp,filter='data')
        else:
            with zipfile.ZipFile(archive) as zf: zf.extractall(temp)
        root=temp/root_name
        subprocess.run(['sha256sum','-c','SOURCE-MANIFEST.sha256'],cwd=root,check=True,
                       stdout=subprocess.DEVNULL)
PY

echo "Source packages created in $OUTPUT_DIR"
