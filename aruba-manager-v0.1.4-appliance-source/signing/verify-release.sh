#!/usr/bin/env bash
set -euo pipefail
usage() {
  cat <<'EOF'
Usage:
  verify-release.sh RELEASE_DIR --trusted-certificate-sha256 HEX

The trusted fingerprint must come from an out-of-band channel. A fingerprint
stored inside the same release directory is checked for consistency but is not
a trust anchor by itself.
EOF
}
release_dir="${1:-}"
shift || true
trusted="${ARUBA_RELEASE_CERT_SHA256:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --trusted-certificate-sha256) trusted="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -d "$release_dir" ]] || { usage >&2; exit 2; }
trusted="$(tr -d '[:space:]:' <<<"$trusted" | tr 'A-F' 'a-f')"
[[ "$trusted" =~ ^[0-9a-f]{64}$ ]] || { echo "an out-of-band trusted certificate SHA-256 is required" >&2; exit 2; }
for file in release-manifest.json release-manifest.sig release-signing-certificate.pem; do
  [[ -s "$release_dir/$file" ]] || { echo "missing $file" >&2; exit 1; }
done
actual="$(openssl x509 -in "$release_dir/release-signing-certificate.pem" -outform DER | sha256sum | awk '{print $1}')"
[[ "$trusted" == "$actual" ]] || { echo "signing certificate fingerprint mismatch" >&2; exit 1; }
if [[ -s "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256" ]]; then
  bundled="$(tr -d '[:space:]:' < "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256" | tr 'A-F' 'a-f')"
  [[ "$bundled" == "$trusted" ]] || { echo "bundled certificate fingerprint does not match trusted pin" >&2; exit 1; }
fi
pub="$(mktemp)"; trap 'rm -f "$pub"' EXIT
openssl x509 -in "$release_dir/release-signing-certificate.pem" -pubkey -noout > "$pub"
openssl dgst -sha256 -verify "$pub" -signature "$release_dir/release-manifest.sig" \
  "$release_dir/release-manifest.json" >/dev/null
python3 - "$release_dir" <<'PY'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]); doc=json.loads((root/'release-manifest.json').read_text())
if doc.get('schema_version') != 1 or doc.get('release') != '0.1.4':
    raise SystemExit('unsupported release manifest')
seen=set()
for item in doc.get('artifacts',[]):
    name=item.get('name','')
    if not name or name in seen or Path(name).name != name:
        raise SystemExit(f'invalid or duplicate artifact name: {name!r}')
    seen.add(name)
    path=root/name
    if path.is_symlink(): raise SystemExit(f'symbolic-link artifact is prohibited: {path.name}')
    if not path.is_file(): raise SystemExit(f'missing artifact: {path.name}')
    if path.stat().st_size != item['size']: raise SystemExit(f'size mismatch: {path.name}')
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    if h.hexdigest()!=item['sha256']: raise SystemExit(f'SHA-256 mismatch: {path.name}')
if not any(name.endswith('.qcow2') for name in seen):
    raise SystemExit('release does not contain a QCOW2 appliance')
if 'proxmox-host-policy.json' not in seen:
    raise SystemExit('release does not contain the signed Proxmox host policy')
print(f"verified signed release with {len(seen)} artifacts")
PY
