#!/usr/bin/env bash
set -euo pipefail
umask 077
usage() {
  cat <<'EOF'
Usage: sign-release.sh --release-dir DIR --private-key KEY.pem --certificate CERT.pem

Creates release-manifest.json, release-manifest.sig, a public certificate copy,
and the pinned signing-certificate SHA-256 fingerprint. The private key is never
copied into the release directory.
EOF
}
release_dir= private_key= certificate=
while [[ $# -gt 0 ]]; do
  case "$1" in
    --release-dir) release_dir="$2"; shift 2 ;;
    --private-key) private_key="$2"; shift 2 ;;
    --certificate) certificate="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -d "$release_dir" && -s "$private_key" && -s "$certificate" ]] || { usage >&2; exit 2; }
release_dir="$(cd "$release_dir" && pwd)"
private_key="$(readlink -f "$private_key")"
certificate="$(readlink -f "$certificate")"

openssl x509 -in "$certificate" -noout >/dev/null
openssl x509 -in "$certificate" -checkend 86400 -noout >/dev/null \
  || { echo "signing certificate expires within 24 hours" >&2; exit 1; }
openssl pkey -in "$private_key" -noout >/dev/null
key_description="$(openssl x509 -in "$certificate" -pubkey -noout | openssl pkey -pubin -text -noout | head -n1)"
[[ "$key_description" == *"Public-Key"* ]] || { echo "unable to inspect signing public key" >&2; exit 1; }
key_bits="$(sed -n 's/.*(\([0-9][0-9]*\) bit).*/\1/p' <<<"$key_description")"
[[ "$key_bits" =~ ^[0-9]+$ && "$key_bits" -ge 3072 ]] || { echo "RSA signing key must be at least 3072 bits" >&2; exit 1; }
cert_pub="$(mktemp)"; key_pub="$(mktemp)"
trap 'rm -f "$cert_pub" "$key_pub"' EXIT
openssl x509 -in "$certificate" -pubkey -noout | openssl pkey -pubin -outform DER > "$cert_pub"
openssl pkey -in "$private_key" -pubout -outform DER > "$key_pub"
cmp -s "$cert_pub" "$key_pub" || { echo "certificate does not match private key" >&2; exit 1; }

rm -f "$release_dir/release-manifest.json" "$release_dir/release-manifest.sig" \
  "$release_dir/release-signing-certificate.pem" "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256"
cp "$certificate" "$release_dir/release-signing-certificate.pem"
chmod 644 "$release_dir/release-signing-certificate.pem"
openssl x509 -in "$certificate" -outform DER | sha256sum | awk '{print $1}' \
  > "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256"
chmod 644 "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256"

python3 - "$release_dir" <<'PY'
from __future__ import annotations
import hashlib,json,os,sys
from datetime import datetime,timezone
from pathlib import Path
root=Path(sys.argv[1])
excluded={
 'release-manifest.json','release-manifest.sig','release-signing-certificate.pem',
 'TRUSTED-SIGNING-CERTIFICATE-SHA256',
}
artifacts=[]
entries=sorted(root.iterdir())
for path in entries:
    if path.name in excluded:
        continue
    if path.is_symlink():
        raise SystemExit(f'release directory contains a symbolic link: {path.name}')
    if not path.is_file():
        raise SystemExit(f'release directory contains a non-regular entry: {path.name}')
    digest=hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda:handle.read(1024*1024),b''):
            digest.update(chunk)
    artifacts.append({'name':path.name,'sha256':digest.hexdigest(),'size':path.stat().st_size})
if not any(item['name'].endswith('.qcow2') for item in artifacts):
    raise SystemExit('release directory does not contain a QCOW2 appliance')
doc={
 'schema_version':1,
 'release':'0.1.4',
 'product':'Aruba Standalone Manager Appliance',
 'architecture':'amd64',
 'created_at':datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
 'artifacts':artifacts,
}
(root/'release-manifest.json').write_text(
    json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8'
)
PY
chmod 644 "$release_dir/release-manifest.json"
openssl dgst -sha256 -sign "$private_key" -out "$release_dir/release-manifest.sig" \
  "$release_dir/release-manifest.json"
chmod 644 "$release_dir/release-manifest.sig"
trusted_pin="$(cat "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256")"
"$(dirname "$0")/verify-release.sh" "$release_dir" \
  --trusted-certificate-sha256 "$trusted_pin"
echo "Signed release created in $release_dir"
