#!/usr/bin/env bash
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
release_dir="${1:-$ROOT/build/release}"
output_dir="${2:-$ROOT/build/artifacts}"
trusted_pin="${ARUBA_RELEASE_CERT_SHA256:-${3:-}}"
[[ -d "$release_dir" ]] || { echo "release directory not found: $release_dir" >&2; exit 2; }
for file in release-manifest.json release-manifest.sig release-signing-certificate.pem \
            TRUSTED-SIGNING-CERTIFICATE-SHA256 aruba-manager-v0.1.4-amd64.qcow2 \
            proxmox-host-policy.json; do
  [[ -s "$release_dir/$file" ]] || { echo "missing signed release artifact: $file" >&2; exit 1; }
done
trusted_pin="$(tr -d '[:space:]:' <<<"$trusted_pin" | tr 'A-F' 'a-f')"
[[ "$trusted_pin" =~ ^[0-9a-f]{64}$ ]] || {
  echo "ARUBA_RELEASE_CERT_SHA256 or a third positional trusted pin is required" >&2
  echo "The pin must come from an out-of-band trusted channel, not the release directory." >&2
  exit 2
}
"$ROOT/signing/verify-release.sh" "$release_dir" --trusted-certificate-sha256 "$trusted_pin"
pin="$trusted_pin"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
name=aruba-manager-v0.1.4-proxmox-appliance
bundle="$work/$name"
mkdir -p "$bundle/release" "$bundle/deployer" "$bundle/proxmox" "$bundle/docs"
cp -a "$release_dir/." "$bundle/release/"
cp -a "$ROOT/deployer/common" "$bundle/deployer/"
cp -a "$ROOT/deployer/linux" "$bundle/deployer/"
cp -a "$ROOT/deployer/windows" "$bundle/deployer/"
cp -a "$ROOT/deployer/examples" "$bundle/deployer/"
cp -a "$ROOT/proxmox/." "$bundle/proxmox/"
for doc in START-HERE.md README.md BUILD-NOTES.md RELEASE-NOTES.md BUILD-STATUS.md; do
  cp "$ROOT/$doc" "$bundle/$doc"
done
for doc in DEPLOY-PROXMOX-REST.md TEMPORARY-TOKEN.md SECURITY.md RECOVERY.md ACCEPTANCE-CHECKLIST.md; do
  cp "$ROOT/docs/$doc" "$bundle/docs/$doc"
done
cat > "$bundle/VERIFY-PACKAGE.sh" <<'VERIFY'
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if find . -type l -print -quit | grep -q .; then
  echo 'symbolic links are prohibited in the deployment package' >&2
  exit 1
fi
sha256sum -c PACKAGE-MANIFEST.sha256
VERIFY
chmod 755 "$bundle/VERIFY-PACKAGE.sh"
cat > "$bundle/VERIFY-PACKAGE.ps1" <<'VERIFYPS'
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
foreach ($line in Get-Content -LiteralPath (Join-Path $root 'PACKAGE-MANIFEST.sha256')) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "Malformed manifest line: $line" }
    $path = Join-Path $root ($Matches[2] -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing file: $path" }
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse-point artifact is prohibited: $path" }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Matches[1]) { throw "SHA-256 mismatch: $path" }
}
Write-Host 'Deployment package manifest verified.' -ForegroundColor Green
VERIFYPS
printf '%s\n' "$pin" > "$bundle/RELEASE-SIGNING-CERTIFICATE-SHA256.txt"
cat > "$bundle/TRUST-NOTICE.txt" <<'EOF'
The release certificate fingerprint in this package is informational and is
covered by the package checksum. It is NOT an independent trust anchor. Obtain
and compare the fingerprint through a separate trusted channel before deploying.
EOF
find "$bundle" -type d -name __pycache__ -prune -exec rm -rf {} +
if find "$bundle" -type l -print -quit | grep -q .; then
  echo "deployment bundle contains a symbolic link" >&2
  exit 1
fi
find "$bundle" -type f -name '*.pyc' -delete
(
  cd "$bundle"
  find . -type f ! -name PACKAGE-MANIFEST.sha256 -print0 | LC_ALL=C sort -z |
    while IFS= read -r -d '' file; do
      printf '%s  %s\n' "$(sha256sum "$file" | awk '{print $1}')" "${file#./}"
    done > PACKAGE-MANIFEST.sha256
)
mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
tar --sort=name --mtime='UTC 2026-11-02' --owner=0 --group=0 --numeric-owner \
  -czf "$output_dir/${name}.tar.gz" -C "$work" "$name"
(
  cd "$work"
  zip -q -r -X "$output_dir/${name}.zip" "$name"
)
sha256sum "$output_dir/${name}.tar.gz" "$output_dir/${name}.zip" \
  > "$output_dir/${name}.sha256"
printf '%s\n' "$pin" > "$output_dir/${name}-release-certificate-pin.txt"
echo "Deployment bundles created in $output_dir"
