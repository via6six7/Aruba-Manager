#!/usr/bin/env bash
set -euo pipefail
umask 077
out="${1:-build/development-signing}"
mkdir -p "$out"
[[ ! -e "$out/release-signing-key.pem" ]] || { echo "refusing to overwrite $out/release-signing-key.pem" >&2; exit 1; }
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 \
  -subj '/CN=Aruba Manager DEVELOPMENT Appliance Signing/' \
  -addext 'keyUsage=digitalSignature' \
  -keyout "$out/release-signing-key.pem" \
  -out "$out/release-signing-certificate.pem"
chmod 600 "$out/release-signing-key.pem"
chmod 644 "$out/release-signing-certificate.pem"
echo "DEVELOPMENT KEY ONLY. Do not use this key for a production release."
