#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
. /etc/os-release
if [[ "${ID:-}" != ubuntu || "${VERSION_ID:-}" != 24.04* ]]; then
  echo "A dedicated Ubuntu 24.04 LTS x86-64 build host is required for the reviewed production path." >&2
  exit 1
fi
[[ "$(dpkg --print-architecture)" == amd64 ]] || { echo "amd64 build host required" >&2; exit 1; }
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg gpgv jq openssl python3 python3-venv python3-pip \
  nodejs qemu-utils libguestfs-tools cloud-image-utils zstd \
  ubuntu-cloudimage-keyring docker.io docker-compose-v2 shellcheck
systemctl enable --now docker
cat <<'EOF'
Core build dependencies are installed.

A production build additionally requires current Trivy and Cosign binaries from
their signed vendor release channels. Verify their checksums/signatures and put
them in PATH before running build-appliance.sh. The build refuses to run the
production security gate if either command is absent.
EOF
