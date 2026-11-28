#!/usr/bin/env bash
set -Eeuo pipefail
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
script="$base/start-aruba-manager.sh"
[[ -x "$script" ]] || { echo 'First set chmod 750 start-aruba-manager.sh' >&2; exit 1; }
[[ "$script" != *$'\n'* ]] || { echo 'Unsafe newline in desktop path' >&2; exit 1; }
# Generate a user-local shortcut, never elevate or change system-wide permissions.
target="$HOME/.local/share/applications/aruba-manager-deploy.desktop"
mkdir -p -- "$(dirname "$target")"
chmod 700 -- "$(dirname "$target")" 2>/dev/null || true
# Freedesktop Exec double-quoted argument: escape shell-special Desktop Entry characters.
escaped="${script//\\/\\\\}"
escaped="${escaped//\"/\\\"}"
escaped="${escaped//\$/\\\$}"
escaped="${escaped//\`/\\\`}" 
cat > "$target" <<EOF
[Desktop Entry]
Type=Application
Name=Aruba Manager Secure Deployer
Comment=Deploy the signed Aruba Manager appliance to Proxmox VE
Exec="$escaped"
Terminal=false
Categories=Network;System;
StartupNotify=true
EOF
chmod 600 "$target"
printf 'Installed user menu shortcut: %s\n' "$target"
