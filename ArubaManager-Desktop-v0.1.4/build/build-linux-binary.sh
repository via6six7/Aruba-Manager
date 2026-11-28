#!/usr/bin/env bash
set -Eeuo pipefail
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
command -v python3 >/dev/null || { echo 'Python 3 required' >&2; exit 1; }
python3 -m PyInstaller --version >/dev/null || { echo 'Install verified, pinned PyInstaller from an approved package source first.' >&2; exit 1; }
python3 -m PyInstaller --noconfirm --clean --onefile --windowed \
    --name ArubaManager-Deploy --distpath "$base" \
    --workpath "$base/.build" --specpath "$base/.build" "$base/app.py"
printf 'Built: %s/ArubaManager-Deploy (not code-signed or fully acceptance-tested)\n' "$base"
