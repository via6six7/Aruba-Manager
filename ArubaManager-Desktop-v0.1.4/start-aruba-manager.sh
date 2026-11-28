#!/usr/bin/env bash
set -Eeuo pipefail
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ -x "$base/ArubaManager-Deploy" ]]; then
  exec "$base/ArubaManager-Deploy" "$@"
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'Python 3 is required for the Linux deployment GUI.\n' >&2
  exit 1
fi
if ! python3 -c 'import tkinter' >/dev/null 2>&1; then
  printf 'Python Tk GUI is missing. Install the approved python3-tk package for your distribution.\n' >&2
  printf 'Headless alternative: run the original deployer/linux/deploy_appliance.py after reviewing deployment docs.\n' >&2
  exit 1
fi
exec python3 "$base/app.py" "$@"
