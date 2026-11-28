#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
  cat >&2 <<'USAGE'
Usage: ./scripts/install-platform-overlay.sh <reviewed-overlay.json>

Validates and installs a platform-catalog overlay as:
  platforms/operator-catalog.json

It then updates .env with the container path and the exact SHA-256 digest.
Run scripts/preflight.sh and restart migrate/api/worker after installation.
USAGE
}

[[ $# -eq 1 ]] || { usage; exit 2; }
[[ -f .env ]] || { echo "overlay installation failed: .env is missing" >&2; exit 1; }
command -v python3 >/dev/null || { echo "overlay installation failed: python3 is required" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "overlay installation failed: sha256sum is required" >&2; exit 1; }

source_file="$1"
[[ -f "$source_file" ]] || { echo "overlay installation failed: file not found: $source_file" >&2; exit 1; }

python3 - "$source_file" <<'PY'
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    document = json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"overlay installation failed: invalid JSON: {exc}") from exc

if not isinstance(document, dict):
    raise SystemExit("overlay installation failed: JSON root must be an object")
if document.get("schema_version") != 1:
    raise SystemExit("overlay installation failed: schema_version must be 1")
version = str(document.get("catalog_version") or "").strip()
if not version or len(version) > 128:
    raise SystemExit("overlay installation failed: catalog_version is required and must be <= 128 characters")
models = document.get("models")
if not isinstance(models, list) or not models:
    raise SystemExit("overlay installation failed: models must be a non-empty array")

required = {
    "model", "series", "family", "wifi_generation", "wlan_bands",
    "form_factor", "management_modes", "common_wlan_profile",
}
seen: set[str] = set()
for index, entry in enumerate(models, 1):
    if not isinstance(entry, dict):
        raise SystemExit(f"overlay installation failed: models[{index}] must be an object")
    missing = sorted(required - entry.keys())
    if missing:
        raise SystemExit(
            f"overlay installation failed: models[{index}] is missing: {', '.join(missing)}"
        )
    model = str(entry.get("model") or "").strip().upper().replace("_", "-")
    if not re.fullmatch(r"(?:IAP-|AP-)?[0-9]{3}[A-Z0-9]{0,8}", model):
        raise SystemExit(f"overlay installation failed: invalid model token at models[{index}]: {model!r}")
    normalized = "AP-" + re.sub(r"^(?:IAP-|AP-)", "", model)
    if normalized in seen:
        raise SystemExit(f"overlay installation failed: duplicate model: {normalized}")
    seen.add(normalized)
    modes = entry.get("management_modes")
    if not isinstance(modes, list) or not modes or any(mode not in {"instant8", "aos10"} for mode in modes):
        raise SystemExit(f"overlay installation failed: invalid management_modes for {normalized}")
    bands = entry.get("wlan_bands")
    if not isinstance(bands, list) or any(str(band) not in {"2.4", "5", "6"} for band in bands):
        raise SystemExit(f"overlay installation failed: invalid wlan_bands for {normalized}")
    if "instant8" in modes and (not entry.get("instant_min") or not entry.get("instant_max")):
        raise SystemExit(
            f"overlay installation failed: {normalized} allows instant8 but lacks instant_min/instant_max"
        )

print(f"validated overlay {version} containing {len(models)} model entries")
PY

mkdir -p platforms
install -m 0644 "$source_file" platforms/operator-catalog.json
digest="$(sha256sum platforms/operator-catalog.json | awk '{print $1}')"

python3 - "$digest" <<'PY'
from pathlib import Path
import sys

path = Path(".env")
digest = sys.argv[1]
updates = {
    "PLATFORM_CATALOG_OVERLAY_FILE": "/etc/aruba-manager/platforms/operator-catalog.json",
    "PLATFORM_CATALOG_OVERLAY_SHA256": digest,
}
lines = path.read_text(encoding="utf-8").splitlines()
seen: set[str] = set()
out: list[str] = []
for raw in lines:
    if "=" in raw and not raw.lstrip().startswith("#"):
        key = raw.split("=", 1)[0].strip()
        if key in updates:
            out.append(f"{key}={updates[key]}")
            seen.add(key)
            continue
    out.append(raw)
for key, value in updates.items():
    if key not in seen:
        out.append(f"{key}={value}")
path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
path.chmod(0o600)
PY

cat <<EOF2
Installed: platforms/operator-catalog.json
SHA-256:  $digest
Updated:  .env

Next commands:
  ./scripts/preflight.sh
  docker compose up -d --no-build --force-recreate migrate api worker
  docker compose logs --tail=200 migrate api worker
EOF2
