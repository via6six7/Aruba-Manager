#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

[[ -f .env ]] || { echo "overlay removal failed: .env is missing" >&2; exit 1; }
command -v python3 >/dev/null || { echo "overlay removal failed: python3 is required" >&2; exit 1; }

python3 - <<'PY'
from pathlib import Path

path = Path(".env")
updates = {
    "PLATFORM_CATALOG_OVERLAY_FILE": "",
    "PLATFORM_CATALOG_OVERLAY_SHA256": "",
}
lines = path.read_text(encoding="utf-8").splitlines()
seen: set[str] = set()
out: list[str] = []
for raw in lines:
    if "=" in raw and not raw.lstrip().startswith("#"):
        key = raw.split("=", 1)[0].strip()
        if key in updates:
            out.append(f"{key}=")
            seen.add(key)
            continue
    out.append(raw)
for key in updates:
    if key not in seen:
        out.append(f"{key}=")
path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
path.chmod(0o600)
PY

rm -f platforms/operator-catalog.json
cat <<'EOF2'
Removed the operator catalog overlay and cleared its .env settings.

Next commands:
  ./scripts/preflight.sh
  docker compose up -d --no-build --force-recreate migrate api worker
  docker compose logs --tail=200 migrate api worker
EOF2
