#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

workdir="$(mktemp -d /tmp/aruba-manager-v014-verify.XXXXXX)"
trap 'rm -rf "$workdir"' EXIT

python3 - "$workdir" <<'PYKEY'
from pathlib import Path
import base64
import secrets
import sys

root = Path(sys.argv[1])
(root / "master_key").write_text(
    base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=") + "\n"
)
(root / "bootstrap_admin_password").write_text("VerifyOnly!Password-2026-DoNotUse\n")
(root / "postgres_password").write_text("VerifyOnly!Database-2026-DoNotUse\n")
for item in root.iterdir():
    item.chmod(0o600)
PYKEY

python3 -m compileall -q backend/app backend/alembic
node --check backend/app/static/app.js
for script in scripts/*.sh; do
  bash -n "$script"
done
sh -n db/entrypoint.sh

export APP_ENV=test
export DATABASE_URL="sqlite+pysqlite:///$workdir/test.sqlite3"
export MASTER_KEY_FILE="$workdir/master_key"
export BOOTSTRAP_ADMIN_PASSWORD_FILE="$workdir/bootstrap_admin_password"
export POSTGRES_PASSWORD_FILE="$workdir/postgres_password"
export AP_ALLOWED_CIDRS="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
export ALLOWED_HOSTS="localhost,127.0.0.1,testserver"
export PYTHONPATH=backend
python3 -m app.migrate >/dev/null
python3 -m pytest -q tests

python3 - <<'PYPLATFORMS'
import json
from pathlib import Path

builtin = json.loads(Path("backend/app/data/platform_catalog.json").read_text(encoding="utf-8"))
reference = json.loads(Path("platforms/builtin-catalog-reference.json").read_text(encoding="utf-8"))
assert builtin == reference, "operator-visible catalog reference does not match the packaged catalog"
assert builtin["schema_version"] == 1
assert len(builtin["models"]) == 97
assert sum("instant8" in entry["management_modes"] for entry in builtin["models"]) == 84
assert sum("aos10" in entry["management_modes"] for entry in builtin["models"]) == 81
models = {entry["model"]: entry for entry in builtin["models"]}
assert models["AP-515"]["instant_min"] == "8.4.0.0"
assert models["AP-515"]["instant_max"] == "8.13.3.x"
assert "instant8" in models["AP-515"]["management_modes"]
assert models["AP-503R"]["management_modes"] == ["aos10"]
assert models["AP-565EX"]["management_modes"] == ["instant8", "aos10"]
assert models["AP-565EX"]["common_wlan_profile"] is True
assert models["AP-725"]["instant_min"] == "8.13.3.0"
assert Path("platforms/operator-catalog.example.json").is_file()
assert Path("scripts/install-platform-overlay.sh").is_file()
assert Path("scripts/remove-platform-overlay.sh").is_file()
print(f"platform catalog validation: passed ({len(models)} models)")
PYPLATFORMS

python3 - <<'PYSTATIC'
from pathlib import Path
import yaml

value = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
assert set(value["services"]) == {"db", "migrate", "api", "worker"}
assert value["services"]["db"].get("ports") is None
assert value["services"]["worker"].get("ports") is None
assert value["services"]["migrate"].get("ports") is None
assert value["services"]["api"]["image"] == "aruba-manager-app:0.1.4.5"
assert value["services"]["worker"]["image"] == "aruba-manager-app:0.1.4.5"
assert value["services"]["db"]["image"] == "aruba-manager-db:0.1.4.5"
for service in ("api", "worker", "migrate"):
    assert value["services"][service]["cap_drop"] == ["ALL"]
    assert value["services"][service]["read_only"] is True
    assert "no-new-privileges:true" in value["services"][service]["security_opt"]
    assert value["services"][service].get("privileged") is not True
    assert value["services"][service].get("network_mode") != "host"
assert value["services"]["db"]["cap_drop"] == ["ALL"]
assert "no-new-privileges:true" in value["services"]["db"]["security_opt"]
assert value["networks"]["data"]["internal"] is True
assert value["services"]["worker"]["networks"] == ["data", "ap_mgmt"]
assert value["services"]["api"]["networks"] == ["edge", "data"]
compose_text = Path("compose.yaml").read_text(encoding="utf-8")
assert "/var/run/docker.sock" not in compose_text
assert "DEPLOYMENT_VERIFY_DELAY_SECONDS" in compose_text
assert "DEPLOYMENT_MAX_TARGETS" in compose_text
assert "PLATFORM_CATALOG_OVERLAY_FILE" in compose_text
assert "./platforms:/etc/aruba-manager/platforms:ro" in compose_text
assert Path("scripts/rotate-bootstrap-secret.sh").is_file()
assert Path("docs/BUILD-NOTES.md").is_file()
assert "Aruba Standalone Manager v0.1.4.5" in Path("README.md").read_text(encoding="utf-8")
for static_path in ("backend/app/static/index.html", "backend/app/static/app.js"):
    text = Path(static_path).read_text(encoding="utf-8")
    assert "http://" not in text
    assert "https://" not in text
    for forbidden_api in (
        "innerHTML",
        "outerHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "sessionStorage",
    ):
        assert forbidden_api not in text, f"unsafe browser API found: {forbidden_api}"
workflow = Path(".github/workflows/security.yml").read_text(encoding="utf-8")
assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in workflow
assert "aquasecurity/trivy-action@v" not in workflow
assert "aquasecurity/trivy-action@0" not in workflow
print("compose and release static validation: passed")
PYSTATIC

if (( EUID == 0 )); then
preflight_root="$workdir/preflight-project"
mkdir -p "$preflight_root/scripts" "$preflight_root/secrets" "$preflight_root/platforms"
cp .env.example "$preflight_root/.env.example"
cp platforms/operator-catalog.example.json "$preflight_root/platforms/"
cp scripts/bootstrap.sh scripts/preflight.sh scripts/rotate-bootstrap-secret.sh \
   scripts/prepare-compose-secrets.sh scripts/install-platform-overlay.sh scripts/remove-platform-overlay.sh \
  "$preflight_root/scripts/"
chmod 0750 "$preflight_root"/scripts/*.sh
(
  cd "$preflight_root"
  APP_HOSTNAME=aruba-manager.example.net \
  APP_IP=10.20.30.40 \
  ./scripts/bootstrap.sh >/dev/null
  python3 - <<'PYENV'
from pathlib import Path

path = Path(".env")
text = path.read_text(encoding="utf-8").replace(
    "AP_ALLOWED_CIDRS=192.0.2.0/24",
    "AP_ALLOWED_CIDRS=10.50.20.0/24",
)
path.write_text(text, encoding="utf-8")
path.chmod(0o600)
PYENV
  ./scripts/preflight.sh >/dev/null
  ./scripts/install-platform-overlay.sh platforms/operator-catalog.example.json >/dev/null
  ./scripts/preflight.sh >/dev/null
  grep -Eq '^PLATFORM_CATALOG_OVERLAY_SHA256=[0-9a-f]{64}$' .env
  ./scripts/remove-platform-overlay.sh >/dev/null
  ./scripts/preflight.sh >/dev/null
  [[ ! -e platforms/operator-catalog.json ]]
  before="$(cat secrets/bootstrap_admin_password)"
  ./scripts/rotate-bootstrap-secret.sh >/dev/null
  after="$(cat secrets/bootstrap_admin_password)"
  [[ -n "$after" && "$before" != "$after" ]]
)
echo "bootstrap, preflight, and bootstrap-secret rotation validation: passed"

else
  echo "SKIP: bootstrap/preflight/rotation integration requires Linux root for real UID 65532 ownership; run sudo --preserve-env=PATH ./scripts/verify.sh in an isolated test environment." >&2
fi

if command -v docker >/dev/null; then
  docker compose config --quiet
else
  echo "docker not installed; Docker Compose engine validation skipped" >&2
fi
