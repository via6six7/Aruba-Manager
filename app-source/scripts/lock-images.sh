#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
docker buildx version >/dev/null 2>&1 || { echo "Docker Buildx is required" >&2; exit 1; }
[[ -f .env ]] || cp .env.example .env

resolve() {
  local image="$1" output="" digest="" repository attempt
  repository="${image%:*}"
  for attempt in 1 2 3; do
    if output="$(timeout --foreground 3m docker buildx imagetools inspect "$image" 2>&1)"; then
      digest="$(printf '%s\n' "$output" | awk '/^Digest:[[:space:]]+sha256:/ {print $2; exit}')"
      if [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        printf '%s@%s\n' "$repository" "$digest"
        return 0
      fi
    fi
    echo "Unable to resolve immutable digest for $image (attempt $attempt/3)" >&2
    [[ $attempt -lt 3 ]] && sleep 10
  done
  printf '%s\n' "$output" >&2
  return 1
}

# Resolve registry manifests only. Do not pre-pull layers here: BuildKit will
# fetch each pinned layer exactly once during the subsequent Compose build.
build="$(resolve cgr.dev/chainguard/python:latest-dev)"
runtime="$(resolve cgr.dev/chainguard/python:latest)"
postgres="$(resolve cgr.dev/chainguard/postgres:latest)"

python3 - "$build" "$runtime" "$postgres" <<'PYENV'
from pathlib import Path
import sys

path = Path('.env')
values = {
    'PYTHON_BUILD_IMAGE': sys.argv[1],
    'PYTHON_RUNTIME_IMAGE': sys.argv[2],
    'POSTGRES_IMAGE': sys.argv[3],
}
lines = path.read_text(encoding='utf-8').splitlines()
out = []
seen = set()
for line in lines:
    key = line.split('=', 1)[0] if '=' in line and not line.lstrip().startswith('#') else None
    if key in values:
        out.append(f'{key}={values[key]}')
        seen.add(key)
    else:
        out.append(line)
for key, value in values.items():
    if key not in seen:
        out.append(f'{key}={value}')
path.write_text('\n'.join(out) + '\n', encoding='utf-8')
PYENV
chmod 600 .env
printf 'Image digests resolved without pre-pulling layers\n'
