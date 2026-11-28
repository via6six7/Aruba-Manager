#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
[[ -f .env ]] || cp .env.example .env

resolve() {
  local image="$1"
  docker pull "$image" >/dev/null
  docker image inspect "$image" --format '{{index .RepoDigests 0}}'
}

build="$(resolve cgr.dev/chainguard/python:latest-dev)"
runtime="$(resolve cgr.dev/chainguard/python:latest)"
postgres="$(resolve cgr.dev/chainguard/postgres:latest)"

python3 - "$build" "$runtime" "$postgres" <<'PY'
from pathlib import Path
import sys
path=Path('.env')
values={
 'PYTHON_BUILD_IMAGE':sys.argv[1],
 'PYTHON_RUNTIME_IMAGE':sys.argv[2],
 'POSTGRES_IMAGE':sys.argv[3],
}
lines=path.read_text().splitlines()
out=[]
seen=set()
for line in lines:
    key=line.split('=',1)[0] if '=' in line and not line.lstrip().startswith('#') else None
    if key in values:
        out.append(f'{key}={values[key]}'); seen.add(key)
    else:
        out.append(line)
for key,value in values.items():
    if key not in seen: out.append(f'{key}={value}')
path.write_text('\n'.join(out)+'\n')
PY
chmod 600 .env
printf 'Image digests locked in .env\n'
