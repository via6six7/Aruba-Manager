#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 1 ]] || { echo "usage: $0 backup.dump" >&2; exit 2; }
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ -r "$1" ]] || { echo "backup not readable: $1" >&2; exit 1; }
docker compose exec -T db sh -eu -c \
  'exec pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < "$1"
