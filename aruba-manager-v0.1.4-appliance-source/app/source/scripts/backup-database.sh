#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out="${1:-aruba-manager-db-$(date -u +%Y%m%dT%H%M%SZ).dump}"
docker compose exec -T db sh -eu -c \
  'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$out"
chmod 600 "$out"
echo "$out"
