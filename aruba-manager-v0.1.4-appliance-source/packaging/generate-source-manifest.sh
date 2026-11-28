#!/usr/bin/env bash
set -euo pipefail
umask 077
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
output="${2:-$root/SOURCE-MANIFEST.sha256}"
root="$(cd "$root" && pwd)"

if find "$root" -path "$root/build" -prune -o -type l -print -quit | grep -q .; then
  echo "source tree contains a symbolic link; manifest generation is refused" >&2
  find "$root" -path "$root/build" -prune -o -type l -print >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
(
  cd "$root"
  find . -type f \
    ! -path './.git/*' \
    ! -path './build/*' \
    ! -path '*/__pycache__/*' \
    ! -path '*/.pytest_cache/*' \
    ! -path './app/source/secrets/*' \
    ! -path './app/source/security/reports/*' \
    ! -name '*.pyc' \
    ! -path './SOURCE-MANIFEST.sha256' \
    ! -name '.env' \
    ! -name '*.key' \
    ! -iname '*private*key*.pem' \
    -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' file; do
      hash="$(sha256sum "$file" | awk '{print $1}')"
      printf '%s  %s\n' "$hash" "${file#./}"
    done
) > "$tmp"
install -m 0644 "$tmp" "$output"
echo "Source manifest written: $output"
