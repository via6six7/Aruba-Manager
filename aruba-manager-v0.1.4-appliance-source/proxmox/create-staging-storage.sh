#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
  cat <<'USAGE'
Run locally as root on the Proxmox node that will receive the appliance upload.

Usage:
  create-staging-storage.sh \
    --node pve01 \
    [--storage aruba-stage] \
    [--path /var/lib/vz/aruba-stage] \
    [--allow-cluster-wide-existing]

The helper creates a node-scoped directory datastore that accepts only the
"import" and "iso" content types. It never rewrites an existing datastore.
An existing datastore is accepted only when its type, path, content types and
node scope already match the requested safety policy.
USAGE
}

node=""
storage="aruba-stage"
path="/var/lib/vz/aruba-stage"
allow_cluster_wide=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node) node="$2"; shift 2 ;;
    --storage) storage="$2"; shift 2 ;;
    --path) path="$2"; shift 2 ;;
    --allow-cluster-wide-existing) allow_cluster_wide=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "run as root on a Proxmox node" >&2; exit 1; }
[[ -n "$node" ]] || { echo "--node is required" >&2; usage >&2; exit 2; }
[[ "$node" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$ ]] || { echo "invalid node name" >&2; exit 2; }
[[ "$storage" =~ ^[A-Za-z][A-Za-z0-9_-]{0,31}$ ]] || { echo "invalid storage ID" >&2; exit 2; }
[[ "$path" == /* && "$path" != / && "$path" != /var/lib/vz ]] || {
  echo "--path must be a dedicated absolute subdirectory, not / or /var/lib/vz" >&2
  exit 2
}
for cmd in pvesh pvesm jq find; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }
done
pvesh get "/nodes/$node/status" --output-format json >/dev/null

contains_csv_item() {
  local csv="$1" wanted="$2" item
  IFS=',' read -r -a values <<<"$csv"
  for item in "${values[@]}"; do
    [[ "$item" == "$wanted" ]] && return 0
  done
  return 1
}

storage_probe="$(mktemp /run/aruba-stage-storage.XXXXXX)"
trap 'rm -f "$storage_probe"' EXIT
if pvesh get "/storage/$storage" --output-format json >"$storage_probe" 2>/dev/null; then
  config="$(cat "$storage_probe")"
  type="$(jq -r '.type // ""' <<<"$config")"
  configured_path="$(jq -r '.path // ""' <<<"$config")"
  content="$(jq -r '.content // ""' <<<"$config")"
  nodes="$(jq -r '.nodes // ""' <<<"$config")"
  [[ "$type" == dir ]] || { echo "existing storage '$storage' is type '$type', not directory storage" >&2; exit 1; }
  [[ "$configured_path" == "$path" ]] || {
    echo "existing storage '$storage' uses '$configured_path', not requested '$path'" >&2
    exit 1
  }
  contains_csv_item "$content" import && contains_csv_item "$content" iso || {
    echo "existing storage '$storage' must allow import and iso; current content='$content'" >&2
    exit 1
  }
  IFS=',' read -r -a content_items <<<"$content"
  [[ ${#content_items[@]} -eq 2 ]] || {
    echo "existing storage '$storage' is not dedicated; extra content types are enabled: '$content'" >&2
    exit 1
  }
  if [[ -z "$nodes" ]]; then
    [[ "$allow_cluster_wide" == true ]] || {
      echo "existing storage '$storage' is cluster-wide; rerun with --allow-cluster-wide-existing only after review" >&2
      exit 1
    }
  else
    contains_csv_item "$nodes" "$node" || {
      echo "existing storage '$storage' is not enabled on node '$node'; nodes='$nodes'" >&2
      exit 1
    }
    IFS=',' read -r -a node_items <<<"$nodes"
    [[ ${#node_items[@]} -eq 1 ]] || {
      echo "existing storage '$storage' is enabled on multiple nodes; expected only '$node'" >&2
      exit 1
    }
  fi
  [[ -d "$path" ]] || { echo "existing staging path is absent on this node: $path" >&2; exit 1; }
  chmod 700 "$path"
  echo "Existing dedicated staging storage verified without modification: $storage ($path, node=$node)"
  exit 0
fi

if [[ -e "$path" ]]; then
  [[ -d "$path" ]] || { echo "staging path exists but is not a directory: $path" >&2; exit 1; }
  if find "$path" -mindepth 1 -print -quit | grep -q .; then
    echo "refusing to adopt non-empty staging path: $path" >&2
    exit 1
  fi
else
  install -d -m 700 "$path"
fi
chmod 700 "$path"
pvesm add dir "$storage" --path "$path" --content import,iso --shared 0 --nodes "$node"
echo "Dedicated node-scoped staging storage created: $storage ($path, node=$node)"
