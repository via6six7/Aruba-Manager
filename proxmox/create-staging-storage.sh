#!/usr/bin/env bash
set -euo pipefail
umask 077
usage(){ cat <<'TXT'
Run as root on the Proxmox node:
  ./create-staging-storage.sh --node pve01 [--storage aruba-stage] [--path /var/lib/vz/aruba-stage]
Creates a dedicated node-scoped directory datastore for temporary QCOW2 and NoCloud bootstrap ISO files.
TXT
}
node=""; storage=aruba-stage; path=/var/lib/vz/aruba-stage
while [[ $# -gt 0 ]];do case "$1" in --node)node="$2";shift 2;;--storage)storage="$2";shift 2;;--path)path="$2";shift 2;;-h|--help)usage;exit 0;;*)echo "unknown option: $1" >&2;exit 2;;esac;done
[[ $EUID -eq 0 ]]||{ echo 'run as root on Proxmox' >&2;exit 1;};[[ -n "$node" ]]||{ usage >&2;exit 2;}
for c in pvesh pvesm jq find;do command -v "$c" >/dev/null||{ echo "missing $c" >&2;exit 1;};done
[[ "$path" == /* && "$path" != / && "$path" != /var/lib/vz ]]||{ echo 'use a dedicated absolute path' >&2;exit 2;}
pvesh get "/nodes/$node/status" --output-format json >/dev/null
if pvesh get "/storage/$storage" --output-format json >/tmp/aruba-stage.json 2>/dev/null;then
  type=$(jq -r '.type//""' /tmp/aruba-stage.json); configured=$(jq -r '.path//""' /tmp/aruba-stage.json); content=$(jq -r '.content//""' /tmp/aruba-stage.json); nodes=$(jq -r '.nodes//""' /tmp/aruba-stage.json);rm -f /tmp/aruba-stage.json
  [[ "$type" == dir && "$configured" == "$path" ]]||{ echo "existing storage does not match the requested dedicated directory" >&2;exit 1;}
  for item in import iso;do [[ ",$content," == *",$item,"* ]]||{ echo "storage is missing content type $item" >&2;exit 1;};done
  [[ "$nodes" == "$node" ]]||{ echo "storage must be scoped only to node $node" >&2;exit 1;}
  echo "Verified existing staging storage: $storage";exit 0
fi
if [[ -e "$path" ]];then [[ -d "$path" ]]||{ echo 'path is not a directory' >&2;exit 1;};find "$path" -mindepth 1 -print -quit|grep -q .&&{ echo 'refusing non-empty path' >&2;exit 1;};else install -d -m 700 "$path";fi
pvesm add dir "$storage" --path "$path" --content import,iso --shared 0 --nodes "$node" --create-base-path 1 --create-subdirs 1
echo "Created staging storage $storage at $path"
