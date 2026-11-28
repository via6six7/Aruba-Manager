#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Run locally as root on a Proxmox VE 9 node.

Usage:
  create-temporary-token.sh \
    --node pve01 \
    --staging-storage aruba-stage \
    --vm-storage local-lvm \
    --bridge vmbr20 \
    [--pool ArubaManager] [--expires-hours 2] [--token-name NAME]
    [--allow-expired-policy]

The staging storage should be a dedicated directory storage with content types
"import,iso" because the temporary role can upload and delete content there.
EOF
}
node= staging= vm_storage= bridge= pool=ArubaManager
user=aruba-installer@pve
token_name=""
expires_hours=2
network_scope_root=false
allow_expired_policy=false
policy_reviewed_on=2026-11-02
policy_review_after=2026-12-02
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node) node="$2"; shift 2 ;;
    --staging-storage) staging="$2"; shift 2 ;;
    --vm-storage) vm_storage="$2"; shift 2 ;;
    --bridge) bridge="$2"; shift 2 ;;
    --pool) pool="$2"; shift 2 ;;
    --user) user="$2"; shift 2 ;;
    --token-name) token_name="$2"; shift 2 ;;
    --expires-hours) expires_hours="$2"; shift 2 ;;
    --network-scope-root) network_scope_root=true; shift ;;
    --allow-expired-policy) allow_expired_policy=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root on a Proxmox node" >&2; exit 1; }
[[ -n "$node" && -n "$staging" && -n "$vm_storage" && -n "$bridge" ]] || { usage >&2; exit 2; }
[[ "$expires_hours" =~ ^[0-9]+$ && "$expires_hours" -ge 1 && "$expires_hours" -le 24 ]] || {
  echo "--expires-hours must be an integer from 1 through 24" >&2; exit 2;
}
[[ "$user" =~ ^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$ ]] || { echo "invalid Proxmox user ID" >&2; exit 2; }
if [[ -z "$token_name" ]]; then
  random_suffix="$(tr -d '-' < /proc/sys/kernel/random/uuid | cut -c1-8)"
  token_name="deploy-$(date -u +%Y%m%d%H%M%S)-${random_suffix}"
fi
[[ "$token_name" =~ ^[A-Za-z0-9_.-]+$ && ${#token_name} -le 64 ]] || { echo "invalid token name" >&2; exit 2; }
for cmd in pveversion pveum pvesh pvesm jq paste; do command -v "$cmd" >/dev/null || { echo "missing $cmd" >&2; exit 1; }; done
today="$(date -u +%F)"
if [[ "$today" < "$policy_reviewed_on" ]]; then
  echo "This token policy is not effective until $policy_reviewed_on; UTC date is $today" >&2
  exit 1
fi
if [[ "$today" > "$policy_review_after" ]]; then
  if [[ "$allow_expired_policy" != true ]]; then
    echo "This v0.1.4 token policy review expired after $policy_review_after." >&2
    echo "Install a refreshed signed release or use --allow-expired-policy only for an isolated laboratory." >&2
    exit 1
  fi
  echo "WARNING: using expired v0.1.4 Proxmox token policy under explicit override" >&2
fi
major="$(pveversion -v | sed -n 's/^pve-manager\/\([0-9][0-9]*\).*/\1/p' | head -n1)"
[[ "$major" == 9 ]] || { echo "This v0.1.4 policy is reviewed only for Proxmox VE 9.x; detected major=$major" >&2; exit 1; }

# Keep this local admission check aligned with security/proxmox-host-policy.json.
declare -A minimum_versions=(
  [pve-manager]=9.2.25
  [qemu-server]=9.2.14
  [pve-qemu-kvm]=11.1.3-1
)
for package in pve-manager qemu-server pve-qemu-kvm; do
  installed="$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null || true)"
  [[ -n "$installed" ]] || { echo "required package is missing: $package" >&2; exit 1; }
  dpkg --compare-versions "$installed" ge "${minimum_versions[$package]}" \
    || { echo "$package ${minimum_versions[$package]} or later is required; installed=$installed" >&2; exit 1; }
  candidate="$(apt-cache policy "$package" | sed -n 's/^  Candidate: //p' | head -n1)"
  if [[ -n "$candidate" && "$candidate" != '(none)' && "$candidate" != "$installed" ]]; then
    echo "$package has an unapplied update: $installed -> $candidate" >&2
    echo "Run apt update && apt full-upgrade, reboot if required, then rerun this script." >&2
    exit 1
  fi
done
running_manager="$(pveversion -v | sed -n 's#^pve-manager/\([^/ ]*\).*#\1#p' | head -n1)"
installed_manager="$(dpkg-query -W -f='${Version}' pve-manager)"
[[ "$running_manager" == "$installed_manager" ]] || {
  echo "running pve-manager version $running_manager does not match installed $installed_manager; reboot before deploying" >&2
  exit 1
}
pvesh get "/nodes/$node/status" --output-format json >/dev/null
pvesm status --storage "$staging" >/dev/null
pvesm status --storage "$vm_storage" >/dev/null
pvesh get "/nodes/$node/network/$bridge" --output-format json >/dev/null

storage_json="$(pvesh get "/storage/$staging" --output-format json)"
content="$(jq -r '.content // ""' <<<"$storage_json")"
if [[ ",$content," != *,import,* || ",$content," != *,iso,* ]]; then
  echo "staging storage '$staging' must allow both import and iso content; current content=$content" >&2
  exit 1
fi
cat >&2 <<EOF
SECURITY NOTICE
  The temporary token can delete files only on staging storage '$staging'.
  Use a dedicated staging storage. Do not point it at a shared ISO/backup store.
EOF
read -r -p "Type the staging storage ID '$staging' to continue: " confirm
[[ "$confirm" == "$staging" ]] || { echo "cancelled" >&2; exit 1; }

normalize_privileges() {
  tr ' ' '\n' <<<"$1" | sed '/^$/d' | LC_ALL=C sort -u | paste -sd' ' -
}

ensure_role() {
  local name="$1" required="$2" record existing
  record="$(pveum role list --output-format json | jq -c --arg n "$name" '.[] | select(.roleid==$n)' | head -n1)"
  if [[ -n "$record" ]]; then
    existing="$(jq -r '.privs // ""' <<<"$record")"
    if [[ "$(normalize_privileges "$existing")" != "$(normalize_privileges "$required")" ]]; then
      echo "refusing to modify existing role '$name' because its privileges differ from the reviewed definition" >&2
      echo "existing: $existing" >&2
      echo "required: $required" >&2
      exit 1
    fi
    echo "Verified existing role without modification: $name" >&2
  else
    pveum role add "$name" --privs "$required"
  fi
}
ensure_role ArubaMgrVmDeploy 'VM.Allocate VM.Audit VM.Config.CDROM VM.Config.CPU VM.Config.Cloudinit VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.GuestAgent.Audit VM.PowerMgmt'
ensure_role ArubaMgrStageStorage 'Datastore.Audit Datastore.Allocate Datastore.AllocateSpace Datastore.AllocateTemplate'
ensure_role ArubaMgrVmStorage 'Datastore.Audit Datastore.AllocateSpace'
ensure_role ArubaMgrNetworkUse 'SDN.Use'
ensure_role ArubaMgrNodeAudit 'Sys.Audit'
ensure_role ArubaMgrPoolAudit 'Pool.Audit'

if ! pveum pool list --output-format json | jq -e --arg p "$pool" '.[] | select(.poolid==$p)' >/dev/null; then
  pveum pool add "$pool" --comment 'Aruba Manager appliance VMs'
fi
expire="$(( $(date +%s) + expires_hours * 3600 ))"
user_record="$(pveum user list --output-format json | jq -c --arg u "$user" '.[] | select(.userid==$u)' | head -n1)"
if [[ -z "$user_record" ]]; then
  pveum user add "$user" --comment 'Temporary Aruba Manager appliance deployer' --expire "$expire"
else
  existing_comment="$(jq -r '.comment // ""' <<<"$user_record")"
  [[ "$existing_comment" == 'Temporary Aruba Manager appliance deployer' ]] || {
    echo "refusing to reuse existing user '$user' because it is not marked as the dedicated Aruba Manager deployer" >&2
    exit 1
  }
  other_tokens="$(pveum user token list "$user" --output-format json | jq -r --arg t "$token_name" '.[] | select(.tokenid != $t) | .tokenid' | paste -sd, -)"
  [[ -z "$other_tokens" ]] || {
    echo "refusing to reuse '$user' because it owns other tokens: $other_tokens" >&2
    exit 1
  }
  pveum user modify "$user" --enable 1 --expire "$expire" --comment 'Temporary Aruba Manager appliance deployer'
fi
# Remove a prior token with the same name so the secret is never accidentally reused.
pveum user token delete "$user" "$token_name" >/dev/null 2>&1 || true
token_json="$(pveum user token add "$user" "$token_name" --privsep 1 --expire "$expire" --comment 'Temporary Aruba Manager deployment token' --output-format json)"
token_full="${user}!${token_name}"
token_secret="$(jq -r '.value // .token // empty' <<<"$token_json")"
[[ -n "$token_secret" && "$token_secret" != null ]] || { echo "could not parse token secret" >&2; exit 1; }
token_ready=false
cleanup_failed_token() {
  local status=$?
  trap - EXIT
  if [[ $status -ne 0 && "$token_ready" != true ]]; then
    pveum user token delete "$user" "$token_name" >/dev/null 2>&1 || true
    pveum user modify "$user" --enable 0 --expire "$(date +%s)" >/dev/null 2>&1 || true
    echo "temporary token creation failed; token was revoked and the dedicated user was disabled" >&2
  fi
  exit "$status"
}
trap cleanup_failed_token EXIT

bind_acl() {
  local path="$1" role="$2"
  pveum acl modify "$path" --user "$user" --role "$role" --propagate 1
  pveum acl modify "$path" --token "$token_full" --role "$role" --propagate 1
}
bind_acl "/pool/$pool" ArubaMgrVmDeploy
bind_acl "/pool/$pool" ArubaMgrPoolAudit
bind_acl "/storage/$staging" ArubaMgrStageStorage
bind_acl "/storage/$vm_storage" ArubaMgrVmStorage
bind_acl "/nodes/$node" ArubaMgrNodeAudit
if [[ "$network_scope_root" == true ]]; then
  echo "WARNING: assigning SDN.Use at / because --network-scope-root was requested" >&2
  bind_acl / ArubaMgrNetworkUse
else
  bind_acl "/sdn/zones/localnetwork/$bridge" ArubaMgrNetworkUse
fi

# Show effective permissions for audit without exposing the secret.
pveum user token permissions "$user" "$token_name" --output-format json > "/root/aruba-manager-${token_name}-permissions.json"
chmod 600 "/root/aruba-manager-${token_name}-permissions.json"
jq -n \
  --arg user "$user" \
  --arg token_name "$token_name" \
  --arg token_id "$token_full" \
  --argjson expires "$expire" \
  '{user:$user,token_name:$token_name,token_id:$token_id,expires:$expires}' \
  > /root/aruba-manager-last-token.json
chmod 600 /root/aruba-manager-last-token.json
token_ready=true

cat <<EOF

Temporary token created.

PVE URL:       https://$(hostname -f):8006/
Token ID:      $token_full
Token secret:  $token_secret
Expires epoch: $expire
Expires UTC:   $(date -u -d "@$expire" --iso-8601=seconds)
Pool:          $pool
Staging:       $staging
VM storage:    $vm_storage
Bridge:        $bridge

The token secret is displayed once. Do not save it in an answer file.
After deployment, revoke it with:
  ./proxmox/revoke-temporary-token.sh --user '$user' --token-name '$token_name'

The non-secret token locator is also stored at:
  /root/aruba-manager-last-token.json

Permission audit:
  /root/aruba-manager-${token_name}-permissions.json
EOF
