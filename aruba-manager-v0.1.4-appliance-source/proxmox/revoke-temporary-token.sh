#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
  cat <<'USAGE'
Usage:
  revoke-temporary-token.sh [--user USER@REALM] [--token-name NAME]
                            [--delete-dedicated-user]

When --user and --token-name are omitted, the script reads the non-secret
/root/aruba-manager-last-token.json written by create-temporary-token.sh.

The token is deleted immediately. When the backing account carries the exact
comment used by create-temporary-token.sh, the account is also disabled and
expired. --delete-dedicated-user removes that dedicated account after token
revocation; do not use it for an account shared with any other automation.
USAGE
}

user=""
token_name=""
delete_user=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) user="$2"; shift 2 ;;
    --token-name) token_name="$2"; shift 2 ;;
    --delete-dedicated-user) delete_user=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "run as root on a Proxmox node" >&2; exit 1; }
for cmd in pveum jq; do command -v "$cmd" >/dev/null || { echo "missing $cmd" >&2; exit 1; }; done
state_file=/root/aruba-manager-last-token.json
if [[ -z "$user" || -z "$token_name" ]]; then
  [[ -s "$state_file" ]] || {
    echo "--user and --token-name are required because $state_file is absent" >&2
    exit 2
  }
  [[ -z "$user" ]] && user="$(jq -r '.user // empty' "$state_file")"
  [[ -z "$token_name" ]] && token_name="$(jq -r '.token_name // empty' "$state_file")"
fi
[[ "$user" =~ ^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$ ]] || { echo "invalid Proxmox user ID" >&2; exit 2; }
[[ "$token_name" =~ ^[A-Za-z0-9_.-]+$ && ${#token_name} -le 64 ]] || { echo "invalid token name" >&2; exit 2; }

if pveum user token list "$user" --output-format json 2>/dev/null \
  | jq -e --arg t "$token_name" '.[] | select(.tokenid==$t)' >/dev/null; then
  pveum user token delete "$user" "$token_name"
  echo "Revoked ${user}!${token_name}"
else
  echo "Token ${user}!${token_name} was already absent."
fi

user_record="$(pveum user list --output-format json | jq -c --arg u "$user" '.[] | select(.userid==$u)' | head -n1)"
if [[ -n "$user_record" ]]; then
  comment="$(jq -r '.comment // ""' <<<"$user_record")"
  if [[ "$comment" == 'Temporary Aruba Manager appliance deployer' ]]; then
    if [[ "$delete_user" == true ]]; then
      pveum user delete "$user"
      echo "Deleted dedicated temporary user: $user"
    else
      pveum user modify "$user" --enable 0 --expire "$(date +%s)"
      echo "Disabled and expired dedicated temporary user: $user"
    fi
  else
    echo "Backing user was not disabled because its comment does not identify it as the dedicated Aruba Manager deployer." >&2
  fi
fi

safe_token="${token_name//[^A-Za-z0-9_.-]/_}"
rm -f "/root/aruba-manager-${safe_token}-permissions.json"
if [[ -s "$state_file" ]]; then
  state_user="$(jq -r '.user // empty' "$state_file")"
  state_token="$(jq -r '.token_name // empty' "$state_file")"
  if [[ "$state_user" == "$user" && "$state_token" == "$token_name" ]]; then
    rm -f "$state_file"
  fi
fi
