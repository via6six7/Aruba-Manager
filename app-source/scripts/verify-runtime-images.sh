#!/usr/bin/env bash
set -Eeuo pipefail

app_image="aruba-manager-app:0.1.4.5"
db_image="aruba-manager-db:0.1.4.5"
expected_version="0.1.4.5"

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }

verify_image() {
  local image="$1" component="$2" expected_entrypoint="$3"
  docker image inspect "$image" >/dev/null

  local os_arch version label_component user entrypoint
  os_arch="$(docker image inspect "$image" --format '{{.Os}}/{{.Architecture}}')"
  version="$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')"
  label_component="$(docker image inspect "$image" --format '{{index .Config.Labels "com.aruba-manager.component"}}')"
  user="$(docker image inspect "$image" --format '{{.Config.User}}')"
  entrypoint="$(docker image inspect "$image" --format '{{json .Config.Entrypoint}}')"

  [[ "$os_arch" == "linux/amd64" ]] || {
    echo "$image has architecture $os_arch; linux/amd64 is required" >&2
    return 1
  }
  [[ "$version" == "$expected_version" ]] || {
    echo "$image has version label $version; expected $expected_version" >&2
    return 1
  }
  [[ "$label_component" == "$component" ]] || {
    echo "$image has component label $label_component; expected $component" >&2
    return 1
  }
  [[ "$user" == "65532:65532" || "$user" == "65532" ]] || {
    echo "$image runs as unexpected user $user" >&2
    return 1
  }
  [[ "$entrypoint" == *"$expected_entrypoint"* ]] || {
    echo "$image has unexpected entrypoint $entrypoint" >&2
    return 1
  }
  printf '%s verified: id=%s platform=%s\n' \
    "$image" "$(docker image inspect "$image" --format '{{.Id}}')" "$os_arch"
}

verify_image "$app_image" application /venv/bin/python
verify_image "$db_image" database /usr/local/bin/aruba-db-entrypoint
