#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
mkdir -p secrets

write_secret() {
  local path="$1" value="$2"
  if [[ ! -s "$path" ]]; then
    printf '%s\n' "$value" > "$path"
    chmod 600 "$path"
  fi
}

random_password() {
  python3 - <<'PY'
import secrets,string
alphabet=string.ascii_letters+string.digits+'!@#$%^&*()-_=+'
while True:
    value=''.join(secrets.choice(alphabet) for _ in range(32))
    classes=sum([any(c.islower() for c in value),any(c.isupper() for c in value),any(c.isdigit() for c in value),any(c in '!@#$%^&*()-_=+' for c in value)])
    if classes == 4:
        print(value); break
PY
}

write_secret secrets/postgres_admin_password "$(random_password)"
write_secret secrets/postgres_password "$(random_password)"
write_secret secrets/bootstrap_admin_password "$(random_password)"
write_secret secrets/master_key "$(python3 - <<'PY'
import base64,secrets
print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))
PY
)"

# Optional corporate CA used only while building the application image behind a
# TLS-inspecting proxy (BuildKit secret "build_ca"). Compose requires the file to
# exist; an empty file means "no extra CA".
if [[ ! -e secrets/build_ca.pem ]]; then
  : > secrets/build_ca.pem
  chmod 600 secrets/build_ca.pem
fi

created_env=false
if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  created_env=true
fi

hostname_value="${APP_HOSTNAME:-aruba-manager.local}"
ip_value="${APP_IP:-}"
if [[ "$created_env" == true ]]; then
  python3 - "$hostname_value" "$ip_value" <<'PYENV'
from pathlib import Path
import sys

hostname = sys.argv[1]
ip = sys.argv[2]
path = Path('.env')
values = {
    'TLS_EXPECTED_NAME': hostname,
    'ALLOWED_HOSTS': ','.join(item for item in [hostname, ip, 'localhost', '127.0.0.1'] if item),
}
if ip:
    values['HTTPS_BIND_ADDRESS'] = ip
lines = path.read_text(encoding='utf-8').splitlines()
out = []
for line in lines:
    key = line.split('=', 1)[0] if '=' in line and not line.lstrip().startswith('#') else None
    out.append(f'{key}={values[key]}' if key in values else line)
path.write_text('\n'.join(out) + '\n', encoding='utf-8')
PYENV
  chmod 600 .env
fi
if [[ ! -s secrets/tls.crt || ! -s secrets/tls.key ]]; then
  san="DNS:${hostname_value},DNS:localhost,IP:127.0.0.1"
  [[ -n "$ip_value" ]] && san+=",IP:${ip_value}"
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 397 \
    -subj "/CN=${hostname_value}" -addext "subjectAltName=${san}" \
    -addext "keyUsage=digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout secrets/tls.key -out secrets/tls.crt >/dev/null 2>&1
  chmod 600 secrets/tls.key secrets/tls.crt
fi

# Docker Compose mounts file-based secrets as bind mounts that keep the host
# owner and mode (secret uid/gid/mode options are ignored outside Swarm). Every
# container runs as 65532:65532, so root-owned 0600 secrets are unreadable and
# PostgreSQL, migrations, the API, and the worker all fail. Keep mode 0600 and
# hand ownership to the container identity.
CONTAINER_UID=65532
CONTAINER_GID=65532
if [[ "$(id -u)" -eq 0 ]]; then
  chown "${CONTAINER_UID}:${CONTAINER_GID}" \
    secrets/postgres_admin_password secrets/postgres_password \
    secrets/bootstrap_admin_password secrets/master_key \
    secrets/tls.crt secrets/tls.key
  chmod 600 secrets/postgres_admin_password secrets/postgres_password \
    secrets/bootstrap_admin_password secrets/master_key \
    secrets/tls.crt secrets/tls.key
else
  echo "warning: not running as root; secrets remain owned by $(id -un)." >&2
  echo "         Before 'docker compose up', run: sudo chown ${CONTAINER_UID}:${CONTAINER_GID} secrets/*" >&2
fi

cat <<OUT
Bootstrap material created.

Initial administrator: $(grep '^BOOTSTRAP_ADMIN_USERNAME=' .env | cut -d= -f2- || echo admin)
Initial password file: $(pwd)/secrets/bootstrap_admin_password
TLS certificate SHA-256:
$(openssl x509 -in secrets/tls.crt -noout -fingerprint -sha256)

Review ALLOWED_HOSTS, TLS_EXPECTED_NAME, AP_ALLOWED_CIDRS, HTTPS_BIND_ADDRESS,
and the certificate before exposing this service. The GUI forces the bootstrap
password to change. After that change, run ./scripts/rotate-bootstrap-secret.sh;
do not delete the file because future migration containers require it to exist.
OUT
