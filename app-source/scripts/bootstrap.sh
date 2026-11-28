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

# The root-driven one-click installer must make these 0600 files readable by
# its deliberately non-root Docker Compose services before first start.
if (( EUID == 0 )); then
  bash ./scripts/prepare-compose-secrets.sh
else
  echo "NOTICE: before running Docker Compose, run sudo ./scripts/prepare-compose-secrets.sh" >&2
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
