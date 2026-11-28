#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
[[ -d secrets ]] || { echo "secrets directory is missing; run ./scripts/bootstrap.sh first" >&2; exit 1; }
python3 - <<'PY' > secrets/bootstrap_admin_password.new
import secrets
import string
alphabet = string.ascii_letters + string.digits + '!@#$%^&*()-_=+'
while True:
    value = ''.join(secrets.choice(alphabet) for _ in range(48))
    classes = sum((
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(c in '!@#$%^&*()-_=+' for c in value),
    ))
    if classes == 4:
        print(value)
        break
PY
chmod 600 secrets/bootstrap_admin_password.new
# The migrate container (UID 65532) reads this bind-mounted file on every
# start; a root-owned replacement would break the next boot.
if [[ "$(id -u)" -eq 0 ]]; then
  chown 65532:65532 secrets/bootstrap_admin_password.new
fi
mv -f secrets/bootstrap_admin_password.new secrets/bootstrap_admin_password
chmod 600 secrets/bootstrap_admin_password
echo "Bootstrap secret rotated. Existing administrator passwords were not changed."
echo "Keep secrets/bootstrap_admin_password present for future migration containers."
