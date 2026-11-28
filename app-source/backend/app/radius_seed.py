"""Installer hook: turn the hosted RADIUS server on and create the temporary first-login user.

    python -m app.radius_seed <server-name> <username> <days-valid>      (the password is read from standard input, never from the command line)

The installer generates the password, shows it on its page (like the administrator's one-time password) and passes it to the first boot; this script stores it
the way the API does (an encrypted NT hash only). It is safe to run twice: an existing server stays as it is and an existing user is left alone. The user is
marked as temporary in its notes, so the RADIUS page can remind the administrator to replace it, and it expires so that a forgotten test account does not live forever.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.services import radius as R
from app.services import radius_store as store
from app.services.audit import record_event


def seed(server_name: str, username: str, password: str, days: int) -> list[str]:
    done: list[str] = []
    with SessionLocal() as db:
        name = server_name.strip().lower()
        R.clean_server_name(name)
        row = store.settings_row(db)
        if not row.enabled:
            store.enable(db, name)
            record_event(db, action="radius.enabled", actor_user_id=None, object_type="radius", object_id="1", details={"server_name": name, "by": "installer"})
            done.append("RADIUS server turned on")
        try:
            user = store.add_user(db, username=username, password=password, expires_at=datetime.now(timezone.utc) + timedelta(days=days), notes=store.TEMP_USER_NOTE)
        except store.RadiusStoreError:
            done.append("temporary user already exists, left as it is")
        else:
            record_event(db, action="radius.user.created", actor_user_id=None, object_type="radius_user", object_id=user.id, details={"username": user.username, "by": "installer", "expires_in_days": days})
            done.append("temporary user created")
        store.regenerate(db)
        db.commit()
    return done


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not argv[2].isdigit() or not 1 <= int(argv[2]) <= 365:
        print("usage: python -m app.radius_seed <server-name> <username> <days 1-365>   (password on stdin)", file=sys.stderr)
        return 2
    password = sys.stdin.read().strip("\r\n")
    try:
        for line in seed(argv[0], argv[1], password, int(argv[2])):
            print(line)
    except (R.RadiusError, store.RadiusStoreError) as exc:
        print(f"RADIUS seed refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
