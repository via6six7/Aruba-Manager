from __future__ import annotations

import logging

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models import User
from app.security import hash_password, normalize_username, validate_password
from app.settings import get_settings


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("bootstrap")


def main() -> None:
    settings = get_settings()
    with SessionLocal() as db:
        if int(db.scalar(select(func.count(User.id))) or 0) > 0:
            logger.info("user table already contains an account; bootstrap skipped")
            return
        username = normalize_username(settings.bootstrap_admin_username)
        password = settings._read_secret(settings.bootstrap_admin_password_file)
        validate_password(password, username)
        user = User(
            username=username,
            password_hash=hash_password(password),
            role="administrator",
            must_change_password=True,
        )
        db.add(user)
        db.commit()
        logger.info("created bootstrap administrator '%s'; password change is required", username)


if __name__ == "__main__":
    main()
