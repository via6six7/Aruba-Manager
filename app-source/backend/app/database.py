from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.settings import get_settings


class Base(DeclarativeBase):
    pass


settings = get_settings()
database_dsn = settings.database_dsn
connect_args: dict[str, object] = {}
engine_args: dict[str, object] = {
    "pool_pre_ping": True,
    "pool_recycle": 1800,
}

if database_dsn.startswith("sqlite"):
    connect_args["check_same_thread"] = False
else:
    # Bound connection acquisition and TCP setup so a failed database cannot
    # exhaust web/worker threads indefinitely. These options are supported by
    # psycopg and are intentionally not passed to SQLite test databases.
    connect_args.update(
        {
            "connect_timeout": 10,
            "application_name": "aruba-manager",
        }
    )
    engine_args.update(
        {
            "pool_size": 10,
            "max_overflow": 10,
            "pool_timeout": 10,
        }
    )

engine = create_engine(
    database_dsn,
    connect_args=connect_args,
    **engine_args,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
