from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.database import Base


@pytest.fixture
def isolated_db(tmp_path) -> Iterator[Session]:
    """Create an isolated SQLite database containing the complete schema."""

    database_file = tmp_path / "isolated.sqlite3"
    engine = create_engine(
        f"sqlite+pysqlite:///{database_file}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False, autoflush=False) as session:
        yield session
    engine.dispose()
