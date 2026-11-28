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


@pytest.fixture
def fw_env(tmp_path, monkeypatch):
    """Point the firmware library and the token directory at a scratch folder, with small limits and a public address set."""
    from app.settings import get_settings

    cfg = get_settings()
    monkeypatch.setattr(cfg, "firmware_dir", tmp_path / "fw")
    monkeypatch.setattr(cfg, "firmware_tokens_dir", tmp_path / "tokens")
    monkeypatch.setattr(cfg, "firmware_max_bytes", 4 * 1024 * 1024)
    monkeypatch.setattr(cfg, "firmware_max_total_bytes", 6 * 1024 * 1024)
    monkeypatch.setattr(cfg, "firmware_min_free_bytes", 0)
    monkeypatch.setattr(cfg, "firmware_public_host", "198.51.100.50")
    monkeypatch.setattr(cfg, "firmware_port", 8089)
    return cfg


@pytest.fixture
def radius_env(tmp_path, monkeypatch):
    """Point the generated RADIUS files and the server's status file at scratch folders."""
    from app.settings import get_settings

    cfg = get_settings()
    monkeypatch.setattr(cfg, "radius_managed_dir", tmp_path / "radius")
    monkeypatch.setattr(cfg, "radius_status_dir", tmp_path / "radius-status")
    monkeypatch.setattr(cfg, "radius_public_host", "198.51.100.50")
    (tmp_path / "radius-status").mkdir()
    return cfg
