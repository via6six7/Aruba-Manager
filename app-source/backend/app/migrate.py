from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

from app.bootstrap import main as bootstrap_admin


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    command.upgrade(config, "head")
    bootstrap_admin()


if __name__ == "__main__":
    main()
