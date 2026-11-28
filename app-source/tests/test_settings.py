from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.settings import Settings


def test_deployment_policy_accepts_safe_values() -> None:
    settings = Settings(
        deployment_verify_delay_seconds=3,
        deployment_max_targets=100,
        worker_max_attempts=3,
        worker_poll_seconds=2,
        backup_retention_per_ap=30,
    )
    assert settings.deployment_verify_delay_seconds == 3
    assert settings.deployment_max_targets == 100


def test_deployment_verify_delay_cannot_be_zero() -> None:
    with pytest.raises(ValidationError):
        Settings(deployment_verify_delay_seconds=0)


def test_deployment_target_limit_is_bounded() -> None:
    with pytest.raises(ValidationError):
        Settings(deployment_max_targets=101)


def test_worker_attempts_are_bounded() -> None:
    with pytest.raises(ValidationError):
        Settings(worker_max_attempts=0)


def test_request_size_limit_is_bounded() -> None:
    settings = Settings(request_max_bytes=1024)
    assert settings.request_max_bytes == 1024
    with pytest.raises(ValidationError):
        Settings(request_max_bytes=1023)
    with pytest.raises(ValidationError):
        Settings(request_max_bytes=10 * 1_048_576 + 1)


def test_compose_forwards_every_tunable_the_docs_tell_operators_to_set():
    """A setting the runbook names but compose does not pass into the containers would silently do nothing."""
    from pathlib import Path
    import re
    compose = (Path(__file__).resolve().parents[1] / "compose.yaml").read_text(encoding="utf-8")
    docs = " ".join((Path(__file__).resolve().parents[1] / "docs" / name).read_text(encoding="utf-8") for name in ("OPERATIONS.md",))
    for name in ("BACKUP_RETENTION_PER_AP", "DIAGNOSTIC_RETENTION_PER_AP", "SCHEDULER_TICK_SECONDS", "SCHEDULER_MAX_ENQUEUE_PER_TICK", "SCHEDULER_MAX_EXPORTS_PER_TICK"):
        assert re.search(rf"^\s+{name}: \$\{{{name}:-", compose, re.MULTILINE), f"compose.yaml does not forward {name}"
    for name in re.findall(r"`([A-Z][A-Z0-9_]*_PER_AP|SCHEDULER_[A-Z_]+)`", docs):
        assert f"{name}:" in compose, f"{name} is documented but not forwarded by compose.yaml"
