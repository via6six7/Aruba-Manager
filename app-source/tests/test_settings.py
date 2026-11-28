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
