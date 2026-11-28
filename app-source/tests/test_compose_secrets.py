"""Regression tests for the observed PostgreSQL first-boot secret failure.

File-backed Docker Compose secrets are bind mounts: 0600 files owned by root
cannot be read by a container running as UID 65532. Tests exercise actual
Unix discretionary access control as the container identity (when running as
root in CI), not merely stat() metadata or string matching.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

PROJECT = Path(__file__).resolve().parents[1]
SECRET_NAMES = (
    "postgres_admin_password", "postgres_password", "bootstrap_admin_password",
    "master_key", "tls.crt", "tls.key",
)


def project_fixture(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    (root / "secrets").mkdir()
    shutil.copy2(PROJECT / "scripts/prepare-compose-secrets.sh", root / "scripts")
    shutil.copy2(PROJECT / "scripts/rotate-bootstrap-secret.sh", root / "scripts")
    for name in SECRET_NAMES:
        f = root / "secrets" / name
        f.write_text("Synthetic test fixture only: do not deploy\n", encoding="utf-8")
        f.chmod(0o600)
    (root / ".env").write_text("APP_ENV=production\n", encoding="utf-8")
    (root / ".env").chmod(0o600)
    return root


def run_prepare(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(root / "scripts/prepare-compose-secrets.sh")],
                          cwd=root, capture_output=True, text=True)


def can_uid_65532_read(file: Path) -> bool:
    # Link the same inode to a harmless synthetic bind-mount destination with
    # traversable parents. The real secrets directory remains root-only.
    with tempfile.TemporaryDirectory(prefix="aruba-secret-mount-", dir="/tmp") as tmp:
        mount = Path(tmp)
        mount.chmod(0o755)
        mounted = mount / "secret"
        os.link(file, mounted)
        result = subprocess.run(
            ["setpriv", "--reuid", "65532", "--regid", "65532",
             "--clear-groups", "sh", "-c", 'test -r "$1" && test -s "$1" && cat "$1" >/dev/null',
             "--", str(mounted)],
            capture_output=True,
        )
        return result.returncode == 0


def test_compose_file_secrets_are_not_world_readable() -> None:
    cfg = yaml.safe_load((PROJECT / "compose.yaml").read_text())
    assert {Path(item["file"]).name for item in cfg["secrets"].values()} == set(SECRET_NAMES)
    assert cfg["services"]["db"]["user"] == "65532:65532"
    for service in ("migrate", "api", "worker"):
        assert cfg["services"][service]["user"] == "65532:65532"
        assert cfg["services"][service]["read_only"] is True


@pytest.mark.skipif(os.geteuid() != 0 or shutil.which("setpriv") is None,
                    reason="requires Linux root and setpriv for numeric-UID access test")
def test_root_owned_secret_reproduces_failure_and_fix_is_idempotent(tmp_path: Path) -> None:
    root = project_fixture(tmp_path)
    before = {n: (root / "secrets" / n).read_bytes() for n in SECRET_NAMES}
    # This reproduces the deployment log's missing-admin-password condition.
    assert not can_uid_65532_read(root / "secrets" / "postgres_admin_password")
    for _ in range(2):
        result = run_prepare(root)
        assert result.returncode == 0, result.stderr
    assert stat.S_IMODE((root / "secrets").stat().st_mode) == 0o700
    assert (root / "secrets").stat().st_uid == 0
    for name in SECRET_NAMES:
        secret = root / "secrets" / name
        assert secret.read_bytes() == before[name]
        assert (secret.stat().st_uid, secret.stat().st_gid) == (65532, 65532)
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600
        assert can_uid_65532_read(secret)
    env = root / ".env"
    assert env.stat().st_uid == 0
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    # Rotation creates a new inode: ownership must be repaired again.
    result = subprocess.run(["bash", str(root / "scripts/rotate-bootstrap-secret.sh")],
                            cwd=root, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    rotated = root / "secrets/bootstrap_admin_password"
    assert rotated.read_bytes() != before["bootstrap_admin_password"]
    assert rotated.stat().st_uid == 65532
    assert can_uid_65532_read(rotated)


@pytest.mark.skipif(os.geteuid() != 0, reason="requires root")
def test_missing_empty_and_symlink_secrets_fail_closed(tmp_path: Path) -> None:
    for case in ("missing", "empty", "symlink"):
        root = project_fixture(tmp_path / case)
        secret = root / "secrets" / "postgres_admin_password"
        secret.unlink()
        if case == "empty":
            secret.touch()
        elif case == "symlink":
            secret.symlink_to("/etc/shadow")
        result = run_prepare(root)
        assert result.returncode != 0, case
        assert "unsafe Compose secret" in result.stderr, result.stderr
