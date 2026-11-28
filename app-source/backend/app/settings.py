from __future__ import annotations

import base64
import ipaddress
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote_plus

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Aruba Standalone Manager"
    app_version: str = "0.1.4.5"
    app_env: str = "production"
    log_level: str = "INFO"
    docs_enabled: bool = False
    appliance_instance_id: str = ""

    database_url: str | None = None
    postgres_host: str = "db"
    postgres_port: int = 5432
    postgres_db: str = "arubamgr"
    postgres_user: str = "arubamgr"
    postgres_password_file: Path = Path("/run/secrets/postgres_password")

    master_key_file: Path = Path("/run/secrets/master_key")
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password_file: Path = Path("/run/secrets/bootstrap_admin_password")

    allowed_hosts: str = "localhost,127.0.0.1,aruba-manager.local"
    ap_allowed_cidrs: str = "192.0.2.0/24"
    request_max_bytes: int = Field(default=1_048_576, ge=1_024, le=10 * 1_048_576)

    session_cookie_name: str = "asm_session"
    session_ttl_minutes: int = Field(default=480, ge=15, le=1440)
    session_idle_minutes: int = Field(default=60, ge=5, le=480)
    login_failure_window_minutes: int = Field(default=15, ge=1, le=120)
    login_max_failures: int = Field(default=5, ge=1, le=20)
    login_max_failures_per_username: int = Field(default=20, ge=1, le=100)

    worker_poll_seconds: float = Field(default=2.0, ge=0.25, le=60.0)
    worker_max_attempts: int = Field(default=3, ge=1, le=10)
    worker_stale_minutes: int = Field(default=15, ge=2, le=1440)
    network_connect_timeout_seconds: float = Field(default=8.0, ge=1.0, le=120.0)
    network_command_timeout_seconds: float = Field(default=20.0, ge=2.0, le=600.0)
    backup_retention_per_ap: int = Field(default=30, ge=3, le=10000)
    # Support bundles are far larger than a configuration backup (a full one can be tens of MB before
    # compression), so far fewer are kept per AP.
    diagnostic_retention_per_ap: int = Field(default=5, ge=1, le=100)
    # Scheduler: the worker wakes this often to enqueue due backups and push pending
    # off-host copies. Per tick it enqueues at most this many backups, which spreads a
    # large fleet across the backup interval instead of logging in to every AP at once.
    scheduler_tick_seconds: float = Field(default=30.0, ge=5.0, le=600.0)
    scheduler_max_enqueue_per_tick: int = Field(default=5, ge=1, le=50)
    scheduler_max_exports_per_tick: int = Field(default=5, ge=1, le=50)
    deployment_verify_delay_seconds: float = Field(default=3.0, ge=1.0, le=300.0)
    deployment_max_targets: int = Field(default=100, ge=1, le=100)
    # Firmware library and the server the APs fetch images from (see app/fwserver.py). The images live on their own volume.
    firmware_dir: Path = Path("/data/firmware")
    firmware_tokens_dir: Path = Path("/data/fw-tokens")
    firmware_max_bytes: int = Field(default=600 * 1024 * 1024, ge=1_048_576, le=4 * 1024**3)
    firmware_max_total_bytes: int = Field(default=6 * 1024**3, ge=1_048_576, le=100 * 1024**3)
    firmware_min_free_bytes: int = Field(default=2 * 1024**3, ge=0)
    firmware_public_host: str = ""             # the address the APs use to reach this server; the installer sets it to the VM's address
    firmware_port: int = Field(default=8089, ge=1, le=65535)
    firmware_token_minutes: int = Field(default=45, ge=5, le=240)
    firmware_poll_seconds: float = Field(default=15.0, ge=0.05, le=120.0)
    firmware_upgrade_timeout_minutes: int = Field(default=30, ge=2, le=240)
    # Hosted RADIUS server (FreeRADIUS in its own container): the files the manager generates, the status the server writes back, and what APs connect to.
    radius_managed_dir: Path = Path("/data/radius")
    radius_status_dir: Path = Path("/data/radius-status")
    radius_public_host: str = ""               # the address the APs use for RADIUS; defaults to FIRMWARE_PUBLIC_HOST (the same VM)
    radius_auth_port: int = Field(default=1812, ge=1, le=65535)
    radius_acct_port: int = Field(default=1813, ge=1, le=65535)
    platform_catalog_overlay_file: Path | None = None
    platform_catalog_overlay_sha256: str | None = None

    @field_validator("platform_catalog_overlay_file", "platform_catalog_overlay_sha256", mode="before")
    @classmethod
    def empty_optional_catalog_values(cls, value):
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        return value

    @field_validator("app_env")
    @classmethod
    def validate_env(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in {"production", "development", "test"}:
            raise ValueError("APP_ENV must be production, development, or test")
        return value

    @property
    def database_dsn(self) -> str:
        if self.database_url:
            return self.database_url
        password = self._read_secret(self.postgres_password_file)
        return (
            f"postgresql+psycopg://{quote_plus(self.postgres_user)}:"
            f"{quote_plus(password)}@{self.postgres_host}:{self.postgres_port}/"
            f"{quote_plus(self.postgres_db)}"
        )

    @property
    def allowed_host_list(self) -> list[str]:
        return [item.strip() for item in self.allowed_hosts.split(",") if item.strip()]

    @property
    def allowed_networks(self) -> list[ipaddress._BaseNetwork]:
        networks: list[ipaddress._BaseNetwork] = []
        for item in self.ap_allowed_cidrs.split(","):
            item = item.strip()
            if item:
                networks.append(ipaddress.ip_network(item, strict=False))
        if not networks:
            raise RuntimeError("AP_ALLOWED_CIDRS must contain at least one network")
        return networks

    @property
    def master_key(self) -> bytes:
        raw = self._read_secret(self.master_key_file)
        try:
            key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except Exception as exc:  # pragma: no cover - defensive
            raise RuntimeError("master key must be URL-safe base64") from exc
        if len(key) != 32:
            raise RuntimeError("master key must decode to exactly 32 bytes")
        return key

    @staticmethod
    def _read_secret(path: Path) -> str:
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(f"required secret file is unavailable: {path}") from exc
        if not value or value.startswith("DO_NOT_USE") or value.startswith("REPLACE_"):
            raise RuntimeError(f"required secret file is unset or contains a placeholder: {path}")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
