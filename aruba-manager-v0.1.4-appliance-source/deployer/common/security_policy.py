#!/usr/bin/env python3
"""Fail-closed Proxmox host security policy validation."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any


class HostPolicyError(RuntimeError):
    """Raised when a Proxmox host fails the signed release policy."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_from_manifest(manifest: dict[str, Any], name: str) -> dict[str, Any]:
    artifact = next(
        (item for item in manifest.get("artifacts", []) if item.get("name") == name), None
    )
    if not isinstance(artifact, dict):
        raise HostPolicyError(f"signed release manifest does not contain {name}")
    return artifact


def verify_manifest_artifact(bundle: Path, manifest: dict[str, Any], name: str) -> Path:
    artifact = artifact_from_manifest(manifest, name)
    candidate = bundle / name
    if candidate.is_symlink():
        raise HostPolicyError(f"symbolic-link release artifact is prohibited: {name}")
    path = candidate.resolve()
    try:
        path.relative_to(bundle.resolve())
    except ValueError as exc:
        raise HostPolicyError("release artifact path escaped the release directory") from exc
    if not path.is_file():
        raise HostPolicyError(f"signed release artifact is missing: {name}")
    if path.stat().st_size != int(artifact.get("size", -1)):
        raise HostPolicyError(f"signed release artifact size mismatch: {name}")
    if sha256_file(path) != str(artifact.get("sha256", "")).lower():
        raise HostPolicyError(f"signed release artifact SHA-256 mismatch: {name}")
    return path


def load_signed_host_policy(bundle: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    path = verify_manifest_artifact(bundle, manifest, "proxmox-host-policy.json")
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HostPolicyError("Proxmox host policy is invalid JSON") from exc
    if policy.get("schema_version") != 1:
        raise HostPolicyError("unsupported Proxmox host policy schema")
    if not isinstance(policy.get("packages"), dict) or not policy["packages"]:
        raise HostPolicyError("Proxmox host policy contains no package requirements")
    return policy


def _version_key(value: str) -> tuple[int, ...]:
    """Parse the numeric segments used by the reviewed PVE package versions.

    We deliberately fail closed for version formats outside the signed policy's
    simple numeric form rather than attempting an incomplete Debian comparator.
    """
    text = value.strip()
    match = re.match(r"^(?:\d+:)?(\d+(?:[.-]\d+)+)(?:[+~].*)?$", text)
    if not match:
        raise HostPolicyError(f"cannot safely compare package version {value!r}")
    return tuple(int(part) for part in re.split(r"[.-]", match.group(1)))


def version_at_least(installed: str, minimum: str) -> bool:
    left = list(_version_key(installed))
    right = list(_version_key(minimum))
    width = max(len(left), len(right))
    left.extend([0] * (width - len(left)))
    right.extend([0] * (width - len(right)))
    return tuple(left) >= tuple(right)


def _policy_date(value: Any, field: str) -> date:
    if not isinstance(value, str):
        raise HostPolicyError(f"Proxmox host policy is missing {field}")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise HostPolicyError(f"Proxmox host policy contains an invalid {field}") from exc


def validate_proxmox_host(
    version_info: Any,
    package_inventory: Any,
    policy: dict[str, Any],
    *,
    allow_pending_core_updates: bool = False,
    allow_expired_policy: bool = False,
    today: date | None = None,
) -> dict[str, str]:
    reviewed_on = _policy_date(policy.get("reviewed_on"), "reviewed_on")
    review_after = _policy_date(policy.get("review_after"), "review_after")
    if review_after < reviewed_on:
        raise HostPolicyError("Proxmox host policy review_after predates reviewed_on")
    current_date = today or datetime.now(timezone.utc).date()
    if current_date < reviewed_on:
        raise HostPolicyError(
            f"Proxmox host policy is not effective until {reviewed_on.isoformat()}"
        )
    if current_date > review_after and not allow_expired_policy:
        raise HostPolicyError(
            f"Proxmox host policy review expired after {review_after.isoformat()}; "
            "install a refreshed, signed Aruba Manager release policy before deploying"
        )
    if not isinstance(version_info, dict):
        raise HostPolicyError("Proxmox /version response was not an object")
    version_text = str(version_info.get("version") or "")
    major_match = re.match(r"^(\d+)", version_text)
    minimum_major = int(policy.get("proxmox_major_minimum", 9))
    maximum_major = int(policy.get("proxmox_major_maximum_reviewed", minimum_major))
    if not major_match:
        raise HostPolicyError("Proxmox version could not be determined")
    detected_major = int(major_match.group(1))
    if detected_major < minimum_major:
        raise HostPolicyError(
            f"Proxmox VE {minimum_major}.0 or later is required; detected {version_text or 'unknown'}"
        )
    if detected_major > maximum_major:
        raise HostPolicyError(
            f"Proxmox VE {detected_major} is newer than the signed policy's reviewed maximum {maximum_major}; "
            "install a refreshed signed Aruba Manager release policy before deploying"
        )
    if not isinstance(package_inventory, list):
        raise HostPolicyError("Proxmox package inventory response was not an array")
    indexed = {
        str(item.get("Package")): item
        for item in package_inventory
        if isinstance(item, dict) and item.get("Package")
    }
    validated: dict[str, str] = {}
    for package, requirement in policy["packages"].items():
        item = indexed.get(package)
        if not isinstance(item, dict):
            raise HostPolicyError(f"required Proxmox package is absent: {package}")
        if item.get("CurrentState") != "Installed":
            raise HostPolicyError(
                f"required Proxmox package is not fully installed: {package} ({item.get('CurrentState')})"
            )
        installed = str(item.get("OldVersion") or "")
        candidate = str(item.get("Version") or "")
        minimum = str(requirement.get("minimum_installed_version") or "")
        if not installed or not minimum or not version_at_least(installed, minimum):
            raise HostPolicyError(
                f"{package} {minimum} or later is required; installed version is {installed or 'unknown'}"
            )
        if (
            policy.get("require_core_packages_current", True)
            and not allow_pending_core_updates
            and candidate
            and candidate != installed
        ):
            raise HostPolicyError(
                f"{package} has an unapplied update ({installed} -> {candidate}); "
                "run apt update and apt full-upgrade on the Proxmox node, reboot if required, then retry"
            )
        if requirement.get("require_running_version_match"):
            running = str(item.get("ManagerVersion") or "").split("/", 1)[0]
            if not running or running != installed:
                raise HostPolicyError(
                    f"running {package} API version {running or 'unknown'} does not match installed {installed}; "
                    "restart the Proxmox management services or reboot before deploying"
                )
        validated[package] = installed
    return validated
