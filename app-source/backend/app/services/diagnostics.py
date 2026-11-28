"""Diagnostics: health findings from data the manager already holds, and support-bundle handling.

Two independent parts live here.

``health_findings`` is a pure function of an access point's stored facts (what discovery read from
the device, plus what the manager itself knows: reachability, trust, backup health, platform
assessment). It never talks to a device. Each finding states its evidence and how sure we are,
because several wordings below were seen on exactly two real AP-325 samples (Instant 8.10.0.24 and
AOS 10.4.1.9) and nothing else; an unfamiliar value is reported verbatim as information, never
guessed into a verdict.

The support-bundle half (``COLLECTION_PROFILES``, ``pack_bundle`` / ``unpack_bundle`` /
``render_bundle``, ``redact_diagnostic_text``) is device-output handling with no network code.
Collection itself is done by the worker through the adapters.

Everything the operator can request is an allow-listed command in ``COLLECTION_PROFILES``; no
API accepts a command string, so this cannot be used as a remote CLI.
"""
from __future__ import annotations

import gzip
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.adapters.base import CollectSpec
from app.services.config_text import SECRET_MASK, redact_line

SEVERITIES = ("critical", "warning", "info")
_RANK = {name: index for index, name in enumerate(SEVERITIES)}

# Data older than this is called stale. Discovery runs when an AP is imported/re-probed and on
# demand, not on a schedule, so "stale" is common and is information, not an alarm.
STALE_AFTER = timedelta(hours=24)
UNREACHABLE_STATUSES = {"unreachable", "error", "identity_mismatch"}

# Words in a reboot-cause line that point at something other than an operator or power event.
# This is wording matching on two samples, not a vendor-documented list; it only decides how
# prominently the (always quoted) line is shown.
_UNEXPECTED_REBOOT = re.compile(
    r"(?i)\b(?:crash(?:ed)?|panic|watchdog|kernel|oops|exception|assert(?:ion)?|out of memory|oom|fault|"
    r"segfault|fatal|hung)\b"
)
_EXPECTED_REBOOT = re.compile(r"(?i)\b(?:user reboot|power loss|power cycle|cold hw reset|upgrade|image upgrade)\b")
_UPTIME_PART = re.compile(r"(\d+)\s*(day|hour|minute|second)s?", re.IGNORECASE)
_UNIT_SECONDS = {"day": 86400, "hour": 3600, "minute": 60, "second": 1}


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    evidence: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def uptime_seconds(text: str | None) -> int | None:
    """"3 days 7 hours 21 minutes 14 seconds" -> seconds; None when nothing parses."""
    if not text:
        return None
    parts = _UPTIME_PART.findall(text)
    if not parts:
        return None
    return sum(int(number) * _UNIT_SECONDS[unit.lower()] for number, unit in parts)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _age_text(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 3600:
        return f"{max(seconds // 60, 1)} minute(s)"
    if seconds < 172800:
        return f"{seconds // 3600} hour(s)"
    return f"{seconds // 86400} day(s)"


def health_findings(
    *,
    status: str | None,
    last_error: str | None,
    last_seen_at: datetime | None,
    identity: dict | None,
    assessment_status: str | None = None,
    assessment_reason: str | None = None,
    backup_enabled: bool = True,
    backup_state: str | None = None,
    backup_message: str | None = None,
    has_trusted_protocol: bool = True,
    now: datetime | None = None,
) -> list[Finding]:
    """Everything worth a look for one access point, most severe first. Pure; no I/O."""
    now = _aware(now) or datetime.now(timezone.utc)
    identity = identity if isinstance(identity, dict) else {}
    findings: list[Finding] = []

    def add(code: str, severity: str, title: str, detail: str, evidence: str | None = None) -> None:
        findings.append(Finding(code, severity, title, detail, evidence))

    # --- reachability and data freshness (the manager's own knowledge) ---------------------------
    if status in UNREACHABLE_STATUSES:
        add(
            f"ap_{status}",
            "critical",
            {
                "unreachable": "The manager cannot reach this AP",
                "error": "The last operation on this AP failed",
                "identity_mismatch": "This AP presented a different identity than the one you trusted",
            }[status],
            (last_error or "No error detail was stored.")
            + (
                " Do not re-trust it until you know why the identity changed."
                if status == "identity_mismatch"
                else ""
            ),
            f"status = {status}",
        )
    elif status == "awaiting_trust":
        add(
            "ap_awaiting_trust",
            "warning",
            "This AP is waiting for you to trust its identity",
            "Nothing can be collected or changed until its TLS/SSH identity is approved on the Access Points page.",
            "status = awaiting_trust",
        )
    seen = _aware(last_seen_at)
    if seen is None:
        add("never_seen", "warning", "The manager has never read this AP", "No successful contact is recorded.")
    elif now - seen > STALE_AFTER:
        add(
            "stale_data",
            "info",
            f"Facts about this AP are {_age_text(now - seen)} old",
            "Discovery runs on import, re-probe and on demand, not on a schedule. Re-run discovery before relying "
            "on the values below.",
            f"last successful contact {seen.isoformat(timespec='minutes')}",
        )
    if not has_trusted_protocol and status not in {"awaiting_trust", "identity_mismatch"}:
        add(
            "no_trusted_protocol",
            "warning",
            "No management protocol is trusted for this AP",
            "Collection and backups need a trusted REST or SSH identity.",
        )

    # --- what the AP says about itself ------------------------------------------------------------
    if identity:
        if identity.get("factory_default") is True:
            add(
                "factory_default",
                "info",
                "The AP reports it is in factory-default state",
                "Expected for a new unit. If this AP was configured before, its configuration has been lost.",
                "Factory Default Status = TRUE",
            )
        if identity.get("config_sync") is False:
            add(
                "config_sync_false",
                "warning",
                "The cluster reports configuration is not synchronized",
                "Members of an Instant cluster should hold the same configuration. Check "
                "the virtual controller and the other members before making changes.",
                "Config Sync Status = FALSE",
            )
        if identity.get("config_dirty") is True:
            add(
                "config_dirty",
                "info",
                "The AP reports uncommitted configuration (Configuration Dirty)",
                "The meaning of this flag has not been confirmed on more than one device; treat it as a "
                "prompt to compare the running configuration with the last backup.",
                "Configuration Dirty = enable",
            )
        reboot = identity.get("reboot_cause")
        if isinstance(reboot, str) and reboot.strip():
            if _UNEXPECTED_REBOOT.search(reboot):
                add(
                    "unexpected_reboot",
                    "warning",
                    "The last reboot cause may be a fault rather than an operator or power event",
                    "The wording below matched a crash/watchdog/fault keyword. Collect a support bundle before "
                    "the AP reboots again so the evidence is kept.",
                    f"Reboot cause: {reboot.strip()[:200]}",
                )
            elif not _EXPECTED_REBOOT.search(reboot):
                add(
                    "reboot_cause_unrecognized",
                    "info",
                    "The AP reports a reboot cause the manager does not recognize",
                    "Shown as the AP wrote it; judge it yourself.",
                    f"Reboot cause: {reboot.strip()[:200]}",
                )
        seconds = uptime_seconds(identity.get("uptime"))
        if seconds is not None and seconds < 3600:
            add(
                "recent_reboot",
                "info",
                "The AP restarted less than an hour ago",
                "Radios and cluster membership can take several minutes to settle after a restart.",
                f"AP uptime: {identity.get('uptime')}",
            )
        image_state = identity.get("image_server_state")
        if isinstance(image_state, str) and image_state.strip().lower() == "error":
            message = identity.get("image_server_message")
            add(
                "image_server_error",
                "info",
                "The AP reports an image-server error",
                "On a factory-fresh sample this read 'error / payload_empty' with no upgrade configured, so on "
                "its own it is not evidence of a problem. It matters if you are upgrading firmware.",
                "Image Server State = error" + (f", message = {message}" if message else ""),
            )
        swarm = identity.get("swarm_state")
        if isinstance(swarm, str) and swarm.strip() and swarm.strip() != "swarm_config_sync_complete":
            add(
                "swarm_state_unexpected",
                "info",
                "The cluster reports a state other than 'swarm_config_sync_complete'",
                "Only one state value has been seen on real hardware (swarm_config_sync_complete on a healthy "
                "conductor), so any other value is shown rather than judged.",
                f"AP swarm state = {swarm.strip()}",
            )

    # --- compatibility and backups (the manager's own knowledge) ---------------------------------
    if assessment_status and assessment_status not in {"supported", "common_profile_not_validated"}:
        severity = "warning" if assessment_status in {
            "firmware_below_minimum",
            "catalog_refresh_required",
            "externally_managed",
            "model_unknown",
        } else "info"
        add(
            f"platform_{assessment_status}",
            severity,
            "Changes through the manager are blocked or limited for this AP",
            assessment_reason or assessment_status.replace("_", " "),
            f"compatibility = {assessment_status}",
        )
    if backup_enabled and backup_state == "failing":
        add(
            "backup_failing",
            "warning",
            "Scheduled backups of this AP are failing",
            backup_message or "See the Backups page for the last error.",
            "backup state = failing",
        )
    elif backup_enabled and backup_state == "overdue":
        add(
            "backup_overdue",
            "warning",
            "The scheduled backup of this AP is overdue",
            "The last successful backup is older than twice the schedule interval and no failure was recorded. "
            "Check that the worker is running (Dashboard -> backup scheduler).",
            "backup state = overdue",
        )
    elif backup_enabled and backup_state == "never":
        add(
            "backup_never",
            "info",
            "This AP has never been backed up",
            "Take a backup before any change.",
            "backup state = never",
        )

    findings.sort(key=lambda item: _RANK.get(item.severity, 99))
    return findings


def worst_severity(findings: list[Finding]) -> str:
    return findings[0].severity if findings else "ok"


# ---------------------------------------------------------------------------------------------
# Collection profiles (allow-list)
# ---------------------------------------------------------------------------------------------


CollectCommand = CollectSpec


MIB = 1024 * 1024
_QUICK = 20.0

SNAPSHOT_COMMANDS: tuple[CollectCommand, ...] = tuple(
    CollectCommand(command, _QUICK, 2 * MIB)
    for command in (
        "show version",
        "show about",
        "show summary",
        "show aps",
        "show ap-env",
        "show swarm state",
        "show clock",
        "show cpu",
        "show memory",
        "show image",
        "show fault",
        "show config-status",
        "show radio-mode-history",
        "show network",
        "show ip interface brief",
        "show country-codes",
    )
)
TECH_SUPPORT_COMMANDS: tuple[CollectCommand, ...] = (
    CollectCommand("show tech-support", 240.0, 24 * MIB, heavy=True),
    CollectCommand("show tech-support supplemental", 240.0, 24 * MIB, heavy=True),
)

COLLECTION_PROFILES: dict[str, dict[str, Any]] = {
    "snapshot": {
        "label": "Quick snapshot",
        "description": "Version, summary, cluster, CPU/memory, image, networks, addresses, faults and recent radio-mode changes. "
        "Fast (seconds) and small.",
        "commands": SNAPSHOT_COMMANDS,
    },
    "full": {
        "label": "Full support bundle",
        "description": "The quick snapshot plus `show tech-support` and `show tech-support supplemental`, which "
        "is what Aruba/HPE support usually asks for. Slow (minutes) and large; the AP may be busy meanwhile.",
        "commands": SNAPSHOT_COMMANDS + TECH_SUPPORT_COMMANDS,
    },
}

# One bundle never stores more than this many bytes of device output in total, and one collection never
# keeps the worker (which runs one job at a time) busy for longer than this many seconds.
MAX_BUNDLE_BYTES = 40 * MIB
MAX_COLLECT_SECONDS = 600


def profile_commands(profile: str) -> tuple[CollectCommand, ...]:
    try:
        return COLLECTION_PROFILES[profile]["commands"]
    except KeyError:
        raise ValueError(f"unknown diagnostics profile: {profile}") from None


def profile_catalog() -> list[dict[str, Any]]:
    return [
        {
            "profile": name,
            "label": spec["label"],
            "description": spec["description"],
            "commands": [item.command for item in spec["commands"]],
            "slow": any(item.heavy for item in spec["commands"]),
        }
        for name, spec in COLLECTION_PROFILES.items()
    ]


# ---------------------------------------------------------------------------------------------
# Bundle container (gzip of JSON, then encrypted by the caller)
# ---------------------------------------------------------------------------------------------

BUNDLE_FORMAT = 1


def command_summary(sections: list[dict]) -> list[dict]:
    """Per-command metadata (no output) for listings and the bundle row."""
    return [
        {
            "command": item["command"],
            "status": item["status"],
            "bytes": item.get("bytes", 0),
            "seconds": item.get("seconds"),
            "message": item.get("message"),
        }
        for item in sections
    ]


def bundle_state(sections: list[dict]) -> str:
    """complete = every command produced output; partial = something failed, was cut, or was skipped."""
    return "complete" if sections and all(item["status"] == "ok" for item in sections) else "partial"


def pack_bundle(*, meta: dict, sections: list[dict]) -> bytes:
    document = {"format": BUNDLE_FORMAT, "meta": meta, "sections": sections}
    raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return gzip.compress(raw, compresslevel=6, mtime=0)


def unpack_bundle(blob: bytes, *, max_bytes: int = 4 * MAX_BUNDLE_BYTES) -> dict:
    """Decompress with a hard ceiling so a corrupted/hostile blob cannot exhaust memory."""
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("diagnostic bundle expands beyond the safety limit")
    document = json.loads(raw.decode("utf-8"))
    if document.get("format") != BUNDLE_FORMAT or not isinstance(document.get("sections"), list):
        raise ValueError("unsupported diagnostic bundle format")
    return document


# ---------------------------------------------------------------------------------------------
# Masking for sharing
# ---------------------------------------------------------------------------------------------

# Private keys only (certificates are public and support wants them). An unterminated block - output cut at
# a size cap - is masked to the end of the text rather than left exposed.
_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY|ENCRYPTED)[A-Z0-9 ]{0,40}-----.*?(?:-----END [^\n]{0,80}-----|\Z)", re.S
)
# "Conductor Key  :abc", "RADIUS key hash: abc", "password = abc": a secret-ish word, at most 40 characters
# of label, a ':' or '=', then the value. Everything after the separator is masked. The label part is
# bounded and contains no separator, so matching stays linear on multi-megabyte output.
_KEYED = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:key|hash|passwd|password|passphrase|secret|psk|token|community|credential)"
    r"(?![A-Za-z0-9])[^:=\n]{0,40}[:=][ \t]*(?=\S)"
)
# Long opaque strings: hex digests/keys and base64 blobs. MACs, serials, IPs and versions are shorter.
_LONG_HEX = re.compile(r"\b[0-9A-Fa-f]{32,}\b")
_LONG_B64 = re.compile(r"(?<![\w/+=])[A-Za-z0-9+/]{40,}={0,2}(?![\w/+=])")


def redact_diagnostic_text(text: str) -> tuple[str, int]:
    """Best-effort masking of secrets in device diagnostics. Returns (text, number of lines changed).

    Support output is large and free-form, so this CANNOT be proven complete. It removes PEM
    blocks, masks the value of any "<...key|hash|password|secret|psk|token|community...>: value"
    line, applies the same per-line rules used for configuration diffs, and masks long hex/base64
    strings. It deliberately leaves MAC addresses, serial numbers, IP addresses and SSID names in
    place because support needs them. Read the result before sending it anywhere.
    """
    changed = 0

    def pem(match: re.Match) -> str:
        nonlocal changed
        changed += match.group(0).count("\n") + 1
        return f"-----BEGIN {SECRET_MASK}-----\n-----END {SECRET_MASK}-----"

    text = _PEM_BLOCK.sub(pem, text)
    out: list[str] = []
    for line in text.splitlines():
        new = redact_line(line)
        match = _KEYED.search(new)
        if match and not new[match.end():].startswith(SECRET_MASK):
            new = new[: match.end()] + SECRET_MASK
        new = _LONG_HEX.sub(SECRET_MASK, new)
        new = _LONG_B64.sub(SECRET_MASK, new)
        if new != line:
            changed += 1
        out.append(new)
    return "\n".join(out), changed


def render_bundle(document: dict, *, masked: bool) -> str:
    """One readable text file for a whole bundle. ``masked`` applies ``redact_diagnostic_text`` per section."""
    meta = document.get("meta") or {}
    lines = [
        "ARUBA STANDALONE MANAGER - DIAGNOSTIC BUNDLE",
        f"access point : {meta.get('ap_name') or '-'} ({meta.get('ap_address') or '-'})",
        f"model / fw   : {meta.get('model') or '-'} / {meta.get('firmware_version') or '-'}",
        f"collected    : {meta.get('collected_at') or '-'}",
        f"profile      : {meta.get('profile') or '-'}   protocol: {meta.get('protocol') or '-'}",
        "masking      : "
        + (
            "BEST EFFORT. Secrets may remain; read before sharing. MACs, serials, IPs and SSID names are NOT masked."
            if masked
            else "NONE. This file contains whatever the AP printed, including secrets. Handle as confidential."
        ),
        "",
    ]
    for section in document["sections"]:
        output = section.get("output") or ""
        if masked:
            output, _ = redact_diagnostic_text(output)
        note = f" - {section['message']}" if section.get("message") else ""
        lines.append(f"===== {section['command']}  [{section['status']}, {section.get('bytes', len(output))} bytes{note}] =====")
        lines.append(output)
        lines.append("")
    return "\n".join(lines)
