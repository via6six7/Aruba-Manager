"""The firmware image library and the checks that come before an upgrade (pure functions; the worker owns the AP session).

What was seen on a real AP-325 (AOS 10.4.1.9, 2026-11-22), read-only:
  `upgrade-image ?`   ->  "<url>  ftp/tftp/http URL syntax"            (the AP FETCHES the image from a URL; https is not listed)
  `show image version` -> Primary/Backup Partition, build time, "10.4.1.9_93201 LSR (Digitally Signed - Production Build)", "AP Images Classes: Hercules"
  `show upgrade info`  -> "swarm upgrade status" table (Status image-ok, Image Info From Seed, Error Detail none) and Auto reboot / Switch Partition lines
What has NOT been seen: an upgrade actually running. The upgrade path here is built from those reads and tested against an imitation AP.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any

VERSION_RE = re.compile(r"^\d+(?:\.\d+){2,3}$")
# Aruba Instant / AOS 10 image file names look like ArubaInstant_<Class>_<version>_<build> (optionally with an extension). Anything that
# does not match is accepted only with the class and version typed in, never guessed.
_NAME_RE = re.compile(r"^(?:Aruba|HPE)?[_-]?(?:Instant|AOS10|AOS-10)?_?(?P<cls>[A-Za-z][A-Za-z0-9]{2,24})_(?P<ver>\d+(?:\.\d+){2,3})_(?P<build>\d{3,7})(?:\.[A-Za-z0-9]{1,6})?$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_CLASS = re.compile(r"^[A-Za-z][A-Za-z0-9]{2,24}$")
MAX_NOTES = 500


class FirmwareError(ValueError):
    """Not acceptable; the message is safe to show. ``status`` is the HTTP status to answer with."""

    status = 422


class TooLarge(FirmwareError):
    status = 413


class NoSpace(FirmwareError):
    status = 507


def parse_image_name(filename: str) -> dict[str, str | None]:
    """Class, version and build read from a file name, or Nones. Never invents a value."""
    match = _NAME_RE.match(filename or "")
    if not match:
        return {"ap_class": None, "version": None, "build": None}
    return {"ap_class": match.group("cls"), "version": match.group("ver"), "build": match.group("build")}


def clean_filename(name: Any) -> str:
    text = str(name or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    if not _SAFE_NAME.match(text):
        raise FirmwareError("file name: letters, digits and . _ - only (up to 128 characters), starting with a letter or digit")
    return text


def clean_metadata(*, filename: str, ap_class: Any, version: Any, build: Any = None, notes: Any = None) -> dict[str, Any]:
    guessed = parse_image_name(filename)
    cls = str(ap_class or guessed["ap_class"] or "").strip()
    ver = str(version or guessed["version"] or "").strip()
    if not _SAFE_CLASS.match(cls):
        raise FirmwareError("AP class is needed (for example Hercules): the file name did not state one, so type it in")
    if not VERSION_RE.match(ver):
        raise FirmwareError("version is needed in the form 10.4.1.9: the file name did not state one, so type it in")
    text = str(notes or "").strip()
    if len(text) > MAX_NOTES or any(ord(c) < 32 and c not in "\n\t" for c in text):
        raise FirmwareError(f"notes: up to {MAX_NOTES} characters of plain text")
    build_text = str(build or guessed["build"] or "").strip() or None
    if build_text is not None and not re.fullmatch(r"\d{1,8}", build_text):
        raise FirmwareError("build: digits only")
    return {"ap_class": cls, "version": ver, "build": build_text, "notes": text or None}


def version_tuple(value: str | None) -> tuple[int, ...] | None:
    if not value or not VERSION_RE.match(value):
        return None
    return tuple(int(p) for p in value.split("."))


def compare_versions(running: str | None, target: str | None) -> str:
    """'newer' (target is newer than running), 'same', 'older' (a downgrade) or 'unknown'."""
    a, b = version_tuple(running), version_tuple(target)
    if a is None or b is None:
        return "unknown"
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return "same" if a == b else ("newer" if b > a else "older")


_PAIR = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ()/_.-]*?)\s*:\s*(.*?)\s*$")


def parse_image_version(text: str) -> dict[str, Any]:
    """`show image version` -> {"primary": {...}, "backup": {...}|None, "classes": [...]} from the lines the AP printed; nothing guessed."""
    pairs: dict[str, str] = {}
    classes: list[str] = []
    in_classes = False
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("ap images classes"):
            in_classes = True
            continue
        if in_classes:
            if set(line) <= {"-"} or line.lower() == "class":
                continue
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{2,24}", line):
                classes.append(line)
            continue
        match = _PAIR.match(line)
        if match:
            pairs[match.group(1).strip().lower()] = match.group(2)

    def side(prefix: str) -> dict[str, Any] | None:
        build = pairs.get(f"{prefix} partition build version")
        if build is None or build.strip().lower() in {"null", "", "none"}:
            return None
        version = re.match(r"(\d+(?:\.\d+){2,3})(?:_(\d+))?\s*(.*)$", build.strip())
        return {
            "partition": pairs.get(f"{prefix} partition"),
            "build_time": pairs.get(f"{prefix} partition build time"),
            "version": version.group(1) if version else None,
            "build": version.group(2) if version else None,
            "flavor": (version.group(3) or None) if version else None,
            "raw": build.strip()[:120],
        }

    return {"primary": side("primary"), "backup": side("backup"), "classes": classes}


def parse_upgrade_info(text: str) -> dict[str, Any]:
    """`show upgrade info` -> the per-AP status rows and the settings lines. Column positions come from the header the AP printed."""
    rows: list[dict[str, str]] = []
    settings: dict[str, str] = {}
    header: list[tuple[str, int]] | None = None
    lines = (text or "").splitlines()
    for index, raw in enumerate(lines):
        if re.match(r"^\s*Mac\s{2,}IP Address", raw):
            starts = [(m.group(0).strip(), m.start()) for m in re.finditer(r"\S+(?: \S+)*", raw)]
            header = starts
            continue
        if header and raw.strip() and not set(raw.strip()) <= {"-", " "}:
            if _PAIR.match(raw) and ":" in raw and not re.match(r"^\s*[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\s", raw):
                header = None
            else:
                cells = {}
                for i, (name, start) in enumerate(header):
                    end = header[i + 1][1] if i + 1 < len(header) else len(raw)
                    cells[name] = raw[start:end].strip()
                rows.append(cells)
                continue
        match = _PAIR.match(raw)
        if match and not re.match(r"^\s*[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\s", raw):
            settings[match.group(1).strip().lower()] = match.group(2)
    return {"rows": rows, "settings": settings}


@dataclass
class Check:
    code: str
    severity: str          # "block" | "warn" | "ok"
    text: str


def upgrade_checks(*, image: dict[str, Any], running: dict[str, Any] | None, writable: bool, writable_reason: str | None, online: bool,
                   has_backup: bool, server_ready: bool, server_reason: str | None) -> list[Check]:
    """Everything that is checked per AP before an upgrade may start. A 'block' stops it for that AP; a 'warn' needs the person's say-so."""
    out: list[Check] = []
    if not writable:
        out.append(Check("not_writable", "block", writable_reason or "this AP cannot be written to"))
    if not online:
        out.append(Check("not_online", "block", "the AP is not online"))
    if not server_ready:
        out.append(Check("no_server", "block", server_reason or "the firmware server is not configured"))
    if not has_backup:
        out.append(Check("no_backup", "warn", "no configuration backup exists yet; one is taken first, and the upgrade stops if that fails"))
    if running is None or not running.get("primary"):
        out.append(Check("no_reading", "warn", "the AP's running image has not been read: use Read images first. The class cannot be checked."))
    else:
        classes = running.get("classes") or []
        if classes and image["ap_class"] not in classes:
            out.append(Check("class_mismatch", "block", f"this image is for class {image['ap_class']} but the AP reports {', '.join(classes)}"))
        elif not classes:
            out.append(Check("class_unknown", "warn", "the AP did not report its image class, so the class could not be checked"))
        relation = compare_versions(running["primary"].get("version"), image["version"])
        if relation == "same":
            out.append(Check("same_version", "block", f"the AP already runs {image['version']}"))
        elif relation == "older":
            out.append(Check("downgrade", "warn", f"this is a DOWNGRADE from {running['primary'].get('version')} to {image['version']}; configuration written by a newer release may not load"))
        elif relation == "unknown":
            out.append(Check("version_unknown", "warn", "the running version could not be compared"))
    return out


def new_token() -> str:
    return secrets.token_urlsafe(32)
