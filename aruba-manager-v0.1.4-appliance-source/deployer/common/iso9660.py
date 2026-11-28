#!/usr/bin/env python3
"""Create a minimal ISO-9660 image containing deployment configuration files.

The implementation uses only the Python standard library so the Linux deployer
has no runtime package dependency.  The Windows deployer contains an equivalent
PowerShell implementation.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import re
import struct
from pathlib import Path
from typing import Iterable

SECTOR = 2048
ISO_NAME_RE = re.compile(r"^[A-Z0-9_]{1,8}(?:\.[A-Z0-9_]{1,3})?$", re.ASCII)


def _both16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def _recording_date(now: dt.datetime) -> bytes:
    now = now.astimezone(dt.timezone.utc)
    return bytes(
        [
            now.year - 1900,
            now.month,
            now.day,
            now.hour,
            now.minute,
            now.second,
            0,
        ]
    )


def _volume_date(now: dt.datetime) -> bytes:
    now = now.astimezone(dt.timezone.utc)
    return now.strftime("%Y%m%d%H%M%S").encode("ascii") + b"00\x00"


def _directory_record(
    *, extent: int, size: int, identifier: bytes, is_directory: bool, now: dt.datetime
) -> bytes:
    identifier_length = len(identifier)
    length = 33 + identifier_length + (1 if identifier_length % 2 == 0 else 0)
    record = bytearray(length)
    record[0] = length
    record[1] = 0
    record[2:10] = _both32(extent)
    record[10:18] = _both32(size)
    record[18:25] = _recording_date(now)
    record[25] = 0x02 if is_directory else 0x00
    record[26] = 0
    record[27] = 0
    record[28:32] = _both16(1)
    record[32] = identifier_length
    record[33 : 33 + identifier_length] = identifier
    return bytes(record)


def _normalise_iso_name(name: str) -> str:
    candidate = name.upper()
    if not ISO_NAME_RE.fullmatch(candidate):
        raise ValueError(
            f"{name!r} is not an ISO level-1 8.3 filename; use A-Z, 0-9 and underscore"
        )
    return candidate


def create_iso(output: Path, files: Iterable[tuple[str, bytes]], volume_id: str = "ARUBACFG") -> None:
    entries: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    for raw_name, payload in files:
        name = _normalise_iso_name(raw_name)
        versioned = f"{name};1"
        if versioned in seen:
            raise ValueError(f"duplicate ISO filename: {name}")
        seen.add(versioned)
        entries.append((versioned, bytes(payload)))
    if not entries:
        raise ValueError("at least one file is required")

    volume = re.sub(r"[^A-Z0-9_]", "_", volume_id.upper())[:32] or "ARUBACFG"
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    pvd_sector = 16
    terminator_sector = 17
    path_l_sector = 18
    path_m_sector = 19
    root_sector = 20
    next_sector = 21

    file_layout: list[tuple[str, bytes, int]] = []
    for name, payload in entries:
        file_layout.append((name, payload, next_sector))
        next_sector += max(1, math.ceil(len(payload) / SECTOR))
    total_sectors = next_sector

    root_records = bytearray()
    root_records += _directory_record(
        extent=root_sector, size=SECTOR, identifier=b"\x00", is_directory=True, now=now
    )
    root_records += _directory_record(
        extent=root_sector, size=SECTOR, identifier=b"\x01", is_directory=True, now=now
    )
    for name, payload, extent in file_layout:
        root_records += _directory_record(
            extent=extent,
            size=len(payload),
            identifier=name.encode("ascii"),
            is_directory=False,
            now=now,
        )
    if len(root_records) > SECTOR:
        raise ValueError("root directory exceeds one sector")
    root_directory = bytes(root_records).ljust(SECTOR, b"\x00")

    # One-entry path table for the root directory.
    path_l = bytearray(10)
    path_l[0] = 1
    path_l[1] = 0
    path_l[2:6] = struct.pack("<I", root_sector)
    path_l[6:8] = struct.pack("<H", 1)
    path_l[8] = 0
    path_l[9] = 0
    path_m = bytearray(10)
    path_m[0] = 1
    path_m[1] = 0
    path_m[2:6] = struct.pack(">I", root_sector)
    path_m[6:8] = struct.pack(">H", 1)
    path_m[8] = 0
    path_m[9] = 0

    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"ARUBA MANAGER".ljust(32, b" ")
    pvd[40:72] = volume.encode("ascii").ljust(32, b" ")
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(SECTOR)
    pvd[132:140] = _both32(len(path_l))
    pvd[140:144] = struct.pack("<I", path_l_sector)
    pvd[144:148] = struct.pack("<I", 0)
    pvd[148:152] = struct.pack(">I", path_m_sector)
    pvd[152:156] = struct.pack(">I", 0)
    pvd[156 : 156 + 34] = _directory_record(
        extent=root_sector, size=SECTOR, identifier=b"\x00", is_directory=True, now=now
    )
    pvd[190:318] = b"ARUBA MANAGER APPLIANCE".ljust(128, b" ")
    pvd[318:446] = b"OPENAI".ljust(128, b" ")
    pvd[446:574] = b"ARUBA MANAGER V0.1.4".ljust(128, b" ")
    pvd[574:702] = b"".ljust(128, b" ")
    pvd[702:739] = b"README".ljust(37, b" ")
    pvd[739:776] = b"".ljust(37, b" ")
    pvd[776:813] = b"".ljust(37, b" ")
    stamp = _volume_date(now)
    pvd[813:830] = stamp
    pvd[830:847] = stamp
    pvd[847:864] = b"0" * 16 + b"\x00"
    pvd[864:881] = stamp
    pvd[881] = 1

    terminator = bytearray(SECTOR)
    terminator[0] = 255
    terminator[1:6] = b"CD001"
    terminator[6] = 1

    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix(output.suffix + ".tmp")
    with temp.open("wb") as handle:
        handle.write(b"\x00" * (16 * SECTOR))
        handle.write(pvd)
        handle.write(terminator)
        handle.write(bytes(path_l).ljust(SECTOR, b"\x00"))
        handle.write(bytes(path_m).ljust(SECTOR, b"\x00"))
        handle.write(root_directory)
        for _name, payload, _extent in file_layout:
            handle.write(payload)
            padding = (-len(payload)) % SECTOR
            if padding:
                handle.write(b"\x00" * padding)
        handle.flush()
        os.fsync(handle.fileno())
    temp.replace(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--volume-id", default="ARUBACFG")
    args = parser.parse_args()
    document = json.loads(args.config.read_text(encoding="utf-8"))
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    create_iso(args.output, [("ARUBA.CFG", payload)], args.volume_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
