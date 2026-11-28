"""Storing firmware images, handing one to the firmware server for one AP, and tidying up (disk and database; the pure rules are in firmware.py).

Images are stored under the firmware directory as <id>.bin with no path ever taken from a request. The upload is streamed to a ".part" file while its
SHA-256 is computed, so an image never sits in memory; it is checked against size limits and free disk before it is accepted; an identical image
(same SHA-256) is refused as a duplicate; and a failed upload leaves nothing behind.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import AsyncIterator

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.models import FirmwareImage, Job, new_id
from app.services.firmware import FirmwareError, NoSpace, TooLarge, clean_filename, clean_metadata, new_token
from app.settings import get_settings

_HOST_OK = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")


class DuplicateImage(FirmwareError):
    status = 409

    def __init__(self, existing: FirmwareImage) -> None:
        super().__init__(f"this exact image is already in the library as {existing.filename} ({existing.version})")
        self.existing = existing


class ImageInUse(FirmwareError):
    status = 409


def images_dir() -> Path:
    path = get_settings().firmware_dir / "images"
    path.mkdir(parents=True, exist_ok=True)
    return path


def tokens_dir() -> Path:
    path = get_settings().firmware_tokens_dir
    path.mkdir(parents=True, exist_ok=True)
    return path


def image_path(image: FirmwareImage) -> Path:
    return images_dir() / f"{image.id}.bin"


def library_bytes(db: Session) -> int:
    return int(db.scalar(select(func.coalesce(func.sum(FirmwareImage.size_bytes), 0))) or 0)


async def store_upload(db: Session, chunks: AsyncIterator[bytes], *, filename: str, ap_class: str | None, version: str | None, build: str | None,
                       notes: str | None, uploader: str | None) -> FirmwareImage:
    cfg = get_settings()
    name = clean_filename(filename)
    meta = clean_metadata(filename=name, ap_class=ap_class, version=version, build=build, notes=notes)
    directory = images_dir()
    free = shutil.disk_usage(directory).free
    if free < cfg.firmware_min_free_bytes:
        raise NoSpace(f"not enough free disk space on the firmware volume ({free // 2**20} MiB free; at least {cfg.firmware_min_free_bytes // 2**20} MiB must stay free)")
    already = library_bytes(db)
    image_id = new_id()
    part = directory / f".incoming-{image_id}.part"
    digest = hashlib.sha256()
    size = 0
    try:
        with part.open("wb") as handle:
            async for chunk in chunks:
                if not chunk:
                    continue
                size += len(chunk)
                if size > cfg.firmware_max_bytes:
                    raise TooLarge(f"the file is larger than the {cfg.firmware_max_bytes // 2**20} MiB limit for one image")
                if already + size > cfg.firmware_max_total_bytes:
                    raise NoSpace(f"the library would exceed its {cfg.firmware_max_total_bytes // 2**30} GiB limit: delete an image you no longer need")
                if size > max(free - cfg.firmware_min_free_bytes, 0):
                    raise NoSpace("not enough free disk space for this file")
                digest.update(chunk)
                await run_in_threadpool(handle.write, chunk)
        if size == 0:
            raise FirmwareError("the file is empty")
        sha = digest.hexdigest()
        existing = db.scalar(select(FirmwareImage).where(FirmwareImage.sha256 == sha))
        if existing is not None:
            raise DuplicateImage(existing)
        final = directory / f"{image_id}.bin"
        os.replace(part, final)
        os.chmod(final, 0o640)
        image = FirmwareImage(id=image_id, filename=name, size_bytes=size, sha256=sha, uploaded_by=uploader, **meta)
        db.add(image)
        db.flush()
        return image
    finally:
        part.unlink(missing_ok=True)


def delete_image(db: Session, image: FirmwareImage) -> None:
    for job in db.scalars(select(Job).where(Job.job_type == "firmware_upgrade", Job.status.in_(("queued", "running")))):
        if (job.payload or {}).get("image_id") == image.id:
            raise ImageInUse("an upgrade that uses this image is queued or running")
    path = image_path(image)
    db.delete(image)
    db.flush()
    path.unlink(missing_ok=True)


def server_status() -> dict:
    """Whether upgrades can be started: the address the APs use must be configured."""
    cfg = get_settings()
    host = cfg.firmware_public_host.strip()
    if not host:
        return {"ready": False, "host": None, "port": cfg.firmware_port, "reason": "the address the APs use to reach this server is not configured (FIRMWARE_PUBLIC_HOST); the installer sets it on a new VM"}
    if not _HOST_OK.match(host):
        return {"ready": False, "host": None, "port": cfg.firmware_port, "reason": "FIRMWARE_PUBLIC_HOST is not a plain address or host name"}
    return {"ready": True, "host": host, "port": cfg.firmware_port, "reason": None}


def create_token(image: FirmwareImage, ap_address: str, *, now: float | None = None) -> str:
    """Write the one-time token file the firmware server reads. It names the image by id, never by a path, and expires."""
    cfg = get_settings()
    token = new_token()
    stamp = time.time() if now is None else now
    body = {"file": f"{image.id}.bin", "size": image.size_bytes, "sha256": image.sha256, "name": image.filename, "ap": ap_address, "created": stamp, "expires": stamp + cfg.firmware_token_minutes * 60}
    path = tokens_dir() / f"{token}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(body), encoding="utf-8")
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)
    return token


def read_progress(token: str) -> dict | None:
    try:
        return json.loads((tokens_dir() / f"{token}.status").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def revoke_token(token: str) -> None:
    for suffix in (".json", ".status", ".status.tmp", ".tmp"):
        (tokens_dir() / f"{token}{suffix}").unlink(missing_ok=True)


def purge_expired_tokens(now: float | None = None) -> int:
    limit = (time.time() if now is None else now) - 3600
    removed = 0
    for path in tokens_dir().glob("*.json"):
        try:
            if json.loads(path.read_text(encoding="utf-8")).get("expires", 0) < limit:
                revoke_token(path.stem)
                removed += 1
        except (OSError, ValueError):
            continue
    return removed


def download_url(token: str, image: FirmwareImage) -> str:
    status = server_status()
    if not status["ready"]:
        raise FirmwareError(status["reason"])
    return f"http://{status['host']}:{status['port']}/fw/{token}/{image.filename}"
