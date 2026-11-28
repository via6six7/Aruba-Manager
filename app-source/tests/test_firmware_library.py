"""The firmware library: streamed storage with limits, duplicates, tokens, deletion. No AP and no network involved."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time

import pytest
from sqlalchemy import select

from app.models import FirmwareImage, Job
from app.services import firmware_library as lib
from app.services.firmware import FirmwareError, NoSpace, TooLarge


async def chunks(*parts):
    for part in parts:
        yield part


def store(db, data: bytes | list, *, filename="ArubaInstant_Hercules_10.6.0.1_95000", **over):
    parts = data if isinstance(data, list) else [data[i:i + 65536] for i in range(0, len(data), 65536)] or [b""]
    args = dict(filename=filename, ap_class=None, version=None, build=None, notes=None, uploader=None)
    return asyncio.run(lib.store_upload(db, chunks(*parts), **{**args, **over}))


def test_an_upload_is_stored_hashed_and_described(isolated_db, fw_env):
    data = os.urandom(300_000)
    image = store(isolated_db, data, notes=" first image ")
    isolated_db.commit()
    assert (image.ap_class, image.version, image.build, image.notes, image.size_bytes) == ("Hercules", "10.6.0.1", "95000", "first image", 300_000)
    assert image.sha256 == hashlib.sha256(data).hexdigest()
    path = lib.image_path(image)
    assert path.read_bytes() == data and oct(path.stat().st_mode & 0o777) == "0o640" and path.name == f"{image.id}.bin"
    assert list(path.parent.glob(".incoming-*")) == []


def test_the_bytes_never_have_to_fit_in_memory_at_once(isolated_db, fw_env):
    image = store(isolated_db, [b"a" * 1024] * 3000)                    # 3 MiB delivered as 3000 small pieces
    assert image.size_bytes == 3_072_000


def test_a_file_over_the_per_image_limit_is_refused_and_leaves_nothing_behind(isolated_db, fw_env):
    with pytest.raises(TooLarge):
        store(isolated_db, b"x" * (4 * 1024 * 1024 + 1))
    assert list(lib.images_dir().iterdir()) == [] and isolated_db.scalar(select(FirmwareImage)) is None


def test_the_whole_library_has_a_size_limit_too(isolated_db, fw_env):
    store(isolated_db, os.urandom(3_500_000), filename="ArubaInstant_Hercules_10.6.0.1_95000")
    isolated_db.commit()
    with pytest.raises(NoSpace, match="library would exceed"):
        store(isolated_db, os.urandom(3_500_000), filename="ArubaInstant_Hercules_10.6.0.2_95001")
    assert sorted(p.name for p in lib.images_dir().iterdir() if p.name.startswith(".")) == []


def test_not_enough_free_disk_refuses_before_writing(isolated_db, fw_env, monkeypatch):
    monkeypatch.setattr(fw_env, "firmware_min_free_bytes", 10**15)
    with pytest.raises(NoSpace, match="free disk space"):
        store(isolated_db, b"data")
    assert list(lib.images_dir().iterdir()) == []


def test_an_empty_upload_is_refused(isolated_db, fw_env):
    with pytest.raises(FirmwareError, match="empty"):
        store(isolated_db, [b"", b""])


def test_the_same_bytes_cannot_be_stored_twice(isolated_db, fw_env):
    data = os.urandom(10_000)
    first = store(isolated_db, data)
    isolated_db.commit()
    with pytest.raises(lib.DuplicateImage) as error:
        store(isolated_db, data, filename="ArubaInstant_Hercules_10.6.0.9_96000")
    assert error.value.existing.id == first.id and error.value.status == 409 and "already in the library" in str(error.value)
    assert len(list(lib.images_dir().glob("*.bin"))) == 1


def test_a_stream_that_breaks_half_way_leaves_nothing(isolated_db, fw_env):
    async def broken():
        yield b"a" * 1000
        raise ConnectionResetError("client went away")

    with pytest.raises(ConnectionResetError):
        asyncio.run(lib.store_upload(isolated_db, broken(), filename="ArubaInstant_Hercules_10.6.0.1_95000", ap_class=None, version=None, build=None, notes=None, uploader=None))
    assert list(lib.images_dir().iterdir()) == []


def test_a_name_without_a_class_or_version_needs_them_typed(isolated_db, fw_env):
    with pytest.raises(FirmwareError, match="AP class"):
        store(isolated_db, b"data", filename="firmware.bin")
    image = store(isolated_db, b"data", filename="firmware.bin", ap_class="Orion", version="8.12.0.2")
    assert (image.ap_class, image.version, image.filename) == ("Orion", "8.12.0.2", "firmware.bin")


def test_a_path_in_the_name_is_cut_to_its_last_segment_and_odd_names_are_refused(isolated_db, fw_env):
    assert store(isolated_db, b"data", filename="../../evil/ArubaInstant_Hercules_10.6.0.1_95000").filename == "ArubaInstant_Hercules_10.6.0.1_95000"
    with pytest.raises(FirmwareError):
        store(isolated_db, b"other", filename="bad name;.bin", ap_class="Orion", version="8.12.0.2")


def test_delete_removes_the_file_and_the_row_but_not_while_an_upgrade_uses_it(isolated_db, fw_env):
    image = store(isolated_db, os.urandom(1000))
    isolated_db.commit()
    job = Job(job_type="firmware_upgrade", status="queued", payload={"image_id": image.id, "targets": []})
    isolated_db.add(job)
    isolated_db.commit()
    with pytest.raises(lib.ImageInUse):
        lib.delete_image(isolated_db, image)
    assert lib.image_path(image).exists()
    job.status = "succeeded"
    isolated_db.commit()
    path = lib.image_path(image)
    lib.delete_image(isolated_db, image)
    isolated_db.commit()
    assert not path.exists() and isolated_db.get(FirmwareImage, image.id) is None


def test_library_bytes_adds_up(isolated_db, fw_env):
    assert lib.library_bytes(isolated_db) == 0
    store(isolated_db, os.urandom(1000), filename="ArubaInstant_Hercules_10.6.0.1_95000")
    store(isolated_db, os.urandom(2000), filename="ArubaInstant_Hercules_10.6.0.2_95001")
    isolated_db.commit()
    assert lib.library_bytes(isolated_db) == 3000


# ------------------------------------------------------------------ the one-time token and the URL
def test_a_token_names_the_image_by_id_and_expires(isolated_db, fw_env):
    image = store(isolated_db, os.urandom(1000))
    token = lib.create_token(image, "198.51.100.89", now=1000.0)
    body = json.loads((lib.tokens_dir() / f"{token}.json").read_text())
    assert body["file"] == f"{image.id}.bin" and body["size"] == 1000 and body["sha256"] == image.sha256 and body["ap"] == "198.51.100.89"
    assert body["expires"] == 1000.0 + 45 * 60 and len(token) >= 40
    assert oct((lib.tokens_dir() / f"{token}.json").stat().st_mode & 0o777) == "0o640"
    lib.revoke_token(token)
    assert not list(lib.tokens_dir().iterdir())


def test_the_download_url_is_built_only_from_validated_parts(isolated_db, fw_env):
    image = store(isolated_db, os.urandom(1000))
    assert lib.download_url("TOKEN", image) == "http://198.51.100.50:8089/fw/TOKEN/ArubaInstant_Hercules_10.6.0.1_95000"


@pytest.mark.parametrize("host", ["", "bad host", "x;y", "http://x", "a/b", "-x.example"])
def test_a_bad_public_address_means_no_upgrades(isolated_db, fw_env, monkeypatch, host):
    monkeypatch.setattr(fw_env, "firmware_public_host", host)
    status = lib.server_status()
    assert status["ready"] is False and status["reason"]
    image = store(isolated_db, os.urandom(1000))
    with pytest.raises(FirmwareError):
        lib.download_url("TOKEN", image)


def test_progress_and_expired_token_cleanup(isolated_db, fw_env):
    image = store(isolated_db, os.urandom(1000))
    old = lib.create_token(image, "198.51.100.89", now=time.time() - 7200 - 45 * 60)
    fresh = lib.create_token(image, "198.51.100.89")
    (lib.tokens_dir() / f"{fresh}.status").write_text(json.dumps({"served_to": 10, "size": 1000, "client": "198.51.100.89"}))
    assert lib.read_progress(fresh)["served_to"] == 10 and lib.read_progress(old) is None
    assert lib.purge_expired_tokens() == 1
    assert (lib.tokens_dir() / f"{fresh}.json").exists() and not (lib.tokens_dir() / f"{old}.json").exists()
