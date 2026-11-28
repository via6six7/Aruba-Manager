"""Firmware rules that need no AP and no disk: file names, versions, the two readings the AP prints, and the checks before an upgrade.
The readings are what a real AP-325 (AOS 10.4.1.9) printed (tests/fixtures/aos10_console, README batch 7)."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services import firmware as F

FIX = Path(__file__).parent / "fixtures" / "aos10_console"
IMAGE_VERSION = (FIX / "show_image_version.txt").read_text(encoding="utf-8")
UPGRADE_INFO = (FIX / "show_upgrade_info.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("name,expected", [
    ("ArubaInstant_Hercules_10.4.1.9_93201", ("Hercules", "10.4.1.9", "93201")),
    ("ArubaInstant_Hercules_8.10.0.13_88888.ari", ("Hercules", "8.10.0.13", "88888")),
    ("ArubaInstant_Orion_8.12.0.2_90000", ("Orion", "8.12.0.2", "90000")),
    ("AOS10_Hercules_10.6.0.1_95000.bin", ("Hercules", "10.6.0.1", "95000")),
    ("firmware.bin", (None, None, None)), ("image.img", (None, None, None)), ("", (None, None, None)),
])
def test_class_version_and_build_come_from_the_name_or_not_at_all(name, expected):
    parsed = F.parse_image_name(name)
    assert (parsed["ap_class"], parsed["version"], parsed["build"]) == expected


@pytest.mark.parametrize("name", ["../etc/passwd", "a b.bin", "x;rm -rf.bin", "-rf", ".hidden", "a" * 129, "naïve.bin", "a\nb.bin"])
def test_a_file_name_with_anything_odd_is_refused(name):
    if "/" in name:
        assert F.clean_filename(name) == "passwd"                    # only the last path segment is ever kept
    else:
        with pytest.raises(F.FirmwareError):
            F.clean_filename(name)


def test_metadata_is_taken_from_the_name_and_overridden_by_the_person_who_typed_it():
    meta = F.clean_metadata(filename="ArubaInstant_Hercules_10.4.1.9_93201", ap_class=None, version=None)
    assert (meta["ap_class"], meta["version"], meta["build"], meta["notes"]) == ("Hercules", "10.4.1.9", "93201", None)
    typed = F.clean_metadata(filename="firmware.bin", ap_class="Orion", version="8.12.0.2", notes="  lab image  ")
    assert (typed["ap_class"], typed["version"], typed["build"], typed["notes"]) == ("Orion", "8.12.0.2", None, "lab image")
    with pytest.raises(F.FirmwareError, match="AP class"):
        F.clean_metadata(filename="firmware.bin", ap_class=None, version="8.12.0.2")
    with pytest.raises(F.FirmwareError, match="version"):
        F.clean_metadata(filename="firmware.bin", ap_class="Orion", version="eight")
    for bad in ({"ap_class": "Her cules"}, {"version": "10.4"}, {"notes": "x" * 501}, {"build": "9a"}, {"notes": "bad\x00note"}):
        with pytest.raises(F.FirmwareError):
            F.clean_metadata(**{"filename": "ArubaInstant_Hercules_10.4.1.9_93201", "ap_class": None, "version": None, **bad})


@pytest.mark.parametrize("running,target,expected", [
    ("10.4.1.9", "10.4.1.10", "newer"), ("10.4.1.10", "10.4.1.9", "older"), ("10.4.1.9", "10.4.1.9", "same"), ("8.10.0.9", "8.10.0.10", "newer"),
    ("8.10.0", "8.10.0.0", "same"), ("8.9.0.0", "10.4.1.9", "newer"), (None, "10.4.1.9", "unknown"), ("10.4.1.9", "bad", "unknown"),
])
def test_version_comparison_is_numeric_not_textual(running, target, expected):
    assert F.compare_versions(running, target) == expected


def test_the_real_show_image_version_reading():
    parsed = F.parse_image_version(IMAGE_VERSION)
    assert parsed["primary"] == {"partition": "1", "build_time": "2025-07-28 18:51:45 UTC", "version": "10.4.1.9", "build": "93201", "flavor": "LSR (Digitally Signed - Production Build)", "raw": "10.4.1.9_93201 LSR (Digitally Signed - Production Build)"}
    assert parsed["backup"] is None and parsed["classes"] == ["Hercules"]


def test_a_backup_partition_is_read_when_the_ap_has_one():
    text = IMAGE_VERSION.replace("Backup Partition                  :0", "Backup Partition                  :0").replace("Backup Partition Build Version    :null", "Backup Partition Build Version    :10.4.1.8_92000 LSR (Digitally Signed - Production Build)")
    backup = F.parse_image_version(text)["backup"]
    assert backup["version"] == "10.4.1.8" and backup["build"] == "92000"
    assert F.parse_image_version("")["primary"] is None and F.parse_image_version("% Parse error\n") == {"primary": None, "backup": None, "classes": []}


def test_the_real_show_upgrade_info_reading():
    info = F.parse_upgrade_info(UPGRADE_INFO)
    assert info["rows"] == [{"Mac": "aa:bb:cc:dd:ee:01", "IP Address": "198.51.100.89", "Seed AP": "No", "AP Class": "Hercules", "Status": "image-ok", "Image Info": "From Seed", "Error Detail": "none"}]
    assert info["settings"]["upgrade in process"] == "No" and info["settings"]["auto reboot"] == "enable" and info["settings"]["switch partition"] == "enable"
    assert F.parse_upgrade_info("") == {"rows": [], "settings": {}}


IMG = {"ap_class": "Hercules", "version": "10.6.0.1"}
RUN = {"primary": {"version": "10.4.1.9"}, "backup": None, "classes": ["Hercules"]}


def codes(**over):
    base = dict(image=IMG, running=RUN, writable=True, writable_reason=None, online=True, has_backup=True, server_ready=True, server_reason=None)
    return {c.code: c.severity for c in F.upgrade_checks(**{**base, **over})}


def test_a_clean_upgrade_has_no_findings():
    assert codes() == {}


def test_each_blocking_condition_blocks():
    assert codes(running={**RUN, "classes": ["Orion"]})["class_mismatch"] == "block"
    assert codes(running={**RUN, "primary": {"version": "10.6.0.1"}})["same_version"] == "block"
    assert codes(writable=False, writable_reason="no SSH")["not_writable"] == "block"
    assert codes(online=False)["not_online"] == "block"
    assert codes(server_ready=False, server_reason="not configured")["no_server"] == "block"


def test_each_cautionary_condition_warns_but_does_not_block():
    assert codes(running={**RUN, "primary": {"version": "10.8.0.0"}})["downgrade"] == "warn"
    assert codes(has_backup=False)["no_backup"] == "warn"
    assert codes(running=None)["no_reading"] == "warn"
    assert codes(running={"primary": {"version": "10.4.1.9"}, "classes": []})["class_unknown"] == "warn"
    assert codes(running={**RUN, "primary": {"version": None}})["version_unknown"] == "warn"


def test_tokens_are_long_and_never_repeat():
    tokens = {F.new_token() for _ in range(200)}
    assert len(tokens) == 200 and all(len(t) >= 40 for t in tokens)
