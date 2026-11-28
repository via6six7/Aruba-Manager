from __future__ import annotations

import hashlib
import json

import pytest

from app.platforms import (
    PlatformCatalogError,
    load_platform_catalog,
    normalize_model,
    profile_compatibility,
)


def test_builtin_catalog_covers_current_multi_generation_fleet():
    catalog = load_platform_catalog()
    assert catalog.model_count >= 90
    for model in ["AP-315", "AP-325", "AP-515", "AP-535", "AP-635", "AP-725", "AP-765EX"]:
        assert catalog.get(model) is not None


def test_model_normalization_handles_instant_aliases_and_suffixes():
    assert normalize_model("IAP-515") == "AP-515"
    assert normalize_model("ap515") == "AP-515"
    assert normalize_model("Aruba AP-605H") == "AP-605H"
    assert normalize_model("765ex") == "AP-765EX"
    assert normalize_model("not-an-ap") is None


def test_ap515_is_write_eligible_without_code_specific_allowlist():
    assessment = load_platform_catalog().assess("IAP-515", "8.13.3.1")
    assert assessment.model == "AP-515"
    assert assessment.compatibility_status == "supported"
    assert assessment.write_eligible is True
    assert assessment.capabilities["wifi_generation"] == "Wi-Fi 6"
    assert assessment.capabilities["wlan_bands"] == ["2.4", "5"]


def test_version_and_management_mode_fail_closed():
    catalog = load_platform_catalog()

    old_model_newer_train = catalog.assess("AP-325", "8.11.0.1")
    assert old_model_newer_train.compatibility_status == "catalog_refresh_required"
    assert old_model_newer_train.write_eligible is False

    wifi7 = catalog.assess("AP-725", "8.13.3.0")
    assert wifi7.write_eligible is True

    central = catalog.assess("AP-635", "10.7.1.0")
    assert central.compatibility_status == "central_managed"
    assert central.management_mode == "central"
    assert central.write_eligible is False

    aos10_only = catalog.assess("AP-635A", "10.7.1.0")
    assert aos10_only.compatibility_status == "central_managed"
    assert aos10_only.write_eligible is False

    exact_variant_from_secondary_official_table = catalog.assess("AP-565EX", "8.13.3.0")
    assert exact_variant_from_secondary_official_table.compatibility_status == "supported"
    assert exact_variant_from_secondary_official_table.write_eligible is True

    unknown = catalog.assess("AP-999", "8.13.3.0")
    assert unknown.compatibility_status == "uncataloged_read_only"
    assert unknown.write_eligible is False


def test_common_profile_compatibility_is_band_aware():
    catalog = load_platform_catalog()
    ap515 = catalog.assess("AP-515", "8.13.3.0")
    assert profile_compatibility(ap515, {"rf_band": "all"}).compatible is True

    ap387 = catalog.assess("AP-387", "8.10.0.10")
    blocked = profile_compatibility(ap387, {"rf_band": "2.4"})
    assert blocked.compatible is False
    assert blocked.code == "unsupported_wlan_band"

    six_ghz = catalog.assess("AP-635", "8.13.3.0")
    compatible = profile_compatibility(six_ghz, {"rf_band": "5"})
    assert compatible.compatible is True
    assert any("6 GHz" in warning for warning in compatible.warnings)


def test_hash_pinned_overlay_can_add_future_model_without_code_change(tmp_path):
    overlay = {
        "schema_version": 1,
        "catalog_version": "operator-2026.11.02",
        "models": [
            {
                "model": "AP-999",
                "series": "future",
                "family": "future",
                "instant_min": "8.13.3.0",
                "instant_max": "8.13.3.x",
                "wifi_generation": "Future",
                "wlan_bands": ["2.4", "5"],
                "form_factor": "indoor",
                "management_modes": ["instant8"],
                "common_wlan_profile": True,
                "bridge_bands": [],
                "notes": ["Test-only future platform"],
            }
        ],
    }
    path = tmp_path / "operator-catalog.json"
    raw = (json.dumps(overlay, sort_keys=True) + "\n").encode()
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()

    catalog = load_platform_catalog(overlay_file=path, overlay_sha256=digest)
    assessment = catalog.assess("AP-999", "8.13.3.5")
    assert assessment.write_eligible is True
    assert assessment.catalog_version.endswith("operator-2026.11.02")

    with pytest.raises(PlatformCatalogError, match="SHA-256 mismatch"):
        load_platform_catalog(overlay_file=path, overlay_sha256="0" * 64)


# The reviewed per-model Instant release range is what decides whether the manager will write to an AP.
# These rows are the rules for the AP-315 / AP-325 / AP-535 trio, on both sides of each limit.
@pytest.mark.parametrize(
    ("model", "firmware", "status", "write_eligible"),
    [
        ("AP-315", "8.13.3.0", "supported", True),                 # AP-315 runs the newest reviewed train
        ("AP-315", "8.13.4.0", "catalog_refresh_required", False),  # newer than reviewed: blocked until the catalog is reviewed
        ("AP-315", "8.0.0.0", "firmware_below_minimum", False),
        ("AP-325", "8.10.0.10", "supported", True),                # AP-325 stops at 8.10.0.x ...
        ("AP-325", "8.11.0.0", "catalog_refresh_required", False),  # ... so anything newer is blocked,
        ("AP-325", "8.13.3.0", "catalog_refresh_required", False),  # even though an AP-315 beside it may run 8.13.3.x
        ("AP-535", "8.13.3.0", "supported", True),
        ("AP-535", "8.4.0.0", "firmware_below_minimum", False),
        ("AP-535", "10.4.0.0", "central_managed", False),          # AOS 10 is Central-managed: never written locally
    ],
)
def test_per_model_release_ranges_for_the_315_325_535_trio(model, firmware, status, write_eligible):
    assessment = load_platform_catalog().assess(model, firmware)
    assert (assessment.compatibility_status, assessment.write_eligible) == (status, write_eligible)
    assert assessment.compatibility_reason or status == "supported"


def test_the_ap325_ceiling_is_lower_than_the_ap315_ceiling_in_the_packaged_catalog():
    catalog = load_platform_catalog()
    assert catalog.get("AP-325").instant_max == "8.10.0.x"
    assert catalog.get("AP-315").instant_max == "8.13.3.x"
    assert catalog.get("AP-535").instant_max == "8.13.3.x"
