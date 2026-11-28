"""Floor-plan handling: image validation, the RF planning constants, and layout validation.

Plans are PNG or JPEG only. SVG (can carry script) and PDF are refused, and the image is never decoded on
the server: only its header is read to learn the dimensions, so a hostile file cannot exercise an image
decoder here. The browser decodes it, same-origin, under the application's CSP.

The RF numbers below are *planning assumptions*, not measurements and not HPE data: a free-space/log-distance
estimate plus a per-wall loss. They exist to compare designs and spot obvious holes, and should be checked
with a real survey. They live here, in one place, and are served to the UI by ``GET /api/v1/rf/model``.
"""
from __future__ import annotations

import hashlib
import math
from typing import Any

MAX_PLAN_BYTES = 10 * 1024 * 1024
MAX_PLAN_SIDE = 16000
MAX_PLAN_PIXELS = 64_000_000

BANDS = ("24", "5", "6")
BAND_LABELS = {"24": "2.4 GHz", "5": "5 GHz", "6": "6 GHz"}
# Representative centre frequency per band (MHz) used for the 1 m reference loss.
BAND_FREQ_MHZ = {"24": 2437, "5": 5500, "6": 6175}
# Typical planning losses per wall in dB (2.4 / 5 / 6 GHz). Rules of thumb, not measurements.
MATERIALS: dict[str, dict[str, Any]] = {
    "drywall": {"label": "Drywall / partition", "loss": {"24": 3.0, "5": 4.0, "6": 5.0}},
    "glass": {"label": "Glass", "loss": {"24": 2.0, "5": 3.0, "6": 4.0}},
    "wood": {"label": "Wood / hollow-core door", "loss": {"24": 4.0, "5": 5.0, "6": 6.0}},
    "brick": {"label": "Brick", "loss": {"24": 8.0, "5": 10.0, "6": 12.0}},
    "concrete": {"label": "Concrete / block", "loss": {"24": 12.0, "5": 15.0, "6": 18.0}},
    "metal": {"label": "Metal door / elevator / shaft", "loss": {"24": 15.0, "5": 20.0, "6": 25.0}},
}
DEFAULT_EIRP_DBM = {"24": 18.0, "5": 21.0, "6": 21.0}
# Channel numbers the planner offers per band (20 MHz channels; 5 GHz without the DFS ranges; a subset of 6 GHz). One list, served to the page.
CHANNELS = {
    "24": [1, 6, 11],
    "5": [36, 40, 44, 48, 149, 153, 157, 161, 165],
    "6": [1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61],
}
NOISE_DBM = {"24": -95.0, "5": -95.0, "6": -95.0}      # planning assumption for a 20 MHz channel
CLIENT_HEIGHT_M = 1.0
MAX_MEASUREMENTS = 300
DEFAULT_EXPONENT = 3.0
DEFAULT_TARGET_DBM = -67.0
DEFAULT_OVERLAP_DBM = -70.0
ZONE_KINDS = ("coverage", "exclude")

MAX_WALLS, MAX_APS, MAX_ZONES, MAX_ZONE_POINTS = 3000, 200, 100, 64


# The picture drawn for an access point on the plan comes from the catalog's own `form_factor` of its model (nothing is guessed per model): a ceiling unit, a wall
# plate, a remote unit, an outdoor unit, a rugged one, a hazardous-location one, a bridge. The browser draws these as vector icons (static/apicons.js) and a test
# checks that both sides agree for every model in the catalog.
ICON_FAMILY = {
    "indoor": "ceiling",
    "hospitality": "wallplate",
    "remote": "remote",
    "outdoor": "outdoor",
    "hardened": "rugged",
    "hardened-indoor": "rugged",
    "hardened-outdoor": "rugged",
    "hazardous-location": "hazardous",
    "outdoor-bridge": "bridge",
}
_BAND_KEY = {"2.4": "24", "5": "5", "6": "6"}


def icon_family(form_factor: str | None) -> str:
    return ICON_FAMILY.get(str(form_factor or "").strip().lower(), "generic")


def ap_models() -> list[dict[str, Any]]:
    """Every access point model of the platform catalog (built-in plus any reviewed overlay) with what the plan needs: bands, Wi-Fi generation and the icon to draw."""
    from app.platforms import get_platform_catalog

    out = []
    for item in get_platform_catalog().models():
        out.append({"model": item.model, "series": item.series, "wifi_generation": item.wifi_generation, "form_factor": item.form_factor, "icon": icon_family(item.form_factor),
                    "bands": [_BAND_KEY[b] for b in item.wlan_bands if b in _BAND_KEY]})
    return out


def rf_model() -> dict[str, Any]:
    return {
        "bands": [{"key": key, "label": BAND_LABELS[key], "freq_mhz": BAND_FREQ_MHZ[key], "default_eirp_dbm": DEFAULT_EIRP_DBM[key]} for key in BANDS],
        "materials": [{"key": key, "label": spec["label"], "loss_db": dict(spec["loss"])} for key, spec in MATERIALS.items()],
        "defaults": {"exponent": DEFAULT_EXPONENT, "target_dbm": DEFAULT_TARGET_DBM, "overlap_dbm": DEFAULT_OVERLAP_DBM},
        "limits": {"walls": MAX_WALLS, "aps": MAX_APS, "zones": MAX_ZONES, "zone_points": MAX_ZONE_POINTS, "measurements": MAX_MEASUREMENTS},
        "channels": {band: list(values) for band, values in CHANNELS.items()},
        "noise_dbm": dict(NOISE_DBM),
        "ap_models": ap_models(),
        "client_height_m": CLIENT_HEIGHT_M,
        "notice": (
            "Planning estimate only: free-space loss at 1 m plus a log-distance falloff and a typical loss per wall. "
            "SNR assumes a fixed noise floor, and interference counts only access points that were given a channel. "
            "It ignores furniture, people, ceilings and floors between storeys, and AP antenna patterns. "
            "Treat it as a design comparison, calibrate it with a few measurements, and confirm with a survey."
        ),
    }


class PlanImageError(ValueError):
    pass


def sniff_image(data: bytes) -> tuple[str, int, int]:
    """(mime, width, height) from the file header; raises PlanImageError for anything else."""
    if len(data) < 24:
        raise PlanImageError("the file is too small to be an image")
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        if data[12:16] != b"IHDR":
            raise PlanImageError("PNG header is damaged")
        width = int.from_bytes(data[16:20], "big")
        height = int.from_bytes(data[20:24], "big")
        mime = "image/png"
    elif data[:2] == b"\xff\xd8":
        width = height = 0
        position = 2
        limit = min(len(data), 4 * 1024 * 1024)  # frame headers come early; do not scan a whole hostile file
        while position + 9 < limit:
            if data[position] != 0xFF:
                position += 1
                continue
            marker = data[position + 1]
            if marker == 0xFF:           # fill byte
                position += 1
                continue
            if marker in (0x01, *range(0xD0, 0xDA)):   # standalone markers carry no length
                position += 2
                continue
            length = int.from_bytes(data[position + 2 : position + 4], "big")
            if length < 2:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                height = int.from_bytes(data[position + 5 : position + 7], "big")
                width = int.from_bytes(data[position + 7 : position + 9], "big")
                break
            position += 2 + length
        if not width or not height:
            raise PlanImageError("could not read the JPEG dimensions")
        mime = "image/jpeg"
    else:
        raise PlanImageError("only PNG and JPEG plans are accepted (convert PDF or SVG first)")
    if width < 1 or height < 1 or width > MAX_PLAN_SIDE or height > MAX_PLAN_SIDE or width * height > MAX_PLAN_PIXELS:
        raise PlanImageError(f"image is {width} x {height} px; the limit is {MAX_PLAN_SIDE} px per side and {MAX_PLAN_PIXELS // 1_000_000} megapixels")
    return mime, width, height


def plan_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scale_from_points(x1: float, y1: float, x2: float, y2: float, meters: float) -> float:
    """Pixels per metre from two points a known real distance apart."""
    distance_px = math.hypot(x2 - x1, y2 - y1)
    if distance_px < 5:
        raise ValueError("the two points are too close together to set a reliable scale")
    if not (0.1 <= meters <= 2000):
        raise ValueError("the real distance must be between 0.1 and 2000 metres")
    return distance_px / meters
