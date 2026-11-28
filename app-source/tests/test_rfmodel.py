"""The heat-map maths (static/rfmodel.js) is pure JavaScript, so it is tested by running node."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"
SCRIPT = Path(__file__).parent / "rfmodel_check.js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_rf_model_matches_hand_computed_values():
    done = subprocess.run(["node", str(SCRIPT), str(STATIC)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "checks passed" in done.stdout


def test_the_browser_module_has_no_dom_or_network_access():
    """The model must stay a pure function module so it can be tested and cannot touch the page."""
    text = (STATIC / "rfmodel.js").read_text(encoding="utf-8")
    for forbidden in ("document.", "window.", "fetch(", "XMLHttpRequest", "localStorage", "innerHTML", "eval("):
        assert forbidden not in text, forbidden


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_heat_map_v2_maths_matches_hand_computed_values():
    """Heights, SNR, co-channel interference, the channel plan (checked against brute force), weakest spots and calibration."""
    done = subprocess.run(["node", str(Path(__file__).parent / "rfmodel_v2_check.js"), str(STATIC)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "checks passed" in done.stdout
