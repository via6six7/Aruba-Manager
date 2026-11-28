"""The heat-map report builder (static/heatreport.js) is pure JavaScript, so it is tested by running node."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_report_escaping_picture_rules_and_content():
    done = subprocess.run(["node", str(Path(__file__).parent / "heatreport_check.js"), str(STATIC)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "checks passed" in done.stdout


def test_the_report_script_is_loaded_before_the_editor_that_uses_it():
    import re
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', html)
    assert scripts.index("heatreport.js") < scripts.index("floorplan.js")
