"""The visual client overview on Guests & Clients: counting and bucketing run under node; the page wiring is checked as text."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_counting_and_bucketing_logic_under_node():
    done = subprocess.run(["node", str(Path(__file__).parent / "clientviz_check.js"), str(STATIC)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_script_loads_before_the_page_that_uses_it():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', html)
    assert "clientviz.js" in scripts and scripts.index("clientviz.js") < scripts.index("netservices.js")


def test_the_overview_is_the_default_and_the_list_is_an_option_that_is_remembered():
    js = (STATIC / "netservices.js").read_text(encoding="utf-8")
    assert "=== 'list' ? 'list' : 'overview'" in js                                   # anything but a stored 'list' means overview
    assert "ClientViz.render(holder" in js and "ncRenderClientList(holder" in js
    assert "localStorage.setItem('nc.guests.view'" in js


def test_the_script_never_builds_html_from_client_text():
    js = (STATIC / "clientviz.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "outerHTML" not in js and "document.write" not in js and "eval(" not in js
