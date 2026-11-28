"""The Clusters page: pure logic under node, wiring as text."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_page_logic_under_node():
    done = subprocess.run(["node", str(Path(__file__).parent / "clusters_check.js"), str(STATIC)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_page_is_wired_into_the_navigation_and_the_scripts():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    js = (STATIC / "clusters.js").read_text(encoding="utf-8")
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', html)
    assert scripts.index("clusters.js") < scripts.index("app.js")
    assert 'data-page="clusters"' in html and 'id="page-clusters"' in html
    for element in sorted(set(re.findall(r"\$\('#([a-z-]+)'\)", js))):
        assert f'id="{element}"' in html, element
    assert "Clusters.load()" in app and "Clusters.wire()" in app and "clusters:" in app
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js
