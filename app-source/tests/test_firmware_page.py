"""The Firmware page: pure logic under node, wiring as text."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_page_logic_under_node():
    done = subprocess.run(["node", str(Path(__file__).parent / "firmware_check.js"), str(STATIC)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_page_is_wired_in():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    js = (STATIC / "firmware.js").read_text(encoding="utf-8")
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', html)
    assert scripts.index("firmware.js") < scripts.index("app.js")
    assert 'data-page="firmware"' in html and 'id="page-firmware"' in html and 'id="fw-dialog"' in html and 'data-close="fw"' in html
    ids = set(re.findall(r"\$\('#([a-z-]+)'\)", js)) - {"fw-ack"}               # fw-ack is created by the page itself
    assert not sorted(i for i in ids if f'id="{i}"' not in html)
    assert "Firmware.load()" in app and "Firmware.wire()" in app and "firmware:" in app
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "eval(" not in js


def test_the_upload_is_streamed_as_the_raw_file_with_the_csrf_token():
    js = (STATIC / "firmware.js").read_text(encoding="utf-8")
    assert "xhr.send(file)" in js and "application/octet-stream" in js and "X-CSRF-Token" in js and "FormData" not in js and "readAsArrayBuffer" not in js
    assert "upload.addEventListener('progress'" in js


def test_the_confirmation_wording_says_what_is_not_proven():
    js = (STATIC / "firmware.js").read_text(encoding="utf-8")
    assert "has not yet been run on a real AP" in js and "reboot" in js and "nothing is rolled back automatically" in js
