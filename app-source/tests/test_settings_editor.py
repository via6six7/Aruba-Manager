"""The settings editor page: its pure logic runs under node; the wiring is checked as text so a rename cannot silently break it."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_editor_logic_under_node():
    done = subprocess.run(["node", str(Path(__file__).parent / "settingseditor_check.js"), str(STATIC)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_editor_loads_before_the_page_that_uses_it():
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', (STATIC / "index.html").read_text(encoding="utf-8"))
    assert scripts.index("settingseditor.js") < scripts.index("netservices.js") < scripts.index("app.js")


def test_every_element_the_editor_touches_exists_in_the_page():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    js = (STATIC / "settingseditor.js").read_text(encoding="utf-8")
    ids = set(re.findall(r"\$\('#([a-z-]+)'\)", js)) - {"settings-ack"}      # settings-ack is created by the editor itself
    missing = sorted(i for i in ids if f'id="{i}"' not in html)
    assert not missing, missing
    assert 'data-close="settings"' in html


def test_the_editor_builds_nodes_with_text_content_only():
    js = (STATIC / "settingseditor.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "document.write" not in js and "eval(" not in js


def test_secrets_are_typed_into_password_fields_and_never_remembered():
    js = (STATIC / "settingseditor.js").read_text(encoding="utf-8")
    assert js.count("'password'") >= 4 and js.count("new-password") >= 4
    assert "localStorage" not in js and "sessionStorage" not in js
