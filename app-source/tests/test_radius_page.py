"""The RADIUS page: pure logic under node, wiring and secret handling as text."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_page_logic_under_node():
    done = subprocess.run(["node", str(Path(__file__).parent / "radius_check.js"), str(STATIC)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_page_is_wired_in():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    js = (STATIC / "radius.js").read_text(encoding="utf-8")
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z]+\.js)"', html)
    assert scripts.index("radius.js") < scripts.index("app.js")
    assert 'data-page="radius"' in html and 'id="page-radius"' in html and 'id="rdform-dialog"' in html and 'id="rsecret-dialog"' in html
    assert 'data-close="rdform"' in html and 'data-close="rsecret"' in html
    ids = set(re.findall(r"\$\('#([a-z-]+)'\)", js)) - {"rd-server-name", "rd-ap"}          # created by the page itself
    assert not sorted(i for i in ids if f'id="{i}"' not in html)
    assert "Radius.load()" in app and "Radius.wire()" in app and "radius:" in app
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "eval(" not in js


def test_secrets_are_not_kept_by_the_page():
    js = (STATIC / "radius.js").read_text(encoding="utf-8")
    # a revealed shared secret is hidden again after 30 seconds and when its window closes; a password field is emptied once it is used
    assert "setTimeout(clearSecret, 30000)" in js and "addEventListener('close', clearSecret)" in js
    assert js.count("value = ''") >= 3
    # dismissing either dialog (its Close button goes through closeDialog; Esc fires the close event) empties the secret and any typed password
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "if (name === 'rsecret') Radius.clearSecret();" in app and "if (name === 'rdform') Radius.clearForm();" in app
    assert "$('#rdform-dialog').addEventListener('close', clearForm)" in js
    assert "localStorage" not in js and "sessionStorage" not in js and "console." not in js
    # the secret is requested only by POST with the administrator's own password, never put in a URL
    assert "/reveal`, { method: 'POST'" in js and "current_password" in js
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert re.search(r'id="rsecret-password" type="password"[^>]*autocomplete="current-password"', html)
    assert re.search(r'type: .password.', js) and "autocomplete: 'new-password'" in js


def test_the_wording_says_what_is_not_proven():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "not yet proven on real hardware" in html and "FreeRADIUS" in html
    js = (STATIC / "radius.js").read_text(encoding="utf-8")
    assert "stored only as an encrypted NT hash" in js.replace("Stored only", "stored only")


def test_the_page_announces_the_installers_temporary_user_without_any_password():
    js = (STATIC / "radius.js").read_text(encoding="utf-8")
    assert "temporaryNotice(rd.data, Date.now())" in js and "u.temporary" in js
    assert "the password was shown on the installer" in js
    assert "one_time_radius_password" not in js and "radius_temp_password" not in js        # the page never knows the password
