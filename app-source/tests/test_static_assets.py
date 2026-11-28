"""The web GUI is served under a strict Content-Security-Policy (no inline scripts or styles) from static files.
These checks catch a dead script reference or a CSP violation before a browser does."""
from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")


def test_every_referenced_script_and_stylesheet_exists_and_loads_in_order():
    scripts = re.findall(r'<script\s+src="/([^"]+)"[^>]*>', HTML)
    assert scripts and scripts[-1] == "app.js", scripts            # app.js wires everything, so it loads last
    for name in scripts + re.findall(r'<link[^>]+href="/([^"]+\.css)"', HTML):
        assert (STATIC / name).is_file(), name
    for helper in ("rfmodel.js", "floorplan.js", "netservices.js", "helpsearch.js", "help.js"):
        assert helper in scripts, helper
    assert scripts.index("helpsearch.js") < scripts.index("help.js") < scripts.index("app.js")
    assert scripts.index("rfmodel.js") < scripts.index("floorplan.js") < scripts.index("app.js")


def test_no_file_in_static_is_unreferenced():
    scripts = set(re.findall(r'<script\s+src="/([^"]+)"', HTML)) | set(re.findall(r'href="/([^"]+\.css)"', HTML))
    on_disk = {p.name for p in STATIC.iterdir() if p.is_file()} - {"index.html"}
    assert on_disk == scripts, on_disk ^ scripts


def test_markup_has_nothing_the_content_security_policy_blocks():
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", HTML), "inline script"
    assert not re.search(r"\sstyle\s*=", HTML), "inline style attribute"
    assert not re.search(r"<style\b", HTML), "style element"
    assert not re.search(r"\son[a-z]+\s*=", HTML, re.IGNORECASE), "inline event handler"
    assert not re.search(r'(?:src|href)="https?://', HTML), "external resource"


def test_browser_code_never_builds_html_or_inline_styles():
    for name in ("app.js", "floorplan.js", "netservices.js", "help.js", "helpsearch.js", "rfmodel.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", ".cssText"):
            assert forbidden not in text, f"{name}: {forbidden}"
        if name != "app.js":
            assert ".style." not in text, f"{name}: inline style via CSSOM"


def test_the_ids_the_scripts_look_up_exist_in_the_markup():
    ids = set(re.findall(r'\bid="([^"]+)"', HTML))
    for name in ("floorplan.js", "netservices.js", "help.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        literal = set(re.findall(r"\$\('#([A-Za-z][\w-]*)'\)", text))
        missing = {w for w in literal if w not in ids}
        # ids built from a page key, e.g. $(`#${key}-body`): both pages (sec-, nsv-) must have each suffix
        for suffix in set(re.findall(r"\$\(`#\$\{[^}]+\}-([a-z]+)`\)", text)):
            missing |= {f"{prefix}-{suffix}" for prefix in ("sec", "nsv") if f"{prefix}-{suffix}" not in ids}
        assert not missing, f"{name}: {sorted(missing)}"
