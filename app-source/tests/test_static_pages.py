"""Page markup that no behavioural test reaches: the explanations under every wireless option, the Add-site wizard's file rules matching the
server's, every Close button having a dialog to close, and no inline handlers or styles (the Content-Security-Policy would block them)."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

from app.services import floorplans as fp

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS = {p.name: p.read_text(encoding="utf-8") for p in STATIC.glob("*.js")}


class Dialog(HTMLParser):
    """Collects the <label> elements of one <dialog>: their class, whether they carry a <small> note, and its text."""

    def __init__(self, dialog_id: str):
        super().__init__()
        self.dialog_id, self.inside, self.depth = dialog_id, False, 0
        self.labels: list[dict] = []
        self._label: dict | None = None
        self._small = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "dialog":
            self.inside = a.get("id") == self.dialog_id
        if not self.inside:
            return
        if tag == "label":
            self._label = {"class": a.get("class", ""), "notes": [], "text": ""}
            self.labels.append(self._label)
        if tag == "small" and self._label is not None:
            self._small = True
            self._label["notes"].append("")

    def handle_endtag(self, tag):
        if tag == "small":
            self._small = False
        if tag == "label":
            self._label = None
        if tag == "dialog":
            self.inside = False

    def handle_data(self, data):
        if self.inside and self._label is not None:
            self._label["text"] += data
            if self._small:
                self._label["notes"][-1] += data


def labels_of(dialog_id: str) -> list[dict]:
    parser = Dialog(dialog_id)
    parser.feed(HTML)
    return parser.labels


def test_every_wireless_behavior_option_has_a_one_line_explanation():
    options = [l for l in labels_of("wireless-dialog") if "check-row" in l["class"]]
    assert len(options) == 11
    for option in options:
        assert option["notes"] and len(option["notes"][0].strip()) >= 40, option["text"][:60]
        assert len(option["notes"][0].strip()) <= 190, "a one-liner, not a paragraph: " + option["text"][:60]


def test_every_other_field_in_the_wireless_dialog_has_a_hint_too():
    fields = [l for l in labels_of("wireless-dialog") if "check-row" not in l["class"]]
    assert len(fields) == 15
    for field in fields:
        assert field["notes"] and len(field["notes"][0].strip()) >= 25, field["text"][:60]


def test_the_dot11v_explanation_matches_what_was_found_on_hardware():
    options = {l["text"].split("802.11v")[0] if "802.11v" in l["text"] else "": l for l in labels_of("wireless-dialog")}
    text = " ".join(l["text"] for l in labels_of("wireless-dialog") if "802.11v" in l["text"])
    assert "AOS 10" in text and "not sent" in text


def test_the_add_site_wizard_accepts_exactly_what_the_server_accepts():
    assert 'id="sw-file" type="file" accept="image/png,image/jpeg"' in HTML
    assert fp.MAX_PLAN_BYTES == 10 * 1024 * 1024
    assert "FP_PLAN_MAX = 10 * 1024 * 1024" in JS["floorplan.js"] and "const FP_PLAN_TYPES = ['image/png', 'image/jpeg']" in JS["floorplan.js"]
    assert "MiB" in HTML


def test_the_wizard_asks_for_a_site_a_building_a_floor_and_offers_the_plan():
    names = [re.sub(r"\s+", " ", l["text"]).strip() for l in labels_of("site-wizard-dialog")]
    assert any(n.startswith("Site name") for n in names) and any(n.startswith("First building") for n in names) and any(n.startswith("First floor") for n in names)
    assert 'id="sw-drop"' in HTML and 'id="fp-noplan"' in HTML


def test_every_close_button_has_a_dialog():
    dialogs = set(re.findall(r'<dialog id="([a-z-]+)-dialog"', HTML))
    wanted = set(re.findall(r'data-close="([a-z-]+)"', HTML))
    assert wanted <= dialogs, wanted - dialogs


def test_no_inline_handlers_or_styles_in_the_page():
    assert not re.search(r'\son[a-z]+\s*=', HTML), "an inline event handler would be blocked by the CSP"
    assert not re.search(r'<[a-z][^>]*\sstyle\s*=', HTML), "an inline style attribute would be blocked by the CSP"
    assert "javascript:" not in HTML.lower()


def test_scripts_never_build_html_from_data():
    for name in ("clientviz.js", "netservices.js", "floorplan.js"):
        assert not re.search(r"\.innerHTML\s*=|insertAdjacentHTML|document\.write", JS[name]), name
