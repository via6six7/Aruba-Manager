"""Heat map v2 in the browser: the wiring is checked as text so a renamed element or a missing script cannot silently break the editor."""
from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS2 = (STATIC / "floorplan2.js").read_text(encoding="utf-8")
JS1 = (STATIC / "floorplan.js").read_text(encoding="utf-8")


def test_scripts_load_in_dependency_order():
    scripts = re.findall(r'<script src="/([a-z0-9]+\.js)"', HTML)
    order = ["rfmodel.js", "heatreport.js", "floorplan.js", "floorplan2.js", "app.js"]
    assert [scripts.index(s) for s in order] == sorted(scripts.index(s) for s in order)


def test_every_element_the_new_code_touches_exists_in_the_page():
    ids = set(re.findall(r"\$\('#([A-Za-z0-9_-]+)'\)", JS2)) | set(re.findall(r"\$\('#([A-Za-z0-9_-]+)'\)", JS1))
    missing = sorted(i for i in ids if f'id="{i}"' not in HTML)
    assert not missing, missing
    assert 'data-tool="measure"' in HTML and 'data-close="meas"' in HTML and 'value="snr"' in HTML and 'value="sinr"' in HTML


def test_the_editor_calls_the_new_code_at_the_right_moments():
    for hook in ("fpV2Open();", "fpV2Refresh();", "fpDrawOverlays(ctx, px);", "fpGridSnap(p)", "fpInspectorExtras(box, item, edit);", "wireFloorplan2();", "fpMeasureAt(p)"):
        assert hook in JS1, hook
    assert "function fpRender(target)" in JS1 and "!target && fp.sel" in JS1                 # a picture of the floor shows nothing as selected


def test_new_code_builds_nodes_with_text_content_and_never_html_strings():
    assert "innerHTML" not in JS2 and "insertAdjacentHTML" not in JS2 and "eval(" not in JS2 and "document.write" not in JS2


def test_a_picture_and_a_report_are_made_in_the_browser_and_nothing_is_uploaded():
    assert "toBlob" in JS2 and "createObjectURL" in JS2 and "HeatReport.build" in JS2
    assert "fetch(" not in JS2 and "XMLHttpRequest" not in JS2 and "api(" not in JS2


def test_calibration_never_changes_the_plan_until_the_person_applies_it():
    calibrate = JS2[JS2.index("function fpCalibrate()"):JS2.index("function fpApplyCalibration()")]
    assert "params.exponent =" not in calibrate and "fpPush()" not in calibrate
    apply = JS2[JS2.index("function fpApplyCalibration()"):JS2.index("/* ----", JS2.index("function fpApplyCalibration()"))]
    assert "fpPush();" in apply and "params.exponent =" in apply
    suggest = JS2[JS2.index("function fpSuggestChannels()"):JS2.index("function fpApplyChannels()")]
    assert "fpPush()" not in suggest and "fp.work" not in suggest                         # a suggestion only reads the plan


def test_the_viewer_cannot_edit_channels_measurements_or_pasting():
    assert "fpEditable()" in JS2[JS2.index("function fpPaste()"):JS2.index("function fpPaste()") + 120]
    assert "select.disabled = !fpEditable();" in JS2 and "if (fpEditable())" in JS2[JS2.index("function fpRenderMeasurements()"):]


def test_opening_a_floor_is_not_an_unsaved_change():
    """A layout saved by an older version lacks `measurements`; the default must be filled in BEFORE the baseline is taken, or merely opening the floor shows
    'unsaved changes' and the next floor you open asks whether to discard them (found when a scenario hung on that confirm)."""
    body = JS1[JS1.index("async function openFloor"):]
    body = body[: body.index("\n}\n")]
    assert body.index("fp.work.measurements = fp.work.measurements || []") < body.index("fp.base = JSON.stringify(fp.work)")
    assert body.index("fp.work.params = fp.work.params || { exponent: 3 }") < body.index("fp.base = JSON.stringify(fp.work)")
