"""AP icons on the floor plan: the model list the server sends, the model stored on a placed AP, the pictures (under node) and the wiring of the page."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.platforms import get_platform_catalog
from app.services import floorplans as fp
from test_backup_api import admin, viewer  # noqa: F401  (fixtures)
from test_sites_api import AP, build, layout

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"


def test_every_catalog_model_is_offered_with_its_bands_and_a_picture(admin):
    client, _ = admin
    served = client.get("/api/v1/rf/model").json()["ap_models"]
    catalog = get_platform_catalog().models()
    assert [m["model"] for m in served] == [m.model for m in catalog] and len(served) >= 90
    by_model = {m.model: m for m in catalog}
    for entry in served:
        definition = by_model[entry["model"]]
        assert entry["form_factor"] == definition.form_factor and entry["wifi_generation"] == definition.wifi_generation
        assert entry["bands"] == [{"2.4": "24", "5": "5", "6": "6"}[b] for b in definition.wlan_bands]
        assert entry["icon"] == fp.icon_family(definition.form_factor) and entry["icon"] != "generic", entry     # no catalog model falls back to the generic picture
    assert fp.icon_family("something-new") == "generic" and fp.icon_family(None) == "generic"
    assert set(fp.ICON_FAMILY.values()) == {"ceiling", "wallplate", "remote", "outdoor", "rugged", "hazardous", "bridge"}


def test_a_viewer_can_read_the_model_list(viewer):
    client, _ = viewer
    assert len(client.get("/api/v1/rf/model").json()["ap_models"]) >= 90


def test_the_model_of_a_placed_ap_is_validated_normalised_and_kept(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf)
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    saved = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, aps=[{**AP, "model": "ap-325"}, {**AP, "id": "a2", "label": "No model", "model": None}, {**AP, "id": "a3", "label": "Blank", "model": "  "}]))
    assert saved.status_code == 200, saved.text
    stored = {a["id"]: a for a in client.get(f"/api/v1/floors/{floor_id}").json()["layout"]["aps"]}
    assert stored["a1"]["model"] == "AP-325" and stored["a2"]["model"] is None and stored["a3"]["model"] is None
    rev = saved.json()["revision"]
    for bad in ("AP-999", "Ubiquiti U6", "x" * 40, "AP-325; DROP TABLE", 325):
        refused = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, aps=[{**AP, "model": bad}]))
        assert refused.status_code == 422, (bad, refused.status_code)


def test_a_layout_saved_before_models_existed_still_loads_and_saves(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf)
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    old_ap = {k: v for k, v in AP.items()}                              # no `model` key at all, as saved by every earlier release
    assert "model" not in old_ap
    saved = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, aps=[old_ap]))
    assert saved.status_code == 200 and client.get(f"/api/v1/floors/{floor_id}").json()["layout"]["aps"][0]["model"] is None


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_pictures_under_node_agree_with_the_servers_model_list(admin, tmp_path):
    client, _ = admin
    dump = tmp_path / "rf_model.json"
    dump.write_text(json.dumps(client.get("/api/v1/rf/model").json()))
    done = subprocess.run(["node", str(Path(__file__).parent / "apicons_check.js"), str(STATIC), str(dump)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr + done.stdout
    assert "checks passed" in done.stdout


def test_the_page_draws_places_and_edits_with_the_models():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    js1 = (STATIC / "floorplan.js").read_text(encoding="utf-8")
    js2 = (STATIC / "floorplan2.js").read_text(encoding="utf-8")
    icons = (STATIC / "apicons.js").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/([a-z0-9]+\.js)"', html)
    assert scripts.index("apicons.js") < scripts.index("floorplan.js") < scripts.index("floorplan2.js")
    assert 'id="fp-ap-model"' in html and 'id="fp-ap-legend"' in html
    ids = set(re.findall(r"\$\('#(fp-ap-[a-z-]+)'\)", js1 + js2))
    assert ids == {"fp-ap-model", "fp-ap-legend"} and all(f'id="{i}"' in html for i in ids)
    assert "ApIcons.draw(ctx, fpApFamily(a)" in js1                      # the plan (and the exported picture) draws the icon, not a plain circle
    assert "model: entry ? entry.model : null" in js1 and "on_24: has('24'), on_5: has('5'), on_6: false" in js1      # a new AP takes the chosen model and only the bands the model has
    assert "fpInspectorModel(box, item, edit)" in js1 and "function fpApplyModel" in js2
    assert "model: fpApModel(a)" in js2                                  # the report's bill of materials counts the model shown on the plan
    assert "innerHTML" not in icons and "document.createElement('canvas')" in icons and "fetch(" not in icons and "Image(" not in icons      # drawn with paths: no vendor image, no request


def test_the_pictures_are_not_vendor_artwork():
    icons = (STATIC / "apicons.js").read_text(encoding="utf-8")
    assert "Nothing here is a vendor image" in icons and "not a photograph" in (STATIC / "floorplan2.js").read_text(encoding="utf-8")
    assert not list(STATIC.glob("*.png")) and not list(STATIC.glob("*.svg"))
