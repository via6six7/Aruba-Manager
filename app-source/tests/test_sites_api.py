"""Sites, buildings, floors, plan upload, scale, and layout saving over HTTP.

No image library is installed (and none is added): plans are validated from their headers only, so the
tests build minimal PNG/JPEG headers by hand.
"""
from __future__ import annotations

import struct
import uuid
import zlib

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import AuditEvent, Floor, Site
from app.services import floorplans as fp
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

PNG, JPEG = "image/png", "image/jpeg"


def make_png(width: int, height: int, extra: int = 0) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + b"\xff" * 3 * min(width, 4) for _ in range(min(height, 4)))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + b"\x00" * extra)


def make_jpeg(width: int, height: int) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof + b"\xff\xd9" + b"\x00" * 16


def uniq(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def build(client, csrf, *, with_plan=True, size=(800, 600)):
    """site -> building -> floor (+ plan). Returns (site_id, building_id, floor_id)."""
    site = client.post("/api/v1/sites", headers=csrf, json={"name": uniq("HQ")}).json()
    b = client.post(f"/api/v1/sites/{site['id']}/buildings", headers=csrf, json={"name": "Main"})
    building_id = b.json()["buildings"][0]["id"]
    floor = client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "Level 1", "level": 1}).json()
    if with_plan:
        r = client.put(f"/api/v1/floors/{floor['id']}/plan", headers={**csrf, "Content-Type": PNG}, content=make_png(*size))
        assert r.status_code == 200, r.text
    return site["id"], building_id, floor["id"]


def layout(revision, **kw):
    body = {"revision": revision, "params": {"exponent": 3.0}, "walls": [], "aps": [], "zones": []}
    body.update(kw)
    return body


WALL = {"id": "w1", "x1": 100, "y1": 100, "x2": 400, "y2": 100, "material": "concrete"}
AP = {"id": "a1", "label": "Planned AP 1", "x": 200, "y": 300, "eirp_24": 18, "eirp_5": 21, "eirp_6": 21, "on_24": True, "on_5": True, "on_6": False}
ZONE = {"id": "z1", "name": "Open office", "kind": "coverage", "min_rssi": -67, "band": "any", "points": [[50, 50], [700, 50], [700, 500], [50, 500]]}


def actions(object_id):
    with SessionLocal() as db:
        return [e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.object_id == object_id).order_by(AuditEvent.created_at))]


# ------------------------------------------------------------------ access control


def test_everything_requires_a_login():
    with TestClient(app, base_url="https://localhost") as client:
        for method, path in (("get", "/api/v1/sites"), ("post", "/api/v1/sites"), ("get", "/api/v1/floors/x"), ("get", "/api/v1/floors/x/plan"),
                             ("put", "/api/v1/floors/x/plan"), ("put", "/api/v1/floors/x/layout"), ("put", "/api/v1/floors/x/scale"), ("get", "/api/v1/rf/model")):
            assert getattr(client, method)(path).status_code == 401, path


def test_a_viewer_can_look_but_not_change(admin, viewer):
    a_client, a_csrf = admin
    _, building_id, floor_id = build(a_client, a_csrf)
    client, csrf = viewer
    assert client.get("/api/v1/sites").status_code == 200
    assert client.get("/api/v1/rf/model").status_code == 200
    assert client.get(f"/api/v1/floors/{floor_id}").status_code == 200
    assert client.get(f"/api/v1/floors/{floor_id}/plan").status_code == 200
    writes = [
        client.post("/api/v1/sites", headers=csrf, json={"name": "x"}),
        client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "x"}),
        client.patch(f"/api/v1/floors/{floor_id}", headers=csrf, json={"name": "y"}),
        client.delete(f"/api/v1/floors/{floor_id}", headers=csrf),
        client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=make_png(10, 10)),
        client.delete(f"/api/v1/floors/{floor_id}/plan", headers=csrf),
        client.put(f"/api/v1/floors/{floor_id}/scale", headers=csrf, json={"x1": 0, "y1": 0, "x2": 100, "y2": 0, "meters": 10}),
        client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(2)),
    ]
    assert [w.status_code for w in writes] == [403] * len(writes)


def test_writes_need_a_csrf_token(admin):
    client, csrf = admin
    _, building_id, floor_id = build(client, csrf)
    assert client.post("/api/v1/sites", json={"name": "x"}).status_code == 403
    assert client.put(f"/api/v1/floors/{floor_id}/layout", json=layout(2)).status_code == 403
    assert client.put(f"/api/v1/floors/{floor_id}/plan", headers={"Content-Type": PNG, "X-CSRF-Token": "bad"}, content=make_png(9, 9)).status_code == 403


# ------------------------------------------------------------------ site / building / floor management


def test_tree_crud_validation_and_audit(admin):
    client, csrf = admin
    name = uniq("Campus")
    site = client.post("/api/v1/sites", headers=csrf, json={"name": f"  {name}  ", "address": "1 Main St", "notes": "n"})
    assert site.status_code == 201 and site.json()["name"] == name          # names are trimmed
    site_id = site.json()["id"]
    assert client.post("/api/v1/sites", headers=csrf, json={"name": name}).status_code == 409          # unique
    for bad in ({"name": "   "}, {"name": "a\x00b"}, {"name": "x" * 129}, {}):
        assert client.post("/api/v1/sites", headers=csrf, json=bad).status_code == 422, bad
    tree = client.post(f"/api/v1/sites/{site_id}/buildings", headers=csrf, json={"name": "North"}).json()
    building_id = tree["buildings"][0]["id"]
    assert client.post(f"/api/v1/sites/{site_id}/buildings", headers=csrf, json={"name": "North"}).status_code == 409
    other = client.post(f"/api/v1/sites/{site_id}/buildings", headers=csrf, json={"name": "South"})
    assert other.status_code == 201
    f1 = client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "Ground", "level": 0})
    f2 = client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "Basement", "level": -1})
    assert f1.status_code == f2.status_code == 201
    assert client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "Ground"}).status_code == 409
    assert client.post(f"/api/v1/buildings/{building_id}/floors", headers=csrf, json={"name": "Roof", "level": 999}).status_code == 422
    listed = next(s for s in client.get("/api/v1/sites").json() if s["id"] == site_id)
    north = next(b for b in listed["buildings"] if b["id"] == building_id)
    assert [f["name"] for f in north["floors"]] == ["Basement", "Ground"]            # ordered by level
    assert north["floors"][0] == {**north["floors"][0], "has_plan": False, "scale_set": False, "walls": 0, "aps": 0, "zones": 0, "revision": 1}
    renamed = client.patch(f"/api/v1/sites/{site_id}", headers=csrf, json={"address": "2 Side St"})
    assert renamed.json()["address"] == "2 Side St" and renamed.json()["name"] == name
    assert client.patch(f"/api/v1/floors/{f1.json()['id']}", headers=csrf, json={"level": 2}).json()["level"] == 2
    assert client.patch("/api/v1/sites/nope", headers=csrf, json={"name": "z"}).status_code == 404
    assert client.delete(f"/api/v1/sites/{site_id}", headers=csrf).status_code == 204
    assert client.get(f"/api/v1/floors/{f1.json()['id']}").status_code == 404           # cascade
    assert all(s["id"] != site_id for s in client.get("/api/v1/sites").json())
    assert actions(site_id) == ["site.created", "site.updated", "site.deleted"]


# ------------------------------------------------------------------ plan upload


def test_png_and_jpeg_plans_are_accepted_and_served_back_safely(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    png = make_png(1200, 800)
    r = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=png)
    assert r.status_code == 200
    body = r.json()
    assert (body["has_plan"], body["plan_mime"], body["plan_width"], body["plan_height"], body["plan_size"]) == (True, PNG, 1200, 800, len(png))
    assert body["revision"] == 2 and len(body["plan_sha256"]) == 64 and "plan_image" not in body
    served = client.get(f"/api/v1/floors/{floor_id}/plan")
    assert served.content == png and served.headers["content-type"] == PNG
    assert served.headers["x-content-type-options"] == "nosniff" and "no-store" in served.headers["cache-control"]
    jpg = make_jpeg(640, 480)
    r = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": JPEG}, content=jpg)
    assert r.status_code == 200 and (r.json()["plan_mime"], r.json()["plan_width"], r.json()["plan_height"]) == (JPEG, 640, 480)
    assert client.get(f"/api/v1/floors/{floor_id}/plan").headers["content-type"] == JPEG
    assert "floor.plan.uploaded" in actions(floor_id)


@pytest.mark.parametrize(
    "payload",
    [
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
        b"%PDF-1.7\n" + b"0" * 64,
        b"GIF89a" + b"\x01\x00\x01\x00" + b"0" * 32,
        b"MZ" + b"\x00" * 64,
        b"\x89PNG\r\n\x1a\n" + b"junk" * 8,                    # PNG signature but no IHDR
        b"\xff\xd8" + b"\x00" * 40,                            # JPEG signature but no frame header
        b"tiny",
    ],
)
def test_other_file_types_and_damaged_headers_are_refused(admin, payload):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    r = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=payload)
    assert r.status_code == 422, r.text
    assert client.get(f"/api/v1/floors/{floor_id}").json()["has_plan"] is False


def test_the_declared_content_type_is_not_trusted(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    r = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": JPEG}, content=make_png(100, 100))
    assert r.status_code == 200 and r.json()["plan_mime"] == PNG          # sniffed from the bytes


def test_dimension_limits(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    for w, h in ((fp.MAX_PLAN_SIDE + 1, 100), (100, fp.MAX_PLAN_SIDE + 1), (9000, 9000), (0, 10)):
        r = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=make_png(w, h))
        assert r.status_code == 422, (w, h, r.text)


def test_size_limits_depend_on_being_signed_in(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    two_mib = make_png(500, 500, extra=2 * 1024 * 1024)
    assert client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=two_mib).status_code == 200
    too_big = make_png(500, 500, extra=fp.MAX_PLAN_BYTES + 1)
    assert client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=too_big).status_code == 413
    with TestClient(app, base_url="https://localhost") as anonymous:       # no session cookie: the normal small limit applies
        assert anonymous.put(f"/api/v1/floors/{floor_id}/plan", headers={"Content-Type": PNG}, content=two_mib).status_code == 413
        assert anonymous.put(f"/api/v1/floors/{floor_id}/plan", headers={"Content-Type": PNG}, content=make_png(10, 10)).status_code == 401
    # the larger allowance is for this one route only
    assert client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, content=b"{" + b" " * (2 * 1024 * 1024) + b"}").status_code == 413


def test_replacing_a_plan_with_a_different_size_never_silently_discards_work(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, size=(800, 600))
    client.put(f"/api/v1/floors/{floor_id}/scale", headers=csrf, json={"x1": 0, "y1": 0, "x2": 100, "y2": 0, "meters": 10})
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    assert client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, walls=[WALL], aps=[AP], zones=[ZONE])).status_code == 200
    same = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=make_png(800, 600, extra=5))
    assert same.status_code == 200 and len(same.json()["layout"]["walls"]) == 1 and same.json()["scale_px_per_m"] == 10     # same size keeps everything
    other = client.put(f"/api/v1/floors/{floor_id}/plan", headers={**csrf, "Content-Type": PNG}, content=make_png(1000, 700))
    assert other.status_code == 409 and "confirm_reset=true" in other.json()["detail"]
    assert client.get(f"/api/v1/floors/{floor_id}").json()["plan_width"] == 800
    reset = client.put(f"/api/v1/floors/{floor_id}/plan?confirm_reset=true", headers={**csrf, "Content-Type": PNG}, content=make_png(1000, 700))
    body = reset.json()
    assert reset.status_code == 200 and body["plan_width"] == 1000 and body["scale_px_per_m"] is None
    assert (body["layout"]["walls"], body["layout"]["aps"], body["layout"]["zones"]) == ([], [], [])
    assert body["layout"]["params"] == {"exponent": 3.0}


def test_deleting_the_plan_clears_what_was_drawn_on_it(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf)
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, walls=[WALL]))
    assert client.delete(f"/api/v1/floors/{floor_id}/plan", headers=csrf).status_code == 204
    floor = client.get(f"/api/v1/floors/{floor_id}").json()
    assert floor["has_plan"] is False and floor["layout"]["walls"] == [] and floor["scale_px_per_m"] is None
    assert client.get(f"/api/v1/floors/{floor_id}/plan").status_code == 404
    assert "floor.plan.deleted" in actions(floor_id)


# ------------------------------------------------------------------ scale


def test_scale_from_two_points(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf)
    r = client.put(f"/api/v1/floors/{floor_id}/scale", headers=csrf, json={"x1": 100, "y1": 100, "x2": 400, "y2": 500, "meters": 25})
    assert r.status_code == 200 and r.json()["scale_px_per_m"] == pytest.approx(500 / 25)       # 3-4-5 triangle: 500 px
    for bad in ({"x1": 0, "y1": 0, "x2": 2, "y2": 0, "meters": 5}, {"x1": 0, "y1": 0, "x2": 100, "y2": 0, "meters": 0},
                {"x1": 0, "y1": 0, "x2": 100, "y2": 0, "meters": 5000}, {"x1": 0, "y1": 0, "x2": 9999, "y2": 0, "meters": 5}):
        assert client.put(f"/api/v1/floors/{floor_id}/scale", headers=csrf, json=bad).status_code == 422, bad
    _, _, bare = build(client, csrf, with_plan=False)
    assert client.put(f"/api/v1/floors/{bare}/scale", headers=csrf, json={"x1": 0, "y1": 0, "x2": 100, "y2": 0, "meters": 5}).status_code == 409


# ------------------------------------------------------------------ layout


def test_layout_round_trip_and_revision_guard(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf)
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    saved = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, walls=[WALL], aps=[AP], zones=[ZONE], params={"exponent": 3.6}))
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["revision"] == rev + 1 and body["layout"]["params"] == {"exponent": 3.6}
    assert body["layout"]["walls"][0]["material"] == "concrete" and body["layout"]["zones"][0]["points"][2] == [700, 500]
    stale = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev))
    assert stale.status_code == 409 and "changed by someone else" in stale.json()["detail"]
    assert client.get(f"/api/v1/floors/{floor_id}").json()["layout"]["walls"][0]["id"] == "w1"      # the stale save changed nothing
    tree = next(f for s in client.get("/api/v1/sites").json() for b in s["buildings"] for f in b["floors"] if f["id"] == floor_id)
    assert (tree["walls"], tree["aps"], tree["zones"], tree["scale_set"]) == (1, 1, 1, False)
    assert "floor.layout.saved" in actions(floor_id)


@pytest.mark.parametrize(
    "mutate, expect",
    [
        (lambda b: b["walls"][0].update(material="unobtainium"), 422),
        (lambda b: b["walls"][0].update(x1=100, y1=100, x2=100.5, y2=100.5), 422),            # 0.71 px long
        (lambda b: b["walls"][0].update(x2=900), 422),                                      # outside an 800 px plan
        (lambda b: b["walls"].append(dict(b["walls"][0])), 422),                            # duplicate id
        (lambda b: b["aps"][0].update(x=801), 422),
        (lambda b: b["aps"][0].update(eirp_5=99), 422),
        (lambda b: b["aps"][0].update(label="  "), 422),
        (lambda b: b["zones"][0].update(points=[[0, 0], [10, 10]]), 422),                   # needs 3 points
        (lambda b: b["zones"][0].update(points=[[0, 0], [10, 10], [5, 900]]), 422),
        (lambda b: b["zones"][0].update(kind="vip"), 422),
        (lambda b: b["zones"][0].update(min_rssi=-20), 422),
        (lambda b: b["params"].update(exponent=0.5), 422),
        (lambda b: b["aps"][0].update(channel_5=37), 422),                                  # not a channel this planner offers
        (lambda b: b["aps"][0].update(channel_24=2), 422),                                  # only 1, 6 and 11
        (lambda b: b["aps"][0].update(channel_6=2), 422),
        (lambda b: b["aps"][0].update(height_m=0.1), 422),
        (lambda b: b["aps"][0].update(height_m=99), 422),
        (lambda b: b.update(measurements=[{"id": "m1", "x": 10, "y": 10, "band": "7", "dbm": -60}]), 422),
        (lambda b: b.update(measurements=[{"id": "m1", "x": 10, "y": 10, "band": "5", "dbm": 5}]), 422),     # a received signal is negative
        (lambda b: b.update(measurements=[{"id": "m1", "x": 10, "y": 10, "band": "5", "dbm": -200}]), 422),
        (lambda b: b.update(measurements=[{"id": "m1", "x": 99999, "y": 10, "band": "5", "dbm": -60}]), 422),
        (lambda b: b.update(measurements=[{"id": "m1", "x": 10, "y": 10, "band": "5", "dbm": -60, "note": "x" * 81}]), 422),
        (lambda b: b.update(measurements=[{"id": "m%d" % i, "x": 10, "y": 10, "band": "5", "dbm": -60} for i in range(301)]), 422),
        (lambda b: b["walls"][0].update(id="has space"), 422),
        (lambda b: b["walls"].extend({"id": f"w{i}", "x1": 1, "y1": 1, "x2": 50, "y2": 50 + i % 5, "material": "glass"} for i in range(2, 3003)), 422),
    ],
)
def test_layout_validation(admin, mutate, expect):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, size=(800, 600))
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    body = layout(rev, walls=[dict(WALL)], aps=[dict(AP)], zones=[dict(ZONE)])
    mutate(body)
    assert client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=body).status_code == expect
    assert client.get(f"/api/v1/floors/{floor_id}").json()["revision"] == rev          # nothing was saved


def test_layout_needs_a_plan(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, with_plan=False)
    assert client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(1)).status_code == 409


def test_inventory_access_points_are_validated_and_placed_once(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    _, _, one = build(client, csrf)
    _, _, two = build(client, csrf)
    placed = {**AP, "access_point_id": ap_id}
    rev = client.get(f"/api/v1/floors/{one}").json()["revision"]
    assert client.put(f"/api/v1/floors/{one}/layout", headers=csrf, json=layout(rev, aps=[{**AP, "access_point_id": "no-such-ap"}])).status_code == 422
    twice = [placed, {**placed, "id": "a2", "label": "again"}]
    assert client.put(f"/api/v1/floors/{one}/layout", headers=csrf, json=layout(rev, aps=twice)).status_code == 422
    assert client.put(f"/api/v1/floors/{one}/layout", headers=csrf, json=layout(rev, aps=[placed])).status_code == 200
    rev2 = client.get(f"/api/v1/floors/{two}").json()["revision"]
    clash = client.put(f"/api/v1/floors/{two}/layout", headers=csrf, json=layout(rev2, aps=[placed]))
    assert clash.status_code == 409 and "already placed on floor" in clash.json()["detail"]
    free = client.put(f"/api/v1/floors/{two}/layout", headers=csrf, json=layout(rev2, aps=[AP]))      # planned (not inventory) APs may repeat
    assert free.status_code == 200


# ------------------------------------------------------------------ model constants


def test_rf_model_endpoint_matches_the_service_constants(admin):
    client, _ = admin
    model = client.get("/api/v1/rf/model").json()
    assert [b["key"] for b in model["bands"]] == ["24", "5", "6"]
    assert {m["key"] for m in model["materials"]} == set(fp.MATERIALS)
    for material in model["materials"]:                                  # heavier materials never lose less, and higher bands never lose less
        loss = material["loss_db"]
        assert 0 < loss["24"] <= loss["5"] <= loss["6"], material
    order = [next(m for m in model["materials"] if m["key"] == key)["loss_db"]["5"] for key in ("glass", "drywall", "wood", "brick", "concrete", "metal")]
    assert order == sorted(order)
    assert model["limits"]["walls"] == 3000 and "Planning estimate only" in model["notice"]


def test_channels_heights_and_measurements_are_stored_and_reset_with_the_plan(admin):
    client, csrf = admin
    _, _, floor_id = build(client, csrf, size=(800, 600))
    rev = client.get(f"/api/v1/floors/{floor_id}").json()["revision"]
    ap = dict(AP, channel_24=6, channel_5=149, channel_6=None, height_m=3.2)
    measurements = [{"id": "m1", "x": 120, "y": 80, "band": "5", "dbm": -58.5, "note": "by the window"}, {"id": "m2", "x": 400, "y": 300, "band": "24", "dbm": -71}]
    saved = client.put(f"/api/v1/floors/{floor_id}/layout", headers=csrf, json=layout(rev, aps=[ap], measurements=measurements))
    assert saved.status_code == 200, saved.text
    stored = client.get(f"/api/v1/floors/{floor_id}").json()["layout"]
    assert (stored["aps"][0]["channel_24"], stored["aps"][0]["channel_5"], stored["aps"][0]["channel_6"], stored["aps"][0]["height_m"]) == (6, 149, None, 3.2)
    assert [m["dbm"] for m in stored["measurements"]] == [-58.5, -71] and stored["measurements"][0]["note"] == "by the window" and stored["measurements"][1]["note"] is None
    model = client.get("/api/v1/rf/model").json()
    assert model["channels"]["24"] == [1, 6, 11] and 36 in model["channels"]["5"] and model["noise_dbm"]["5"] == -95 and model["client_height_m"] == 1.0 and model["limits"]["measurements"] == 300
    assert "interference" in model["notice"]
    assert client.delete(f"/api/v1/floors/{floor_id}/plan", headers=csrf).status_code == 204
    assert client.get(f"/api/v1/floors/{floor_id}").json()["layout"]["measurements"] == []            # the measurements belong to that image
