"""Cluster grouping from `show summary` readings: the real factory AP-325 capture, plus synthetic member readings (a real member's output has
not been captured, so those follow the documented meaning of the same labels)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.adapters.tables import parse_summary_facts
from app.database import SessionLocal
from app.main import app
from app.models import AccessPoint, ApObservation
from app.services.clusters import build_clusters, facts_from_summary
from app.services.observations import store_observation
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)

REAL = (Path(__file__).parent / "fixtures" / "aos10_console" / "show_summary.txt").read_text(encoding="utf-8")


def summary(*, own: str, conductor: str, extra: dict[str, str] | None = None) -> dict:
    text = REAL.replace("198.51.100.189", own, 2).replace(f"Conductor IP Address   *:{own}", f"Conductor IP Address   *:{conductor}", 1)
    for label, value in (extra or {}).items():
        text = text.replace(next(line for line in text.splitlines() if line.startswith(label)), f"{label:<21}:{value}")
    return parse_summary_facts(text)


def put(ap_id: str, facts: dict, *, age: timedelta = timedelta(0)) -> None:
    with SessionLocal() as db:
        ap = db.get(AccessPoint, ap_id)
        store_observation(db, ap, "summary", facts, datetime.now(timezone.utc) - age)
        db.commit()


def test_the_real_factory_capture_reads_as_a_conductor_on_its_own():
    facts = facts_from_summary(parse_summary_facts(REAL)["pairs"])
    assert facts["conductor_ip"] == "198.51.100.189" and facts["own_ip"] == "198.51.100.189" and facts["vc_ip"] is None
    assert facts["dtls"] == "enable" and facts["config_dirty"] == "disable" and facts["managed_via"] == "Local" and facts["vc_transitions"] == "0"


def test_a_conductor_and_its_members_form_one_cluster():
    ids = [seed_ap(configs=[])[0] for _ in range(3)]
    conductor_ip, mine = "10.77.0.1", []
    with SessionLocal() as db:
        for ap_id, address in zip(ids, (conductor_ip, "10.77.0.2", "10.77.0.3")):
            db.get(AccessPoint, ap_id).address = address
        db.commit()
    for ap_id, address in zip(ids, (conductor_ip, "10.77.0.2", "10.77.0.3")):
        put(ap_id, summary(own=address, conductor=conductor_ip))
    with SessionLocal() as db:
        out = build_clusters(db)
    cluster = next(c for c in out["clusters"] if c["key"] == conductor_ip)
    assert cluster["size"] == 3 and cluster["conductor_in_inventory"] is True and cluster["conductor_ip"] == conductor_ip
    assert [m["role"] for m in sorted(cluster["members"], key=lambda m: m["address"])] == ["conductor", "member", "member"]
    assert not [f for f in cluster["findings"] if f["severity"] == "warning"]


def test_members_without_their_conductor_in_the_inventory_are_said_so():
    a, b = seed_ap(configs=[])[0], seed_ap(configs=[])[0]
    with SessionLocal() as db:
        db.get(AccessPoint, a).address, db.get(AccessPoint, b).address = "10.78.0.2", "10.78.0.3"
        db.commit()
    put(a, summary(own="10.78.0.2", conductor="10.78.0.1")); put(b, summary(own="10.78.0.3", conductor="10.78.0.1"))
    with SessionLocal() as db:
        cluster = next(c for c in build_clusters(db)["clusters"] if c["key"] == "10.78.0.1")
    assert cluster["size"] == 2 and cluster["conductor_in_inventory"] is False
    assert any("not in this inventory" in f["text"] for f in cluster["findings"])


def test_two_conductors_in_one_group_and_other_oddities_are_flagged_in_the_aps_own_words():
    a, b = seed_ap(configs=[])[0], seed_ap(configs=[])[0]
    with SessionLocal() as db:
        db.get(AccessPoint, a).address, db.get(AccessPoint, b).address = "10.79.0.1", "10.79.0.2"
        db.commit()
    put(a, summary(own="10.79.0.1", conductor="10.79.0.1", extra={"Configuration Dirty": "enable", "Cluster-Security DTLS": "disable", "Number of VC transition": "3"}))
    put(b, summary(own="10.79.0.2", conductor="10.79.0.1", extra={"Managed Via": "Aruba Central"}), age=timedelta(days=2))
    # b reports a's address as its conductor, so only a is a conductor: make b claim the role too
    put(b, summary(own="10.79.0.1", conductor="10.79.0.1", extra={"Managed Via": "Aruba Central"}), age=timedelta(days=2))
    with SessionLocal() as db:
        cluster = next(c for c in build_clusters(db)["clusters"] if c["key"] == "10.79.0.1")
    texts = " | ".join(f["text"] for f in cluster["findings"])
    assert "More than one access point" in texts and "Configuration Dirty: enable" in texts and "DTLS disabled" in texts and "moved 3 time(s)" in texts
    assert "managed via Aruba Central" in texts and "more than a day old" in texts


def test_an_access_point_without_a_reading_is_listed_apart_and_a_zero_conductor_stands_alone():
    unread, zero = seed_ap(configs=[])[0], seed_ap(configs=[])[0]
    put(zero, parse_summary_facts(REAL.replace("Conductor IP Address   *:198.51.100.189", "Conductor IP Address   *:0.0.0.0")))
    with SessionLocal() as db:
        out = build_clusters(db)
        address = db.get(AccessPoint, zero).address
    assert any(u["ap_id"] == unread for u in out["unobserved"])
    solo = next(c for c in out["clusters"] if c["key"] == f"standalone:{address}")
    assert solo["size"] == 1 and solo["conductor_ip"] is None and solo["members"][0]["role"] == "unknown"
    assert any("did not report a conductor" in f["text"] for f in solo["findings"])


def test_the_endpoint_is_for_administrators_only(admin, viewer):
    with TestClient(app, base_url="https://localhost") as anonymous:
        assert anonymous.get("/api/v1/clusters").status_code == 401
    client, _ = viewer
    assert client.get("/api/v1/clusters").status_code == 403
    client, _ = admin
    response = client.get("/api/v1/clusters")
    assert response.status_code == 200 and {"clusters", "unobserved", "notice"} <= set(response.json())
    assert "Conductor Key" not in response.text and "00000000000000000000" not in response.text      # the conductor key is never part of it
