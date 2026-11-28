"""The in-app Help and CLI guide: content integrity, honesty rules, the API, and the search (run under node)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import help_content as hc
from test_backup_api import admin, viewer  # noqa: F401  (fixtures)

STATIC = Path(__file__).resolve().parents[1] / "backend" / "app" / "static"
DATA = Path(__file__).resolve().parents[1] / "backend" / "app" / "data"
HELP = hc.build_help()
ENTRIES = HELP["entries"]
BY_ID = {e["id"]: e for e in ENTRIES}
LEVELS = {item["key"] for item in HELP["levels"]}
KINDS = {item["key"] for item in HELP["kinds"]}
REQUIRED = ("id", "kind", "title", "summary", "body", "category", "verification", "evidence", "command", "example", "tags", "related", "app_link", "warning", "platforms")


def test_every_entry_is_well_formed():
    assert len(ENTRIES) >= 200
    for e in ENTRIES:
        assert set(REQUIRED) <= set(e), e["id"]
        assert re.fullmatch(r"[a-z][a-z0-9-]*", e["id"]), e["id"]
        assert e["kind"] in KINDS and e["verification"] in LEVELS, e["id"]
        assert e["title"].strip() and e["summary"].strip() and e["category"].strip(), e["id"]
        assert isinstance(e["body"], list) and all(isinstance(p, str) and p.strip() for p in e["body"]), e["id"]
        assert isinstance(e["tags"], list) and isinstance(e["related"], list) and isinstance(e["platforms"], list), e["id"]
        assert len(e["title"]) <= 120 and len(e["summary"]) <= 400, e["id"]


def test_ids_are_unique_and_every_link_resolves():
    dupes = [i for i, n in Counter(e["id"] for e in ENTRIES).items() if n > 1]
    assert dupes == []
    for e in ENTRIES:
        for rel in e["related"]:
            assert rel in BY_ID, f"{e['id']} -> {rel}"
            assert rel != e["id"], e["id"]
        if e["app_link"]:
            assert e["app_link"]["page"] in hc.VALID_PAGES and e["app_link"]["label"].strip(), e["id"]


def test_the_command_index_is_exactly_what_the_ap_printed():
    printed = json.loads((DATA / "ap325_aos10_show_commands.json").read_text(encoding="utf-8"))
    assert len(printed) == 202 and printed[0][0] == "1xcert" and printed[-1][0] == "zigbee"
    assert ["clients", "Dynamic DNS client list"] in printed and ["about", "About"] in printed       # descriptions are verbatim, odd ones included
    commands = {e["command"] for e in ENTRIES if e["command"]}
    for name, _ in printed:
        assert f"show {name}" in commands or name in hc._HAND_COVERED, name
    for e in ENTRIES:                     # nothing is described as listed unless the AP printed it
        if e["id"].startswith("c-listed-"):
            assert e["verification"] == "listed" and e["command"][len("show "):] in {n for n, _ in printed}, e["id"]
            description = dict(printed)[e["command"][5:]]
            assert (description in e["summary"]) if description else ("no description" in e["summary"].lower()), e["id"]


def test_verification_levels_are_honest():
    """The strongest label may only appear where output was actually captured, and sample output only where it was."""
    for e in ENTRIES:
        if e["verification"] == "observed":
            assert e["evidence"] and e["platforms"], f"{e['id']}: observed needs evidence and the platforms it was seen on"
        if e["verification"] in ("observed", "listed", "expected"):
            assert e["evidence"].strip(), e["id"]
        if e["example"]:
            assert e["verification"] == "observed", f"{e['id']}: sample output only for captured commands"
        if e["verification"] == "listed":
            assert not e["example"], e["id"]
    observed_cmds = {e["command"] for e in ENTRIES if e["kind"] == "command" and e["verification"] == "observed"}
    assert {"show version", "show about", "show summary", "show aps", "show ap-env", "show swarm state"} <= observed_cmds
    assert BY_ID["c-tech-support"]["verification"] == "listed"          # the name was seen (in show ? and the AP banner), the output was not
    assert BY_ID["c-running-config"]["verification"] == "observed" and BY_ID["c-no-paging"]["verification"] == "observed"
    assert "Parse error" in BY_ID["c-no-paging"]["example"] and "Incomplete command" in BY_ID["c-uplink"]["example"]   # refusals are evidence too
    # Configuration syntax is "observed" only where that exact spelling appeared in a real running configuration; the rest stays "expected".
    expected_syntax = {e["id"] for e in ENTRIES if e["kind"] == "concept" and e["verification"] == "expected"}
    assert expected_syntax == set(), expected_syntax          # every syntax entry now rests on lines a real AP printed
    for e in ENTRIES:
        if e["kind"] == "concept" and e["verification"] == "observed":
            assert e["example"] and e["platforms"], e["id"]               # it must show the real lines it rests on
    for must_be_observed in ("c-clients", "c-clock", "c-cpu", "c-memory", "c-image", "c-uplink", "x-ssid-profile", "x-access-rule", "x-syslog"):
        assert BY_ID[must_be_observed]["verification"] == "observed", must_be_observed


def test_no_secret_and_no_identifying_value_in_any_sample():
    text = json.dumps(ENTRIES)
    for pattern, what in ((r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", "real-looking MAC"), (r"\b(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b", "private LAN address"), (r"CN[A-Z0-9]{8,}", "real-looking serial")):
        hits = [m.group(0) for m in re.finditer(pattern, text, re.IGNORECASE)]
        allowed = {"aa:bb:cc:dd:ee:01", "cntestser1"}   # the placeholders used in this project's sanitised fixtures
        assert [h for h in hits if h.lower() not in allowed] == [], what
    for e in ENTRIES:
        if e["example"]:
            assert not re.search(r"(?i)\bkey\b\s*:\s*[0-9a-f]{16,}", e["example"]), e["id"]
            assert "Conductor Key" not in e["example"] and "RADIUS" not in e["example"], e["id"]
            no_versions = re.sub(r"(?i)version\s*:?\s*\d+(?:\.\d+){3}", "", e["example"])      # firmware versions look like IPs
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", no_versions):
                assert ip.startswith(("198.51.100.", "255.255.255.", "0.0.0.")), (e["id"], ip)


def test_risky_commands_carry_a_caution_and_the_app_never_claims_to_run_them():
    for name in ("debug", "pcap", "crypto", "trace", "support-commands", "cpcert", "malloc-state-dumps"):
        e = BY_ID[f"c-listed-{name}"]
        assert e["warning"] and "does not run it" in e["warning"], name
    runs = BY_ID["g-what-runs"]["body"][0] + BY_ID["g-what-runs"]["body"][1]
    for risky in ("debug", "pcap", "crypto", "reload", "write", "configure"):
        assert risky not in runs.lower(), risky


def test_every_command_the_diagnostics_collector_runs_is_documented():
    from app.services.diagnostics import COLLECTION_PROFILES
    known = {e["command"] for e in ENTRIES if e["command"]}
    for spec in COLLECTION_PROFILES["full"]["commands"]:
        assert spec.command in known or spec.command == "show tech-support supplemental", spec.command


def test_the_live_reading_commands_are_documented_in_the_what_runs_guide():
    from app.worker import _OBSERVE_SPECS
    body = " ".join(BY_ID["g-what-runs"]["body"]).lower()
    for spec in _OBSERVE_SPECS:
        assert spec.command in body, spec.command
        assert spec.command.startswith("show "), spec.command


def test_the_discovery_commands_are_documented_in_the_what_runs_guide():
    from app.adapters.aruba_instant import _DISCOVERY_COMMANDS
    body = " ".join(BY_ID["g-what-runs"]["body"]).lower()
    for command in _DISCOVERY_COMMANDS:
        assert command.lower() in body, command


def test_guides_cover_every_feature_page_and_every_status():
    for page in ("backups", "diagnostics", "sites", "security", "netsvc", "guests", "aps", "credentials", "deployments", "platforms", "jobs", "audit"):
        assert any(e["app_link"] and e["app_link"]["page"] == page for e in ENTRIES), page
    from app.platforms import get_platform_catalog  # noqa: F401
    compat = " ".join(BY_ID["g-compat"]["body"])
    for status in ("supported", "firmware_below_minimum", "catalog_refresh_required", "model_unknown", "uncataloged_read_only", "firmware_unknown", "central_managed", "externally_managed", "rediscovery_required"):
        assert status in compat, status


# ------------------------------------------------------------------ API


def test_help_requires_a_login_and_any_signed_in_role_may_read_it(admin, viewer):
    with TestClient(app, base_url="https://localhost") as anonymous:
        assert anonymous.get("/api/v1/help").status_code == 401
    for client, _ in (admin, viewer):
        r = client.get("/api/v1/help")
        assert r.status_code == 200
        body = r.json()
        assert body["version"] == hc.CONTENT_VERSION and len(body["entries"]) == len(ENTRIES)
        assert [l["key"] for l in body["levels"]] == ["observed", "listed", "expected", "manager"]
        assert {k["key"] for k in body["kinds"]} == KINDS


def test_help_is_read_only(admin):
    client, csrf = admin
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client, method)("/api/v1/help", headers=csrf).status_code in (404, 405)


# ------------------------------------------------------------------ search (pure JavaScript, run under node)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_search_behaves_on_the_real_content(tmp_path):
    dump = tmp_path / "help.json"
    dump.write_text(json.dumps(HELP), encoding="utf-8")
    script = Path(__file__).parent / "helpsearch_check.js"
    done = subprocess.run(["node", str(script), str(STATIC), str(dump)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "checks passed" in done.stdout


def test_the_search_module_is_pure():
    text = (STATIC / "helpsearch.js").read_text(encoding="utf-8")
    for forbidden in ("document.", "window.", "fetch(", "XMLHttpRequest", "innerHTML", "eval(", "new RegExp", "localStorage"):
        assert forbidden not in text, forbidden
