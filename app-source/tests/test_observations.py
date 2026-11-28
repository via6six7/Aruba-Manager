"""Live readings: `show summary` facts (parsed from the two real AP-325 captures), `show clients` (header-driven; only an empty real
table has been captured), the worker job, discovery integration, and the admin-only API."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

import app.worker as worker
from app.adapters.base import DeviceProtocolError, DiscoveryResult
from app.adapters.tables import MAX_CLIENT_ROWS, MAX_RAW_BYTES, analyze_clients, parse_dash_tables, parse_summary_facts
from app.models import ApObservation, AuditEvent, Job
from app.services.jobs import enqueue_job
from app.services.observations import load_observations, store_observation
from test_backup_api import admin, seed_ap, viewer  # noqa: F401  (fixtures and helper)
from test_backup_operations import credential, make_ap  # noqa: F401  (fixture and helper)

FIX = Path(__file__).parent / "fixtures"
AOS10 = (FIX / "aos10_4_ap325_factory_default" / "show_summary.txt").read_text(encoding="utf-8")
INSTANT = (FIX / "instant_8_10_ap325" / "show_summary.txt").read_text(encoding="utf-8")


def render(title, headers, rows, widths=None):
    """A dash-underlined table like the ones the real show summary / show aps print, with blank cells allowed."""
    widths = widths or [max(len(h), *(len(r[i]) for r in rows), 1) + 2 for i, h in enumerate(headers)]
    fmt = lambda cells: "".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()
    head = [title, "-" * len(title)] if title else []
    return "\n".join(head + [fmt(headers), "".join(("-" * (w - 2)).ljust(w) for w in widths).rstrip()] + [fmt(r) for r in rows]) + "\n"


CLIENT_HEADERS = ["Name", "IP Address", "MAC Address", "OS", "ESSID", "Access Point", "Channel", "Type", "Role", "Signal", "Speed (mbps)"]
CLIENT_ROWS = [
    ["alice-laptop", "10.1.1.20", "aa:bb:cc:00:00:01", "Windows 11", "Corp-WiFi", "AP325-LAB-01", "36", "AC", "employee", "47(good)", "866"],
    ["", "10.1.1.21", "aa:bb:cc:00:00:02", "", "Guest", "AP325-LAB-01", "6", "N", "guest", "-61 dBm", "72"],
    ["tv", "", "aa:bb:cc:00:00:03", "Linux", "Corp-WiFi", "AP325-LAB-01", "", "", "", "", ""],
]


# ------------------------------------------------------------------ summary facts from the real captures


def test_every_table_of_the_real_aos10_summary_is_found_with_its_row_count():
    tables = {t["title"]: t for t in parse_dash_tables(AOS10)}
    assert set(tables) == {"Clients", "Network", "Access Point", "Restricted Management Access Subnets", "RADIUS Servers", "AP Class"}
    assert len(tables["Clients"]["rows"]) == 0 and tables["Clients"]["headers"] == ["MAC", "Name", "IP Address", "ESSID", "Access Point"]
    net = tables["Network"]["rows"][0]
    assert (net["profile_name"], net["essid"], net["clients"], net["status"], net["type"]) == ("SetMeUp", "SetMeUp-DD:EE:01", "0", "Enabled", "employee")
    assert tables["AP Class"]["rows"] == [{"name": "Hercules", "aps": "1"}]
    assert tables["Access Point"]["rows"][0]["need_antenna_config"] == "No"
    assert tables["Restricted Management Access Subnets"]["rows"] == []


def test_facts_keep_what_is_safe_and_drop_every_secret():
    facts = parse_summary_facts(AOS10)
    dump = json.dumps(facts)
    assert "0000000000000000" not in dump                                  # neither the Conductor Key nor the RADIUS key survives
    assert facts["hidden_labels"] >= 2 and facts["hidden_columns"] == 1
    assert not any(__import__("re").search(r"(?i)\b(key|secret|hash)\b", p["label"]) for p in facts["pairs"])
    radius = next(t for t in facts["tables"] if t["title"] == "RADIUS Servers")
    assert "Key" not in radius["headers"] and radius["rows"][0]["name"] == "InternalServer" and radius["rows"][0]["port"] == "1616"
    by_label = {}
    for p in facts["pairs"]:
        by_label.setdefault(p["label"], []).append(p["value"])
    assert by_label["Terminal Access"] == ["enable"] and by_label["Telnet Server"] == ["disable"] and by_label["Syslog Level"] == ["warn"]
    assert by_label["Syslog Server"] == ["0.0.0.0"] * 3 and by_label["NTP Server"] == [""] and by_label["Managed Via"] == ["Local"]
    assert by_label["AP1X"] == ["NONE"] and by_label["Cluster-Security DTLS"] == ["enable"]


def test_table_rows_are_never_mistaken_for_label_value_pairs():
    """A MAC address contains colons: 'aa:bb:cc...' must not become the pair aa -> bb:cc..."""
    facts = parse_summary_facts(AOS10)
    assert not any(p["label"].lower() in {"aa", "38", "00"} or p["value"].startswith("bb:") for p in facts["pairs"])


def test_the_instant_capture_parses_too():
    facts = parse_summary_facts(INSTANT)
    by = {p["label"]: p["value"] for p in facts["pairs"]}
    assert by["Name"] == "AP325-LAB-01" and by["Domain"] == "US" and by["VC IP Address"] == "198.51.100.20" and by["Managed Via"] == "Local"
    assert not any("Key" in p["label"] and p["value"] for p in facts["pairs"])


@pytest.mark.parametrize("text", ["", "   \n", "garbage", "-----\n-----", "a : b", "x\n--  --\ny", "Title\n-----\nH1  H2\n--  --"])
def test_summary_parser_never_raises_on_odd_input(text):
    facts = parse_summary_facts(text)
    assert set(facts) == {"pairs", "tables", "hidden_labels", "hidden_columns"}


def test_a_table_without_a_row_count_ends_at_the_next_title():
    text = render("Restricted Management Access Subnets", ["Subnet IP Address", "Subnet Mask"], [["10.0.0.0", "255.0.0.0"]]) + render("RADIUS Servers", ["Name", "IP Address"], [["r1", "1.2.3.4"]])
    tables = {t["title"]: t for t in parse_dash_tables(text)}
    assert len(tables["Restricted Management Access Subnets"]["rows"]) == 1 and len(tables["RADIUS Servers"]["rows"]) == 1


# ------------------------------------------------------------------ clients (header-driven)


def test_client_table_is_mapped_by_its_headers_and_values_stay_as_printed():
    out = analyze_clients(render("3 Clients", CLIENT_HEADERS, CLIENT_ROWS))
    assert out["parsed"] is True and out["count"] == 3
    first, second, third = out["rows"]
    assert (first["mac"], first["name"], first["ip"], first["os"], first["essid"], first["ap"], first["channel"], first["role"]) == ("aa:bb:cc:00:00:01", "alice-laptop", "10.1.1.20", "Windows 11", "Corp-WiFi", "AP325-LAB-01", "36", "employee")
    assert (first["signal"], first["signal_number"], first["speed"]) == ("47(good)", 47.0, "866")        # raw kept; number only extracted
    assert (second["name"], second["os"], second["signal"], second["signal_number"]) == ("", "", "-61 dBm", -61.0)   # blank cells stay blank, columns do not shift
    assert (third["ip"], third["signal"], third["signal_number"]) == ("", "", None)
    assert [c["key"] for c in out["columns"]][:3] == ["name", "ip", "mac"] and all(c["mapped"] for c in out["columns"])


@pytest.mark.parametrize(
    "headers, mac_header, ssid_header",
    [(["MAC", "Name", "IP Address", "ESSID", "Access Point"], "MAC", "ESSID"), (["Client MAC", "Host Name", "IPv4 Address", "SSID", "AP Name"], "Client MAC", "SSID"), (["Mac Address", "User", "IP", "Network", "Associated AP"], "Mac Address", "Network")],
)
def test_common_header_spellings_are_understood(headers, mac_header, ssid_header):
    row = ["aa:bb:cc:00:00:09", "bob", "10.2.2.2", "Corp", "AP1"]
    out = analyze_clients(render("1 Client", headers, [row]))
    assert out["parsed"] and out["rows"][0]["mac"] == "aa:bb:cc:00:00:09" and out["rows"][0]["essid"] == "Corp" and out["rows"][0]["ap"] in {"AP1"}


def test_unknown_columns_are_kept_not_dropped_and_secret_looking_ones_are_removed():
    headers = ["MAC", "Name", "Mystery Column", "Session Key"]
    out = analyze_clients(render("1 Client", headers, [["aa:bb:cc:00:00:01", "x", "42", "SECRETVALUE"]]))
    assert out["rows"][0]["mystery_column"] == "42" and any(c["key"] == "mystery_column" and not c["mapped"] for c in out["columns"])
    assert "SECRETVALUE" not in json.dumps({k: v for k, v in out.items() if k != "raw"}) and "session_key" not in out["rows"][0]
    assert all(c["key"] != "session_key" for c in out["columns"])                 # the column list agrees with the rows


def test_without_a_recognisable_table_nothing_is_guessed_and_the_raw_text_is_kept():
    for text in ("", "No clients.", "Name: alice\nMAC: aa:bb\n", render("Things", ["A", "B"], [["1", "2"]])):
        out = analyze_clients(text)
        assert out["parsed"] is False and out["rows"] == [] and out["count"] == 0 and out["raw"] == text


def test_row_and_raw_caps():
    many = [["aa:bb:cc:%02x:%02x:01" % (i // 256, i % 256), "h%d" % i] for i in range(MAX_CLIENT_ROWS + 50)]
    out = analyze_clients(render("9999 Clients", ["MAC", "Name"], many))
    assert out["count"] == MAX_CLIENT_ROWS and out["truncated_rows"] is True
    big = analyze_clients("x" * (MAX_RAW_BYTES + 1000))
    assert big["raw_truncated"] is True and len(big["raw"].encode()) <= MAX_RAW_BYTES


def test_hostile_client_text_is_inert():
    nasty = '<script>alert(1)</script>'
    out = analyze_clients(render("1 Client", ["MAC", "Name"], [["aa:bb:cc:00:00:01", nasty]]))
    assert out["rows"][0]["name"] == nasty                   # stored as text; the page only ever uses textContent


# ------------------------------------------------------------------ worker


class FakeDevice:
    def __init__(self, sections):
        self.sections, self.calls = sections, []

    def collect(self, specs, *, total_limit, overall_timeout):
        self.calls.append([s.command for s in specs])
        return self.sections


def section(command, status="ok", output="", message=None):
    return {"command": command, "status": status, "output": output, "bytes": len(output), "seconds": 0.1, "message": message}


def run_observe(db, monkeypatch, device, ap_id):
    monkeypatch.setattr(worker, "_adapter", lambda *a: device)
    monkeypatch.setattr(worker, "decrypt_password", lambda prof, box: "unused")
    enqueue_job(db, job_type="observe", access_point_id=ap_id, requested_by=None, payload={})
    db.commit()
    job = worker.claim_job(db)
    result = worker._HANDLERS["observe"](db, job)
    worker.mark_success(job, result)
    db.commit()
    return result


def test_observe_job_stores_summary_facts_and_clients_and_replaces_them_next_time(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    device = FakeDevice([section("show summary", output=AOS10), section("show clients", output=render("3 Clients", CLIENT_HEADERS, CLIENT_ROWS))])
    result = run_observe(isolated_db, monkeypatch, device, ap.id)
    assert device.calls == [["show summary", "show clients", "show image version"]] and result["clients"] == 3 and result["clients_parsed"] is True and result["summary_pairs"] > 50
    seen = load_observations(isolated_db, ap.id)
    assert set(seen) == {"summary", "clients"} and seen["clients"]["rows"][0]["mac"] == "aa:bb:cc:00:00:01"
    assert "0000000000000000" not in json.dumps(seen["summary"], default=str)
    run_observe(isolated_db, monkeypatch, FakeDevice([section("show summary", output=AOS10), section("show clients", output=render("1 Client", CLIENT_HEADERS, CLIENT_ROWS[:1]))]), ap.id)
    assert load_observations(isolated_db, ap.id)["clients"]["count"] == 1                       # replaced, not appended
    assert isolated_db.scalar(select(__import__("sqlalchemy").func.count(ApObservation.id))) == 2
    event = isolated_db.scalar(select(AuditEvent).where(AuditEvent.action == "ap.observed"))
    assert event.object_id == ap.id and "aa:bb:cc" not in json.dumps(event.details)           # the audit trail holds no client data


def test_a_refused_clients_command_is_recorded_not_hidden(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    run_observe(isolated_db, monkeypatch, FakeDevice([section("show summary", output=AOS10), section("show clients", "error", "% Invalid input detected at '^' marker.", "the AP refused it: % Invalid input")]), ap.id)
    clients = load_observations(isolated_db, ap.id)["clients"]
    assert clients["parsed"] is False and clients["status"] == "error" and "refused" in clients["error"] and "Invalid input" in clients["raw"]


def test_unrecognised_client_output_keeps_the_raw_text(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    run_observe(isolated_db, monkeypatch, FakeDevice([section("show summary", output=AOS10), section("show clients", output="Number of Clients : 2\nalpha  aa:bb  10.0.0.1\n")]), ap.id)
    clients = load_observations(isolated_db, ap.id)["clients"]
    assert clients["parsed"] is False and "Number of Clients" in clients["raw"]


def test_observe_fails_when_neither_command_produced_output(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    monkeypatch.setattr(worker, "_adapter", lambda *a: FakeDevice([section("show summary", "timeout", "", "no CLI prompt within 30 s"), section("show clients", "skipped", "", "not run")]))
    monkeypatch.setattr(worker, "decrypt_password", lambda prof, box: "unused")
    enqueue_job(isolated_db, job_type="observe", access_point_id=ap.id, requested_by=None, payload={})
    isolated_db.commit()
    job = worker.claim_job(isolated_db)
    with pytest.raises(DeviceProtocolError, match="neither command"):
        worker._HANDLERS["observe"](isolated_db, job)
    assert load_observations(isolated_db, ap.id) == {}


def test_discovery_stores_summary_facts_out_of_device_data(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential)
    facts = parse_summary_facts(AOS10)

    class Device:
        def discover(self):
            return DiscoveryResult(protocol="rest", name="x", model="AP-325", firmware_version="8.10.0.24", device_data={"identity": {}, "summary_facts": facts}, configuration="")

    monkeypatch.setattr(worker, "_adapter", lambda *a: Device())
    monkeypatch.setattr(worker, "decrypt_password", lambda prof, box: "unused")
    enqueue_job(isolated_db, job_type="discover", access_point_id=ap.id, requested_by=None, payload={})
    isolated_db.commit()
    job = worker.claim_job(isolated_db)
    worker._HANDLERS["discover"](isolated_db, job)
    isolated_db.commit()
    isolated_db.refresh(ap)
    assert "summary_facts" not in (ap.device_data or {})          # device_data is readable by every role; observations are admin-only
    assert load_observations(isolated_db, ap.id)["summary"]["tables"]


# ------------------------------------------------------------------ API


def test_observations_are_admin_only_and_never_leak_through_the_ap_list(admin, viewer):
    ap_id, _ = seed_ap(configs=[])
    from app.database import SessionLocal
    with SessionLocal() as db:
        from app.models import AccessPoint
        store_observation(db, db.get(AccessPoint, ap_id), "clients", analyze_clients(render("1 Client", ["MAC", "Name"], [["aa:bb:cc:00:00:77", "carol-phone"]])))
        db.commit()
    a_client, _ = admin
    body = a_client.get(f"/api/v1/aps/{ap_id}/observations")
    assert body.status_code == 200 and body.json()["observations"]["clients"]["rows"][0]["name"] == "carol-phone"
    v_client, v_csrf = viewer
    assert v_client.get(f"/api/v1/aps/{ap_id}/observations").status_code == 403
    assert v_client.post(f"/api/v1/aps/{ap_id}/observe", headers=v_csrf).status_code == 403
    for response in (v_client.get("/api/v1/aps"), v_client.get(f"/api/v1/aps/{ap_id}"), v_client.get("/api/v1/dashboard"), v_client.get("/api/v1/jobs")):
        assert "carol-phone" not in response.text and "aa:bb:cc:00:00:77" not in response.text
    assert a_client.get("/api/v1/aps/nope/observations").status_code == 404


def test_observe_queues_one_job_and_refuses_untrusted_or_duplicate(admin):
    client, csrf = admin
    ap_id, _ = seed_ap(configs=[])
    first = client.post(f"/api/v1/aps/{ap_id}/observe", headers=csrf)
    assert first.status_code == 202 and first.json()["job_type"] == "observe" and first.json()["payload"] == {}
    assert client.post(f"/api/v1/aps/{ap_id}/observe", headers=csrf).status_code == 409
    assert client.post(f"/api/v1/aps/{ap_id}/observe").status_code == 403                 # CSRF
    assert client.post("/api/v1/aps/nope/observe", headers=csrf).status_code == 404
    other, _ = seed_ap(configs=[])
    from app.database import SessionLocal
    from app.models import AccessPoint
    with SessionLocal() as db:
        row = db.get(AccessPoint, other)
        row.tls_trusted_at = row.ssh_trusted_at = None
        db.commit()
    assert client.post(f"/api/v1/aps/{other}/observe", headers=csrf).status_code == 409


def test_unauthenticated_requests_are_refused():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app, base_url="https://localhost") as anonymous:
        assert anonymous.get("/api/v1/aps/x/observations").status_code == 401
        assert anonymous.post("/api/v1/aps/x/observe").status_code in (401, 403)


# ------------------------------------------------------------------ the REAL console capture (AP-325, AOS 10.4.1.9, DHCP, zero clients)

REAL = Path(__file__).parent / "fixtures" / "aos10_console"
REAL_HEADERS = ["Name", "IP Address", "MAC Address", "OS", "ESSID", "Access Point", "Channel", "Type", "Role", "IPv6 Address", "Signal(dB)", "Speed (Mbps)"]


def test_the_real_zero_client_output_is_a_table_with_no_rows_and_no_bogus_row():
    """Regression: the AP prints 'Number of Clients :0' and 'Info timestamp :1002' straight under the header, and the column cut
    used to turn those two lines into client rows."""
    out = analyze_clients((REAL / "show_clients.txt").read_text(encoding="utf-8"))
    assert out["parsed"] is True and out["count"] == 0 and out["rows"] == [] and out["reported_count"] == 0
    assert [c["header"] for c in out["columns"]] == REAL_HEADERS and all(c["mapped"] for c in out["columns"])
    assert {c["key"] for c in out["columns"]} >= {"mac", "ip", "ipv6", "os", "essid", "ap", "channel", "type", "role", "signal", "speed"}


def real_style_table(rows, footer_count=None, footer=True):
    text = "Client List\n-----------\n" + render(None, REAL_HEADERS, rows).replace("\n", "\n", 1)
    if footer:
        text += f"Number of Clients   :{len(rows) if footer_count is None else footer_count}\nInfo timestamp      :1002\n"
    return text


REAL_ROWS = [
    ["alice-laptop", "10.1.1.20", "aa:bb:cc:00:00:01", "Windows 11", "Corp", "AP325-LAB-01", "36", "AC", "employee", "--", "47", "866"],
    ["", "10.1.1.21", "aa:bb:cc:00:00:02", "iOS", "Guest", "AP325-LAB-01", "6", "N", "guest", "--", "35", "72"],
]


def test_footer_lines_are_never_client_rows_and_the_aps_own_count_is_kept():
    out = analyze_clients(real_style_table(REAL_ROWS))
    assert out["count"] == 2 and out["reported_count"] == 2 and [r["mac"] for r in out["rows"]] == ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]
    assert not any("Number of Clients" in json.dumps(r) or "Info timestamp" in json.dumps(r) for r in out["rows"])
    assert out["rows"][0]["signal"] == "47" and out["rows"][0]["signal_number"] == 47.0 and out["rows"][0]["speed"] == "866"
    assert out["rows"][1]["name"] == "" and out["rows"][0]["ipv6"] == "--"


def test_the_aps_count_caps_the_rows_and_a_mismatch_is_visible():
    capped = analyze_clients(real_style_table(REAL_ROWS, footer_count=1))
    assert capped["count"] == 1 and capped["reported_count"] == 1
    fewer = analyze_clients(real_style_table(REAL_ROWS[:1], footer_count=3))
    assert fewer["count"] == 1 and fewer["reported_count"] == 3                       # the page says "AP reports 3, 1 row read"
    assert analyze_clients(real_style_table(REAL_ROWS, footer=False))["reported_count"] is None


@pytest.mark.parametrize("mac, kept", [("aa:bb:cc:00:00:01", True), ("AA-BB-CC-00-00-01", True), ("aabb.cc00.0001", True), ("aabbcc000001", True),
                                       ("Clients   :0", False), ("timestamp  :1002", False), ("", False), ("not a mac at all", False), ("a" * 40, False)])
def test_what_counts_as_a_client_row(mac, kept):
    out = analyze_clients(render("1 Client", ["Name", "MAC Address"], [["x", mac]]) if mac and " " not in mac else
                          f"Client List\n-----------\nName  MAC Address\n----  -----------\nx     {mac}\n")
    assert (out["count"] == 1) is kept, (mac, out["rows"])


def test_the_real_show_aps_with_a_dhcp_address():
    from app.adapters.parsers import parse_cluster_members
    member = parse_cluster_members((REAL / "show_aps.txt").read_text(encoding="utf-8"))[0]
    assert member["ip"] == "198.51.100.189" and member["ip_starred"] is True and member["serial"] == "CNTESTSER1" and member["model"] == "AP-325"


def test_the_real_refusals_are_recognised_as_refusals():
    from app.adapters.parsers import cli_rejection
    assert cli_rejection((REAL / "no_paging.txt").read_text(encoding="utf-8")) and cli_rejection((REAL / "show_uplink_refused.txt").read_text(encoding="utf-8"))
    assert cli_rejection((REAL / "show_clients.txt").read_text(encoding="utf-8")) is None
    assert cli_rejection((REAL / "show_cpu.txt").read_text(encoding="utf-8")) is None


def test_no_secret_or_identifying_value_is_in_the_real_fixtures():
    import re
    for path in REAL.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"192\.168\.|38:17:c3|e1:38|CNFQ", text, re.IGNORECASE), path.name
        assert not re.search(r"(?m)^(?:virtual-controller-key|hash-mgmt-user \S+ password) (?![0 ]+$)\S+", text), path.name


def test_the_real_dhcp_state_summary_has_every_table_and_hides_exactly_the_secrets():
    """show summary from the AP-325 once it had a DHCP address: 7 tables, the RADIUS and RTLS key columns dropped, four secret labels dropped."""
    out = parse_summary_facts((REAL / "show_summary.txt").read_text(encoding="utf-8"))
    rows = {t["title"]: len(t["rows"]) for t in out["tables"]}
    assert rows == {"Clients": 0, "Network": 1, "Access Point": 1, "Restricted Management Access Subnets": 0, "RADIUS Servers": 1, "RTLS Servers": 2, "AP Class": 1}
    assert out["hidden_columns"] == 2 and out["hidden_labels"] == 4
    facts = {p["label"]: p["value"] for p in out["pairs"]}
    assert facts["Name"] == "SetMeUp-DD:EE:01" and facts["VC IP Address"] == "0.0.0.0" and facts["IP Address"] == "198.51.100.189"
    assert facts["Domain"] == "" and facts["Uplink status"] == "UP"
    radius = next(t for t in out["tables"] if t["title"] == "RADIUS Servers")
    assert "Key" not in radius["headers"] and radius["rows"][0]["name"] == "InternalServer" and "key" not in radius["keys"]
    import re
    assert not re.search(r"0{20,}", json.dumps(out)), "a zero-filled secret survived into the parsed output"


def test_the_real_small_tables_have_the_columns_the_help_pages_describe():
    tables = {name: parse_dash_tables((REAL / f"{name}.txt").read_text(encoding="utf-8")) for name in ("show_network", "show_config_status", "show_radio_mode_history")}
    network = tables["show_network"][0]
    assert network["title"] == "Networks" and network["headers"][:2] == ["Profile Name", "ESSID"] and "Authentication Method" in network["headers"] and "Key Management" in network["headers"]
    assert [r["config_name"] for r in tables["show_config_status"][0]["rows"]] == ["Primary", "Backup"]
    assert tables["show_radio_mode_history"][0]["rows"] == []


def test_the_network_fixture_keeps_what_the_ap_printed():
    """Regression guard for the fixture sanitiser: it once zero-filled the 'Key Management' column because the header contains 'Key'."""
    text = (REAL / "show_network.txt").read_text(encoding="utf-8")
    assert "Key Management" in text and "none            NAT Mode" in text and "0000" not in text
