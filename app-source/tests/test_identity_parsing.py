"""Identity and operating-mode parsing, checked against real output from an AP-325 on Instant 8.10.0.24
(tests/fixtures/instant_8_10_ap325). It is one AP, one firmware, one conductor: variants are not covered."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

import app.worker as worker
from app.adapters.base import DeviceProtocolError, DiscoveryResult
from app.adapters.aruba_instant import _DISCOVERY_COMMANDS, ArubaInstantRestAdapter
from app.adapters.parsers import parse_discovery, parse_identity, parse_model
from app.models import AccessPoint, Job
from app.platforms import assess_platform, managed_via_of
from test_backup_operations import credential, make_ap  # noqa: F401  (fixture and helper)

FIXTURES = Path(__file__).parent / "fixtures" / "instant_8_10_ap325"


def real(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def real_outputs() -> dict[str, str]:
    return {
        "show version": real("show_version.txt"),
        "show ap-env": real("show_ap_env.txt"),
        "show swarm state": real("show_swarm_state.txt"),
        "show summary": real("show_summary.txt"),
        "show running-config": "",
    }


def test_the_real_ap325_is_identified_and_supported():
    parsed = parse_discovery(real_outputs(), "ssh")
    assert (parsed["model"], parsed["firmware_version"], parsed["name"]) == ("AP-325", "8.10.0.24", "AP325-LAB-01")
    assessment = assess_platform(parsed["model"], parsed["firmware_version"])
    assert (assessment.compatibility_status, assessment.write_eligible) == ("supported", True)  # 8.10.0.24 is inside AP-325's 8.10.0.x ceiling


def test_identity_facts_read_from_the_real_output():
    assert parse_identity(real_outputs()) == {
        "name": "AP325-LAB-01",
        "ap_ip": "198.51.100.25",
        "vc_ip": "198.51.100.20",          # the cluster's virtual-controller address differs from this AP's own address
        "managed_via": "Local",
        "aruba_central": "Not Set Up",
        "airwave": "Not Set Up",
        "controller_less": True,
        "conductor": True,
        "swarm_state": "swarm_config_sync_complete",
        "factory_default": False,
        "config_in_flash": True,
        "fips_mode": "disabled",
        "uptime": "3 days 7 hours 21 minutes 14 seconds",
        "reboot_cause": "User reboot",
        "antenna_type": "Internal",
    }


def test_the_domain_line_is_not_mistaken_for_a_regulatory_domain():
    identity = parse_identity(real_outputs())
    assert not any("domain" in key or "country" in key or "regulatory" in key for key in identity)


def test_missing_commands_produce_fewer_fields_never_wrong_ones():
    assert parse_identity({}) == {}
    only_version = parse_identity({"show version": real("show_version.txt")})
    assert only_version == {"fips_mode": "disabled", "uptime": "3 days 7 hours 21 minutes 14 seconds", "reboot_cause": "User reboot"}


@pytest.mark.parametrize("name", ["AP515-LOBBY", "AP-535-roof", "AP-505", "IAP-315 spare", "AP635"])
def test_an_ap_name_can_never_change_the_detected_model(name):
    """Regression: the model used to be searched for in the joined output of every command, so an AP
    named after another model was treated as that model and given that model's firmware range."""
    outputs = real_outputs()
    outputs["show summary"] = outputs["show summary"].replace("AP325-LAB-01", name)
    outputs["show ap-env"] = outputs["show ap-env"].replace("AP325-LAB-01", name)
    outputs["show running-config"] = f"ap-name {name}\nwlan ssid-profile {name}\n essid {name}\n vlan 10\n"
    assert parse_discovery(outputs, "ssh")["model"] == "AP-325"


def test_without_a_model_line_the_model_is_unknown_not_guessed_from_a_name():
    outputs = {"show version": "Aruba Operating System Software.\nArubaOS Version 8.10.0.24\n", "show summary": "Name :AP515-LOBBY\n",
               "show running-config": "essid AP-535-roof\n"}
    parsed = parse_discovery(outputs, "ssh")
    assert parsed["model"] is None
    assert assess_platform(parsed["model"], parsed["firmware_version"]).compatibility_status == "model_unknown"
    assert parse_model("AP515-LOBBY", strict=True) is None
    assert parse_model("Platform: IAP-515") == "AP-515"        # the lenient default behaviour is unchanged


# ------------------------------------------------------------------ operating-mode rule


@pytest.mark.parametrize("value", [None, "", "Local", "local", " LOCAL "])
def test_a_locally_managed_or_unreported_ap_is_unaffected(value):
    assert assess_platform("AP-325", "8.10.0.24", managed_via=value).write_eligible is True


@pytest.mark.parametrize("value", ["Central", "AirWave", "Aruba Central", "something new"])
def test_an_ap_that_reports_another_manager_is_blocked_with_the_reported_value(value):
    assessment = assess_platform("AP-325", "8.10.0.24", managed_via=value)
    assert (assessment.compatibility_status, assessment.write_eligible, assessment.management_mode) == ("externally_managed", False, "external")
    assert value in assessment.compatibility_reason and "overwritten" in assessment.compatibility_reason


def test_version_and_model_problems_are_still_reported_ahead_of_the_mode_rule():
    assert assess_platform("AP-325", "8.13.3.0", managed_via="Central").compatibility_status == "catalog_refresh_required"
    assert assess_platform("AP-999", "8.10.0.24", managed_via="Central").compatibility_status == "uncataloged_read_only"


def test_managed_via_is_read_back_from_stored_device_data():
    assert managed_via_of({"identity": {"managed_via": "Central"}}) == "Central"
    assert managed_via_of({"identity": {}}) is None and managed_via_of({}) is None and managed_via_of(None) is None
    assert managed_via_of({"identity": "garbage"}) is None


# ------------------------------------------------------------------ discovery end to end


def run_discover(db, monkeypatch, ap, identity):
    class FakeAdapter:
        def discover(self):
            return DiscoveryResult(protocol="rest", name="AP325-LAB-01", model="AP-325", firmware_version="8.10.0.24",
                                   device_data={"identity": identity}, configuration="")

    monkeypatch.setattr(worker, "_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(worker, "decrypt_password", lambda profile, box: "unused")
    job = Job(job_type="discover", access_point_id=ap.id, payload={}, result={})
    db.add(job)
    db.flush()
    return worker._discover_job(db, job)


def test_discovery_stores_identity_and_blocks_an_externally_managed_ap(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential, tls_fingerprint_sha256=":".join(["AB"] * 32))
    result = run_discover(isolated_db, monkeypatch, ap, {"managed_via": "Local", "conductor": True, "vc_ip": "198.51.100.20"})
    assert (result["compatibility_status"], result["write_eligible"]) == ("supported", True)
    assert ap.device_data["identity"]["vc_ip"] == "198.51.100.20"

    result = run_discover(isolated_db, monkeypatch, ap, {"managed_via": "Central"})
    assert (result["compatibility_status"], result["write_eligible"]) == ("externally_managed", False)
    assert ap.write_eligible is False and ap.compatibility_status == "externally_managed"
    # ...and the later checks (deployment preview and the worker's device context) use the stored value too
    from app.models import ConfigBackup  # noqa: F401
    with pytest.raises(DeviceProtocolError, match="externally_managed"):
        target = type("T", (), {"access_point": ap})()
        worker._device_context(target)


def test_discovery_collects_the_two_new_commands_and_survives_firmware_without_them():
    assert "show ap-env" in _DISCOVERY_COMMANDS and "show swarm state" in _DISCOVERY_COMMANDS

    class Session:
        def login(self): pass
        def logout(self): pass
        def show(self, command):
            if command in {"show ap-env", "show swarm state"}:
                raise DeviceProtocolError("unsupported on this firmware")
            return {"show version": real("show_version.txt"), "show summary": real("show_summary.txt")}.get(command, "")

    adapter = object.__new__(ArubaInstantRestAdapter)
    adapter.session = Session()
    result = adapter.discover()
    assert result.model == "AP-325" and result.firmware_version == "8.10.0.24"
    assert any("show ap-env" in warning for warning in result.device_data["warnings"])
    assert result.device_data["identity"]["managed_via"] == "Local" and "swarm_state" not in result.device_data["identity"]


# ------------------------------------------------------------------ factory-fresh AP-325 on AOS 10.4.1.9

FRESH = Path(__file__).parent / "fixtures" / "aos10_4_ap325_factory_default"


def fresh_outputs() -> dict[str, str]:
    return {
        "show version": (FRESH / "show_version.txt").read_text(),
        "show aps": (FRESH / "show_aps.txt").read_text(),
        "show ap-env": (FRESH / "show_ap_env.txt").read_text(),
        "show summary": (FRESH / "show_summary.txt").read_text(),
        "show running-config": "",
    }


def test_a_fresh_aos10_ap_is_identified_and_explained_honestly():
    outputs = fresh_outputs()
    parsed = parse_discovery(outputs, "ssh")
    assert (parsed["model"], parsed["firmware_version"], parsed["serial_number"]) == ("AP-325", "10.4.1.9", "CNTESTSER1")
    assert parsed["mac_address"] == "aa:bb:cc:dd:ee:01" and parsed["name"] == "SetMeUp-DD:EE:01"
    identity = parse_identity(outputs)
    # 10.4.1.9 was written to on a real AP-325 (2026-11-22), so a local-mode AP on it is writable; any other release is explained, not allowed
    local = assess_platform(parsed["model"], parsed["firmware_version"], identity=identity)
    assert (local.compatibility_status, local.write_eligible, local.os_family) == ("supported_aos10_local", True, "aos10")
    assessment = assess_platform(parsed["model"], "10.4.2.0", identity=identity)
    assert (assessment.compatibility_status, assessment.write_eligible, assessment.os_family) == ("central_managed", False, "aos10")
    # it must not claim the AP is "Central managed" when it says Central is not set up
    assert "not connected to Aruba Central" in assessment.compatibility_reason
    assert "written to on hardware" in assessment.compatibility_reason and "AP-325 on 10.4.1.10" in assessment.compatibility_reason
    assert "8.0.0.0 through 8.10.0.x" in assessment.compatibility_reason          # what Instant release it could be converted to
    connected = assess_platform("AP-325", "10.4.1.9", identity={"aruba_central": "Set Up"})
    assert connected.compatibility_reason.startswith("AOS 10 is Aruba Central managed")


def test_ap_class_serial_and_the_cluster_table_come_from_the_real_layout():
    identity = parse_identity(fresh_outputs())
    assert (identity["ap_class"], identity["ap_classes"]) == ("Hercules", ["Hercules"])
    assert identity["cluster_members"] == [
        {
            "name": "aa:bb:cc:dd:ee:01", "ip_starred": True, "mode": "access", "clients": 0, "model": "AP-325",
            "serial": "CNTESTSER1", "config_id": "1", "config_checksum": "18996", "age": "46s",
            # "member" is the value of the LAST data column; it is only right if the blank "Uplink Port"
            # cell before it did not shift the columns
            "hierarchy_mode": "member", "crash_info": "No",
        }
    ]


def test_unset_and_factory_values_are_reported_as_they_are():
    identity = parse_identity(fresh_outputs())
    assert "vc_ip" not in identity                                    # 0.0.0.0 means "no cluster address yet"
    assert (identity["managed_via"], identity["aruba_central"]) == ("Local", "Not Set Up")
    assert (identity["config_sync"], identity["config_dirty"], identity["factory_ssid"]) == (True, False, "SetMeUp")
    assert (identity["image_server_state"], identity["image_server_message"]) == ("error", "payload_empty")
    assert identity["reboot_cause"] == "AP rebooted caused by cold HW reset(power loss)"
    assert "conductor" not in identity and "controller_less" not in identity   # not present in this AP's ap-env


def test_secret_lines_in_show_summary_never_reach_anything_we_store():
    outputs = fresh_outputs()
    outputs["show summary"] = outputs["show summary"].replace("0" * 50, "CONDUCTOR-KEY-SECRET").replace("0" * 128, "RADIUS-KEY-SECRET")
    stored = repr(parse_identity(outputs)) + repr(parse_discovery(outputs, "ssh"))
    assert "CONDUCTOR-KEY-SECRET" not in stored and "RADIUS-KEY-SECRET" not in stored


def test_the_titled_table_parser_keeps_columns_aligned_across_blank_cells():
    from app.adapters.parsers import parse_titled_table, parse_cluster_members

    table = (
        "3 Access Points\n---------------\n"
        "Name      IP Address  Mode    Type         Serial #    Uplink Port  Hierarchy Mode  Crash Info\n"
        "----      ----------  ----    ----         --------    -----------  --------------  ----------\n"
        "lobby     10.0.0.11*  access  325(indoor)  CN00000001               conductor       No\n"
        "hall      10.0.0.12   access  315(indoor)  CN00000002  eth0         member          No\n"
        "roof      10.0.0.13   access  535(outdoor) CN00000003               member          Yes\n"
        "trailing text that is not part of the table\n"
    )
    rows = parse_titled_table(table, r"Access Points?")
    assert [r["name"] for r in rows] == ["lobby", "hall", "roof"]
    assert [r["uplink_port"] for r in rows] == ["", "eth0", ""] and [r["hierarchy_mode"] for r in rows] == ["conductor", "member", "member"]
    members = parse_cluster_members(table)
    assert [m["model"] for m in members] == ["AP-325", "AP-315", "AP-535"]
    assert [m.get("ip") for m in members] == ["10.0.0.11", "10.0.0.12", "10.0.0.13"] and members[0]["ip_starred"] is True
    assert parse_titled_table("no table here", r"Access Points?") == [] and parse_cluster_members(None) == []
    assert parse_titled_table("2 Access Points\n---\nonly one header line", r"Access Points?") == []


def test_a_mixed_cluster_does_not_get_a_single_class():
    outputs = fresh_outputs()
    outputs["show summary"] = outputs["show summary"].replace(
        "1 AP Class\n----------\nName               APs\n----               ---\nHercules           1\n",
        "2 AP Classes\n------------\nName               APs\n----               ---\nHercules           2\nScorpio            1\n",
    )
    identity = parse_identity(outputs)
    assert identity["ap_classes"] == ["Hercules", "Scorpio"] and "ap_class" not in identity


def test_the_earlier_8_10_sample_has_no_class_or_members_and_that_is_fine():
    identity = parse_identity(real_outputs())
    assert "ap_class" not in identity and "cluster_members" not in identity and identity["vc_ip"] == "198.51.100.20"


def test_discovery_of_a_fresh_aos10_ap_stores_the_honest_reason(isolated_db, credential, monkeypatch):
    ap = make_ap(isolated_db, credential, tls_fingerprint_sha256=":".join(["AB"] * 32), firmware_version="10.4.2.0")

    class FakeAdapter:
        def discover(self):
            parsed = parse_discovery(fresh_outputs(), "rest")
            return DiscoveryResult(protocol="rest", name=parsed["name"], model=parsed["model"], firmware_version="10.4.2.0",
                                   serial_number=parsed["serial_number"], device_data={"identity": parse_identity(fresh_outputs())}, configuration="")

    monkeypatch.setattr(worker, "_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(worker, "decrypt_password", lambda profile, box: "unused")
    job = Job(job_type="discover", access_point_id=ap.id, payload={}, result={})
    isolated_db.add(job)
    isolated_db.flush()
    result = worker._discover_job(isolated_db, job)
    assert result["compatibility_status"] == "central_managed" and "not connected to Aruba Central" in result["compatibility_reason"]
    assert ap.device_data["identity"]["ap_class"] == "Hercules" and ap.serial_number == "CNTESTSER1"
