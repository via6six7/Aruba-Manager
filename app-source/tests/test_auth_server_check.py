"""An AP accepts `auth-server <anything>` without checking (seen on real AP-325s: a WPA2-Enterprise SSID that pointed at a server which does not
exist was committed, read back as written, and the deployment reported success). The manager therefore checks, in the preview and again against
the configuration read from the AP just before anything is written."""
from __future__ import annotations

from pathlib import Path

import pytest

import app.worker as worker
from app.adapters.base import DeviceProtocolError
from app.crypto import CryptoBox
from app.models import Deployment
from app.schemas import DeploymentCreate, DeploymentPreviewRequest, WirelessProfileCreate
from app.services.deployments import DeploymentValidationError, build_deployment_preview, create_deployment
from app.services.netconfig import auth_server_defined
from app.services.wireless import create_wireless_profile
from test_deployment_worker import FakeArubaAdapter
from test_deployments import _add_ap

REAL = Path(__file__).parent / "fixtures" / "aos10_console" / "show_running_config.txt"
WITH_SERVER = "hostname ap\nwlan auth-server radius-primary\n ip 10.0.0.5\n port 1812\n key SECRETKEY\n"
WITHOUT = "hostname ap\nwlan auth-server some-other\n ip 10.0.0.6\n"


def enterprise(server="radius-primary") -> WirelessProfileCreate:
    return WirelessProfileCreate(name="Corp-802-1X", essid="Corp-802-1X", security_mode="wpa2-enterprise", auth_server=server, vlan_id=110)


# ------------------------------------------------------------------ the check itself

@pytest.mark.parametrize("name,expected", [
    ("radius-primary", True), ("RADIUS-PRIMARY", True), ('"radius-primary"', True), (" radius-primary ", True),
    ("InternalServer", True), ("internalserver", True),
    ("NoSuchServer", False), ("radius", False), ("radius-primary2", False), ("", False), (None, False),
])
def test_which_names_an_ssid_may_reference(name, expected):
    defined, known = auth_server_defined(WITH_SERVER, name)
    assert defined is expected and "radius-primary" in known and "InternalServer" in known


def test_the_real_factory_configuration_defines_only_the_built_in_server():
    config = REAL.read_text(encoding="utf-8")
    assert auth_server_defined(config, "InternalServer")[0] is True
    defined, known = auth_server_defined(config, "NoSuchServer")
    assert defined is False and known == ["InternalServer"]


def test_a_server_in_a_secret_line_is_not_mistaken_for_a_definition():
    assert auth_server_defined("hostname ap\nwlan ssid-profile X\n auth-server ghost\n", "ghost")[0] is False      # a reference, not a definition


# ------------------------------------------------------------------ the preview and the create refusal

def test_the_preview_blocks_an_ap_that_does_not_define_the_server_and_allows_one_that_does(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(isolated_db, data=enterprise(), created_by=None, crypto=box)
    good = _add_ap(isolated_db, box, "10.40.1.10", WITH_SERVER)
    bad = _add_ap(isolated_db, box, "10.40.1.11", WITHOUT)
    isolated_db.commit()
    preview = build_deployment_preview(isolated_db, DeploymentPreviewRequest(wireless_profile_id=profile.id, operation="apply", access_point_ids=[good.id, bad.id], canary_access_point_id=good.id, batch_size=1), crypto=box)
    by = {t["access_point_id"]: t for t in preview["targets"]}
    assert by[good.id]["deployable"] is True and by[good.id]["blocking_reason"] is None
    assert by[bad.id]["deployable"] is False
    reason = by[bad.id]["blocking_reason"]
    assert reason.startswith("auth_server_missing:") and "radius-primary" in reason and "some-other" in reason and "SECRETKEY" not in reason


def test_the_built_in_server_needs_no_definition(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(isolated_db, data=enterprise("InternalServer"), created_by=None, crypto=box)
    ap = _add_ap(isolated_db, box, "10.40.1.12", "hostname ap\n")
    isolated_db.commit()
    preview = build_deployment_preview(isolated_db, DeploymentPreviewRequest(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], canary_access_point_id=ap.id, batch_size=1), crypto=box)
    assert preview["targets"][0]["deployable"] is True


def test_a_deployment_cannot_be_created_for_a_blocked_target(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    profile = create_wireless_profile(isolated_db, data=enterprise(), created_by=None, crypto=box)
    bad = _add_ap(isolated_db, box, "10.40.1.13", WITHOUT)
    isolated_db.commit()
    with pytest.raises(DeploymentValidationError):
        create_deployment(isolated_db, request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[bad.id], batch_size=1, auto_rollback=True), requested_by=None, crypto=box)


def test_personal_and_removal_deployments_are_not_affected(isolated_db):
    box = CryptoBox(master_key=b"D" * 32)
    personal = create_wireless_profile(isolated_db, data=WirelessProfileCreate(name="Home", essid="Home", security_mode="wpa2-personal", passphrase="Corp-Secure-2026!", vlan_id=110), created_by=None, crypto=box)
    ap = _add_ap(isolated_db, box, "10.40.1.14", WITHOUT)
    isolated_db.commit()
    preview = build_deployment_preview(isolated_db, DeploymentPreviewRequest(wireless_profile_id=personal.id, operation="apply", access_point_ids=[ap.id], canary_access_point_id=ap.id, batch_size=1), crypto=box)
    assert preview["targets"][0]["deployable"] is True


# ------------------------------------------------------------------ the live check, against what the AP says right now

def test_a_stale_backup_cannot_let_a_missing_server_through(isolated_db, monkeypatch):
    """The preview used the last backup (which defines the server); the AP's live configuration no longer does. Nothing may be written."""
    box = CryptoBox()
    profile = create_wireless_profile(isolated_db, data=enterprise(), created_by=None, crypto=box)
    ap = _add_ap(isolated_db, box, "10.60.1.10", WITH_SERVER)
    isolated_db.commit()
    deployment, job = create_deployment(isolated_db, request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], batch_size=1, auto_rollback=True), requested_by=None, crypto=box)
    isolated_db.commit()
    live = FakeArubaAdapter("hostname live-ap\nwlan auth-server some-other\n ip 10.0.0.6\n")          # the server was removed since the backup
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "rest", live))
    result = worker.process_deployment_job(isolated_db, job)
    isolated_db.expire_all()
    deployment = isolated_db.get(Deployment, deployment.id)
    target = deployment.targets[0]
    assert result["status"] != "succeeded" and deployment.status != "succeeded"
    assert live.apply_calls == 0 and live.delete_calls == 0                       # the AP was never written to
    assert target.change_started is False and target.status != "succeeded"
    assert "authentication server" in (target.error_message or deployment.error_message or "") or "authentication server" in str(result)


def test_when_the_live_configuration_defines_the_server_the_deployment_proceeds(isolated_db, monkeypatch):
    box = CryptoBox()
    profile = create_wireless_profile(isolated_db, data=enterprise(), created_by=None, crypto=box)
    ap = _add_ap(isolated_db, box, "10.60.1.11", WITH_SERVER)
    isolated_db.commit()
    deployment, job = create_deployment(isolated_db, request=DeploymentCreate(wireless_profile_id=profile.id, operation="apply", access_point_ids=[ap.id], batch_size=1, auto_rollback=True), requested_by=None, crypto=box)
    isolated_db.commit()
    live = FakeArubaAdapter(WITH_SERVER)
    monkeypatch.setattr(worker.settings, "deployment_verify_delay_seconds", 0)
    monkeypatch.setattr(worker, "_device_context", lambda target, desired=None: (target.access_point, "rest", live))
    result = worker.process_deployment_job(isolated_db, job)
    assert result["status"] == "succeeded" and live.apply_calls == 1


# ------------------------------------------------------------------ the real AP-325 (AOS 10.4.1.9): an auth-server block and an enterprise SSID block

FIX = Path(__file__).parent / "fixtures" / "aos10_console"


def test_the_real_auth_server_stanza_is_read_and_its_key_never_shown():
    from app.services.netconfig import analyze
    text = (FIX / "auth_server_stanza.txt").read_text(encoding="utf-8")
    servers = analyze(text)["auth_servers"]
    assert [(s["name"], s["address"], s["port"], s["accounting_port"], s["has_shared_secret"]) for s in servers] == [("RadTest", "192.0.2.10", "1812", "1813", True)]
    assert "REDACTED-PLACEHOLDER" not in str(servers)
    assert auth_server_defined(text, "RadTest")[0] is True and auth_server_defined(text, "NoSuchServer") == (False, ["InternalServer", "RadTest"])


def test_the_real_enterprise_ssid_block_is_read_back_as_the_profile_that_was_deployed():
    from app.adapters.parsers import get_ssid_profile
    from app.wlan import verify_profile_state
    actual = get_ssid_profile((FIX / "ssid_profile_enterprise.txt").read_text(encoding="utf-8"), "EntGood")
    assert (actual["security_mode"], actual["auth_server"], actual["opmode"], actual["essid"]) == ("wpa2-enterprise", "RadTest", "wpa2-aes", "EntGood-DELETE-ME")
    # the kept block stops before the AP's `dot11k` line (the full block, read back on the AP, matched the deployed profile), so compare without it
    desired = WirelessProfileCreate(name="EntGood", essid="EntGood-DELETE-ME", security_mode="wpa2-enterprise", auth_server="RadTest", vlan_id=1, dot11k=False).model_dump()
    assert verify_profile_state(desired, actual) == {"matches": True, "differences": []}
    assert verify_profile_state({**desired, "auth_server": "Other"}, actual)["differences"][0]["field"] == "auth_server"
