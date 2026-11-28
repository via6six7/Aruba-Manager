"""The guarded configuration transaction over a real SSH session (an in-process imitation of the AP's CLI): the first refused line stops the
transaction BEFORE 'commit apply', and nothing in an error message is a secret."""
from __future__ import annotations

import pytest

from app.adapters.aruba_instant import ArubaInstantSSHAdapter
from app.adapters.base import DeviceProtocolError
from aruba_cli_server import aruba_cli  # noqa: F401  (fixture)

OK_SCRIPT = {
    "configure terminal": 'We now support CLI commit model, please type "commit apply" for configuration to take effect.',
    "ntp-server pool.ntp.org": "", "name Lobby-1": "", "led-off": "", "end": "",
    "commit apply": "committing configuration...\nconfiguration committed.",
}


def adapter(server) -> ArubaInstantSSHAdapter:
    return ArubaInstantSSHAdapter(address="127.0.0.1", port=server["port"], username="admin", password=server["password"], expected_host_key_line=server["host_key_line"])


def test_a_clean_transaction_runs_every_line_in_order_and_commits(aruba_cli):
    aruba_cli["script"].update(OK_SCRIPT)
    adapter(aruba_cli).apply_settings(["ntp-server pool.ntp.org", "name Lobby-1"])
    seen = [c for c in aruba_cli["seen"] if c != "no paging"]
    assert seen == ["configure terminal", "ntp-server pool.ntp.org", "name Lobby-1", "end", "commit apply", "exit"]


@pytest.mark.parametrize("refusal", ["% Parse error", "% Invalid input detected at '^' marker.", "% Incomplete command."])
def test_the_first_refused_line_leaves_configuration_mode_without_committing(aruba_cli, refusal):
    aruba_cli["script"].update(OK_SCRIPT)
    aruba_cli["script"]["bogus-setting 1"] = refusal
    with pytest.raises(DeviceProtocolError) as error:
        adapter(aruba_cli).apply_settings(["ntp-server pool.ntp.org", "bogus-setting 1", "name Lobby-1", "led-off"])
    seen = [c for c in aruba_cli["seen"] if c != "no paging"]
    assert seen == ["configure terminal", "ntp-server pool.ntp.org", "bogus-setting 1", "end"]       # no later line, and above all no 'commit apply'
    assert "nothing was committed" in str(error.value) and "bogus-setting 1" in str(error.value)


def test_a_refusal_never_puts_a_secret_in_the_error(aruba_cli):
    aruba_cli["script"].update(OK_SCRIPT)
    secret_line = "snmp-server user ops sha AuthPass12345 aes PrivPass12345"
    aruba_cli["script"][secret_line] = "% Parse error"
    with pytest.raises(DeviceProtocolError) as error:
        adapter(aruba_cli).apply_settings([secret_line])
    assert "AuthPass12345" not in str(error.value) and "PrivPass12345" not in str(error.value) and "snmp-server user ops <redacted>" in str(error.value)
    aruba_cli["script"]["snmp-server host 192.0.2.9 version 2c TrapComm"] = "% Parse error"
    with pytest.raises(DeviceProtocolError) as error:
        adapter(aruba_cli).apply_settings(["snmp-server host 192.0.2.9 version 2c TrapComm"])
    assert "TrapComm" not in str(error.value) and "192.0.2.9" in str(error.value)


def test_a_wrong_host_key_stops_before_anything_is_sent(aruba_cli):
    aruba_cli["script"].update(OK_SCRIPT)
    wrong = ArubaInstantSSHAdapter(address="127.0.0.1", port=aruba_cli["port"], username="admin", password=aruba_cli["password"], expected_host_key_line=aruba_cli["other_key_line"])
    with pytest.raises(Exception) as error:
        wrong.apply_settings(["ntp-server pool.ntp.org"])
    assert "host key" in str(error.value).lower() and aruba_cli["seen"] == []
