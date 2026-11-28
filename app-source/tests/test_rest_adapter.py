from __future__ import annotations

import pytest

from app.adapters.base import DeviceAuthenticationError, DeviceProtocolError
from app.adapters.rest import ArubaInstantRestSession, _response_succeeded


class FakeClient:
    def __init__(self, responses: list[dict]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict | None]] = []

    def request_json(self, method: str, path: str, *, payload: dict | None = None) -> dict:
        self.calls.append((method, path, payload))
        if not self.responses:
            raise AssertionError("unexpected REST request")
        return self.responses.pop(0)


def make_session(responses: list[dict]) -> ArubaInstantRestSession:
    session = ArubaInstantRestSession(
        host="10.40.1.15",
        port=4343,
        username="admin",
        password="secret",
        tls_mode="tofu",
        expected_fingerprint="SHA256:AA",
    )
    session.client = FakeClient(responses)  # type: ignore[assignment]
    return session


def test_aruba_response_status_formats_fail_closed():
    assert _response_succeeded({"Status": "Success", "sid": "abc"})
    assert _response_succeeded({"Status": "Success", "Status-code": 0})
    assert _response_succeeded({"Status": 0, "message": "Success"})
    assert not _response_succeeded({})
    assert not _response_succeeded({"Status": "Failed", "Status-code": 0})
    assert not _response_succeeded({"Status": "Success", "Status-code": 6})
    assert not _response_succeeded({"Status-code": "not-a-number"})


def test_login_accepts_documented_success_and_surfaces_device_error():
    session = make_session([{"Status": "Success", "sid": "session-1"}])
    session.login()
    assert session.sid == "session-1"

    failed = make_session([{"Status": "Failed", "Error message": "Login failed"}])
    with pytest.raises(DeviceAuthenticationError, match="Login failed"):
        failed.login()


def test_show_accepts_documented_monitoring_response():
    session = make_session(
        [
            {
                "Status": "Success",
                "Status-code": 0,
                "CLI Command executed": "show version\n",
                "Command output": "cli output:\nCOMMAND=show version\nArubaOS 8.10",
            }
        ]
    )
    session.sid = "session-1"
    assert "ArubaOS 8.10" in session.show("show version")
    method, path, payload = session.client.calls[0]  # type: ignore[attr-defined]
    assert method == "GET"
    assert "/rest/show-cmd?" in path
    assert "cmd=show%20version" in path
    assert payload is None


def test_show_maps_expired_sid_and_command_failure():
    expired = make_session([{"Status-code": 1, "message": "Invalid session id or session id has expired"}])
    expired.sid = "expired"
    with pytest.raises(DeviceAuthenticationError, match="Invalid session"):
        expired.show("show version")

    failed = make_session(
        [
            {
                "Status": "Failed",
                "Status-code": 6,
                "Error message": "cli output: % Parse error.",
            }
        ]
    )
    failed.sid = "session-1"
    with pytest.raises(DeviceProtocolError, match="Parse error"):
        failed.show("show invalid")


def test_configure_uses_fixed_rest_resource_and_sid():
    session = make_session([{"Status": "Success", "Status-code": 0}])
    session.sid = "session-1"
    payload = {"ssid-profile": {"action": "delete", "ssid-profile": "Guest"}}
    assert session.configure("/rest/ssid", payload)["Status-code"] == 0
    method, path, sent = session.client.calls[0]  # type: ignore[attr-defined]
    assert method == "POST"
    assert path == "/rest/ssid?sid=session-1"
    assert sent == payload


def test_configure_rejects_user_controlled_path_and_device_failure():
    session = make_session([])
    session.sid = "session-1"
    with pytest.raises(DeviceProtocolError, match="invalid Aruba REST"):
        session.configure("/rest/ssid?sid=attacker", {})
    with pytest.raises(DeviceProtocolError, match="invalid Aruba REST"):
        session.configure("/rest/hostname", {})

    failed = make_session([{"Status": "Failed", "Status-code": 6, "Error message": "invalid SSID"}])
    failed.sid = "session-1"
    with pytest.raises(DeviceProtocolError, match="invalid SSID"):
        failed.configure("/rest/ssid", {})
