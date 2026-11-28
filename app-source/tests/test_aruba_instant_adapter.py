from __future__ import annotations

from app.adapters.aruba_instant import ArubaInstantRestAdapter


class FakeRestSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.logins = 0
        self.logouts = 0

    def login(self) -> None:
        self.logins += 1

    def configure(self, path: str, payload: dict) -> dict:
        self.calls.append((path, payload))
        return {"Status": "Success", "Status-code": 0}

    def logout(self) -> None:
        self.logouts += 1


def _state(mode: str, *, auth_server: str | None = None) -> dict:
    return {
        "name": "Corp-WiFi",
        "essid": "Corp-WiFi",
        "network_type": "employee",
        "security_mode": mode,
        "auth_server": auth_server,
        "vlan_id": 110,
        "rf_band": "5",
        "enabled": True,
        "hidden_ssid": False,
        "broadcast_filter": "arp",
        "dtim_period": 1,
        "g_min_tx_rate": 12,
        "a_min_tx_rate": 12,
        "max_clients": 64,
        "dot11k": True,
        "dot11v": True,
        "dot11r": False,
        "mdid": None,
        "deny_inter_user_bridging": False,
        "deny_local_routing": False,
    }


def test_rest_adapter_recreates_profile_for_security_mode_transition():
    adapter = ArubaInstantRestAdapter(
        address="10.40.1.10",
        port=4343,
        username="admin",
        password="secret",
        tls_mode="tofu",
        expected_fingerprint="SHA256:AA",
    )
    fake = FakeRestSession()
    adapter.session = fake  # type: ignore[assignment]

    adapter.apply_ssid(
        _state("wpa2-enterprise", auth_server="radius-primary"),
        previous_state=_state("wpa2-personal"),
    )

    assert fake.logins == 1
    assert fake.logouts == 1
    assert len(fake.calls) == 2
    assert fake.calls[0] == (
        "/rest/ssid",
        {"ssid-profile": {"action": "delete", "ssid-profile": "Corp-WiFi"}},
    )
    assert fake.calls[1][0] == "/rest/ssid"
    assert fake.calls[1][1]["ssid-profile"]["auth-server"]["value"] == "radius-primary"
