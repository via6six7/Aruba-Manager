from app.adapters.parsers import normalize_cli_output, parse_discovery, parse_wlans


RUNNING_CONFIG = """
wlan ssid-profile Corp-WiFi
 essid Corp-WiFi
 vlan 110
 opmode wpa2-aes
 exit
wlan ssid-profile Guest
 essid Guest
 vlan 120
 opmode open
 exit
"""


def test_discovery_parser_for_ap325():
    outputs = {
        "show version": "ArubaOS (MODEL: 325), Version 8.10.0.15\nSerial Number: CNABC123\nBase MAC Address: aa:bb:cc:dd:ee:ff",
        "show summary": "Name: BUF-AP-01\nClients: 17",
        "show running-config": RUNNING_CONFIG,
    }
    parsed = parse_discovery(outputs, "rest")
    assert parsed["model"] == "AP-325"
    assert parsed["firmware_version"] == "8.10.0.15"
    assert parsed["serial_number"] == "CNABC123"
    assert parsed["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert parsed["client_count"] == 17
    assert {item["ssid"] for item in parsed["wlans"]} == {"Corp-WiFi", "Guest"}


def test_cli_cleanup_and_wlan_deduplication():
    raw = "show running-config\r\nCOMMAND=show running-config\r\n" + RUNNING_CONFIG + "\r\nAP-01#"
    cleaned = normalize_cli_output(raw, "show running-config")
    assert "COMMAND=" not in cleaned
    assert "AP-01#" not in cleaned
    assert len(parse_wlans(cleaned)) == 2


def test_discovery_parser_recognizes_newer_and_suffix_models():
    fixtures = {
        "IAP-515": "AP-515",
        "Aruba AP-605H": "AP-605H",
        "MODEL: 635": "AP-635",
        "AP-765EX": "AP-765EX",
    }
    from app.adapters.parsers import parse_model

    for value, expected in fixtures.items():
        assert parse_model(f"Platform: {value}\nVersion: 8.13.3.0") == expected
