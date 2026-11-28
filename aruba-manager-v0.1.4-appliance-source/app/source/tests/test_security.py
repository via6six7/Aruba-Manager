import pytest

from app.security import normalize_username, validate_ap_address, validate_password
from app.services.auth import client_key
from app.settings import Settings


def test_ap_address_allowlist():
    settings = Settings(_env_file=None, ap_allowed_cidrs="10.40.0.0/16")
    assert validate_ap_address("10.40.1.15", settings) == "10.40.1.15"
    with pytest.raises(ValueError, match="outside"):
        validate_ap_address("10.41.1.15", settings)
    with pytest.raises(ValueError, match="literal"):
        validate_ap_address("example.invalid", settings)
    with pytest.raises(ValueError):
        validate_ap_address("127.0.0.1", settings)


def test_password_and_username_rules():
    assert normalize_username(" Admin.Example ") == "admin.example"
    validate_password("Correct-Horse-99-Battery!", "admin")
    with pytest.raises(ValueError):
        validate_password("too-short")
    with pytest.raises(ValueError):
        validate_password("Admin-Password-99!", "admin")


def test_login_rate_limit_key_cannot_be_rotated_with_user_agent():
    assert client_key("203.0.113.20", "Browser-A") == client_key(
        "203.0.113.20", "Completely-Different-Browser"
    )
    assert client_key("203.0.113.20", "Browser-A") != client_key(
        "203.0.113.21", "Browser-A"
    )
    # Equivalent IPv6 spellings should map to the same source key.
    assert client_key("2001:db8::1", None) == client_key(
        "2001:0db8:0:0:0:0:0:1", "rotated"
    )
