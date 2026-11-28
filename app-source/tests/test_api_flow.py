from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from app.settings import get_settings


def test_bootstrap_login_password_rotation_and_ap_import():
    settings = get_settings()
    bootstrap_password = Path(settings.bootstrap_admin_password_file).read_text().strip()
    with TestClient(app, base_url="https://localhost") as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"username": settings.bootstrap_admin_username, "password": bootstrap_password},
        )
        assert login.status_code == 200, login.text
        first_csrf = login.json()["csrf_token"]
        assert login.json()["user"]["must_change_password"] is True

        blocked = client.get("/api/v1/dashboard")
        assert blocked.status_code == 403

        changed = client.post(
            "/api/v1/auth/change-password",
            headers={"X-CSRF-Token": first_csrf},
            json={
                "current_password": bootstrap_password,
                "new_password": "Velocity-Copper-99-Cloud!",
            },
        )
        assert changed.status_code == 200, changed.text
        csrf = changed.json()["csrf_token"]
        assert changed.json()["user"]["must_change_password"] is False
        assert client.get("/api/v1/dashboard").status_code == 200

        credential = client.post(
            "/api/v1/credentials",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Aruba lab",
                "username": "ap-admin",
                "password": "Device-Credential-Password-99!",
                "preferred_protocol": "auto",
                "rest_port": 4343,
                "ssh_port": 22,
                "rest_tls_mode": "tofu",
            },
        )
        assert credential.status_code == 201, credential.text
        profile_id = credential.json()["id"]
        assert "password" not in credential.json()

        imported = client.post(
            "/api/v1/aps",
            headers={"X-CSRF-Token": csrf},
            json={
                "address": "10.40.1.15",
                "name": "BUF-AP-01",
                "credential_profile_id": profile_id,
            },
        )
        assert imported.status_code == 202, imported.text
        assert imported.json()["job_type"] == "probe"
        aps = client.get("/api/v1/aps")
        assert aps.status_code == 200
        assert aps.json()[0]["address"] == "10.40.1.15"

        denied = client.post(
            "/api/v1/aps",
            headers={"X-CSRF-Token": csrf},
            json={
                "address": "8.8.8.8",
                "name": "invalid",
                "credential_profile_id": profile_id,
            },
        )
        assert denied.status_code == 422
