"""The installer's RADIUS hook: server on, one temporary user with an expiry, password read from standard input, safe to run twice."""
from __future__ import annotations

import io
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app import radius_seed
from app.database import SessionLocal
from app.main import app
from app.models import AuditEvent, RadiusSettings, RadiusUser
from app.services import radius as R
from app.services import radius_store as store
from test_backup_api import admin  # noqa: F401  (fixture)


@pytest.fixture(autouse=True)
def clean():
    def wipe():
        with SessionLocal() as db:
            db.execute(delete(RadiusUser))
            db.execute(delete(RadiusSettings))
            db.execute(delete(AuditEvent).where(AuditEvent.action.in_(["radius.enabled", "radius.user.created"])))        # other test modules leave their own behind
            db.commit()
    wipe()
    yield
    wipe()


def managed(radius_env, name):
    return (radius_env.radius_managed_dir / name).read_text()


def test_it_turns_the_server_on_and_creates_one_temporary_user_with_an_expiry(radius_env):
    done = radius_seed.seed("Radius.Lab.Example", "wifi-test", "Temp-Password-7788", 14)
    assert done == ["RADIUS server turned on", "temporary user created"]
    with SessionLocal() as db:
        row = store.settings_row(db)
        user = db.scalar(select(RadiusUser))
        assert row.enabled and row.server_name == "radius.lab.example" and row.ca_cert_pem and row.server_cert_pem
        assert user.username == "wifi-test" and user.notes == store.TEMP_USER_NOTE and user.enabled
        expires = user.expires_at.replace(tzinfo=timezone.utc) if user.expires_at.tzinfo is None else user.expires_at
        assert timedelta(days=13, hours=23) < expires - datetime.now(timezone.utc) < timedelta(days=14, minutes=1)
        assert b"Temp-Password" not in user.nt_hash_encrypted
        audit = [(a.action, a.actor_user_id, a.details) for a in db.scalars(select(AuditEvent).where(AuditEvent.action.in_(["radius.enabled", "radius.user.created"])))]
    assert {a[0] for a in audit} == {"radius.enabled", "radius.user.created"} and all(a[1] is None and a[2]["by"] == "installer" for a in audit)
    assert "Temp-Password-7788" not in str(audit)
    users = managed(radius_env, "users")
    assert f'"wifi-test" NT-Password := "{R.nt_hash("Temp-Password-7788")}"' in users and "Temp-Password-7788" not in users
    assert managed(radius_env, "clients.conf").count("client ") == 1          # only the loopback placeholder: nothing answers until an access point is added


def test_running_it_twice_changes_nothing_and_never_resets_a_password_or_an_administrators_choices(radius_env):
    radius_seed.seed("radius.lab.example", "wifi-test", "Temp-Password-7788", 14)
    with SessionLocal() as db:
        store.disable(db)
        db.commit()                                                          # the administrator turned the server off afterwards
    done = radius_seed.seed("radius.lab.example", "wifi-test", "A-Different-Password-1", 14)
    assert done[-1] == "temporary user already exists, left as it is"
    with SessionLocal() as db:
        assert db.scalar(select(RadiusUser.id).where(RadiusUser.username == "wifi-test")) and len(db.scalars(select(RadiusUser)).all()) == 1
        user = db.scalar(select(RadiusUser))
        from app.crypto import CryptoBox
        assert CryptoBox().decrypt(user.nt_hash_encrypted, purpose="radius-nt-hash", object_id=user.id).decode() == R.nt_hash("Temp-Password-7788")   # the first password still stands


def test_the_password_comes_from_standard_input_and_bad_input_is_refused(radius_env, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("Temp-Password-7788\n"))
    assert radius_seed.main(["radius.lab.example", "wifi-test", "14"]) == 0
    assert "temporary user created" in capsys.readouterr().out
    for argv in ([], ["a", "b"], ["radius.lab.example", "u", "0"], ["radius.lab.example", "u", "abc"], ["radius.lab.example", "u", "400"]):
        assert radius_seed.main(argv) == 2
    monkeypatch.setattr(sys, "stdin", io.StringIO("short\n"))
    assert radius_seed.main(["radius.lab.example", "other", "14"]) == 1                     # a password the API would refuse is refused here too
    monkeypatch.setattr(sys, "stdin", io.StringIO("Temp-Password-7788\n"))
    assert radius_seed.main(["bad name!", "other", "14"]) == 1
    assert "Temp-Password" not in capsys.readouterr().err


def test_the_overview_marks_the_installers_user_as_temporary(admin, radius_env):
    radius_seed.seed("radius.lab.example", "wifi-test", "Temp-Password-7788", 14)
    client, csrf = admin
    made = client.post("/api/v1/radius/users", headers=csrf, json={"username": "real-user", "password": "A-Long-Real-Password"})
    assert made.status_code == 201 and made.json()["temporary"] is False
    listed = client.get("/api/v1/radius").json()
    flags = {u["username"]: u["temporary"] for u in listed["users"]}
    assert flags == {"wifi-test": True, "real-user": False}
    assert "Temp-Password" not in str(listed) and R.nt_hash("Temp-Password-7788") not in str(listed)
