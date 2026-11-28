"""The RADIUS container's wrapper script (radius/entrypoint.sh), run for real against a FAKE `radiusd` in a scratch directory.

What this proves is the wrapper's own logic: it never starts the server without a certificate, starts it when the manager publishes one, reloads (HUP) only after the
new files pass `radiusd -XC`, keeps the running server and says why when the check fails, and stops answering when the certificate disappears. What it cannot prove is
anything about FreeRADIUS itself or the overlay configuration: the real image has never been run by this project.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

RADIUS = Path(__file__).resolve().parents[1] / "radius"

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")

FAKE_RADIUSD = """#!/bin/sh
# a stand-in for radiusd: `-XC` checks (fails while the file `check_fail` exists), `-f` runs and logs every HUP
STATE="$FAKE_STATE"
case " $* " in
  *" -XC "*) if [ -e "$STATE/check_fail" ]; then echo "Error: /managed/server.pem: certificate verify failed"; exit 1; fi; echo "Configuration appears to be OK"; exit 0 ;;
esac
echo "started" >> "$STATE/log"
echo $$ > "$STATE/pid"
trap 'echo HUP >> "$STATE/log"' HUP
trap 'exit 0' TERM INT
while true; do sleep 0.1; done
"""


@pytest.fixture
def box(tmp_path):
    root = tmp_path
    for name in ("managed", "status", "state", "bin", "etc/raddb/mods-available", "etc/raddb/mods-enabled", "etc/raddb/sites-enabled"):
        (root / name).mkdir(parents=True)
    (root / "etc/raddb/radiusd.conf").write_text("prefix = /usr\nuser = radiusd\n  group = radiusd\nname = radiusd\n")
    for module in ("always", "preprocess", "pap", "mschap", "expiration", "logintime", "unrelated"):
        (root / "etc/raddb/mods-available" / module).write_text(f"{module} {{\n}}\n")
    (root / "etc/raddb/mods-enabled/stale").write_text("stale {\n}\n")
    (root / "etc/raddb/sites-enabled/stale").write_text("server stale {\n}\n")
    (root / "bin/radiusd").write_text(FAKE_RADIUSD)
    (root / "bin/radiusd").chmod(0o755)
    env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "FAKE_STATE": str(root / "state"), "RADIUS_MANAGED_DIR": str(root / "managed"), "RADIUS_STATUS_DIR": str(root / "status"),
           "RADIUS_WORK_DIR": str(root / "work"), "RADIUS_OVERLAY_DIR": str(RADIUS / "overlay"), "RADIUS_HEALTHY_FILE": str(root / "healthy"), "RADIUS_CHECK_LOG": str(root / "check.log"),
           "RADIUS_CONF_ROOT": str(root / "etc"), "RADIUS_POLL_SECONDS": "0.1"}
    # A test run started under `nohup` (or by a parent that ignores SIGHUP) would hand an ignored SIGHUP down to the fake server, and a shell cannot trap a signal that was ignored on entry:
    # restore the default so that the reload (HUP) is really delivered, as it is in a container.
    process = subprocess.Popen(["sh", str(RADIUS / "entrypoint.sh")], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                               preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL))
    yield root, process
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def until(condition, seconds=8.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


def status(root):
    try:
        return (root / "status/applied").read_text().strip()
    except OSError:
        return ""


def log(root):
    try:
        return (root / "state/log").read_text().split()
    except OSError:
        return []


def publish(root, generation, certificate=True):
    if certificate:
        (root / "managed/server.pem").write_text("pem\n")
        (root / "managed/server.key").write_text("key\n")
    (root / "managed/generation").write_text(f"{generation}\n")


def test_it_builds_a_private_configuration_and_never_edits_the_images_own(box):
    root, _ = box
    assert until(lambda: status(root).startswith("0 disabled"))
    work = root / "work"
    assert (work / "mods-enabled/eap").exists() and (work / "mods-enabled/files").exists() and (work / "sites-enabled/default").exists() and (work / "sites-enabled/inner-tunnel").exists()
    enabled = sorted(p.name for p in (work / "mods-enabled").iterdir())
    assert enabled == sorted(["always", "preprocess", "pap", "mschap", "expiration", "logintime", "eap", "files"])      # the stale entry and the unrelated module are not enabled
    assert not (work / "sites-enabled/stale").exists()
    assert (work / "clients.conf").read_text() == f"$INCLUDE {root / 'managed'}/clients.conf\n"
    conf = (work / "radiusd.conf").read_text()
    assert "#user = radiusd" in conf and not [line for line in conf.splitlines() if line.strip().startswith(("user", "group"))]      # an unprivileged server cannot switch accounts
    assert (root / "etc/raddb/radiusd.conf").read_text().count("user = radiusd") == 1 and "#user" not in (root / "etc/raddb/radiusd.conf").read_text()   # the original is untouched


def test_without_a_certificate_the_server_is_never_started(box):
    root, _ = box
    assert until(lambda: status(root).startswith("0 disabled"))
    time.sleep(0.5)
    assert log(root) == [] and not (root / "healthy").exists()
    (root / "managed/generation").write_text("1\n")                     # a generation without a certificate: still nothing runs
    assert until(lambda: status(root).startswith("1 disabled"))
    assert log(root) == [] and not (root / "healthy").exists()


def test_it_starts_when_the_manager_publishes_a_certificate_and_reloads_only_after_a_good_check(box):
    root, _ = box
    assert until(lambda: status(root).startswith("0 disabled"))
    publish(root, 1)
    assert until(lambda: status(root) == "1 ok: loaded") and until(lambda: log(root) == ["started"]) and (root / "healthy").exists()
    publish(root, 2)
    assert until(lambda: status(root) == "2 ok: loaded") and until(lambda: log(root) == ["started", "HUP"])      # one HUP, no second process
    time.sleep(0.5)
    assert log(root) == ["started", "HUP"]                               # nothing happens while the generation does not change


def test_a_bad_configuration_never_replaces_a_working_one_and_the_reason_is_reported(box):
    root, _ = box
    publish(root, 1)
    assert until(lambda: status(root) == "1 ok: loaded") and until(lambda: log(root) == ["started"])
    (root / "state/check_fail").write_text("")
    publish(root, 2)
    assert until(lambda: status(root).startswith("2 failed:"))
    text = status(root)
    assert "did not pass its check" in text and "certificate verify failed" in text and "the previous one is still running" in text
    time.sleep(0.5)
    assert log(root) == ["started"] and (root / "healthy").exists()      # still the old server: no reload, no restart, still healthy
    (root / "state/check_fail").unlink()
    publish(root, 3)
    assert until(lambda: status(root) == "3 ok: loaded") and until(lambda: log(root) == ["started", "HUP"])


def test_a_server_that_dies_is_started_again_and_losing_the_certificate_stops_it(box):
    root, _ = box
    publish(root, 1)
    assert until(lambda: log(root) == ["started"] and (root / "state/pid").exists())
    os.kill(int((root / "state/pid").read_text()), signal.SIGKILL)       # the server crashes: the wrapper starts it again
    assert until(lambda: log(root).count("started") >= 2, 10)
    (root / "managed/server.key").unlink()                               # the manager turned the server off and withdrew the key
    assert until(lambda: not (root / "healthy").exists())
    before = len(log(root))
    time.sleep(0.5)
    assert len(log(root)) == before                                      # and nothing is started while there is no key
