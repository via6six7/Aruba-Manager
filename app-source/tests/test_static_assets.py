"""Exercise the real ASGI transport: TestClient missed a FileResponse deadlock."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.request import urlopen

import pytest


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX socket inheritance")
def test_static_files_do_not_starve_other_http_requests():
    backend = Path(__file__).resolve().parents[1] / "backend"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        env = {**os.environ, "PYTHONPATH": str(backend), "ALLOWED_HOSTS": "127.0.0.1"}
        process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--fd", str(listener.fileno()), "--log-level", "error"],
            cwd=backend, env=env, pass_fds=(listener.fileno(),),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15
            while True:
                try:
                    with urlopen(base + "/healthz", timeout=1) as response:
                        assert response.status == 200
                    break
                except (OSError, TimeoutError):
                    assert process.poll() is None, "HTTP server exited during startup"
                    if time.monotonic() >= deadline:
                        raise
            for path, expected in [("/", b"Aruba Standalone Manager"), ("/app.js", b"restoreSession"), ("/styles.css", b":root"), ("/healthz", b'"status":"ok"')]:
                with urlopen(base + path, timeout=3) as response:
                    assert response.status == 200
                    assert expected in response.read()
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
