import asyncio

from app.middleware import MaxBodySizeMiddleware


async def call_middleware(body_messages, max_bytes=4, headers=None):
    sent = []
    index = 0

    async def app(scope, receive, send):
        chunks = []
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                break
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b"".join(chunks)})

    async def receive():
        nonlocal index
        msg = body_messages[index]
        index += 1
        return msg

    async def send(message):
        sent.append(message)

    middleware = MaxBodySizeMiddleware(app, max_bytes=max_bytes)
    scope = {"type": "http", "method": "POST", "path": "/", "headers": headers or []}
    await middleware(scope, receive, send)
    return sent


def test_streamed_request_limit_and_replay():
    accepted = asyncio.run(call_middleware([
        {"type": "http.request", "body": b"ab", "more_body": True},
        {"type": "http.request", "body": b"cd", "more_body": False},
    ]))
    assert accepted[0]["status"] == 204
    assert accepted[1]["body"] == b"abcd"

    rejected = asyncio.run(call_middleware([
        {"type": "http.request", "body": b"abc", "more_body": True},
        {"type": "http.request", "body": b"def", "more_body": False},
    ]))
    assert rejected[0]["status"] == 413


def test_actual_body_size_is_enforced_when_content_length_is_false():
    rejected = asyncio.run(
        call_middleware(
            [{"type": "http.request", "body": b"abcdef", "more_body": False}],
            headers=[(b"content-length", b"2")],
        )
    )
    assert rejected[0]["status"] == 413


def test_replayed_receive_waits_for_real_disconnect_instead_of_spinning():
    """Regression: after the body is replayed, receive() must defer to the server.

    A synthetic, never-suspending receive() makes Starlette's FileResponse /
    StreamingResponse disconnect listener spin forever and freeze the event loop
    (the first GET for the static GUI hung the whole API in v0.1.4.14).
    """

    async def run():
        disconnect = asyncio.Event()
        server_calls = []
        results = {}

        async def server_receive():
            server_calls.append(1)
            if len(server_calls) == 1:
                return {"type": "http.request", "body": b"", "more_body": False}
            await disconnect.wait()  # a real server suspends here until the client goes away
            return {"type": "http.disconnect"}

        async def app(scope, receive, send):
            first = await receive()
            second_task = asyncio.ensure_future(receive())  # what listen_for_disconnect does
            await asyncio.sleep(0.05)
            results["first"] = first
            results["second_pending_while_connected"] = not second_task.done()
            disconnect.set()
            results["second"] = await asyncio.wait_for(second_task, timeout=1)
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        async def send(_message):
            pass

        middleware = MaxBodySizeMiddleware(app, max_bytes=1024)
        await asyncio.wait_for(
            middleware({"type": "http", "method": "GET", "path": "/", "headers": []}, server_receive, send),
            timeout=3,
        )
        return results

    results = asyncio.run(run())
    assert results["first"] == {"type": "http.request", "body": b"", "more_body": False}
    assert results["second_pending_while_connected"] is True
    assert results["second"] == {"type": "http.disconnect"}


_FILE_RESPONSE_SCENARIO = r"""
import sys
sys.path.insert(0, sys.argv[1])  # -I ignores PYTHONPATH, so the backend path is passed explicitly
import asyncio, tempfile
from pathlib import Path
from starlette.responses import FileResponse
from app.middleware import MaxBodySizeMiddleware


async def main():
    with tempfile.TemporaryDirectory() as directory:
        page = Path(directory) / "index.html"
        page.write_text("<html>ok</html>", encoding="utf-8")
        disconnect = asyncio.Event()
        calls = 0
        sent = []
        ticks = 0

        async def server_receive():
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"type": "http.request", "body": b"", "more_body": False}
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        async def ticker():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.01)
                ticks += 1

        async def app(scope, receive, send):
            await FileResponse(page)(scope, receive, send)

        tick_task = asyncio.ensure_future(ticker())
        try:
            await MaxBodySizeMiddleware(app, max_bytes=1024)(
                {"type": "http", "method": "GET", "path": "/", "headers": []}, server_receive, send
            )
            await asyncio.sleep(0.1)  # the loop must still be schedulable after the response
        finally:
            tick_task.cancel()
    assert sent[0]["status"] == 200, sent[0]
    assert b"".join(m.get("body", b"") for m in sent[1:]) == b"<html>ok</html>"
    assert ticks >= 3, "event loop stopped scheduling other tasks"
    print("OK")


asyncio.run(main())
"""


def test_static_file_response_behind_middleware_does_not_freeze_the_event_loop():
    """Regression for the v0.1.4.14 GUI hang.

    With the old synthetic receive(), serving any FileResponse spins the event loop
    forever, so this scenario runs in a subprocess with a hard wall-clock limit: a
    regression fails the test quickly instead of hanging the whole test run.
    """
    import os
    import subprocess
    import sys
    from pathlib import Path

    import app.middleware as middleware_module
    import pytest

    backend = str(Path(middleware_module.__file__).resolve().parents[1])
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _FILE_RESPONSE_SCENARIO, backend],  # -I ignores PYTHONDONTWRITEBYTECODE, so pass -B
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("serving a FileResponse behind MaxBodySizeMiddleware froze the event loop")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "OK" in completed.stdout


def test_security_headers_are_added():
    from app.middleware import SecurityHeadersMiddleware

    async def run():
        sent = []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        middleware = SecurityHeadersMiddleware(app, production=True)
        await middleware({"type": "http", "path": "/api/v1/test", "headers": []}, receive, send)
        return sent

    sent = asyncio.run(run())
    headers = {key.decode().lower(): value.decode() for key, value in sent[0]["headers"]}
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"
    assert headers["strict-transport-security"].startswith("max-age=")
