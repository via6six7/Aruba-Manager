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


def test_receive_after_body_waits_for_transport_disconnect():
    async def run():
        messages = iter([
            {"type": "http.request", "body": b"ab", "more_body": False},
            {"type": "http.disconnect"},
        ])

        async def receive():
            await asyncio.sleep(0)
            return next(messages)

        async def app(scope, replay_receive, send):
            assert (await replay_receive())["body"] == b"ab"
            assert (await replay_receive())["type"] == "http.disconnect"

        async def send(message):
            pass

        await MaxBodySizeMiddleware(app, 4)({"type": "http", "headers": []}, receive, send)

    asyncio.run(run())
