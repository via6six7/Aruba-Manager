from __future__ import annotations

import re

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class MaxBodySizeMiddleware:
    """Reject oversized fixed or streamed HTTP request bodies before app routing."""

    # A floor-plan image is far larger than any JSON body. Only that one route may exceed the normal limit,
    # and only when the request carries a session cookie, so an anonymous caller cannot make the server buffer
    # megabytes. The route itself still requires an administrator and a CSRF token.
    LARGE_UPLOADS = ((re.compile(r"^/api/v1/floors/[A-Za-z0-9_-]{1,36}/plan$"), "PUT", 10 * 1024 * 1024),)

    def __init__(self, app: ASGIApp, max_bytes: int, session_cookie_name: str = "asm_session") -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.session_cookie_name = session_cookie_name.encode("ascii")

    def _limit_for(self, scope: Scope, headers: dict[bytes, bytes]) -> int:
        for pattern, method, limit in self.LARGE_UPLOADS:
            if scope.get("method") == method and pattern.match(scope.get("path", "")):
                if self.session_cookie_name + b"=" in headers.get(b"cookie", b""):
                    return max(limit, self.max_bytes)
        return self.max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        max_bytes = self._limit_for(scope, headers)
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                if int(content_length) > max_bytes:
                    response = JSONResponse({"detail": "request body too large"}, status_code=413)
                    await response(scope, receive, send)
                    return
            except ValueError:
                response = JSONResponse({"detail": "invalid content length"}, status_code=400)
                await response(scope, receive, send)
                return

        # Buffer only up to the configured small application limit, then replay
        # the body. Count the actual bytes even when Content-Length is present so
        # a malformed or smuggled request cannot bypass the declared-size check.
        messages: list[Message] = []
        total = 0
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            total += len(message.get("body", b""))
            if total > max_bytes:
                response = JSONResponse({"detail": "request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        index = 0

        async def replay_receive() -> Message:
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            # Once the buffered body has been replayed, defer to the server's real
            # receive(): it suspends until the client disconnects. Returning a
            # synthetic "http.request" here instead never yields to the event loop,
            # so Starlette's FileResponse/StreamingResponse disconnect listener
            # (a `while True: await receive()` loop) spins forever, pins a CPU core,
            # and freezes the whole server on the first static-file request.
            return await receive()

        await self.app(scope, replay_receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, production: bool = True) -> None:
        self.app = app
        self.production = production

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=()"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Cross-Origin-Resource-Policy"] = "same-origin"
                headers["Content-Security-Policy"] = (
                    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                    "form-action 'self'; object-src 'none'; img-src 'self' data:; "
                    "style-src 'self'; script-src 'self'; connect-src 'self'"
                )
                if scope.get("path", "").startswith("/api/"):
                    headers["Cache-Control"] = "no-store"
                    headers["Pragma"] = "no-cache"
                if self.production:
                    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            await send(message)

        await self.app(scope, receive, send_wrapper)
