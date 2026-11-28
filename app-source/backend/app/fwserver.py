"""Serves ONE firmware image to ONE access point, during an upgrade, over plain HTTP.

Why plain HTTP and why a separate process: `upgrade-image ?` on a real AP-325 says "<url>  ftp/tftp/http URL syntax" - the AP fetches the image itself and
https is not offered. This server is the only thing in the stack that listens for the APs, so it is kept as small as it can be:

* it answers GET/HEAD for exactly /fw/<token>/<name> and /healthz; every other path is 404, there is no listing, no index, nothing is written except a progress file;
* <token> is an unguessable one-time value (256 bits) that the worker wrote as a file when an upgrade started; the file names the image (by its id, never by a
  path taken from the request), its size and when the token expires; the worker deletes it when the upgrade ends;
* the client must be inside AP_ALLOWED_CIDRS (the same list the manager uses for the APs it manages) - the host firewall restricts the port to those networks as well;
* the image on disk is the one whose SHA-256 was recorded at upload; the AP additionally verifies the image's own signature before it installs anything.

A Range request is supported (an AP may resume); the highest byte served is written to <token>.status so the job can show progress.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

logger = logging.getLogger("aruba-manager-fwserver")

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
FILE_RE = re.compile(r"^[A-Za-z0-9-]{8,64}\.bin$")
CHUNK = 64 * 1024
MAX_CONCURRENT = 8


def parse_networks(text: str) -> list:
    nets = []
    for part in (text or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


class Config:
    def __init__(self, images: Path, tokens: Path, networks: list, now=time.time):
        self.images, self.tokens, self.networks, self.now = images, tokens, networks, now
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    def allowed(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in net for net in self.networks)

    def load_token(self, token: str) -> dict | None:
        if not TOKEN_RE.match(token):
            return None
        path = self.tokens / f"{token}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not FILE_RE.match(str(data.get("file", ""))) or not isinstance(data.get("size"), int):
            return None
        return data


def make_handler(config: Config):
    class Handler(BaseHTTPRequestHandler):
        server_version = "fw"
        sys_version = ""
        protocol_version = "HTTP/1.0"
        timeout = 60

        def log_message(self, fmt, *args):  # one line per request, no query strings, token cut to six characters
            logger.info("%s %s", self.address_string(), re.sub(r"/fw/([A-Za-z0-9_-]{6})[A-Za-z0-9_-]*", r"/fw/\1...", fmt % args))

        def _deny(self, status: HTTPStatus):
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _serve(self, head: bool):
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head:
                    self.wfile.write(body)
                return
            parts = path.split("/")
            if len(parts) != 4 or parts[0] != "" or parts[1] != "fw":
                return self._deny(HTTPStatus.NOT_FOUND)
            if not config.allowed(self.client_address[0]):
                return self._deny(HTTPStatus.FORBIDDEN)
            meta = config.load_token(parts[2])
            if meta is None:
                return self._deny(HTTPStatus.NOT_FOUND)
            if float(meta.get("expires", 0)) < config.now():
                return self._deny(HTTPStatus.GONE)
            file_path = config.images / meta["file"]
            try:
                size = file_path.stat().st_size
            except OSError:
                return self._deny(HTTPStatus.NOT_FOUND)
            if size != meta["size"]:
                return self._deny(HTTPStatus.CONFLICT)       # the file is not the one the token was made for
            start, end = 0, size - 1
            status = HTTPStatus.OK
            rng = self.headers.get("Range")
            if rng:
                match = re.fullmatch(r"bytes=(\d*)-(\d*)", rng.strip())
                if not match or (not match.group(1) and not match.group(2)):
                    return self._deny(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                if match.group(1):
                    start = int(match.group(1))
                    end = min(int(match.group(2)), size - 1) if match.group(2) else size - 1
                else:
                    start = max(size - int(match.group(2)), 0)
                if start >= size or start > end:
                    return self._deny(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                status = HTTPStatus.PARTIAL_CONTENT
            length = end - start + 1
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Accept-Ranges", "bytes")
            if status == HTTPStatus.PARTIAL_CONTENT:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            if head:
                return
            if not config.slots.acquire(blocking=False):
                return
            try:
                sent = 0
                with file_path.open("rb") as handle:
                    handle.seek(start)
                    while sent < length:
                        chunk = handle.read(min(CHUNK, length - sent))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        sent += len(chunk)
                        self._progress(parts[2], start + sent, size)
            finally:
                config.slots.release()

        def _progress(self, token: str, upto: int, size: int):
            try:
                tmp = config.tokens / f"{token}.status.tmp"
                tmp.write_text(json.dumps({"served_to": upto, "size": size, "client": self.client_address[0], "at": config.now()}), encoding="utf-8")
                os.replace(tmp, config.tokens / f"{token}.status")
            except OSError:
                pass

        def do_GET(self):
            self._serve(False)

        def do_HEAD(self):
            self._serve(True)

        def do_POST(self):
            self._deny(HTTPStatus.METHOD_NOT_ALLOWED)

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_POST

    return Handler


def serve(host: str = "0.0.0.0", port: int = 8089) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = Config(Path(os.environ.get("FIRMWARE_DIR", "/data/firmware")) / "images", Path(os.environ.get("FIRMWARE_TOKENS_DIR", "/data/fw-tokens")),
                    parse_networks(os.environ.get("AP_ALLOWED_CIDRS", "")))
    if not config.networks:
        raise SystemExit("AP_ALLOWED_CIDRS is empty: refusing to serve firmware to anyone")
    server = ThreadingHTTPServer((host, port), make_handler(config))
    server.daemon_threads = True
    logger.info("firmware server listening on %s:%s for %s", host, port, ", ".join(str(n) for n in config.networks))
    server.serve_forever()


if __name__ == "__main__":
    serve(port=int(os.environ.get("FW_PORT", "8089")))
