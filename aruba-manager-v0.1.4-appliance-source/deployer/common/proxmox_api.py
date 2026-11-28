#!/usr/bin/env python3
"""Small dependency-free Proxmox VE REST API client used by the appliance deployer."""
from __future__ import annotations

import hashlib
import http.client
import json
import mimetypes
import os
import ssl
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterable


class ProxmoxError(RuntimeError):
    pass


@dataclass(frozen=True)
class TaskResult:
    upid: str
    status: str
    exitstatus: str
    log: tuple[str, ...]


class ProxmoxClient:
    def __init__(
        self,
        host: str,
        token_id: str,
        token_secret: str,
        *,
        port: int = 8006,
        verify_tls: bool = True,
        ca_file: str | None = None,
        certificate_sha256: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        if not host or any(c in host for c in "/?#"):
            raise ValueError("host must be a hostname or literal IP without a URL path")
        if not token_id or "!" not in token_id or "@" not in token_id:
            raise ValueError("token_id must have the form user@realm!token")
        if not token_secret:
            raise ValueError("token secret is required")
        self.host = host.strip("[]")
        self.port = int(port)
        self.token_id = token_id
        self._token_secret = token_secret
        self.timeout = timeout
        self.certificate_sha256 = _normalise_fingerprint(certificate_sha256)
        if verify_tls:
            self.ssl_context = ssl.create_default_context(cafile=ca_file)
        else:
            if not self.certificate_sha256:
                raise ValueError("disabling PKI validation requires a pinned certificate SHA-256")
            self.ssl_context = ssl._create_unverified_context()
        self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    @property
    def authorization_header(self) -> str:
        return f"PVEAPIToken={self.token_id}={self._token_secret}"

    def _connection(self) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            self.host, self.port, context=self.ssl_context, timeout=self.timeout
        )

    def _check_peer(self, connection: http.client.HTTPSConnection) -> None:
        if not self.certificate_sha256:
            return
        sock = connection.sock
        if sock is None:
            raise ProxmoxError("TLS connection did not expose a peer certificate")
        actual = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        if actual != self.certificate_sha256:
            raise ProxmoxError(
                "Proxmox TLS certificate fingerprint mismatch: "
                f"expected {self.certificate_sha256}, got {actual}"
            )

    def request(
        self,
        method: str,
        path: str,
        *,
        fields: dict[str, Any] | None = None,
        expected: Iterable[int] = (200,),
    ) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        api_path = "/api2/json" + path
        body: bytes | None = None
        headers = {
            "Authorization": self.authorization_header,
            "Accept": "application/json",
            "User-Agent": "ArubaManagerApplianceDeployer/0.1.4",
        }
        if fields is not None:
            encoded_fields = urllib.parse.urlencode(_normalise_fields(fields), doseq=True)
            if method.upper() in {"GET", "DELETE"}:
                api_path += ("&" if "?" in api_path else "?") + encoded_fields
            else:
                body = encoded_fields.encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                headers["Content-Length"] = str(len(body))
        connection = self._connection()
        try:
            # When certificate pinning is the trust mechanism, complete the TLS
            # handshake and validate the peer before transmitting the API token.
            connection.connect()
            self._check_peer(connection)
            connection.request(method.upper(), api_path, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read()
        finally:
            connection.close()
        if response.status not in set(expected):
            detail = _extract_error(raw)
            raise ProxmoxError(f"{method} {path} failed: HTTP {response.status}: {detail}")
        if not raw:
            return None
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProxmoxError(f"{method} {path} returned invalid JSON") from exc
        if isinstance(document, dict) and "data" in document:
            return document["data"]
        return document

    def upload(
        self,
        *,
        node: str,
        storage: str,
        content: str,
        file_path: Path,
        progress: Callable[[int, int], None] | None = None,
    ) -> str:
        file_path = file_path.resolve(strict=True)
        boundary = "----ArubaManager" + uuid.uuid4().hex
        prefix = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="content"\r\n\r\n'
            f"{content}\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="filename"; filename="{file_path.name}"\r\n'
            f"Content-Type: {mimetypes.guess_type(file_path.name)[0] or 'application/octet-stream'}\r\n\r\n"
        ).encode("utf-8")
        suffix = f"\r\n--{boundary}--\r\n".encode("ascii")
        file_size = file_path.stat().st_size
        total = len(prefix) + file_size + len(suffix)
        api_path = (
            "/api2/json/nodes/"
            + urllib.parse.quote(node, safe="")
            + "/storage/"
            + urllib.parse.quote(storage, safe="")
            + "/upload"
        )
        connection = self._connection()
        try:
            # Validate the TLS peer before sending either the token or the file.
            connection.connect()
            self._check_peer(connection)
            connection.putrequest("POST", api_path)
            connection.putheader("Authorization", self.authorization_header)
            connection.putheader("Accept", "application/json")
            connection.putheader("User-Agent", "ArubaManagerApplianceDeployer/0.1.4")
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(total))
            connection.endheaders()
            connection.send(prefix)
            sent = 0
            with file_path.open("rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    connection.send(chunk)
                    sent += len(chunk)
                    if progress:
                        progress(sent, file_size)
            connection.send(suffix)
            response = connection.getresponse()
            raw = response.read()
        finally:
            connection.close()
        if response.status not in {200, 201}:
            raise ProxmoxError(
                f"upload to {storage} failed: HTTP {response.status}: {_extract_error(raw)}"
            )
        try:
            data = json.loads(raw.decode("utf-8"))["data"]
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ProxmoxError("upload returned an invalid task response") from exc
        if not isinstance(data, str) or not data.startswith("UPID:"):
            raise ProxmoxError(f"upload did not return a Proxmox task ID: {data!r}")
        return data

    def wait_for_task(
        self,
        node: str,
        upid: str,
        *,
        timeout: float = 1800,
        poll_seconds: float = 2.0,
    ) -> TaskResult:
        encoded = urllib.parse.quote(upid, safe="")
        deadline = time.monotonic() + timeout
        while True:
            status = self.request("GET", f"/nodes/{node}/tasks/{encoded}/status")
            if not isinstance(status, dict):
                raise ProxmoxError("task status response was not an object")
            if status.get("status") == "stopped":
                log_data = self.request(
                    "GET", f"/nodes/{node}/tasks/{encoded}/log", fields={"limit": 500}
                )
                lines = tuple(
                    str(item.get("t", "")) for item in (log_data or []) if isinstance(item, dict)
                )
                exitstatus = str(status.get("exitstatus") or "unknown")
                result = TaskResult(upid, "stopped", exitstatus, lines)
                if exitstatus != "OK":
                    excerpt = "\n".join(lines[-20:])
                    raise ProxmoxError(f"Proxmox task failed with {exitstatus}:\n{excerpt}")
                return result
            if time.monotonic() >= deadline:
                raise ProxmoxError(f"timed out waiting for task {upid}")
            time.sleep(poll_seconds)


def _normalise_fingerprint(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    cleaned = value.lower().replace(":", "").replace(" ", "")
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError("certificate SHA-256 fingerprint must contain 64 hexadecimal characters")
    return cleaned


def _normalise_fields(fields: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, bool):
            result[key] = "1" if value else "0"
        elif isinstance(value, (list, tuple)):
            result[key] = [str(item) for item in value]
        else:
            result[key] = str(value)
    return result


def _extract_error(raw: bytes) -> str:
    try:
        document = json.loads(raw.decode("utf-8"))
    except Exception:
        return raw[:1000].decode("utf-8", "replace") or "empty response"
    if isinstance(document, dict):
        errors = document.get("errors")
        message = document.get("message")
        if errors:
            return json.dumps(errors, sort_keys=True)
        if message:
            return str(message)
    return json.dumps(document, sort_keys=True)[:1000]
