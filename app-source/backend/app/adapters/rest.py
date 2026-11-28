from __future__ import annotations

import hashlib
import http.client
import json
import socket
import ssl
import time
from dataclasses import asdict
from urllib.parse import quote, urlencode

from cryptography import x509

from app.adapters.base import (
    DeviceAuthenticationError,
    DeviceIdentityMismatch,
    DeviceProtocolError,
    NetworkUnavailable,
    RestIdentity,
)
from app.settings import get_settings


_MAX_RESPONSE_BYTES = 12 * 1024 * 1024


def _format_fingerprint(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return "SHA256:" + ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def _tls_context(strict: bool) -> ssl.SSLContext:
    if strict:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _certificate_details(der: bytes) -> dict[str, str | None]:
    cert = x509.load_der_x509_certificate(der)
    return {
        "subject": cert.subject.rfc4514_string() or None,
        "issuer": cert.issuer.rfc4514_string() or None,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
    }


def _response_succeeded(response: dict) -> bool:
    """Interpret Aruba Instant's two documented response status formats.

    Login replies normally use ``Status: Success`` without a numeric code,
    while monitoring/action replies may include ``Status-code: 0`` and may
    also include a string or numeric ``Status`` field.  When both fields are
    present, both must indicate success so contradictory replies fail closed.
    """

    status_present = "Status" in response
    code_present = "Status-code" in response

    status_ok = True
    if status_present:
        status = response.get("Status")
        status_ok = status == 0 or str(status).strip().casefold() == "success"

    code_ok = True
    if code_present:
        try:
            code_ok = int(response.get("Status-code")) == 0
        except (TypeError, ValueError):
            code_ok = False

    return (status_present or code_present) and status_ok and code_ok


def _response_error(response: dict, default: str) -> str:
    value = response.get("Error message") or response.get("message") or default
    return str(value)[:500]


def probe_rest_identity(host: str, port: int, tls_mode: str) -> RestIdentity:
    strict = tls_mode == "strict"
    timeout = get_settings().network_connect_timeout_seconds
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _tls_context(strict).wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                if not der:
                    raise DeviceProtocolError("device did not present a TLS certificate")
                details = _certificate_details(der)
                return RestIdentity(
                    reachable=True,
                    fingerprint_sha256=_format_fingerprint(der),
                    strict_valid=strict,
                    **details,
                )
    except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
        return RestIdentity(reachable=False, strict_valid=False, error=str(exc)[:500])


def _read_bounded(response: http.client.HTTPResponse, limit: int, timeout: float | None) -> bytes:
    """Read a body in chunks so a wall-clock deadline and the size limit are both enforced."""
    deadline = time.monotonic() + timeout if timeout else None
    chunks: list[bytes] = []
    size = 0
    while size <= limit:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("timed out waiting for the REST reply to finish")
        chunk = response.read(min(65536, limit + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


class PinnedHTTPSClient:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        tls_mode: str,
        expected_fingerprint: str | None,
    ) -> None:
        self.host = host
        self.port = port
        self.tls_mode = tls_mode
        self.expected_fingerprint = expected_fingerprint
        self.settings = get_settings()

    def _connect(self, timeout: float | None = None) -> tuple[http.client.HTTPSConnection, str]:
        strict = self.tls_mode == "strict"
        if not strict and not self.expected_fingerprint:
            raise DeviceIdentityMismatch("REST TLS identity has not been trusted")
        connection = http.client.HTTPSConnection(
            self.host,
            self.port,
            timeout=self.settings.network_command_timeout_seconds,
            context=_tls_context(strict),
        )
        try:
            connection.connect()
            sock = connection.sock
            if sock is None:
                raise DeviceProtocolError("TLS connection did not expose a peer socket")
            der = sock.getpeercert(binary_form=True)
            fingerprint = _format_fingerprint(der)
            if self.expected_fingerprint and fingerprint != self.expected_fingerprint:
                connection.close()
                raise DeviceIdentityMismatch(
                    f"REST TLS certificate changed: expected {self.expected_fingerprint}, received {fingerprint}"
                )
            if timeout:
                # Connecting keeps the short default; only the wait for a slow command's reply is lengthened.
                sock.settimeout(timeout)
            return connection, fingerprint
        except DeviceIdentityMismatch:
            raise
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            connection.close()
            raise NetworkUnavailable(f"REST TLS connection failed: {exc}") from exc

    def request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict | None = None,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> dict:
        """``timeout`` (seconds) bounds the whole reply and ``max_bytes`` its size; both default to the
        short limits every ordinary request uses. Support-bundle commands pass larger values."""
        limit = max_bytes or _MAX_RESPONSE_BYTES
        connection, _ = self._connect(timeout)
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "ArubaStandaloneManager/0.1.4.5",
            "Connection": "close",
        }
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            if timeout or max_bytes:
                raw = _read_bounded(response, limit, timeout)
            else:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > limit:
                raise DeviceProtocolError("REST response exceeded safety limit")
            if response.status < 200 or response.status >= 300:
                raise DeviceProtocolError(f"REST returned HTTP {response.status}")
            try:
                value = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise DeviceProtocolError("REST returned invalid JSON") from exc
            if not isinstance(value, dict):
                raise DeviceProtocolError("REST returned an unexpected JSON type")
            return value
        except DeviceProtocolError:
            raise
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            raise NetworkUnavailable(f"REST request failed: {exc}") from exc
        finally:
            connection.close()


class ArubaInstantRestSession:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        tls_mode: str,
        expected_fingerprint: str | None,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.client = PinnedHTTPSClient(
            host=host,
            port=port,
            tls_mode=tls_mode,
            expected_fingerprint=expected_fingerprint,
        )
        self.sid: str | None = None

    def login(self) -> None:
        response = self.client.request_json(
            "POST", "/rest/login", payload={"user": self.username, "passwd": self.password}
        )
        if not _response_succeeded(response) or not response.get("sid"):
            raise DeviceAuthenticationError(_response_error(response, "Aruba REST login failed"))
        self.sid = str(response["sid"])

    def show(self, command: str, *, timeout: float | None = None, max_bytes: int | None = None) -> str:
        if not self.sid:
            raise DeviceProtocolError("REST session is not authenticated")
        query = urlencode({"iap_ip_addr": self.host, "cmd": command, "sid": self.sid}, quote_via=quote)
        extra: dict = {}
        if timeout:
            extra["timeout"] = timeout
        if max_bytes:
            extra["max_bytes"] = max_bytes
        response = self.client.request_json("GET", f"/rest/show-cmd?{query}", **extra)
        if not _response_succeeded(response):
            try:
                status_code = int(response.get("Status-code"))
            except (TypeError, ValueError):
                status_code = None
            message = _response_error(response, "show command failed")
            if status_code == 1:
                raise DeviceAuthenticationError(message)
            raise DeviceProtocolError(message)
        output = response.get("Command output")
        if not isinstance(output, str):
            raise DeviceProtocolError("show command response omitted command output")
        return output

    def configure(self, path: str, payload: dict) -> dict:
        """Submit a documented Aruba Instant configuration request.

        ``path`` must be a fixed adapter-owned REST resource (for example
        ``/rest/ssid``).  Callers never provide a user-controlled path.
        Session identifiers are supplied as query parameters, matching the
        Aruba Instant standalone REST API.
        """

        if not self.sid:
            raise DeviceProtocolError("REST session is not authenticated")
        allowed_paths = {"/rest/ssid"}
        if path not in allowed_paths:
            raise DeviceProtocolError("invalid Aruba REST configuration path")
        query = urlencode({"sid": self.sid}, quote_via=quote)
        response = self.client.request_json("POST", f"{path}?{query}", payload=payload)
        if not _response_succeeded(response):
            try:
                status_code = int(response.get("Status-code"))
            except (TypeError, ValueError):
                status_code = None
            message = _response_error(response, "configuration request failed")
            if status_code == 1 or "session" in message.casefold():
                raise DeviceAuthenticationError(message)
            raise DeviceProtocolError(message)
        return response

    def logout(self) -> None:
        if not self.sid:
            return
        try:
            self.client.request_json("POST", "/rest/logout", payload={"sid": self.sid})
        except Exception:
            pass
        finally:
            self.sid = None

    def identity_summary(self) -> dict:
        identity = probe_rest_identity(self.host, self.client.port, self.client.tls_mode)
        return asdict(identity)
