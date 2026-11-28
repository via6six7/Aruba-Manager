from __future__ import annotations

import asyncio
import re
from dataclasses import asdict

from app.adapters.base import (
    DeviceAuthenticationError,
    DeviceIdentityMismatch,
    DeviceProtocolError,
    NetworkUnavailable,
    SSHIdentity,
)
from app.settings import get_settings


_PROMPT_RE = re.compile(r"(?m)(?:^|\n)[^\n]{0,160}(?:\([^\n]+\))?[#>]\s*$")
_MAX_OUTPUT = 12 * 1024 * 1024

_ALLOWED_HOST_KEY_ALGS = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
]
_ALLOWED_KEX_ALGS = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
]
_ALLOWED_ENCRYPTION_ALGS = [
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
]
_ALLOWED_MAC_ALGS = [
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-256",
]

_CLI_ERROR_PATTERNS = (
    re.compile(r"(?im)^\s*%\s*(?:invalid|unknown|error|incomplete|ambiguous)"),
    re.compile(r"(?im)^\s*(?:error|invalid input|unknown command|command failed)\s*[:!]"),
    re.compile(r"(?im)configuration failed"),
)


def validate_cli_results(results: dict[str, str]) -> None:
    """Fail closed when Aruba CLI output reports a configuration error."""

    for command, output in results.items():
        for pattern in _CLI_ERROR_PATTERNS:
            if pattern.search(output):
                safe_command = "wpa-passphrase <redacted>" if command.startswith("wpa-passphrase ") else command
                raise DeviceProtocolError(f"Aruba CLI rejected command: {safe_command}")



def _import_asyncssh():
    try:
        import asyncssh  # type: ignore
    except ImportError as exc:  # pragma: no cover - dependency present in image
        raise RuntimeError("asyncssh dependency is unavailable") from exc
    return asyncssh


async def _probe(host: str, port: int) -> SSHIdentity:
    asyncssh = _import_asyncssh()
    settings = get_settings()
    try:
        key = await asyncssh.get_server_host_key(
            host,
            port=port,
            connect_timeout=settings.network_connect_timeout_seconds,
            config=None,
            kex_algs=_ALLOWED_KEX_ALGS,
            server_host_key_algs=_ALLOWED_HOST_KEY_ALGS,
        )
        if key is None:
            return SSHIdentity(reachable=False, error="server did not present an SSH host key")
        exported = key.export_public_key("openssh").decode("ascii").strip()
        return SSHIdentity(
            reachable=True,
            fingerprint=key.get_fingerprint("sha256"),
            host_key_line=exported,
            algorithm=key.get_algorithm(),
        )
    except Exception as exc:
        return SSHIdentity(reachable=False, error=str(exc)[:500])


def probe_ssh_identity(host: str, port: int) -> SSHIdentity:
    return asyncio.run(_probe(host, port))


async def _read_until_prompt(stream, timeout: float) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    chunks: list[str] = []
    size = 0
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise DeviceProtocolError("timed out waiting for the Aruba CLI prompt")
        chunk = await asyncio.wait_for(stream.read(4096), timeout=remaining)
        if chunk == "":
            break
        chunks.append(chunk)
        size += len(chunk.encode("utf-8", errors="ignore"))
        if size > _MAX_OUTPUT:
            raise DeviceProtocolError("SSH command output exceeded safety limit")
        text = "".join(chunks)
        if _PROMPT_RE.search(text):
            return text
    text = "".join(chunks)
    if text:
        return text
    raise DeviceProtocolError("SSH session closed before a CLI prompt was received")


async def _run_commands(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str,
    commands: list[str],
) -> dict[str, str]:
    asyncssh = _import_asyncssh()
    settings = get_settings()
    known_hosts = f"[{host}]:{port} {expected_host_key_line}\n".encode("ascii")
    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            password=password,
            known_hosts=known_hosts,
            client_keys=[],
            agent_path=None,
            config=None,
            connect_timeout=settings.network_connect_timeout_seconds,
            login_timeout=settings.network_command_timeout_seconds,
            keepalive_interval=10,
            keepalive_count_max=2,
            kex_algs=_ALLOWED_KEX_ALGS,
            server_host_key_algs=_ALLOWED_HOST_KEY_ALGS,
            encryption_algs=_ALLOWED_ENCRYPTION_ALGS,
            mac_algs=_ALLOWED_MAC_ALGS,
            compression_algs=["none"],
            gss_kex=False,
            gss_auth=False,
            kbdint_auth=False,
            public_key_auth=False,
            password_auth=True,
        ) as connection:
            process = await connection.create_process(
                term_type="vt100", term_size=(200, 48), encoding="utf-8"
            )
            try:
                try:
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)
                except DeviceProtocolError:
                    process.stdin.write("\n")
                    await process.stdin.drain()
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)

                process.stdin.write("no paging\n")
                await process.stdin.drain()
                try:
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)
                except DeviceProtocolError:
                    pass

                results: dict[str, str] = {}
                for command in commands:
                    process.stdin.write(command + "\n")
                    await process.stdin.drain()
                    results[command] = await _read_until_prompt(
                        process.stdout, settings.network_command_timeout_seconds
                    )
                process.stdin.write("exit\n")
                await process.stdin.drain()
                return results
            finally:
                process.close()
    except asyncssh.HostKeyNotVerifiable as exc:
        raise DeviceIdentityMismatch(f"SSH host key verification failed: {exc}") from exc
    except asyncssh.PermissionDenied as exc:
        raise DeviceAuthenticationError("Aruba SSH authentication failed") from exc
    except DeviceProtocolError:
        raise
    except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
        raise NetworkUnavailable(f"SSH connection failed: {exc}") from exc


def run_ssh_commands(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str | None,
    commands: list[str],
) -> dict[str, str]:
    if not expected_host_key_line:
        raise DeviceIdentityMismatch("SSH host key has not been trusted")
    return asyncio.run(
        _run_commands(
            host=host,
            port=port,
            username=username,
            password=password,
            expected_host_key_line=expected_host_key_line,
            commands=commands,
        )
    )


def run_ssh_config_commands(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str | None,
    commands: list[str],
) -> dict[str, str]:
    results = run_ssh_commands(
        host=host,
        port=port,
        username=username,
        password=password,
        expected_host_key_line=expected_host_key_line,
        commands=commands,
    )
    validate_cli_results(results)
    return results


def identity_summary(host: str, port: int) -> dict:
    return asdict(probe_ssh_identity(host, port))
