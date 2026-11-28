from __future__ import annotations

import asyncio
import re
from dataclasses import asdict

from app.adapters.base import (
    CollectSpec,
    DeviceAuthenticationError,
    FactoryDefaultAP,
    DeviceIdentityMismatch,
    DeviceProtocolError,
    NetworkUnavailable,
    SSHIdentity,
    section_result,
)
from app.adapters.parsers import clean_raw_output, cli_rejection
from app.settings import get_settings


# A factory-default AP logs the default user in and then insists on a new management password before it gives a shell.
# Seen on a real AP-325 (AOS 10.4.1.9) over both the serial console and SSH: "Input new mgmt password:".
_FACTORY_PROMPT = re.compile(r"(?i)input new mgmt password\s*:?\s*$")
_FACTORY_MESSAGE = "the AP is still at factory defaults and is asking for a new management password; run Factory setup first"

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
                raise DeviceProtocolError(f"Aruba CLI rejected command: {safe_command(command)}")


def safe_command(command: str) -> str:
    """A configuration line with anything secret removed, for error messages, logs and audit records.

    Secrets in the lines this manager sends: a Wi-Fi passphrase, an SNMP community, an SNMPv3 user's passwords, and the community
    of an SNMP host (the AP prints it in clear).
    """
    tokens = command.split()
    if not tokens:
        return ""
    if tokens[0] == "wpa-passphrase":
        return "wpa-passphrase <redacted>"
    if tokens[0] == "key" and len(tokens) > 1:
        return "key <redacted>"                       # inside `wlan auth-server <name>`: the RADIUS shared secret
    start = 1 if tokens[0] == "no" else 0
    if tokens[start : start + 1] == ["snmp-server"] and len(tokens) > start + 1:
        keep = start + 2
        if tokens[start + 1] == "host":
            keep = min(len(tokens), start + 5)      # snmp-server host <addr> version <v>; the community follows
        elif tokens[start + 1] == "user":
            keep = min(len(tokens), start + 3)      # snmp-server user <name>; protocols and passwords follow
        return " ".join(tokens[:keep] + (["<redacted>"] if len(tokens) > keep else []))
    return command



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
        # get_server_host_key() takes no timeout keyword (the old code passed connect_timeout, which raised a
        # TypeError that was swallowed below, so every probe reported "unreachable") and misbehaves when given
        # an options object, so bound it with asyncio instead. It builds its own client options and loads no keys.
        key = await asyncio.wait_for(
            asyncssh.get_server_host_key(
                host,
                port=port,
                config=None,
                kex_algs=_ALLOWED_KEX_ALGS,
                server_host_key_algs=_ALLOWED_HOST_KEY_ALGS,
            ),
            timeout=settings.network_connect_timeout_seconds,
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
    except asyncio.TimeoutError:
        return SSHIdentity(reachable=False, error="timed out waiting for the SSH server to present a host key")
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
        if _FACTORY_PROMPT.search(text):
            raise FactoryDefaultAP(_FACTORY_MESSAGE)
        if _PROMPT_RE.search(text):
            return text
    text = "".join(chunks)
    if text:
        return text
    raise DeviceProtocolError("SSH session closed before a CLI prompt was received")


def pinned_known_hosts(host: str, port: int, host_key_line: str) -> bytes:
    """known_hosts data that trusts exactly one host key for `host`.

    asyncssh looks a connection up with the port set to None when it is the default port (22), so a bracketed
    "[host]:22" entry never matches and every connection to port 22 failed with "Host key is not trusted" even though
    the key was the one just approved. OpenSSH writes the plain host for port 22 and "[host]:port" otherwise; so does this.
    Found on a real AP-325 (the earlier tests all used a non-default port)."""
    pattern = host if int(port) == 22 else f"[{host}]:{int(port)}"
    return f"{pattern} {host_key_line}\n".encode("ascii")


def _connect_kwargs(host: str, port: int, username: str, password: str, expected_host_key_line: str) -> dict:
    """Connection options shared by every SSH session: pinned host key, password only, modern algorithms."""
    settings = get_settings()
    return {
        "username": username,
        "password": password,
        "known_hosts": pinned_known_hosts(host, port, expected_host_key_line),
        "client_keys": [],
        "agent_path": None,
        "config": None,
        "connect_timeout": settings.network_connect_timeout_seconds,
        "login_timeout": settings.network_command_timeout_seconds,
        "keepalive_interval": 10,
        "keepalive_count_max": 2,
        "kex_algs": _ALLOWED_KEX_ALGS,
        "server_host_key_algs": _ALLOWED_HOST_KEY_ALGS,
        "encryption_algs": _ALLOWED_ENCRYPTION_ALGS,
        "mac_algs": _ALLOWED_MAC_ALGS,
        "compression_algs": ["none"],
        "gss_kex": False,
        "gss_auth": False,
        "kbdint_auth": False,
        "public_key_auth": False,
        "password_auth": True,
    }


async def _run_commands(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str,
    commands: list[str],
    abort_on_error: bool = False,
) -> dict[str, str]:
    asyncssh = _import_asyncssh()
    settings = get_settings()
    try:
        async with asyncssh.connect(
            host,
            port=port,
            **_connect_kwargs(host, port, username, password, expected_host_key_line),
        ) as connection:
            process = await connection.create_process(
                term_type="vt100", term_size=(200, 48), encoding="utf-8"
            )
            try:
                try:
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)
                except FactoryDefaultAP:
                    raise
                except DeviceProtocolError:
                    process.stdin.write("\n")
                    await process.stdin.drain()
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)

                process.stdin.write("no paging\n")
                await process.stdin.drain()
                try:
                    await _read_until_prompt(process.stdout, settings.network_command_timeout_seconds)
                except FactoryDefaultAP:
                    raise
                except DeviceProtocolError:
                    pass

                results: dict[str, str] = {}
                for command in commands:
                    process.stdin.write(command + "\n")
                    await process.stdin.drain()
                    results[command] = await _read_until_prompt(
                        process.stdout, settings.network_command_timeout_seconds
                    )
                    if abort_on_error and cli_rejection(results[command]):
                        # The AP refused a line of a transaction. Leave configuration mode WITHOUT committing, so the half-entered
                        # change is discarded with the session instead of being applied by the 'commit apply' that follows.
                        process.stdin.write("end\n")
                        await process.stdin.drain()
                        raise DeviceProtocolError(f"Aruba CLI rejected command: {safe_command(command)}; nothing was committed")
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


_FACTORY_AGAIN = re.compile(r"(?i)(?:again|re-?enter|re-?type|confirm)[^\r\n]*:\s*$")
_FACTORY_REJECT = re.compile(r"(?i)(?:empty|do not match|not match|mismatch|too short|too long|weak|invalid|must|complex|not allowed)")


async def _factory_first_login(
    *,
    host: str,
    port: int,
    username: str,
    current_password: str,
    new_password: str,
    expected_host_key_line: str,
) -> dict:
    """Log a factory-default AP in with its default credentials and answer its forced "new management password" prompts.

    Nothing the AP prints is ever put into an error message: a terminal may echo what was typed. The caller verifies the
    result with a fresh login using the new password.
    """
    asyncssh = _import_asyncssh()
    settings = get_settings()
    loop = asyncio.get_running_loop()
    try:
        async with asyncssh.connect(
            host, port=port, **_connect_kwargs(host, port, username, current_password, expected_host_key_line)
        ) as connection:
            process = await connection.create_process(
                term_type="vt100", term_size=(200, 48), encoding="utf-8", errors="replace"
            )
            try:
                deadline = loop.time() + settings.network_command_timeout_seconds
                buffer = ""
                sent = 0          # how many times the new password has been typed
                while True:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise DeviceProtocolError("timed out during the AP's first-login password change")
                    try:
                        chunk = await asyncio.wait_for(process.stdout.read(4096), timeout=remaining)
                    except asyncio.TimeoutError as exc:
                        raise DeviceProtocolError("timed out during the AP's first-login password change") from exc
                    if chunk == "":
                        raise DeviceProtocolError("the AP closed the session during the first-login password change")
                    buffer = (buffer + chunk)[-2000:]
                    if _FACTORY_PROMPT.search(buffer):
                        if sent >= 2:
                            raise DeviceProtocolError("the AP kept asking for a new password after it was given twice")
                        if sent == 1:
                            detail = " (it may be too short or not complex enough)" if _FACTORY_REJECT.search(buffer) else ""
                            raise DeviceProtocolError(f"the AP rejected the new management password{detail}")
                        process.stdin.write(new_password + "\n")
                        await process.stdin.drain()
                        sent, buffer = 1, ""
                    elif sent == 1 and _FACTORY_AGAIN.search(buffer):
                        process.stdin.write(new_password + "\n")
                        await process.stdin.drain()
                        sent, buffer = 2, ""
                    elif _PROMPT_RE.search(buffer):
                        process.stdin.write("exit\n")
                        await process.stdin.drain()
                        return {"password_change_required": sent > 0, "changed": sent > 0}
            finally:
                process.close()
    except asyncssh.HostKeyNotVerifiable as exc:
        raise DeviceIdentityMismatch(f"SSH host key verification failed: {exc}") from exc
    except asyncssh.PermissionDenied as exc:
        raise DeviceAuthenticationError(
            "the AP refused the login (wrong serial number, or it already has a different management password)"
        ) from exc
    except DeviceProtocolError:
        raise
    except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
        raise NetworkUnavailable(f"SSH connection failed: {exc}") from exc


def factory_first_login(
    *,
    host: str,
    port: int,
    username: str,
    current_password: str,
    new_password: str,
    expected_host_key_line: str | None,
) -> dict:
    if not expected_host_key_line:
        raise DeviceIdentityMismatch("SSH host key has not been trusted")
    return asyncio.run(
        _factory_first_login(
            host=host,
            port=port,
            username=username,
            current_password=current_password,
            new_password=new_password,
            expected_host_key_line=expected_host_key_line,
        )
    )


def run_ssh_transaction(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str | None,
    commands: list[str],
) -> dict[str, str]:
    """Like run_ssh_config_commands, but stops at the first refused line and discards the uncommitted change (see _run_commands)."""
    if not expected_host_key_line:
        raise DeviceIdentityMismatch("SSH host key has not been trusted")
    results = asyncio.run(
        _run_commands(
            host=host,
            port=port,
            username=username,
            password=password,
            expected_host_key_line=expected_host_key_line,
            commands=commands,
            abort_on_error=True,
        )
    )
    validate_cli_results(results)
    return results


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


# ---------------------------------------------------------------------------------------------
# Diagnostics collector
#
# `_read_until_prompt` above treats ANY line ending in '#' or '>' as the prompt and re-joins and
# re-scans its whole buffer for every 4 KB chunk. Both are fine for configuration-sized output and
# wrong for `show tech-support`: a '<html>' or '---#' line inside megabytes of output would end the
# read early and leave the rest to be mistaken for the next command's output, and the rescans are
# quadratic. The collector therefore (1) looks only at the last, unterminated line of a short rolling
# tail, (2) requires that line to equal the exact prompt the AP printed earlier (or, before the prompt
# is known, to look like one AND be followed by a quiet moment), and (3) enforces a size cap by
# dropping the excess while still draining the session so it stays in step.
# ---------------------------------------------------------------------------------------------

_QUIET_SECONDS = 0.75
_TAIL_CHARS = 1024
_GENERIC_PROMPT = re.compile(r"^[^\n]{1,160}[#>]$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _last_line(text: str) -> str:
    return text.rsplit("\n", 1)[-1].replace("\r", "").strip()


class _Read:
    __slots__ = ("text", "outcome", "dropped", "prompt_line")

    def __init__(self, text: str, outcome: str, dropped: bool, prompt_line: str | None) -> None:
        self.text = text
        self.outcome = outcome            # "prompt" | "timeout" | "closed"
        self.dropped = dropped            # output beyond max_bytes was discarded
        self.prompt_line = prompt_line    # the prompt text when outcome == "prompt"


async def _read_section(stream, *, prompt: str | None, timeout: float, max_bytes: int) -> _Read:
    """Read one command's output. ``prompt`` is the exact prompt line once known."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    kept: list[str] = []
    kept_bytes = 0
    dropped = False
    tail = ""
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return _Read("".join(kept), "timeout", dropped, None)
        candidate = _last_line(tail)
        generic_hit = prompt is None and bool(_GENERIC_PROMPT.match(candidate))
        wait = min(remaining, _QUIET_SECONDS) if generic_hit else remaining
        try:
            chunk = await asyncio.wait_for(stream.read(65536), timeout=wait)
        except asyncio.TimeoutError:
            if generic_hit:
                return _Read("".join(kept), "prompt", dropped, candidate)
            return _Read("".join(kept), "timeout", dropped, None)
        if chunk == "":
            return _Read("".join(kept), "closed", dropped, None)
        tail = (tail + chunk)[-_TAIL_CHARS:]
        if not dropped:
            size = len(chunk.encode("utf-8", errors="replace"))
            if kept_bytes + size > max_bytes:
                room = max(max_bytes - kept_bytes, 0)
                kept.append(chunk.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore"))
                kept_bytes = max_bytes
                dropped = True
            else:
                kept.append(chunk)
                kept_bytes += size
        if prompt is not None and _last_line(tail) == prompt:
            return _Read("".join(kept), "prompt", dropped, prompt)


def _strip_trailing_prompt(text: str, prompt: str | None) -> str:
    if prompt and _last_line(text) == prompt:
        return text.rsplit("\n", 1)[0] if "\n" in text else ""
    return text


async def _collect_sections(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str,
    specs: list[CollectSpec],
    total_limit: int,
    overall_timeout: float,
) -> list[dict]:
    asyncssh = _import_asyncssh()
    settings = get_settings()
    loop = asyncio.get_running_loop()
    sections: list[dict] = []
    try:
        async with asyncssh.connect(
            host, port=port, **_connect_kwargs(host, port, username, password, expected_host_key_line)
        ) as connection:
            # errors="replace": diagnostic output can contain bytes that are not valid UTF-8.
            process = await connection.create_process(
                term_type="vt100", term_size=(200, 48), encoding="utf-8", errors="replace"
            )
            try:
                start = loop.time()
                first = await _read_section(
                    process.stdout, prompt=None, timeout=settings.network_command_timeout_seconds, max_bytes=65536
                )
                if _FACTORY_PROMPT.search(first.text):
                    raise FactoryDefaultAP(_FACTORY_MESSAGE)
                if first.outcome != "prompt":
                    process.stdin.write("\n")
                    await process.stdin.drain()
                    first = await _read_section(
                        process.stdout, prompt=None, timeout=settings.network_command_timeout_seconds, max_bytes=65536
                    )
                if first.outcome != "prompt":
                    raise DeviceProtocolError("timed out waiting for the Aruba CLI prompt")
                prompt = first.prompt_line

                # The answer to a trivial command is cleanly delimited, so re-learn the prompt from it.
                process.stdin.write("no paging\n")
                await process.stdin.drain()
                second = await _read_section(
                    process.stdout, prompt=prompt, timeout=settings.network_command_timeout_seconds, max_bytes=65536
                )
                if second.outcome == "prompt":
                    prompt = second.prompt_line

                used = 0
                aborted: str | None = None
                for spec in specs:
                    if _CONTROL_CHARS.search(spec.command):
                        raise ValueError("diagnostic command contains control characters")
                    elapsed = loop.time() - start
                    if aborted is None and elapsed >= overall_timeout:
                        aborted = "the overall collection time limit was reached"
                    if aborted is None and used >= total_limit:
                        aborted = "the bundle size limit was reached"
                    if aborted:
                        sections.append(section_result(spec.command, "skipped", message=f"not run: {aborted}"))
                        continue
                    budget = max(min(spec.max_bytes, total_limit - used), 1)
                    timeout = max(min(spec.timeout_seconds, overall_timeout - elapsed), 1.0)
                    began = loop.time()
                    process.stdin.write(spec.command + "\n")
                    await process.stdin.drain()
                    read = await _read_section(process.stdout, prompt=prompt, timeout=timeout, max_bytes=budget)
                    took = loop.time() - began
                    text = clean_raw_output(_strip_trailing_prompt(read.text, prompt if read.outcome == "prompt" else None), spec.command)
                    # Budget is spent on what was actually kept off the wire, not on the cleaned text (which is a
                    # little shorter: echo and prompt removed), so a capped command always exhausts its budget.
                    used += budget if read.dropped else len(read.text.encode("utf-8", errors="replace"))
                    if read.outcome == "timeout":
                        sections.append(section_result(spec.command, "timeout", text, took,
                                                 f"no CLI prompt within {int(timeout)} s; output so far is kept"))
                        aborted = "an earlier command timed out and the session can no longer be trusted"
                    elif read.outcome == "closed":
                        sections.append(section_result(spec.command, "failed", text, took, "the AP closed the SSH session"))
                        aborted = "the AP closed the SSH session"
                    elif read.dropped:
                        sections.append(section_result(spec.command, "truncated", text, took,
                                                 f"output was longer than {budget} bytes and was cut"))
                    else:
                        rejection = cli_rejection(text)
                        if rejection:
                            sections.append(section_result(spec.command, "error", text, took, f"the AP refused it: {rejection}"))
                        else:
                            sections.append(section_result(spec.command, "ok", text, took))
                if aborted is None:
                    process.stdin.write("exit\n")
                    await process.stdin.drain()
                return sections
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


def collect_ssh_sections(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    expected_host_key_line: str | None,
    specs: list[CollectSpec],
    total_limit: int,
    overall_timeout: float,
) -> list[dict]:
    """Run allow-listed read-only commands and return one section per command (see ``_section``)."""
    if not expected_host_key_line:
        raise DeviceIdentityMismatch("SSH host key has not been trusted")
    return asyncio.run(
        _collect_sections(
            host=host,
            port=port,
            username=username,
            password=password,
            expected_host_key_line=expected_host_key_line,
            specs=specs,
            total_limit=total_limit,
            overall_timeout=overall_timeout,
        )
    )


def identity_summary(host: str, port: int) -> dict:
    return asdict(probe_ssh_identity(host, port))
