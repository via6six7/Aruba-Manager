"""Pinning an SSH host key. Regression for a bug found on a real AP-325: the pinned entry was written as "[host]:22", but asyncssh looks
a connection to the default port up with port=None, so that entry never matched and every SSH or SFTP connection to port 22 failed with
"Host key is not trusted" right after the key had been approved. The old tests all used a non-default port and could not see it."""
from __future__ import annotations

import asyncssh
import pytest

from app.adapters.ssh import _connect_kwargs, pinned_known_hosts

HOST = "192.0.2.7"


def _key_line() -> str:
    return asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode("ascii").strip()


def _lookup(data: bytes, port: int, host: str = HOST):
    """What asyncssh does when it verifies a server: it passes None for the default port (connection.py)."""
    return asyncssh.match_known_hosts(data, host, host, None if port == 22 else port)[0]


@pytest.mark.parametrize("port", [22, 2222, 830, 65535])
def test_the_pinned_key_is_found_the_way_asyncssh_looks_a_connection_up(port):
    line = _key_line()
    found = _lookup(pinned_known_hosts(HOST, port, line), port)
    assert found and all(k.export_public_key("openssh").decode().strip() == line for k in found)


def test_the_old_bracketed_form_really_did_miss_port_22():
    """Documents the bug itself, so the guard above cannot silently become meaningless if asyncssh changes."""
    line = _key_line()
    assert _lookup(f"[{HOST}]:22 {line}\n".encode(), 22) == []


@pytest.mark.parametrize("port,other", [(22, "198.51.100.9"), (2222, "198.51.100.9")])
def test_another_host_is_not_trusted(port, other):
    assert _lookup(pinned_known_hosts(HOST, port, _key_line()), port, host=other) == []


def test_a_non_default_port_is_pinned_to_that_port():
    data = pinned_known_hosts(HOST, 2222, _key_line())
    assert data.startswith(f"[{HOST}]:2222 ".encode())
    assert asyncssh.match_known_hosts(data, HOST, HOST, 2223)[0] == []


def test_the_shared_connection_options_use_it_and_stay_password_only():
    line = _key_line()
    for port in (22, 2222):
        kw = _connect_kwargs(HOST, port, "admin", "pw", line)
        assert kw["known_hosts"] == pinned_known_hosts(HOST, port, line)
        assert kw["client_keys"] == [] and kw["agent_path"] is None and kw["config"] is None
