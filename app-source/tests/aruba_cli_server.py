"""An in-process SSH server that behaves like an Aruba AP's CLI, for testing the diagnostics collector.

It is a stand-in built from what real AP-325 output looked like, not a recording: a banner, an exact
``<hostname># `` prompt, command echo (asyncssh's line editor), scripted per-command output, and the
awkward behaviours a support bundle can show - huge output, lines ending in ``#`` or ``>``, slow
output, refused commands, silence, and a dropped connection.

Script values (per command):
  str                      printed, then the prompt
  ("hang",)                nothing is printed and no prompt ever comes back
  ("close",)               the connection is dropped
  ("slow", text, seconds)  text is printed, the server pauses for `seconds`, then the prompt follows
  ("big", size_bytes)      deterministic filler output of about that size, full of '#'-ending lines
"""
from __future__ import annotations

import asyncio
import threading

import pytest

PROMPT_TEXT = "AP325-LAB-01#"


def filler(size_bytes: int) -> str:
    """Deterministic multi-line text of about ``size_bytes`` where many lines end in '#' or '>' (and one is '<html>')."""
    lines, total, index = [], 0, 0
    while total < size_bytes:
        suffix = ("#", ">", "", " ok#")[index % 4]
        line = f"line {index:08d} interface eth0 counters rx={index * 7} tx={index * 13}{suffix}"
        if index % 997 == 0:
            line = "<html>"
        lines.append(line)
        total += len(line) + 1
        index += 1
    return "\n".join(lines)


@pytest.fixture
def aruba_cli():
    asyncssh = pytest.importorskip("asyncssh")
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    other_key = asyncssh.generate_private_key("ssh-ed25519")
    state = {
        "script": {},
        "banner": "Please change default password to private ones before any other operator.\n",
        "prompt": PROMPT_TEXT,
        "seen": [],
        "password": "right-password",
    }

    async def shell(process):
        write = process.stdout.write
        write(state["banner"])
        await process.stdout.drain()
        write(state["prompt"] + " ")
        while True:
            try:
                line = await process.stdin.readline()
            except asyncssh.BreakReceived:  # pragma: no cover
                continue
            if not line:
                break
            command = line.strip()
            state["seen"].append(command)
            if command == "exit":
                break
            action = state["script"].get(command, "" if command == "no paging" else f"% Invalid input detected at '^' marker.")
            if isinstance(action, tuple):
                kind = action[0]
                if kind == "hang":
                    await asyncio.sleep(3600)
                    continue
                if kind == "close":
                    process.exit(0)
                    return
                if kind == "slow":
                    write(action[1] + "\n")
                    await process.stdout.drain()
                    await asyncio.sleep(action[2])
                    action = ""
                elif kind == "big":
                    action = filler(action[1])
            for start in range(0, len(action), 65536):
                write(action[start : start + 65536])
                await process.stdout.drain()
            if action and not action.endswith("\n"):
                write("\n")
            write(state["prompt"] + " ")
        process.exit(0)

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "admin" and password == state["password"]

    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    async def start():
        return await asyncssh.listen(
            "127.0.0.1", 0, server_factory=Server, server_host_keys=[host_key], process_factory=shell,
            encoding="utf-8",
        )

    acceptor = asyncio.run_coroutine_threadsafe(start(), loop).result(10)
    port = acceptor.sockets[0].getsockname()[1]

    def key_line(key) -> str:
        parts = key.export_public_key("openssh").decode().split()
        return parts[0] + " " + parts[1]

    state.update(port=port, host_key_line=key_line(host_key), other_key_line=key_line(other_key))
    yield state

    async def shutdown():
        acceptor.close()
        for task in asyncio.all_tasks():
            if task is not asyncio.current_task():
                task.cancel()  # e.g. the shell parked in a deliberate "hang"
        await asyncio.sleep(0.05)

    asyncio.run_coroutine_threadsafe(shutdown(), loop).result(10)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
