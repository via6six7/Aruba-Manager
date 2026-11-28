"""An imitation of an AP-325's configuration mode for the settings tests, written from what the real AP did on 2026-11-22
(tests/fixtures/aos10_console/README.txt, batch 5). It is an imitation: it knows only the commands the manager sends.

apply_settings() is all-or-nothing like the manager's guarded transaction: if any line would be refused, nothing is changed and
DeviceProtocolError("... nothing was committed") is raised.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from app.adapters.base import DeviceProtocolError, NetworkUnavailable

FACTORY = (Path(__file__).parent / "fixtures" / "aos10_console" / "show_running_config.txt").read_text(encoding="utf-8")
_CANON = {"emerg": "emergency", "crit": "critical", "err": "error", "warning": "warn"}
_LEVELS = {"emerg", "alert", "crit", "err", "warning", "warn", "notice", "info", "debug"}
_CATEGORIES = ["ap-debug", "network", "security", "system", "user", "user-debug", "wireless"]


def _hash(text: str, size: int) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:size]


class FakeSettingsAP:
    def __init__(self, configuration: str = FACTORY, *, ignore: tuple[str, ...] = (), drop_connection_after_commit: bool = False, refuse: tuple[str, ...] = ()):
        self.lines = configuration.rstrip("\n").split("\n")
        self.ignore = ignore                         # command heads accepted silently but not stored (the AP does this with unknown values)
        self.refuse = refuse                         # command heads answered with "% Parse error"
        self.drop_connection_after_commit = drop_connection_after_commit
        self.sent: list[list[str]] = []
        self.backups = 0
        self.fail_applies_from = None                # apply number (1-based) from which every apply raises NetworkUnavailable BEFORE committing

    # --- the adapter interface the worker uses
    def backup(self) -> str:
        self.backups += 1
        return "\n".join(self.lines) + "\n"

    def apply_settings(self, commands: list[str]) -> None:
        self.sent.append(list(commands))
        if self.fail_applies_from is not None and len(self.sent) >= self.fail_applies_from:
            raise NetworkUnavailable("SSH connection failed: simulated")
        work = list(self.lines)
        sub = None                                   # the name of the `wlan auth-server` profile being edited, if any
        for command in commands:
            if sub is not None:
                if command == "exit":
                    sub = None
                else:
                    work = self._auth_line(work, sub, command)
            elif command.startswith("wlan auth-server "):
                sub = command.split()[2]
                work = self._drop_block(work, sub) + [f"wlan auth-server {sub}"]
            else:
                work = self._one(work, command)
        self.lines = work
        if self.drop_connection_after_commit:
            self.drop_connection_after_commit = False
            raise NetworkUnavailable("SSH connection failed: connection lost after commit")

    # --- the interpreter
    def _reject(self, command: str, why: str) -> None:
        raise DeviceProtocolError(f"Aruba CLI rejected command: {command.split()[0]}...; nothing was committed ({why})")

    @staticmethod
    def _drop(lines: list[str], *prefixes: str) -> list[str]:
        return [x for x in lines if not any(x.startswith(p) for p in prefixes)]

    @staticmethod
    def _drop_block(lines: list[str], name: str) -> list[str]:
        out, skipping = [], False
        for line in lines:
            if line.startswith("wlan auth-server ") and line.split()[2] == name:
                skipping = True
                continue
            if skipping and line.startswith(" "):
                continue
            skipping = False
            out.append(line)
        return out

    def _auth_line(self, lines: list[str], name: str, command: str) -> list[str]:
        tokens = command.split()
        if tokens[0] in self.ignore:
            return lines                              # accepted silently, not stored
        if tokens[0] in ("ip", "port", "acctport") and len(tokens) == 2:
            return lines + [f" {tokens[0]} {tokens[1]}"]
        if tokens[0] == "key" and len(tokens) == 2:
            return lines + [f" key {_hash(tokens[1], 64)}"]
        if tokens[0] in ("timeout", "retry-count") and len(tokens) == 2:
            return lines                              # accepted, and not printed (defaults), as seen on the real AP
        self._reject(command, "% Parse error")
        return lines

    def _one(self, lines: list[str], command: str) -> list[str]:
        tokens = command.split()
        head = tokens[0]
        key = " ".join(tokens[:2]) if head in {"no", "snmp-server", "proxy", "clock", "banner"} else head
        if head in self.refuse or key in self.refuse:
            self._reject(command, "% Parse error")
        if head in self.ignore or key in self.ignore or (head == "no" and " ".join(tokens[1:2]) in self.ignore):
            return lines
        if head == "ntp-server":
            return self._drop(lines, "ntp-server ") + [f"ntp-server {tokens[1]}"]
        if head == "syslog-server":
            return self._drop(lines, "syslog-server ") + [f"syslog-server {tokens[1]}  "]
        if head == "syslog-level":
            if tokens[1] not in _LEVELS or (len(tokens) > 2 and tokens[2] not in _CATEGORIES):
                self._reject(command, "% Parse error")
            level = _CANON.get(tokens[1], tokens[1])
            cats = [tokens[2]] if len(tokens) > 2 else _CATEGORIES
            for cat in cats:
                lines = [f"syslog-level {level} {cat} " if x.startswith(f"syslog-level ") and x.split()[2] == cat else x for x in lines]
            return lines
        if head == "proxy" and tokens[1] == "server":
            return self._drop(lines, "proxy server ") + [f"proxy server {' '.join(tokens[2:])}"]
        if head == "proxy" and tokens[1] == "exception":
            return lines if f"proxy exception {tokens[2]}" in lines else lines + [f"proxy exception {tokens[2]}"]
        if head == "snmp-server" and tokens[1] == "community":
            return lines + [f"snmp-server community {_hash(tokens[2], 64)}"]
        if head == "snmp-server" and tokens[1] == "host":
            return lines + [f"snmp-server host {tokens[2]} version {tokens[4]} {tokens[5]}"]
        if head == "snmp-server" and tokens[1] == "user":
            return lines + [f"snmp-server user {tokens[2]} {tokens[3].upper()} {_hash(tokens[4], 48)} {tokens[5].upper()} {_hash(tokens[6], 48)}"]
        if head == "clock" and tokens[1] == "timezone":
            hour = int(tokens[3])
            return self._drop(lines, "clock timezone ") + [f"clock timezone {tokens[2]} {'-' if hour < 0 else ''}{abs(hour):02d} {int(tokens[4]):02d}"]
        if head == "banner" and tokens[1] == "motd":
            return self._drop(lines, "banner motd ") + [command]
        if head == "name":
            return self._drop(lines, "name ") + [command]
        if head in {"led-off", "telnet-server"}:
            return lines if command in lines else lines + [command]
        if head == "no":
            rest = tokens[1:]
            if rest[:1] in (["ntp-server"], ["syslog-server"]):
                if len(rest) > 1:
                    self._reject(command, "% Parse error")
                return self._drop(lines, f"{rest[0]} ")
            if rest[:2] == ["proxy", "server"] or rest[:1] == ["proxy"] and rest[1:2] == ["server"]:
                return self._drop(lines, "proxy server ")
            if rest[:2] == ["proxy", "exception"] or (rest[:1] == ["proxy"] and rest[1:2] == ["exception"]):
                return [x for x in lines if x != f"proxy exception {rest[2]}"]
            if rest[:2] == ["snmp-server", "community"]:
                return [x for x in lines if x != f"snmp-server community {_hash(rest[2], 64)}"]
            if rest[:2] == ["snmp-server", "host"]:
                if len(rest) < 6:
                    self._reject(command, "% Incomplete command.")
                return [x for x in lines if x != f"snmp-server host {rest[2]} version {rest[4]} {rest[5]}"]
            if rest[:2] == ["snmp-server", "user"]:
                return [x for x in lines if not x.startswith(f"snmp-server user {rest[2]} ")]
            if rest[:2] == ["wlan", "auth-server"] and len(rest) == 3:
                return self._drop_block(lines, rest[2])
            if rest[:2] == ["banner", "motd"]:
                return self._drop(lines, "banner motd ")
            if rest in (["led-off"], ["telnet-server"]):
                return [x for x in lines if x != rest[0]]
        self._reject(command, "unknown command")
        return lines
