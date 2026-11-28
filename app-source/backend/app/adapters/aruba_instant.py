from __future__ import annotations

from app.adapters.base import DiscoveryResult, DeviceProtocolError
from app.adapters.parsers import normalize_cli_output, parse_discovery
from app.adapters.rest import ArubaInstantRestSession
from app.adapters.ssh import run_ssh_commands, run_ssh_config_commands
from app.wlan import rest_profile_requires_replacement, rest_ssid_payload, ssh_ssid_commands


_DISCOVERY_COMMANDS = [
    "show version",
    "show summary",
    "show aps",
    "show network",
    "show running-config",
]


class ArubaInstantRestAdapter:
    def __init__(
        self,
        *,
        address: str,
        port: int,
        username: str,
        password: str,
        tls_mode: str,
        expected_fingerprint: str | None,
    ) -> None:
        self.session = ArubaInstantRestSession(
            host=address,
            port=port,
            username=username,
            password=password,
            tls_mode=tls_mode,
            expected_fingerprint=expected_fingerprint,
        )

    def discover(self) -> DiscoveryResult:
        outputs: dict[str, str] = {}
        warnings: list[str] = []
        self.session.login()
        try:
            for command in _DISCOVERY_COMMANDS:
                try:
                    outputs[command] = normalize_cli_output(self.session.show(command), command)
                except DeviceProtocolError as exc:
                    if command in {"show version", "show running-config"}:
                        raise
                    warnings.append(f"{command}: {exc}")
        finally:
            self.session.logout()
        parsed = parse_discovery(outputs, "rest")
        return DiscoveryResult(
            **parsed,
            capabilities={
                "rest": True,
                "ssh": False,
                "rest_show_commands": list(outputs),
            },
            device_data={"warnings": warnings, "raw_commands_collected": list(outputs)},
            configuration=outputs.get("show running-config", ""),
        )

    def backup(self) -> str:
        self.session.login()
        try:
            return normalize_cli_output(self.session.show("show running-config"), "show running-config")
        finally:
            self.session.logout()

    def apply_ssid(
        self,
        state: dict,
        passphrase: str | None = None,
        previous_state: dict | None = None,
    ) -> None:
        replace = rest_profile_requires_replacement(previous_state, state)
        payload = rest_ssid_payload(
            state,
            passphrase=passphrase,
            action="create",
            previous_state=None if replace else previous_state,
        )
        self.session.login()
        try:
            if replace:
                self.session.configure(
                    "/rest/ssid",
                    rest_ssid_payload({"name": state["name"]}, action="delete"),
                )
            self.session.configure("/rest/ssid", payload)
        finally:
            self.session.logout()

    def delete_ssid(self, profile_name: str) -> None:
        payload = rest_ssid_payload({"name": profile_name}, action="delete")
        self.session.login()
        try:
            self.session.configure("/rest/ssid", payload)
        finally:
            self.session.logout()


class ArubaInstantSSHAdapter:
    def __init__(
        self,
        *,
        address: str,
        port: int,
        username: str,
        password: str,
        expected_host_key_line: str | None,
    ) -> None:
        self.address = address
        self.port = port
        self.username = username
        self.password = password
        self.expected_host_key_line = expected_host_key_line

    def _run(self, commands: list[str]) -> dict[str, str]:
        raw = run_ssh_commands(
            host=self.address,
            port=self.port,
            username=self.username,
            password=self.password,
            expected_host_key_line=self.expected_host_key_line,
            commands=commands,
        )
        return {command: normalize_cli_output(value, command) for command, value in raw.items()}

    def discover(self) -> DiscoveryResult:
        outputs = self._run(_DISCOVERY_COMMANDS)
        parsed = parse_discovery(outputs, "ssh")
        return DiscoveryResult(
            **parsed,
            capabilities={
                "rest": False,
                "ssh": True,
                "ssh_show_commands": list(outputs),
            },
            device_data={"raw_commands_collected": list(outputs)},
            configuration=outputs.get("show running-config", ""),
        )

    def backup(self) -> str:
        return self._run(["show running-config"])["show running-config"]

    def _run_config(self, commands: list[str]) -> None:
        run_ssh_config_commands(
            host=self.address,
            port=self.port,
            username=self.username,
            password=self.password,
            expected_host_key_line=self.expected_host_key_line,
            commands=commands,
        )

    def apply_ssid(
        self,
        state: dict,
        passphrase: str | None = None,
        previous_state: dict | None = None,
    ) -> None:
        self._run_config(
            ssh_ssid_commands(
                state,
                passphrase=passphrase,
                action="create",
                previous_state=previous_state,
            )
        )

    def delete_ssid(self, profile_name: str) -> None:
        self._run_config(ssh_ssid_commands({"name": profile_name}, action="delete"))
