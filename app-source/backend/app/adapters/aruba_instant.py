from __future__ import annotations

import time

from app.adapters.base import (
    CollectSpec,
    DeviceAuthenticationError,
    DeviceIdentityMismatch,
    DeviceProtocolError,
    DiscoveryResult,
    NetworkUnavailable,
    section_result,
)
from app.adapters.parsers import clean_raw_output, cli_rejection, normalize_cli_output, parse_discovery, parse_identity
from app.adapters.tables import parse_summary_facts
from app.adapters.rest import ArubaInstantRestSession
from app.adapters.ssh import collect_ssh_sections, run_ssh_commands, run_ssh_config_commands, run_ssh_transaction
from app.wlan import INSTANT8, Dialect, rest_profile_requires_replacement, rest_ssid_payload, ssh_ssid_commands


_DISCOVERY_COMMANDS = [
    "show version",
    "show summary",
    "show aps",
    "show ap-env",
    "show swarm state",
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
            device_data={"warnings": warnings, "raw_commands_collected": list(outputs), "identity": parse_identity(outputs), "summary_facts": parse_summary_facts(outputs.get("show summary"))},
            configuration=outputs.get("show running-config", ""),
        )

    def collect(self, specs: list[CollectSpec], *, total_limit: int, overall_timeout: float) -> list[dict]:
        """Run allow-listed read-only commands over REST; one section per command.

        A command the AP refuses or that fails is recorded and the rest still run. Two timeouts in a
        row mean the AP has stopped answering, so the remainder is skipped rather than waited on.
        A changed TLS certificate (DeviceIdentityMismatch) is not recorded: it aborts the job.
        """
        sections: list[dict] = []
        used, timeouts, aborted = 0, 0, None
        began_all = time.monotonic()
        self.session.login()
        try:
            for spec in specs:
                elapsed = time.monotonic() - began_all
                if aborted is None and elapsed >= overall_timeout:
                    aborted = "the overall collection time limit was reached"
                if aborted is None and used >= total_limit:
                    aborted = "the bundle size limit was reached"
                if aborted:
                    sections.append(section_result(spec.command, "skipped", message=f"not run: {aborted}"))
                    continue
                budget = max(min(spec.max_bytes, total_limit - used), 1)
                timeout = max(min(spec.timeout_seconds, overall_timeout - elapsed), 1.0)
                began = time.monotonic()
                try:
                    # JSON escaping makes the reply larger than the text it carries, hence the headroom.
                    raw = self.session.show(spec.command, timeout=timeout, max_bytes=budget * 2 + 4096)
                except NetworkUnavailable as exc:
                    took = time.monotonic() - began
                    timed_out = "timed out" in str(exc).lower()
                    timeouts = timeouts + 1 if timed_out else 0
                    sections.append(section_result(spec.command, "timeout" if timed_out else "failed", seconds=took, message=str(exc)[:300]))
                    if timeouts >= 2:
                        aborted = "the AP stopped answering"
                    continue
                except DeviceAuthenticationError as exc:
                    sections.append(section_result(spec.command, "failed", seconds=time.monotonic() - began, message=str(exc)[:300]))
                    aborted = "the REST session was no longer accepted"
                    continue
                except DeviceProtocolError as exc:
                    sections.append(section_result(spec.command, "error", seconds=time.monotonic() - began, message=str(exc)[:300]))
                    timeouts = 0
                    continue
                timeouts = 0
                text = clean_raw_output(raw, spec.command)
                encoded = text.encode("utf-8", errors="replace")
                truncated = len(encoded) > budget
                if truncated:
                    text = encoded[:budget].decode("utf-8", errors="ignore")
                used += min(len(encoded), budget)
                took = time.monotonic() - began
                rejection = cli_rejection(text)
                if truncated:
                    sections.append(section_result(spec.command, "truncated", text, took, f"output was longer than {budget} bytes and was cut"))
                elif rejection:
                    sections.append(section_result(spec.command, "error", text, took, f"the AP refused it: {rejection}"))
                else:
                    sections.append(section_result(spec.command, "ok", text, took))
        finally:
            self.session.logout()
        return sections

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
        dialect: Dialect = INSTANT8,
    ) -> None:
        self.address = address
        self.port = port
        self.username = username
        self.password = password
        self.expected_host_key_line = expected_host_key_line
        self.dialect = dialect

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

    def collect(self, specs: list[CollectSpec], *, total_limit: int, overall_timeout: float) -> list[dict]:
        return collect_ssh_sections(
            host=self.address,
            port=self.port,
            username=self.username,
            password=self.password,
            expected_host_key_line=self.expected_host_key_line,
            specs=specs,
            total_limit=total_limit,
            overall_timeout=overall_timeout,
        )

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
            device_data={"raw_commands_collected": list(outputs), "identity": parse_identity(outputs), "summary_facts": parse_summary_facts(outputs.get("show summary"))},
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
                dialect=self.dialect,
            )
        )

    def delete_ssid(self, profile_name: str) -> None:
        self._run_config(ssh_ssid_commands({"name": profile_name}, action="delete"))

    def apply_settings(self, commands: list[str]) -> None:
        """Enter configuration mode, send the lines of one settings change, leave it and commit. The first line the AP refuses
        stops the transaction before anything is committed."""
        run_ssh_transaction(
            host=self.address,
            port=self.port,
            username=self.username,
            password=self.password,
            expected_host_key_line=self.expected_host_key_line,
            commands=["configure terminal", *commands, "end", "commit apply"],
        )

    def read_image_info(self) -> str:
        """`show image version`: the running and backup partitions and the AP's image class (read-only)."""
        return self._run(["show image version"])["show image version"]

    def read_upgrade_info(self) -> str:
        """`show upgrade info`: the per-AP upgrade status table and the upgrade settings (read-only)."""
        return self._run(["show upgrade info"])["show upgrade info"]

    def start_upgrade(self, url: str) -> str:
        """Tell the AP to fetch and install the image at ``url`` (`upgrade-image <url>`). Returns "accepted" or "no-reply".

        Not run on a real AP yet: what the AP prints, and whether the session stays busy while it downloads, is unknown. So an explicit refusal
        (`% Parse error` ...) is an error, while a timeout or a dropped session is NOT: the AP may be downloading or already rebooting, and the job
        decides by reading the AP's image version afterwards. An authentication or host-key failure is always an error.
        """
        command = f"upgrade-image {url}"
        try:
            results = run_ssh_commands(
                host=self.address, port=self.port, username=self.username, password=self.password,
                expected_host_key_line=self.expected_host_key_line, commands=[command],
            )
        except (DeviceAuthenticationError, DeviceIdentityMismatch):
            raise
        except (NetworkUnavailable, DeviceProtocolError):
            return "no-reply"
        refusal = cli_rejection(normalize_cli_output(results[command], command))
        if refusal:
            raise DeviceProtocolError(f"the AP refused the upgrade command: {refusal}")
        return "accepted"
