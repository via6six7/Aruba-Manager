"""The diagnostics collector against a real in-process SSH server that imitates an Aruba CLI.

What these guard: output that merely *looks* like a prompt must not end a read early (that would cut a
support bundle short and push the rest of its text into the next command's output), a size cap must
not desynchronise the session, a silent AP must not hang the job, and a changed host key or bad password
must be refused.
"""
from __future__ import annotations

import time

import pytest

from app.adapters.base import CollectSpec, DeviceAuthenticationError, DeviceIdentityMismatch, NetworkUnavailable
from app.adapters.ssh import collect_ssh_sections
from aruba_cli_server import aruba_cli, filler  # noqa: F401  (pytest fixture and helper)

MIB = 1024 * 1024


def collect(server, specs, *, total=64 * MIB, overall=60.0, host_key=None, password=None):
    return collect_ssh_sections(
        host="127.0.0.1",
        port=server["port"],
        username="admin",
        password=password or server["password"],
        expected_host_key_line=host_key or server["host_key_line"],
        specs=specs,
        total_limit=total,
        overall_timeout=overall,
    )


def spec(command, timeout=10.0, max_bytes=8 * MIB):
    return CollectSpec(command, timeout, max_bytes)


def by_command(sections):
    return {item["command"]: item for item in sections}


def test_collects_each_command_cleanly_with_echo_and_prompt_removed(aruba_cli):
    aruba_cli["script"] = {"show version": "ArubaOS (MODEL: 325), Version 10.4.1.9 LSR\nAP uptime is 4 minutes", "show clock": "2026-11-21 10:00:00 UTC"}
    result = by_command(collect(aruba_cli, [spec("show version"), spec("show clock")]))
    assert result["show version"]["status"] == "ok"
    assert result["show version"]["output"] == "ArubaOS (MODEL: 325), Version 10.4.1.9 LSR\nAP uptime is 4 minutes"
    assert result["show clock"]["output"] == "2026-11-21 10:00:00 UTC"
    assert result["show version"]["bytes"] == len(result["show version"]["output"])
    assert aruba_cli["seen"][0] == "no paging" and aruba_cli["seen"][-1] == "exit"


def test_lines_that_look_like_prompts_inside_big_output_do_not_end_the_read(aruba_cli):
    """The old reader stopped at the first line ending in '#' or '>'; here 3 MiB of such lines must arrive whole,
    and the next command must still get ITS OWN output (no leftovers from the previous one)."""
    aruba_cli["script"] = {"show tech-support": ("big", 3 * MIB), "show clock": "2026-11-21 10:00:00 UTC"}
    started = time.monotonic()
    result = by_command(collect(aruba_cli, [spec("show tech-support"), spec("show clock")]))
    elapsed = time.monotonic() - started
    expected = filler(3 * MIB)
    assert result["show tech-support"]["status"] == "ok"
    assert result["show tech-support"]["output"] == expected
    assert "<html>" in result["show tech-support"]["output"]
    assert result["show clock"]["output"] == "2026-11-21 10:00:00 UTC"
    assert elapsed < 20, f"collection of 3 MiB took {elapsed:.1f}s (quadratic buffering?)"


def test_size_cap_truncates_but_keeps_the_session_in_step(aruba_cli):
    aruba_cli["script"] = {"show tech-support": ("big", 3 * MIB), "show clock": "after the cap"}
    result = by_command(collect(aruba_cli, [spec("show tech-support", max_bytes=1 * MIB), spec("show clock")]))
    cut = result["show tech-support"]
    assert cut["status"] == "truncated" and "cut" in cut["message"]
    assert 0.9 * MIB < cut["bytes"] <= 1 * MIB
    assert filler(3 * MIB).startswith(cut["output"][:200])
    assert result["show clock"] == {**result["show clock"], "status": "ok", "output": "after the cap"}


def test_total_limit_skips_the_rest(aruba_cli):
    aruba_cli["script"] = {"show a": ("big", 600_000), "show b": "b", "show c": "c"}
    sections = collect(aruba_cli, [spec("show a"), spec("show b"), spec("show c")], total=500_000)
    result = by_command(sections)
    assert result["show a"]["status"] == "truncated"
    assert result["show b"]["status"] == "skipped" and "size limit" in result["show b"]["message"]
    assert result["show c"]["status"] == "skipped"
    assert "show b" not in aruba_cli["seen"]  # never even sent


def test_refused_command_is_recorded_and_the_rest_still_run(aruba_cli):
    aruba_cli["script"] = {"show fault": "% Invalid input detected at '^' marker.", "show clock": "ok-clock"}
    result = by_command(collect(aruba_cli, [spec("show fault"), spec("show nonsense"), spec("show clock")]))
    assert result["show fault"]["status"] == "error" and "refused" in result["show fault"]["message"]
    assert result["show nonsense"]["status"] == "error"  # the fake server refuses anything it has no script for
    assert result["show clock"]["status"] == "ok" and result["show clock"]["output"] == "ok-clock"


def test_a_refusal_wording_deep_inside_long_output_is_not_mistaken_for_a_refusal(aruba_cli):
    body = "\n".join(["header"] * 10 + ["Error: link flap on eth0 (this is log content)"] + ["tail"] * 5)
    aruba_cli["script"] = {"show tech-support": body}
    result = by_command(collect(aruba_cli, [spec("show tech-support")]))
    assert result["show tech-support"]["status"] == "ok"


def test_silent_ap_times_out_and_the_remaining_commands_are_skipped(aruba_cli):
    aruba_cli["script"] = {"show a": "a", "show b": ("hang",), "show c": "c"}
    started = time.monotonic()
    result = by_command(collect(aruba_cli, [spec("show a"), spec("show b", timeout=1.5), spec("show c")]))
    assert time.monotonic() - started < 12
    assert result["show a"]["status"] == "ok"
    assert result["show b"]["status"] == "timeout"
    assert result["show c"]["status"] == "skipped" and "no longer be trusted" in result["show c"]["message"]
    assert "show c" not in aruba_cli["seen"]


def test_overall_time_limit_is_enforced(aruba_cli):
    aruba_cli["script"] = {"show a": ("slow", "working", 2.2), "show b": "b"}
    result = by_command(collect(aruba_cli, [spec("show a"), spec("show b")], overall=1.5))
    assert result["show a"]["status"] in {"timeout", "ok"}
    assert result["show b"]["status"] == "skipped"


def test_connection_dropped_mid_command_is_recorded(aruba_cli):
    aruba_cli["script"] = {"show a": "a", "show b": ("close",), "show c": "c"}
    result = by_command(collect(aruba_cli, [spec("show a"), spec("show b"), spec("show c")]))
    assert result["show a"]["status"] == "ok"
    assert result["show b"]["status"] == "failed" and "closed" in result["show b"]["message"]
    assert result["show c"]["status"] == "skipped"


def test_banner_line_ending_in_a_prompt_character_does_not_become_the_prompt(aruba_cli):
    """Before the prompt is known the collector accepts a prompt-looking line only if nothing follows it."""
    aruba_cli["banner"] = "Welcome to the lab >\nsecond banner line <\nPlease change default password.\n"
    aruba_cli["script"] = {"show clock": "clock-ok"}
    result = by_command(collect(aruba_cli, [spec("show clock")]))
    assert result["show clock"]["status"] == "ok" and result["show clock"]["output"] == "clock-ok"


def test_works_with_a_different_prompt_style(aruba_cli):
    aruba_cli["prompt"] = "38:17:c3:ca:e1:38#"  # a factory-fresh AOS 10 AP shows its MAC as the prompt
    aruba_cli["script"] = {"show about": "Name :Aruba Operating System Software"}
    result = by_command(collect(aruba_cli, [spec("show about")]))
    assert result["show about"]["output"] == "Name :Aruba Operating System Software"


def test_changed_host_key_is_refused(aruba_cli):
    with pytest.raises(DeviceIdentityMismatch):
        collect(aruba_cli, [spec("show clock")], host_key=aruba_cli["other_key_line"])


def test_wrong_password_is_refused_without_echoing_it(aruba_cli):
    with pytest.raises(DeviceAuthenticationError) as caught:
        collect(aruba_cli, [spec("show clock")], password="not-the-password")
    assert "not-the-password" not in str(caught.value)


def test_unreachable_host_is_a_retryable_network_error():
    with pytest.raises(NetworkUnavailable):
        collect_ssh_sections(host="127.0.0.1", port=1, username="a", password="b",
                             expected_host_key_line="ssh-ed25519 AAAA", specs=[spec("show clock")],
                             total_limit=MIB, overall_timeout=5)


def test_a_command_with_control_characters_is_rejected_before_it_is_sent(aruba_cli):
    with pytest.raises(ValueError):
        collect(aruba_cli, [spec("show clock\nconfigure terminal")])
    assert "configure terminal" not in aruba_cli["seen"]
