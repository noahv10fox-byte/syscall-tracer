"""Tests for the hand-made robustness traces."""

from __future__ import annotations

from syscall_tracer.rules import Rule
from tests.helpers import analyze_file, parse_file


def test_unknown_syscalls_trace_events_use_syscall_numbers() -> None:
    parsed = parse_file("unknown_syscalls.trace")
    syscalls = {event.syscall for event in parsed.events}
    assert syscalls == {"syscall_99999", "syscall_314159"}


def test_unknown_syscalls_trace_has_no_findings(rules: list[Rule]) -> None:
    analysis = analyze_file("unknown_syscalls.trace", rules)
    assert analysis.findings == []


def test_same_timestamp_trace_events_share_one_timestamp() -> None:
    parsed = parse_file("same_timestamp.trace")
    timestamps = {event.timestamp for event in parsed.events}
    assert len(timestamps) == 1


def test_same_timestamp_trace_fires_sequence_rule(rules: list[Rule]) -> None:
    analysis = analyze_file("same_timestamp.trace", rules)
    fired = {finding.rule_id for finding in analysis.findings}
    assert fired == {"ST-010", "ST-029"}
