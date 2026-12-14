"""Tests for the ST-031 rule: setns with CLONE_NEWUSER."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import load_rules

RULES = load_rules()


def setns_line(ts: str, flags: str) -> str:
    return f'1106 {ts} setns(3, "/proc/self/ns/user"{flags}) = 0'


def fired(lines: list[str]) -> bool:
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    return any(finding.rule_id == "ST-031" for finding in analysis.findings)


def test_st031_setns_with_clonenu_user_fires() -> None:
    assert fired([setns_line("1700000500.100000", ", CLONE_NEWUSER")])


def test_st031_negative_setns_without_clonenu_user() -> None:
    assert not fired([setns_line("1700000500.100000", "")])


def test_st031_several_hits_are_merged() -> None:
    lines = [
        setns_line("1700000500.100000", ", CLONE_NEWUSER"),
        setns_line("1700000501.100000", ", CLONE_NEWUSER"),
    ]
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    matches = [f for f in analysis.findings if f.rule_id == "ST-031"]
    assert len(matches) == 1
    assert len(matches[0].evidence) == 2
