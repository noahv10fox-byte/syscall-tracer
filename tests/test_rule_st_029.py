"""Tests for the ST-029 rule: payload executed from a temp directory."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import load_rules

RULES = load_rules()


def fired(lines: list[str]) -> bool:
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    return any(finding.rule_id == "ST-029" for finding in analysis.findings)


def test_st029_execve_temp_path_fires() -> None:
    assert fired(['1109 1700000300.100000 execve("/tmp/payload", ["/tmp/payload"], 0x7ffd) = 0'])


def test_st029_execveat_temp_path_fires() -> None:
    assert fired(['1109 1700000300.100000 execveat(AT_FDCWD, "/tmp/payload", [], NULL) = 0'])


def test_st029_negative_execve_system_path() -> None:
    assert not fired(
        ['1109 1700000300.100000 execve("/usr/bin/foo", ["/usr/bin/foo"], 0x7ffd) = 0']
    )


def test_st029_negative_execve_etc_path() -> None:
    assert not fired(['1109 1700000300.100000 execve("/etc/foo", ["/etc/foo"], 0x7ffd) = 0'])


def test_st029_several_hits_are_merged() -> None:
    lines = [
        '1109 1700000300.100000 execve("/tmp/a", ["/tmp/a"], 0x7ffd) = 0',
        '1109 1700000301.100000 execve("/tmp/b", ["/tmp/b"], 0x7ffd) = 0',
    ]
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    matches = [f for f in analysis.findings if f.rule_id == "ST-029"]
    assert len(matches) == 1
    assert len(matches[0].evidence) == 2
