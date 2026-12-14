"""Tests for the ST-030 rule: executable anonymous memory mapping."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import load_rules

RULES = load_rules()


def mmap_line(size: str, prot: str, flags: str) -> str:
    return f"1107 1700000400.100000 mmap(NULL, {size}, {prot}, {flags}, -1, 0) = 0"


def fired(lines: list[str]) -> bool:
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    return any(finding.rule_id == "ST-030" for finding in analysis.findings)


def test_st030_mmap_with_prot_exec_and_map_anonymous_fires() -> None:
    assert fired([mmap_line("8192", "PROT_READ|PROT_EXEC", "MAP_PRIVATE|MAP_ANONYMOUS")])


def test_st030_negative_without_prot_exec() -> None:
    assert not fired([mmap_line("8192", "PROT_READ|PROT_WRITE", "MAP_SHARED|MAP_ANONYMOUS")])


def test_st030_negative_without_map_anonymous() -> None:
    assert not fired([mmap_line("8192", "PROT_READ|PROT_EXEC", "MAP_SHARED")])


def test_st030_several_hits_are_merged() -> None:
    lines = [
        mmap_line("8192", "PROT_READ|PROT_EXEC", "MAP_PRIVATE|MAP_ANONYMOUS"),
        mmap_line("4096", "PROT_READ|PROT_EXEC", "MAP_PRIVATE|MAP_ANONYMOUS"),
    ]
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    matches = [f for f in analysis.findings if f.rule_id == "ST-030"]
    assert len(matches) == 1
    assert len(matches[0].evidence) == 2
