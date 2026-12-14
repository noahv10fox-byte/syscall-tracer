"""Tests for repeated findings: one finding per rule and process."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import Rule
from tests.helpers import analyze_file


def test_empty_trace_has_no_findings_and_no_processes(rules: list[Rule]) -> None:
    analysis = analyze([], "strace", "empty", rules)
    assert analysis.findings == []
    assert analysis.pids == []
    assert analysis.processes == []
    assert analysis.start is None
    assert analysis.end is None


def test_rule_matching_several_times_is_merged(rules: list[Rule]) -> None:
    analysis = analyze_file("rule_ST-019.trace", rules)
    assert [finding.rule_id for finding in analysis.findings] == ["ST-019"]
    finding = analysis.findings[0]
    assert len(finding.evidence) == 2
    assert finding.evidence[0].raw == '4242 1700000100.000000 init_module("/tmp/foo.ko") = 0'
    assert finding.evidence[1].raw == '4242 1700000101.000000 finit_module("/tmp/foo.ko") = 0'
    assert finding.start == 1700000100.0
    assert finding.end == 1700000101.0
    assert finding.pid == 4242


def test_same_rule_on_two_processes_keeps_two_findings(rules: list[Rule]) -> None:
    lines = [
        '4242 1700000100.000000 init_module("/tmp/foo.ko") = 0',
        '4243 1700000101.000000 finit_module("/tmp/foo.ko") = 0',
    ]
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", rules)
    assert [finding.rule_id for finding in analysis.findings] == ["ST-019", "ST-019"]
    assert {finding.pid for finding in analysis.findings} == {4242, 4243}
    assert all(len(finding.evidence) == 1 for finding in analysis.findings)


def test_process_without_children(rules: list[Rule]) -> None:
    analysis = analyze_file("clean.trace", rules)
    assert len(analysis.pids) == 1
    process = analysis.processes[0]
    assert process.pid == 2001
    assert process.tids == [2001]


def test_malformed_line_is_skipped(rules: list[Rule]) -> None:
    analysis = analyze_file("bad_line.trace", rules)
    assert analysis.event_count == 9
