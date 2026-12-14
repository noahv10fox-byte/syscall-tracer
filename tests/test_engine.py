"""Engine tests: sliding window, grouping and scoring."""

from __future__ import annotations

import textwrap
import time
from typing import Any

import pytest
import yaml

from syscall_tracer.engine import analyze
from syscall_tracer.model import Event, severity_rank
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import Rule, load_rules, parse_rules
from tests.helpers import RULE_TRACES, analyze_file, event


def custom_rules(text: str) -> list[Rule]:
    return parse_rules(yaml.safe_load(textwrap.dedent(text)))


@pytest.mark.parametrize(("rule_id", "trace_name"), sorted(RULE_TRACES.items()))
def test_each_bundled_rule_fires(rule_id: str, trace_name: str, rules: list[Rule]) -> None:
    analysis = analyze_file(trace_name, rules)
    fired = [finding.rule_id for finding in analysis.findings]
    assert rule_id in fired, f"{rule_id} did not fire for {trace_name}: {fired}"
    rule = next(rule for rule in rules if rule.id == rule_id)
    match = next(finding for finding in analysis.findings if finding.rule_id == rule_id)
    assert match.severity == rule.severity
    assert match.evidence
    assert match.pid in analysis.pids
    assert match.end >= match.start


def test_clean_trace_has_no_findings(rules: list[Rule]) -> None:
    analysis = analyze_file("clean.trace", rules)
    assert analysis.findings == []
    assert len(analysis.pids) == 1
    assert analysis.processes[0].score == 0
    assert analysis.processes[0].severity == "none"
    assert analysis.max_score == 0
    assert analysis.has_high is False


def test_multi_behavior_process_scores_high(rules: list[Rule]) -> None:
    analysis = analyze_file("multi.trace", rules)
    fired = {finding.rule_id for finding in analysis.findings}
    assert fired == {
        "ST-001",
        "ST-002",
        "ST-004",
        "ST-006",
        "ST-007",
        "ST-008",
        "ST-009",
        "ST-012",
        "ST-013",
    }
    assert analysis.has_high
    process = analysis.processes[0]
    assert process.pid == 4242
    assert process.tids == [4242, 4243]
    assert process.score == 100
    assert process.severity == "high"
    assert process.findings == len(analysis.findings)
    assert analysis.thread_count == 2


def test_two_rules_in_one_trace_ordered_by_severity(rules: list[Rule]) -> None:
    analysis = analyze_file("multi.trace", rules)
    fired = [finding.rule_id for finding in analysis.findings]
    assert len(set(fired)) >= 2
    ranks = [severity_rank(finding.severity) for finding in analysis.findings]
    assert ranks == sorted(ranks, reverse=True)
    order = {rule_id: index for index, rule_id in enumerate(fired)}
    # ST-008 (high) is listed before ST-009 (medium) even though ST-009
    # appears earlier in the trace.
    assert order["ST-008"] < order["ST-009"]


def test_auditd_trace_findings(rules: list[Rule]) -> None:
    analysis = analyze_file("auditd.trace", rules)
    fired = {finding.rule_id for finding in analysis.findings}
    assert {"ST-004", "ST-006", "ST-008"} <= fired
    assert {finding.pid for finding in analysis.findings} == {3001, 3002}


def test_sequence_outside_window_does_not_fire() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: W-1
            name: drop and run
            description: open then exec in a window
            severity: high
            within: 5
            sequence:
              - syscall: openat
                args: {path: {glob: ["/tmp/*"]}}
              - syscall: execve
                args: {path: {glob: ["/tmp/*"]}}
        """
    )
    late = parse_strace(
        [
            '1 1700000000.100000 openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT, 0755) = 3</tmp/x>',
            '1 1700000100.100000 execve("/tmp/x", ["/tmp/x"], 0x1) = 0',
        ]
    )
    assert analyze(late, "strace", "late", rules).findings == []

    soon = parse_strace(
        [
            '1 1700000000.100000 openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT, 0755) = 3</tmp/x>',
            '1 1700000002.100000 execve("/tmp/x", ["/tmp/x"], 0x1) = 0',
        ]
    )
    assert [f.rule_id for f in analyze(soon, "strace", "soon", rules).findings] == ["W-1"]


def test_window_boundary_includes_start() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: W-2
            name: boundary
            description: exact boundary
            severity: medium
            within: 10
            sequence:
              - syscall: openat
              - syscall: execve
        """
    )
    events = [
        event(0.0, 1, 1, "openat", path="/tmp/x"),
        event(10.0, 1, 1, "execve", path="/tmp/x"),
    ]
    assert len(analyze(events, "strace", "b", rules).findings) == 1


def test_cross_thread_sequence() -> None:
    doc = """
        version: 1
        rules:
          - id: X-1
            name: cross thread
            description: across threads
            severity: high
            cross_thread: true
            within: 5
            sequence:
              - syscall: openat
                args: {path: {glob: ["/tmp/*"]}}
              - syscall: execve
        """
    rules = custom_rules(doc)
    events = [
        event(0.0, 7, 7, "openat", path="/tmp/x"),
        event(1.0, 7, 8, "execve", path="/tmp/x"),
    ]
    analysis = analyze(events, "strace", "cross", rules)
    assert len(analysis.findings) == 1
    assert analysis.findings[0].pid == 7
    assert analysis.findings[0].tid == 8

    same_thread_only = custom_rules(doc.replace("cross_thread: true", "cross_thread: false"))
    assert analyze(events, "strace", "cross", same_thread_only).findings == []


def test_findings_are_scored_per_process() -> None:
    rules = load_rules()
    analysis = analyze_file("multi.trace", rules)
    assert analysis.processes[0].score >= 70
    assert analysis.processes[0].rules == sorted(analysis.processes[0].rules)
    assert len(analysis.processes[0].tids) == 2


def test_two_hits_of_one_rule_are_merged() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: S-1
            name: two reads
            description: one rule, two hits
            severity: high
            match:
              syscall: openat
              args: {path: {glob: ["/etc/shadow"]}}
        """
    )
    events = [
        event(0.0, 1, 1, "openat", path="/etc/shadow", flags=["O_RDONLY"]),
        event(1.0, 1, 1, "openat", path="/etc/shadow", flags=["O_RDONLY"]),
    ]
    analysis = analyze(events, "strace", "two", rules)
    assert len(analysis.findings) == 1
    assert len(analysis.findings[0].evidence) == 2
    assert analysis.processes[0].score == 30


def test_one_merged_finding_does_not_rank_the_process_high() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: S-1
            name: one hit
            description: single hit
            severity: high
            match:
              syscall: openat
              args: {path: {glob: ["/tmp/one"]}}
          - id: S-2
            name: other hit
            description: other hit
            severity: high
            match:
              syscall: openat
              args: {path: {glob: ["/tmp/two"]}}
        """
    )
    events = [
        event(0.0, 1, 1, "openat", path="/tmp/one"),
        event(1.0, 2, 2, "openat", path="/tmp/two"),
        event(2.0, 2, 2, "openat", path="/tmp/two"),
    ]
    analysis = analyze(events, "strace", "score", rules)
    single = next(process for process in analysis.processes if process.pid == 1)
    assert single.findings == 1
    assert single.score == 30
    assert single.severity == "medium"
    process_two = next(process for process in analysis.processes if process.pid == 2)
    assert process_two.findings == 1
    assert process_two.score == 30
    assert process_two.severity == "medium"


def test_critical_rule_and_severity_filter() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: C-1
            name: critical read
            description: reads the shadow file
            severity: critical
            match:
              syscall: openat
              args: {path: {glob: ["/etc/shadow"]}}
        """
    )
    events = [event(0.0, 1, 1, "openat", path="/etc/shadow")]
    analysis = analyze(events, "strace", "critical", rules, min_severity="crítica")
    assert [finding.rule_id for finding in analysis.findings] == ["C-1"]
    assert analysis.findings[0].severity == "critical"
    assert analysis.has_high
    assert len(analyze(events, "strace", "critical", rules, min_severity="alta").findings) == 1


def test_unknown_severity_filter_raises() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: C-1
            name: one
            description: one rule
            severity: high
            match: {syscall: openat}
        """
    )
    with pytest.raises(ValueError, match="unknown severity"):
        analyze([], "strace", "bad", rules, min_severity="urgente")


def test_score_is_capped_at_100() -> None:
    rules = [
        Rule(
            id=f"R-{index}",
            name=f"rule {index}",
            description="many rules",
            severity="high",
            tags=(),
            steps=parse_rules(
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": f"R-{index}",
                            "name": f"rule {index}",
                            "description": "many rules",
                            "severity": "high",
                            "match": {"syscall": "openat"},
                        }
                    ],
                }
            )[0].steps,
        )
        for index in range(5)
    ]
    analysis = analyze([event(0.0, 1, 1, "openat")], "strace", "cap", rules)
    assert analysis.processes[0].score == 100
    assert analysis.processes[0].findings == 5


def test_empty_trace_analysis() -> None:
    analysis = analyze([], "strace", "empty", [])
    assert analysis.findings == []
    assert analysis.processes == []
    assert analysis.event_count == 0
    assert analysis.start is None
    assert analysis.max_score == 0


def test_max_events_truncates_with_warning() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: T-1
            name: one
            description: one hit
            severity: low
            match: {syscall: openat}
        """
    )
    events = [event(float(index), 1, 1, "openat", path="/tmp/x") for index in range(5)]
    analysis = analyze(events, "strace", "cut", rules, max_events=2)
    assert analysis.event_count == 2
    assert analysis.truncated is True
    assert any("truncated at 2 events" in warning for warning in analysis.warnings)


def test_events_are_consumed_in_input_order() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: O-1
            name: ordered
            description: input order
            severity: low
            match: {syscall: openat}
        """
    )
    events: list[Event] = [
        event(5.0, 2, 2, "openat", path="/b"),
        event(1.0, 1, 1, "openat", path="/a"),
    ]
    analysis = analyze(events, "strace", "order", rules)
    assert analysis.event_count == 2
    assert analysis.pids == [1, 2]
    assert analysis.start == 5.0
    assert analysis.end == 1.0


def test_zero_and_huge_windows_do_not_hang() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: W-0
            name: no window
            description: match only
            severity: low
            within: 0
            match: {syscall: openat}
          - id: W-1
            name: huge window
            description: very wide sequence
            severity: low
            within: 1000000000000000000
            sequence:
              - syscall: openat
              - syscall: execve
        """
    )
    events = [
        event(0.0, 1, 1, "openat", path="/tmp/a"),
        event(1.0, 1, 1, "execve", path="/bin/true"),
        event(2.0, 1, 1, "openat", path="/tmp/b"),
        event(3.0, 1, 1, "execve", path="/bin/false"),
    ]
    started = time.perf_counter()
    analysis = analyze(events, "strace", "windows", rules)
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0
    assert analysis.event_count == 4
    assert {finding.rule_id for finding in analysis.findings} == {"W-0", "W-1"}


def test_partial_match_cap_keeps_latest_events() -> None:
    rules = custom_rules(
        """
        version: 1
        rules:
          - id: P-1
            name: cap
            description: many partials
            severity: low
            within: 1000
            sequence:
              - syscall: openat
              - syscall: execve
        """
    )
    events: list[Any] = [event(float(index), 1, 1, "openat", path="/tmp/x") for index in range(300)]
    events.append(event(300.0, 1, 1, "execve", path="/tmp/x"))
    analysis = analyze(events, "strace", "cap", rules)
    assert len(analysis.findings) == 1
    assert analysis.findings[0].evidence[0].timestamp == 44.0
