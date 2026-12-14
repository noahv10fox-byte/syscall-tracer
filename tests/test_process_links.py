"""Tests for cross-process links from clone, fork and vfork."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.rules import Rule
from tests.helpers import analyze_file


def test_clone_creates_child_link(rules: list[Rule]) -> None:
    analysis = analyze_file("process_links.trace", rules)
    by_pid = {process.pid: process for process in analysis.processes}
    assert by_pid[1101].children == [2000]
    assert by_pid[2000].parents == [1101]
    parent_dict = by_pid[1101].to_dict()
    assert parent_dict["children"] == [2000]
    assert parent_dict["parents"] == []


def test_clone_thread_does_not_create_a_link(rules: list[Rule]) -> None:
    analysis = analyze_file("multi.trace", rules)
    for process in analysis.processes:
        assert process.children == []
        assert process.parents == []


def test_process_without_children_has_no_links(rules: list[Rule]) -> None:
    analysis = analyze_file("clean.trace", rules)
    assert len(analysis.processes) == 1
    process = analysis.processes[0]
    assert process.children == []
    assert process.parents == []


def test_empty_trace_has_no_processes(rules: list[Rule]) -> None:
    analysis = analyze([], "strace", "empty", rules)
    assert analysis.processes == []


def test_malformed_line_is_skipped(rules: list[Rule]) -> None:
    analysis = analyze_file("bad_line.trace", rules)
    assert analysis.event_count == 9


def test_rule_matching_several_times_is_still_merged(rules: list[Rule]) -> None:
    analysis = analyze_file("rule_ST-019.trace", rules)
    assert [finding.rule_id for finding in analysis.findings] == ["ST-019"]
    assert len(analysis.findings[0].evidence) == 2
