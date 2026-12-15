"""Tests for cross-process campaigns built from parent-child links."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.rules import Rule
from tests.helpers import analyze_file, event


def test_empty_trace_has_no_campaigns(rules: list[Rule]) -> None:
    analysis = analyze([], "strace", "empty", rules)
    assert analysis.campaigns == []


def test_process_without_children_is_a_single_campaign(rules: list[Rule]) -> None:
    analysis = analyze_file("clean.trace", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [(2001, [2001])]


def test_clone_without_clone_thread_groups_parent_and_child(rules: list[Rule]) -> None:
    analysis = analyze_file("process_links.trace", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [
        (1101, [1101, 2000])
    ]


def test_pids_without_links_stay_in_separate_campaigns(rules: list[Rule]) -> None:
    analysis = analyze_file("compare_rule.trace", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [
        (1101, [1101]),
        (2001, [2001]),
    ]


def test_malformed_line_is_skipped_and_keeps_valid_pids(rules: list[Rule]) -> None:
    analysis = analyze_file("bad_line.trace", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [(2001, [2001])]


def test_rule_with_several_hits_stays_in_one_campaign(rules: list[Rule]) -> None:
    analysis = analyze_file("rule_ST-019.trace", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [(4242, [4242])]


def test_campaigns_are_serialized_in_to_dict(rules: list[Rule]) -> None:
    analysis = analyze_file("process_links.trace", rules)
    payload = analysis.to_dict()
    assert payload["campaigns"] == [{"root": 1101, "pids": [1101, 2000]}]


def test_cycle_without_root_gets_singleton_campaigns(rules: list[Rule]) -> None:
    events = [
        event(0.0, 100, 100, "clone", child=200),
        event(1.0, 200, 200, "clone", child=100),
    ]
    analysis = analyze(events, "strace", "cycle", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [
        (100, [100]),
        (200, [200]),
    ]


def test_cycle_reachable_from_a_root_is_visited_once(rules: list[Rule]) -> None:
    events = [
        event(0.0, 500, 500, "clone", child=600),
        event(1.0, 600, 600, "clone", child=700),
        event(2.0, 700, 700, "clone", child=600),
    ]
    analysis = analyze(events, "strace", "cycle", rules)
    assert [(campaign.root, campaign.pids) for campaign in analysis.campaigns] == [
        (500, [500, 600, 700])
    ]
