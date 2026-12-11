"""The example traces must give the results the README documents."""

from __future__ import annotations

from pathlib import Path

from syscall_tracer.engine import analyze
from syscall_tracer.model import Analysis
from syscall_tracer.parser import iter_trace
from syscall_tracer.rules import Rule

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

EXPECTED = {
    "ST-001",
    "ST-002",
    "ST-006",
    "ST-007",
    "ST-008",
    "ST-009",
    "ST-013",
    "ST-014",
    "ST-016",
    "ST-017",
    "ST-018",
}


def _analyze(name: str, rules: list[Rule]) -> Analysis:
    fmt, events = iter_trace(EXAMPLES / name)
    return analyze(events, fmt, name, rules)


def test_clean_example_has_no_findings(rules: list[Rule]) -> None:
    analysis = _analyze("clean.trace", rules)
    assert analysis.findings == []
    assert analysis.event_count == 10


def test_intrusion_example_finds_expected_rules(rules: list[Rule]) -> None:
    analysis = _analyze("intrusion.trace", rules)
    fired = {finding.rule_id for finding in analysis.findings}
    assert fired >= EXPECTED
    assert analysis.has_high
    assert analysis.event_count == 16


def test_intrusion_example_has_one_time_ordered_chain(rules: list[Rule]) -> None:
    analysis = _analyze("intrusion.trace", rules)
    assert len(analysis.chains) == 1
    chain = analysis.chains[0]
    assert chain.pid == 7001
    assert chain.findings == 11
    assert chain.start <= chain.end
    assert [rule_id for rule_id, _ in chain.steps] == [
        "ST-006",
        "ST-001",
        "ST-002",
        "ST-017",
        "ST-009",
        "ST-016",
        "ST-014",
        "ST-013",
        "ST-018",
        "ST-007",
        "ST-008",
    ]
    payload = analysis.to_dict()
    assert payload["chains"][0]["findings"] == 11
    assert payload["chains"][0]["summary"].startswith("Shell spawned with a command")
