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
