"""The text report is a snapshot: format changes need a snapshot update."""

from __future__ import annotations

from pathlib import Path

import pytest

from syscall_tracer.engine import analyze
from syscall_tracer.parser import iter_trace
from syscall_tracer.report import render_text
from syscall_tracer.rules import Rule

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SNAPSHOTS = Path(__file__).resolve().parent / "snapshots"

CASES = [("clean.trace", "clean.txt"), ("intrusion.trace", "intrusion.txt")]


@pytest.mark.parametrize(("trace", "snapshot"), CASES)
def test_text_report_matches_snapshot(trace: str, snapshot: str, rules: list[Rule]) -> None:
    fmt, events = iter_trace(EXAMPLES / trace)
    analysis = analyze(events, fmt, f"examples/{trace}", rules)
    actual = render_text(analysis, rules) + "\n"
    expected = (SNAPSHOTS / snapshot).read_text(encoding="utf-8")
    assert actual == expected
