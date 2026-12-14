"""Shared helpers for the test suite."""

from __future__ import annotations

from pathlib import Path

from syscall_tracer.engine import analyze
from syscall_tracer.model import Analysis, Event
from syscall_tracer.parser import ParsedTrace, parse_trace
from syscall_tracer.rules import Rule

TRACES = Path(__file__).parent / "traces"

RULE_TRACES: dict[str, str] = {
    "ST-001": "rule_ST-001.trace",
    "ST-002": "rule_ST-002.trace",
    "ST-003": "rule_ST-003.trace",
    "ST-004": "rule_ST-004.trace",
    "ST-005": "rule_ST-005.trace",
    "ST-006": "rule_ST-006.trace",
    "ST-007": "rule_ST-007.trace",
    "ST-008": "rule_ST-008.trace",
    "ST-009": "rule_ST-009.trace",
    "ST-010": "rule_ST-010.trace",
    "ST-011": "rule_ST-011.trace",
    "ST-012": "rule_ST-012.trace",
    "ST-013": "rule_ST-013.trace",
    "ST-014": "rule_ST-014.trace",
    "ST-015": "rule_ST-015.trace",
    "ST-016": "rule_ST-016.trace",
    "ST-017": "rule_ST-017.trace",
    "ST-018": "rule_ST-018.trace",
    "ST-019": "rule_ST-019.trace",
    "ST-020": "rule_ST-020.trace",
    "ST-021": "rule_ST-021.trace",
    "ST-022": "rule_ST-022.trace",
    "ST-025": "rule_ST-025.trace",
    "ST-026": "rule_ST-026.trace",
    "ST-027": "rule_ST-027.trace",
    "ST-028": "rule_ST-028.trace",
    "ST-029": "rule_ST-029.trace",
    "ST-030": "rule_ST-030.trace",
    "ST-031": "rule_ST-031.trace",
}


def read_trace(name: str) -> str:
    return (TRACES / name).read_text(encoding="utf-8")


def parse_file(name: str) -> ParsedTrace:
    return parse_trace(read_trace(name))


def analyze_file(name: str, rules: list[Rule]) -> Analysis:
    parsed = parse_file(name)
    return analyze(parsed.events, parsed.fmt, name, rules)


def event(
    timestamp: float,
    pid: int,
    tid: int,
    syscall: str,
    **args: object,
) -> Event:
    return Event(
        index=0,
        timestamp=timestamp,
        pid=pid,
        tid=tid,
        syscall=syscall,
        args=dict(args),
        raw=f"{syscall}(...)",
    )
