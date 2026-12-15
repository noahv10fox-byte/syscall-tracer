"""Data model shared by the parser, the rule engine and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = "1.3"

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

SEVERITY_WEIGHT: dict[str, int] = {
    "low": 5,
    "medium": 15,
    "high": 40,
    "critical": 60,
}

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_ALIASES: dict[str, str] = {
    "1": "low",
    "low": "low",
    "baja": "low",
    "2": "medium",
    "medium": "medium",
    "media": "medium",
    "3": "high",
    "high": "high",
    "alta": "high",
    "4": "critical",
    "critical": "critical",
    "critica": "critical",
    "crítica": "critical",
}

SCORE_HIGH = 70
SCORE_MEDIUM = 30


def severity_rank(severity: str) -> int:
    """Return a sortable rank for a severity name (unknown severities sort last)."""
    return _SEVERITY_RANK.get(severity, 0)


def normalize_severity(value: str) -> str | None:
    """Map a number or a Spanish or English name to a severity name."""
    return SEVERITY_ALIASES.get(value.strip().lower())


def score_severity(score: int) -> str:
    """Map a 0-100 process score to a severity label."""
    if score >= SCORE_HIGH:
        return "high"
    if score >= SCORE_MEDIUM:
        return "medium"
    if score > 0:
        return "low"
    return "none"


@dataclass(frozen=True)
class Event:
    """One normalized syscall event parsed from a trace."""

    index: int
    timestamp: float
    pid: int
    tid: int
    syscall: str
    args: dict[str, Any]
    raw: str

    def get(self, name: str) -> Any:
        return self.args.get(name)


@dataclass
class Finding:
    """One rule hit, with the events that prove it."""

    rule_id: str
    rule_name: str
    severity: str
    pid: int
    tid: int
    start: float
    end: float
    evidence: list[Event]
    score: int = 0

    def to_dict(self, time_format: str = "iso") -> dict[str, Any]:
        from syscall_tracer.report import format_time

        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "pid": self.pid,
            "tid": self.tid,
            "start": format_time(self.start, time_format),
            "end": format_time(self.end, time_format),
            "start_seconds": round(self.start, 6),
            "end_seconds": round(self.end, 6),
            "duration_seconds": round(self.end - self.start, 6),
            "score": self.score,
            "evidence": [event.raw for event in self.evidence],
            "paths": sorted(
                {
                    str(event.args["path"])
                    for event in self.evidence
                    if isinstance(event.args.get("path"), str)
                }
            ),
        }


@dataclass
class ProcessScore:
    """Aggregated risk for one process (all of its threads)."""

    pid: int
    tids: list[int]
    score: int
    severity: str
    findings: int
    rules: list[str] = field(default_factory=list)
    children: list[int] = field(default_factory=list)
    parents: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "tids": sorted(self.tids),
            "score": self.score,
            "severity": self.severity,
            "findings": self.findings,
            "rules": sorted(self.rules),
            "children": sorted(set(self.children)),
            "parents": sorted(set(self.parents)),
        }


@dataclass
class Chain:
    """Findings of one process, in time order, as a short narrative."""

    pid: int
    start: float
    end: float
    findings: int
    steps: list[tuple[str, str]]

    def to_dict(self, time_format: str = "iso") -> dict[str, Any]:
        from syscall_tracer.report import format_time

        return {
            "pid": self.pid,
            "start": format_time(self.start, time_format),
            "end": format_time(self.end, time_format),
            "start_seconds": round(self.start, 6),
            "end_seconds": round(self.end, 6),
            "duration_seconds": round(self.end - self.start, 6),
            "findings": self.findings,
            "summary": " -> ".join(name for _, name in self.steps),
            "steps": [{"rule_id": rule_id, "name": name} for rule_id, name in self.steps],
        }


@dataclass
class Campaign:
    """One process tree: a root pid and all pids reachable from it."""

    root: int
    pids: list[int]

    def to_dict(self) -> dict[str, Any]:
        return {"root": self.root, "pids": list(self.pids)}


@dataclass
class Analysis:
    """Complete result of analyzing one trace file."""

    trace: str
    fmt: str
    event_count: int
    pids: list[int]
    thread_count: int
    start: float | None
    end: float | None
    findings: list[Finding]
    processes: list[ProcessScore]
    rules_loaded: int
    warnings: list[str] = field(default_factory=list)
    truncated: bool = False
    chains: list[Chain] = field(default_factory=list)
    campaigns: list[Campaign] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def max_score(self) -> int:
        return max((process.score for process in self.processes), default=0)

    @property
    def has_high(self) -> bool:
        return any(
            severity_rank(finding.severity) >= severity_rank("high") for finding in self.findings
        )

    def to_dict(self) -> dict[str, Any]:
        from syscall_tracer.report import format_time

        counts = self.counts()
        return {
            "tool": "syscall-tracer",
            "schema_version": SCHEMA_VERSION,
            "warnings": list(self.warnings),
            "trace": self.trace,
            "format": self.fmt,
            "summary": {
                "events": self.event_count,
                "truncated": self.truncated,
                "processes": len(self.pids),
                "threads": self.thread_count,
                "rules_loaded": self.rules_loaded,
                "findings": len(self.findings),
                "critical": counts.get("critical", 0),
                "high": counts.get("high", 0),
                "medium": counts.get("medium", 0),
                "low": counts.get("low", 0),
                "max_score": self.max_score,
                "start": format_time(self.start, "iso") if self.start is not None else None,
                "end": format_time(self.end, "iso") if self.end is not None else None,
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "chains": [chain.to_dict() for chain in self.chains],
            "campaigns": [campaign.to_dict() for campaign in self.campaigns],
            "processes": [process.to_dict() for process in self.processes],
        }
