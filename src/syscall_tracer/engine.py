"""Sliding-window rule engine with per-process and per-thread aggregation."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from syscall_tracer.model import (
    SEVERITY_WEIGHT,
    Analysis,
    Campaign,
    Chain,
    Event,
    Finding,
    ProcessScore,
    normalize_severity,
    score_severity,
    severity_rank,
)
from syscall_tracer.rules import Rule, matches_step

_MAX_PARTIALS_PER_KEY = 256


@dataclass
class _Partial:
    """A sequence match in progress."""

    rule: Rule
    step_index: int
    start: float
    events: list[Event] = field(default_factory=list)
    captures: dict[str, str] = field(default_factory=dict)


def _capture(step_capture: tuple[str, str] | None, event: Event, captures: dict[str, str]) -> None:
    if step_capture is None:
        return
    name, variable = step_capture
    value = event.get(name)
    if isinstance(value, str) and value:
        captures[variable] = value


def _process_score(
    pid: int,
    tids: set[int],
    findings: list[Finding],
    children: set[int] | None = None,
    parents: set[int] | None = None,
) -> ProcessScore:
    distinct_rules = {finding.rule_id for finding in findings}
    weights = sum(SEVERITY_WEIGHT.get(finding.severity, 0) for finding in findings)
    bonus = 5 * max(0, len(distinct_rules) - 1)
    if len(findings) == 1:
        # One event is weak evidence, so an isolated finding cannot rank a
        # process as high on its own.
        score = weights * 3 // 4
    else:
        score = min(100, weights + bonus)
    return ProcessScore(
        pid=pid,
        tids=sorted(tids),
        score=score,
        severity=score_severity(score),
        findings=len(findings),
        rules=sorted(distinct_rules),
        children=sorted(children or ()),
        parents=sorted(parents or ()),
    )


def analyze(
    events: Iterable[Event],
    fmt: str,
    trace_name: str,
    rules: list[Rule],
    max_events: int | None = None,
    min_severity: str | None = None,
) -> Analysis:
    """Run every rule over a stream of events and aggregate results per process.

    Events are consumed once, in input order. Only active partial matches and
    findings stay in memory, so a large trace is not held as a list.
    """
    findings: list[Finding] = []
    seen: set[tuple[str, int, int, float, str]] = set()
    tids_by_pid: dict[int, set[int]] = {}
    children_by_pid: dict[int, set[int]] = {}
    parents_by_pid: dict[int, set[int]] = {}
    pids: set[int] = set()
    threads: set[tuple[int, int]] = set()
    arch_counts: dict[str, int] = {}
    event_count = 0
    start: float | None = None
    end: float | None = None
    truncated = False
    active: dict[tuple[str, int, int | None], list[_Partial]] = {}

    for event in events:
        if max_events is not None and event_count >= max_events:
            truncated = True
            break
        event_count += 1
        if start is None:
            start = event.timestamp
        end = event.timestamp
        pids.add(event.pid)
        threads.add((event.pid, event.tid))
        tids_by_pid.setdefault(event.pid, set()).add(event.tid)
        if event.get("arch_supported") is False:
            arch = str(event.get("arch") or "unknown")
            arch_counts[arch] = arch_counts.get(arch, 0) + 1

        if event.syscall in {"clone", "fork", "vfork"}:
            child = event.args.get("child")
            if isinstance(child, int) and child > 0:
                children_by_pid.setdefault(event.pid, set()).add(child)
                parents_by_pid.setdefault(child, set()).add(event.pid)

        for rule in rules:
            scope = None if rule.cross_thread else event.tid
            key = (rule.id, event.pid, scope)
            partials = active.setdefault(key, [])
            if rule.within > 0:
                cutoff = event.timestamp - rule.within
                partials[:] = [partial for partial in partials if partial.start >= cutoff]
            else:
                partials.clear()

            last_index = len(rule.steps) - 1
            if last_index == 0:
                step = rule.steps[0]
                if matches_step(event, step, {}):
                    _emit(rule, [event], findings, seen)
                continue

            extended: list[_Partial] = []
            for partial in partials:
                next_index = partial.step_index + 1
                step = rule.steps[next_index]
                if not matches_step(event, step, partial.captures):
                    continue
                captures = dict(partial.captures)
                _capture(step.capture, event, captures)
                chain = [*partial.events, event]
                if next_index == last_index:
                    _emit(rule, chain, findings, seen)
                else:
                    extended.append(
                        _Partial(
                            rule=rule,
                            step_index=next_index,
                            start=partial.start,
                            events=chain,
                            captures=captures,
                        )
                    )

            first_step = rule.steps[0]
            if matches_step(event, first_step, {}):
                captures = {}
                _capture(first_step.capture, event, captures)
                extended.append(
                    _Partial(
                        rule=rule,
                        step_index=0,
                        start=event.timestamp,
                        events=[event],
                        captures=captures,
                    )
                )

            partials.extend(extended)
            if len(partials) > _MAX_PARTIALS_PER_KEY:
                del partials[: len(partials) - _MAX_PARTIALS_PER_KEY]

    if min_severity is not None:
        minimum_name = normalize_severity(min_severity)
        if minimum_name is None:
            raise ValueError(f"unknown severity: {min_severity}")
        minimum = severity_rank(minimum_name)
        findings = [finding for finding in findings if severity_rank(finding.severity) >= minimum]

    findings = _merge_repeated_findings(findings)

    def finding_order(finding: Finding) -> tuple[int, float, int, str]:
        # The report lists findings by severity first, then by appearance.
        return (-severity_rank(finding.severity), finding.start, finding.pid, finding.rule_id)

    findings.sort(key=finding_order)
    chains = _build_chains(findings)
    findings_by_pid: dict[int, list[Finding]] = {pid: [] for pid in tids_by_pid}
    for finding in findings:
        findings_by_pid.setdefault(finding.pid, []).append(finding)
    processes = [
        _process_score(
            pid,
            tids,
            findings_by_pid.get(pid, []),
            children_by_pid.get(pid, set()),
            parents_by_pid.get(pid, set()),
        )
        for pid, tids in tids_by_pid.items()
    ]
    processes.sort(key=lambda process: (-process.score, process.pid))

    all_pids: set[int] = set(pids)
    for pid, kids in children_by_pid.items():
        all_pids.add(pid)
        all_pids.update(kids)
    for pid in parents_by_pid:
        all_pids.add(pid)
    campaigns = _build_campaigns(children_by_pid, parents_by_pid, all_pids)

    warnings = [
        f"{count} syscall(s) on unsupported architecture '{arch}' were not decoded "
        "and keep the syscall_<n> name"
        for arch, count in sorted(arch_counts.items())
    ]
    if truncated:
        warnings.append(
            f"trace truncated at {max_events} events; results are incomplete. "
            "Raise --max-events to analyze more."
        )
    return Analysis(
        trace=trace_name,
        fmt=fmt,
        event_count=event_count,
        pids=sorted(pids),
        thread_count=len(threads),
        start=start,
        end=end,
        findings=findings,
        processes=processes,
        rules_loaded=len(rules),
        warnings=warnings,
        truncated=truncated,
        chains=chains,
        campaigns=campaigns,
    )


def _build_campaigns(
    children_by_pid: dict[int, set[int]],
    parents_by_pid: dict[int, set[int]],
    all_pids: set[int],
) -> list[Campaign]:
    """Group pids into process trees from the root pid of each tree.

    A pid is a root when no clone/fork/vfork linked it to a parent.
    Members are the root and every pid reachable through the link maps.
    """
    children: dict[int, list[int]] = {}
    for pid, kids in children_by_pid.items():
        children[pid] = sorted(kids)

    campaigns: list[Campaign] = []
    assigned: set[int] = set()
    for root in sorted(pid for pid in all_pids if pid not in parents_by_pid):
        members: set[int] = set()
        stack = [root]
        while stack:
            pid = stack.pop()
            if pid in members:
                continue
            members.add(pid)
            stack.extend(children.get(pid, ()))
        assigned.update(members)
        campaigns.append(Campaign(root=root, pids=sorted(members)))
    for pid in sorted(all_pids - assigned):
        campaigns.append(Campaign(root=pid, pids=[pid]))
    return campaigns


def _build_chains(findings: list[Finding]) -> list[Chain]:
    """Group findings per process and keep each rule once, in time order."""
    by_pid: dict[int, list[Finding]] = {}
    for finding in findings:
        by_pid.setdefault(finding.pid, []).append(finding)
    chains: list[Chain] = []
    for pid, process_findings in by_pid.items():
        ordered = sorted(process_findings, key=lambda item: (item.start, item.end, item.rule_id))
        steps: list[tuple[str, str]] = []
        seen: set[str] = set()
        for finding in ordered:
            if finding.rule_id in seen:
                continue
            seen.add(finding.rule_id)
            steps.append((finding.rule_id, finding.rule_name))
        chains.append(
            Chain(
                pid=pid,
                start=ordered[0].start,
                end=ordered[-1].end,
                findings=len(ordered),
                steps=steps,
            )
        )
    chains.sort(key=lambda chain: (chain.start, chain.pid))
    return chains


def _merge_repeated_findings(findings: list[Finding]) -> list[Finding]:
    """Merge the hits of the same rule for the same process into one finding.

    A rule that matches several events in the same process is reported
    once: the merged finding keeps all evidence events, from the first to
    the last one.
    """
    merged: dict[tuple[str, int], Finding] = {}
    order: list[tuple[str, int]] = []
    for finding in findings:
        key = (finding.rule_id, finding.pid)
        base = merged.get(key)
        if base is None:
            merged[key] = finding
            order.append(key)
            continue
        events = sorted(
            [*base.evidence, *finding.evidence],
            key=lambda event: (event.timestamp, event.index),
        )
        merged[key] = Finding(
            rule_id=base.rule_id,
            rule_name=base.rule_name,
            severity=base.severity,
            pid=base.pid,
            tid=base.tid,
            start=min(base.start, finding.start),
            end=max(base.end, finding.end),
            evidence=events,
            score=base.score,
        )
    return [merged[key] for key in order]


def _emit(
    rule: Rule,
    events: list[Event],
    findings: list[Finding],
    seen: set[tuple[str, int, int, float, str]],
) -> None:
    first = events[0]
    last = events[-1]
    key = (rule.id, last.pid, last.tid, last.timestamp, last.raw)
    if key in seen:
        return
    seen.add(key)
    findings.append(
        Finding(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            pid=last.pid,
            tid=last.tid,
            start=first.timestamp,
            end=last.timestamp,
            evidence=events,
            score=SEVERITY_WEIGHT.get(rule.severity, 0),
        )
    )
