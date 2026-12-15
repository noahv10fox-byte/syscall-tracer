"""Text and JSON reporters."""

from __future__ import annotations

import html
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from syscall_tracer import __version__
from syscall_tracer.model import SCHEMA_VERSION, Analysis, Finding, severity_rank
from syscall_tracer.rules import Rule, describe_rule


def format_time(value: float | None, style: str = "iso") -> str:
    """Format seconds as ISO-8601 (epoch traces) or clock time (clock traces)."""
    if value is None:
        return "-"
    if style == "seconds":
        return f"{value:.6f}"
    if value < 86_400:
        hours = int(value // 3600)
        minutes = int(value % 3600 // 60)
        seconds = value % 60
        return f"{hours:02d}:{minutes:02d}:{seconds:09.6f}"
    moment = datetime.fromtimestamp(value, tz=UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _finding_detail(finding: Finding) -> str:
    paths: list[str] = []
    ports: list[str] = []
    for event in finding.evidence:
        path = event.get("path")
        if isinstance(path, str) and path not in paths:
            paths.append(path)
        port = event.get("port")
        if isinstance(port, int):
            ports.append(str(port))
    parts: list[str] = []
    if paths:
        parts.append("paths=" + ",".join(paths))
    if ports:
        parts.append("ports=" + ",".join(ports))
    return " ".join(parts)


def render_text(analysis: Analysis, rules: list[Rule]) -> str:
    """Human-readable report."""
    counts = analysis.counts()
    lines: list[str] = []
    lines.append(f"syscall-tracer {__version__}")
    lines.append(f"Trace:   {analysis.trace} ({analysis.fmt})")
    span = ""
    if analysis.start is not None and analysis.end is not None:
        span = f" | span {format_time(analysis.start)} -> {format_time(analysis.end)}"
    lines.append(
        f"Events:  {analysis.event_count}"
        f" | processes {len(analysis.pids)}"
        f" | threads {analysis.thread_count}"
        f" | rules {len(rules)}"
        f"{span}"
    )
    lines.append(
        "Findings:"
        f" {len(analysis.findings)}"
        f" (critical {counts.get('critical', 0)},"
        f" high {counts.get('high', 0)},"
        f" medium {counts.get('medium', 0)},"
        f" low {counts.get('low', 0)})"
    )
    for warning in analysis.warnings:
        lines.append(f"Warning: {warning}")
    lines.append("")

    if analysis.findings:
        lines.append("Findings")
        for finding in analysis.findings:
            lines.append(
                f"[{finding.severity.upper():<8}] {finding.rule_id} {finding.rule_name}"
                f" | pid {finding.pid} tid {finding.tid}"
                f" | {format_time(finding.start)}"
            )
            detail = _finding_detail(finding)
            if detail:
                lines.append(f"         {detail}")
            for event in finding.evidence:
                lines.append(f"         {event.raw}")
            lines.append("")
    else:
        lines.append("Findings")
        lines.append("none")
        lines.append("")

    lines.append("Chains")
    if analysis.chains:
        for chain in analysis.chains:
            lines.append(
                f"  pid {chain.pid:<7} findings {chain.findings}"
                f" | {format_time(chain.start)} -> {format_time(chain.end)}"
            )
            lines.append("    " + " -> ".join(name for _, name in chain.steps))
    else:
        lines.append("  none")
    lines.append("")

    lines.append("Process scores")
    if analysis.processes:
        for process in analysis.processes:
            rules_text = ",".join(process.rules) if process.rules else "-"
            link_text = ""
            if process.children:
                link_text += f" | children {','.join(str(child) for child in process.children)}"
            if process.parents:
                link_text += f" | parents {','.join(str(parent) for parent in process.parents)}"
            lines.append(
                f"  pid {process.pid:<7} score {process.score:>3}/100"
                f" [{process.severity}]"
                f" findings {process.findings}"
                f" rules {rules_text}{link_text}"
            )
    else:
        lines.append("  none")
    lines.append("Campaigns")
    if analysis.campaigns:
        for campaign in analysis.campaigns:
            pids = ",".join(str(pid) for pid in campaign.pids)
            lines.append(f"  root {campaign.root}: pids {pids}")
    else:
        lines.append("  none")
    return "\n".join(lines)


def render_markdown(analysis: Analysis, rules: list[Rule]) -> str:
    """Compact Markdown report for a ticket or an incident document."""
    counts = analysis.counts()
    lines: list[str] = [f"# syscall-tracer {__version__}", ""]
    lines.append(f"**Trace:** `{analysis.trace}` ({analysis.fmt})  ")
    lines.append(
        f"**Events:** {analysis.event_count} | **Processes:** {len(analysis.pids)}"
        f" | **Threads:** {analysis.thread_count} | **Rules:** {len(rules)}  "
    )
    lines.append(
        f"**Findings:** {len(analysis.findings)}"
        f" (critical {counts.get('critical', 0)},"
        f" high {counts.get('high', 0)},"
        f" medium {counts.get('medium', 0)},"
        f" low {counts.get('low', 0)}) | **Max score:** {analysis.max_score}/100"
    )
    lines.extend(["", "## Findings"])
    if analysis.findings:
        rule_by_id = {rule.id: rule for rule in rules}
        lines.extend(
            [
                "",
                "| Regla | Severidad | Proceso | Técnica ATT&CK |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in analysis.findings:
            rule = rule_by_id.get(finding.rule_id)
            attack = rule.attack if rule is not None else None
            lines.append(
                f"| {finding.rule_id} | {finding.severity.upper()}"
                f" | pid {finding.pid} | {attack or '-'} |"
            )
    else:
        lines.extend(["", "No findings."])
    lines.extend(["", "## Chains"])
    if analysis.chains:
        for chain in analysis.chains:
            lines.extend(
                [
                    "",
                    f"### pid {chain.pid} — {chain.findings} findings",
                    "",
                    " -> ".join(name for _, name in chain.steps),
                ]
            )
    else:
        lines.extend(["", "No chains."])
    lines.extend(["", "## Campaigns"])
    if analysis.campaigns:
        lines.append("| Raíz | PIDs |")
        lines.append("| --- | --- |")
        for campaign in analysis.campaigns:
            pids = ",".join(str(pid) for pid in campaign.pids)
            lines.append(f"| {campaign.root} | {pids} |")
    else:
        lines.append("No campaigns.")
    return "\n".join(lines)


def _esc(value: object) -> str:
    """HTML-escape a value for the HTML reporter."""
    return html.escape(str(value), quote=True)


def render_html(analysis: Analysis, rules: list[Rule]) -> str:
    """One-page HTML report: summary, findings table and rule details."""
    counts = analysis.counts()
    rule_by_id = {rule.id: rule for rule in rules}
    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en">')
    parts.append('<head><meta charset="utf-8"><title>syscall-tracer report</title>')
    parts.append(
        "<style>body{font-family:sans-serif;margin:2em;} table{border-collapse:collapse;}"
        "th,td{border:1px solid #ccc;padding:4px 8px;} th{background:#eee;}"
        "h1,h2,h3{color:#111;}</style>"
    )
    parts.append("</head><body>")
    parts.append(f"<h1>syscall-tracer {__version__}</h1>")
    parts.append("<h2>Summary</h2>")
    parts.append(f"<p>Trace: <code>{_esc(analysis.trace)}</code> ({_esc(analysis.fmt)})</p>")
    parts.append(
        f"<p>Events: {analysis.event_count} | Processes: {len(analysis.pids)}"
        f" | Threads: {analysis.thread_count} | Rules: {len(rules)}</p>"
    )
    parts.append(
        f"<p>Findings: {len(analysis.findings)}"
        f" (critical {counts.get('critical', 0)}, high {counts.get('high', 0)},"
        f" medium {counts.get('medium', 0)}, low {counts.get('low', 0)})"
        f" | Max score: {analysis.max_score}/100</p>"
    )
    for warning in analysis.warnings:
        parts.append(f"<p>Warning: {_esc(warning)}</p>")
    parts.append("<h2>Findings</h2>")
    parts.append("<table>")
    parts.append(
        "<thead><tr><th>Regla</th><th>Severidad</th><th>Proceso</th>"
        "<th>Técnica ATT&amp;CK</th></tr></thead>"
    )
    parts.append("<tbody>")
    for finding in analysis.findings:
        rule = rule_by_id.get(finding.rule_id)
        attack = rule.attack if rule is not None else "-"
        parts.append(
            f"<tr><td>{_esc(finding.rule_id)}</td>"
            f"<td>{_esc(finding.severity.upper())}</td>"
            f"<td>{_esc(f'pid {finding.pid}')}</td>"
            f"<td>{_esc(attack)}</td></tr>"
        )
    parts.append("</tbody></table>")
    if not analysis.findings:
        parts.append("<p>No findings.</p>")
    parts.append("<h2>Rule details</h2>")
    for rule in sorted(rules, key=lambda item: item.id):
        attack = rule.attack if rule.attack is not None else "-"
        parts.append(f"<h3>{_esc(rule.id)} - {_esc(rule.name)}</h3>")
        parts.append(f"<p>Severity: {_esc(rule.severity)} | ATT&amp;CK: {_esc(attack)}</p>")
        parts.append(f"<p>{_esc(rule.description)}</p>")
    parts.append("<h2>Findings detail</h2>")
    for finding in analysis.findings:
        parts.append(f"<h3>{_esc(finding.rule_id)} - {_esc(finding.rule_name)}</h3>")
        for event in finding.evidence:
            parts.append(f"<p>{_esc(event.raw)}</p>")
    parts.append("<h2>Campaigns</h2>")
    if analysis.campaigns:
        for campaign in analysis.campaigns:
            pids = ",".join(str(pid) for pid in campaign.pids)
            parts.append(f"<p>Root pid {campaign.root}: pids {pids}</p>")
    else:
        parts.append("<p>No campaigns.</p>")
    parts.append("</body></html>")
    return "\n".join(parts)


def compare_findings(old: Analysis, new: Analysis) -> dict[str, Any]:
    """Compare the rule ids and severities of two analyses."""
    old_map = {finding.rule_id: finding.severity for finding in old.findings}
    new_map = {finding.rule_id: finding.severity for finding in new.findings}
    new_rules = sorted(set(new_map) - set(old_map))
    removed_rules = sorted(set(old_map) - set(new_map))
    severity_changes: list[dict[str, str]] = []
    for rule_id in sorted(set(old_map) & set(new_map)):
        if severity_rank(new_map[rule_id]) > severity_rank(old_map[rule_id]):
            severity_changes.append(
                {"rule_id": rule_id, "from": old_map[rule_id], "to": new_map[rule_id]}
            )
    has_changes = bool(new_rules or removed_rules or severity_changes)
    return {
        "schema_version": SCHEMA_VERSION,
        "old": old.trace,
        "new": new.trace,
        "new_rules": new_rules,
        "removed_rules": removed_rules,
        "severity_changes": severity_changes,
        "has_changes": has_changes,
    }


def render_compare(payload: dict[str, Any]) -> str:
    """Text output for the compare payload."""
    lines = [f"compare {payload['old']} {payload['new']}", ""]
    if not payload["has_changes"]:
        lines.append("Sin diferencias.")
        return "\n".join(lines)
    lines.append("Reglas nuevas:")
    if payload["new_rules"]:
        lines.extend(f"- {rule_id}" for rule_id in payload["new_rules"])
    else:
        lines.append("Ninguna")
    lines.append("")
    lines.append("Reglas que desaparecen:")
    if payload["removed_rules"]:
        lines.extend(f"- {rule_id}" for rule_id in payload["removed_rules"])
    else:
        lines.append("Ninguna")
    lines.append("")
    lines.append("Reglas que suben de severidad:")
    if payload["severity_changes"]:
        lines.extend(
            f"- {change['rule_id']} ({change['from']} -> {change['to']})"
            for change in payload["severity_changes"]
        )
    else:
        lines.append("Ninguna")
    return "\n".join(lines)


def render_json(analysis: Analysis) -> dict[str, Any]:
    """JSON-ready report."""
    return analysis.to_dict()


def render_rule_list(rules: list[Rule], fmt: str) -> str:
    """``--list-rules`` output in text or JSON."""
    if fmt == "json":
        import json

        payload = {
            "rules": [
                {
                    "id": rule.id,
                    "name": rule.name,
                    "description": rule.description,
                    "severity": rule.severity,
                    "tags": list(rule.tags),
                    "steps": [list(step.syscalls) for step in rule.steps],
                    "within": rule.within,
                    "cross_thread": rule.cross_thread,
                }
                for rule in rules
            ]
        }
        return json.dumps(payload, indent=2)
    lines = [f"syscall-tracer {__version__}: {len(rules)} rules"]
    lines.append("")
    for rule in sorted(rules, key=lambda item: (-severity_rank(item.severity), item.id)):
        lines.append(describe_rule(rule))
        lines.append(f"          {rule.description}")
    return "\n".join(lines)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_rules_list(rules: list[Rule], fmt: str = "text") -> str:
    """``rules`` command output: id, severity, ATT&CK tactic and description, or JSON/markdown."""
    if fmt == "markdown":
        return render_rules_markdown(rules)
    if fmt == "json":
        return render_rule_list(rules, "json")
    lines: list[str] = []
    for rule in sorted(rules, key=lambda item: item.id):
        attack = rule.attack if rule.attack is not None else "-"
        lines.append(f"{rule.id}  {rule.severity}  {attack}  {rule.description}")
    return "\n".join(lines)


def render_rules_markdown(rules: list[Rule]) -> str:
    """Markdown table of the rules, ready to paste in the README."""
    lines = [
        "| ID | Severity | Detects | Typical false positives |",
        "| --- | --- | --- | --- |",
    ]
    for rule in sorted(rules, key=lambda item: item.id):
        detects = rule.detects if rule.detects else "-"
        false_positives = rule.false_positives if rule.false_positives else "-"
        lines.append(f"| {rule.id} | {rule.severity} | {detects} | {false_positives} |")
    return "\n".join(lines)


SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


def _trace_line_lookup(trace: str) -> dict[str, int]:
    """Map each stripped trace line to its 1-based line number."""
    lookup: dict[str, int] = {}
    if not trace or trace == "-":
        return lookup
    try:
        text = Path(trace).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return lookup
    for number, line in enumerate(text.splitlines(), start=1):
        key = line.strip()
        if key not in lookup:
            lookup[key] = number
    return lookup


def render_sarif(analysis: Analysis, rules: list[Rule]) -> dict[str, Any]:
    """SARIF 2.1.0 document for the analysis."""
    rule_descriptors = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.description},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(rule.severity, "warning")},
        }
        for rule in rules
    ]
    line_lookup = _trace_line_lookup(analysis.trace)
    results: list[dict[str, Any]] = []
    for finding in analysis.findings:
        physical: dict[str, Any] = {"artifactLocation": {"uri": analysis.trace}}
        if finding.evidence:
            line = line_lookup.get(finding.evidence[0].raw)
            if line is not None:
                physical["region"] = {"startLine": line}
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.rule_id}: {finding.rule_name}"},
                "locations": [{"physicalLocation": physical}],
            }
        )
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "syscall-tracer",
                        "version": __version__,
                        "informationUri": "https://github.com/noahv10fox-byte/syscall-tracer",
                        "rules": rule_descriptors,
                    }
                },
                "results": results,
            }
        ],
    }


class BaselineError(ValueError):
    """Raised when a baseline file is not a JSON report with findings."""


def load_baseline(path: Path) -> dict[str, Any]:
    """Load a baseline JSON report (as produced by ``--format json``)."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise BaselineError(f"baseline {path} must be a JSON report with a 'findings' list")
    for finding in data["findings"]:
        if not isinstance(finding, dict) or "rule_id" not in finding or "pid" not in finding:
            raise BaselineError(f"baseline {path} finding needs 'rule_id' and 'pid'")
    return data


def baseline_finding_keys(payload: dict[str, Any]) -> set[tuple[str, int]]:
    """Rule id and pid pairs of the findings in a baseline payload."""
    keys: set[tuple[str, int]] = set()
    for finding in payload["findings"]:
        keys.add((str(finding["rule_id"]), int(finding["pid"])))
    return keys


def diff_rule_ids(old: dict[str, Any], new: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Rule ids that are new in ``new`` and that disappeared from ``old``."""
    old_ids = {str(finding["rule_id"]) for finding in old["findings"]}
    new_ids = {str(finding["rule_id"]) for finding in new["findings"]}
    return new_ids - old_ids, old_ids - new_ids


def render_diff(old: dict[str, Any], new: dict[str, Any]) -> str:
    """Human-readable summary of the rule ids that appear or disappear."""
    added, removed = diff_rule_ids(old, new)
    lines = ["diff <antiguo.json> <nuevo.json>", "", "Reglas nuevas:"]
    if added:
        lines.extend(f"- {rule_id}" for rule_id in sorted(added))
    else:
        lines.append("Ninguna")
    lines.append("")
    lines.append("Reglas que desaparecen:")
    if removed:
        lines.extend(f"- {rule_id}" for rule_id in sorted(removed))
    else:
        lines.append("Ninguna")
    return "\n".join(lines)


def render_baseline_report(analysis: Analysis, baseline: dict[str, Any]) -> dict[str, Any]:
    """Report with only the findings that are new against the baseline."""
    base_keys = baseline_finding_keys(baseline)
    current_keys = {(finding.rule_id, finding.pid) for finding in analysis.findings}
    new_findings = [f for f in analysis.findings if (f.rule_id, f.pid) not in base_keys]
    removed = len(base_keys - current_keys)
    keep_pids = {finding.pid for finding in new_findings}
    filtered = replace(
        analysis,
        findings=new_findings,
        processes=[p for p in analysis.processes if p.pid in keep_pids],
        chains=[c for c in analysis.chains if c.pid in keep_pids],
    )
    payload = render_json(filtered)
    payload["summary"]["baseline_removed"] = removed
    return payload
