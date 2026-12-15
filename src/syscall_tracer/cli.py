"""Command-line interface for syscall-tracer."""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from syscall_tracer import __version__
from syscall_tracer.engine import analyze as run_analysis
from syscall_tracer.model import Analysis, normalize_severity, severity_rank
from syscall_tracer.parser import ParseStats, TraceError, iter_lines_trace, iter_trace
from syscall_tracer.report import (
    BaselineError,
    compare_findings,
    load_baseline,
    render_baseline_report,
    render_compare,
    render_diff,
    render_html,
    render_json,
    render_markdown,
    render_rule_list,
    render_rules_list,
    render_sarif,
    render_text,
)
from syscall_tracer.rules import Rule, RuleError, load_rules

EXIT_CLEAN = 0
EXIT_HIGH = 1
EXIT_ERROR = 2


def _severity_arg(value: str) -> str:
    severity = normalize_severity(value)
    if severity is None:
        raise argparse.ArgumentTypeError(
            "use 1-4 or one of: baja, media, alta, crítica, low, medium, high"
        )
    return severity


def _fail_on_arg(value: str) -> str:
    if value.strip().lower() == "none":
        return "none"
    severity = normalize_severity(value)
    if severity is None:
        raise argparse.ArgumentTypeError(
            "use none, 1-4 or one of: baja, media, alta, crítica, low, medium, high"
        )
    return severity


def _reaches_fail_on(analysis: Analysis, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = severity_rank(fail_on)
    return any(severity_rank(finding.severity) >= threshold for finding in analysis.findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syscall-tracer",
        description="Detect malware behavior patterns in Linux syscall traces.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the loaded rules and exit",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="rule file to use instead of the bundled YAML",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif", "html"),
        default=None,
        help="output format (default: text)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="analyze a strace or auditd trace",
    )
    analyze_parser.add_argument("trace", help="path to the trace file, or - for stdin")
    analyze_parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif", "html"),
        default=argparse.SUPPRESS,
        help="output format (default: text)",
    )
    analyze_parser.add_argument(
        "--rules",
        type=Path,
        default=argparse.SUPPRESS,
        help="rule file to use instead of the bundled YAML",
    )
    analyze_parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="compare with a previous JSON report and only show new findings",
    )
    analyze_parser.add_argument(
        "--only-rule",
        action="append",
        default=None,
        metavar="ID",
        help="run only these rules (repeatable; values are comma-separated, glob patterns allowed)",
    )
    analyze_parser.add_argument(
        "--max-events",
        type=int,
        default=2_000_000,
        metavar="N",
        help="stop after N events and warn (0 = no limit; default: 2000000)",
    )
    analyze_parser.add_argument(
        "--min-severity",
        type=_severity_arg,
        default="low",
        metavar="LEVEL",
        help=("hide findings below this level: 1-4 or baja, media, alta, crítica (default: low)"),
    )
    analyze_parser.add_argument(
        "--fail-on",
        type=_fail_on_arg,
        default="high",
        metavar="LEVEL",
        help=(
            "exit 1 when a finding reaches this level: none, 1-4 or baja, media, alta, crítica "
            "(default: high)"
        ),
    )
    rules_parser = subparsers.add_parser(
        "rules",
        help="list the loaded rules",
    )
    rules_parser.add_argument(
        "--rules",
        type=Path,
        default=argparse.SUPPRESS,
        help="rule file to use instead of the bundled YAML",
    )
    rules_parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default=None,
        help="output format (default: text)",
    )
    diff_parser = subparsers.add_parser(
        "diff",
        help="compare two JSON reports and list the rules that appear or disappear",
    )
    diff_parser.add_argument(
        "antiguo",
        help="path to the old JSON report",
    )
    diff_parser.add_argument(
        "nuevo",
        help="path to the new JSON report",
    )
    baseline_parser = subparsers.add_parser(
        "baseline",
        help="write a baseline JSON report for a trace",
    )
    baseline_parser.add_argument("trace", help="path to the trace file, or - for stdin")
    baseline_parser.add_argument(
        "--write-baseline",
        required=True,
        type=Path,
        help="file to write the JSON baseline report to",
    )
    compare_parser = subparsers.add_parser(
        "compare",
        help="compare two traces and show what changed",
    )
    compare_parser.add_argument(
        "viejo",
        help="path to the old trace, or - for stdin",
    )
    compare_parser.add_argument(
        "nuevo",
        help="path to the new trace, or - for stdin",
    )
    compare_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default=None,
        help="output format (default: text)",
    )
    compare_parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="rule file to use instead of the bundled YAML",
    )
    return parser


def _select_rules(rules: list[Rule], only: list[str] | None) -> list[Rule]:
    if not only:
        return rules
    selected: list[Rule] = []
    seen: set[str] = set()
    for value in only:
        for token in value.split(","):
            token = token.strip()
            if not token:
                continue
            matches = [rule for rule in rules if fnmatch.fnmatch(rule.id, token)]
            if not matches:
                raise RuleError(f"unknown rule id '{token}'")
            for rule in matches:
                if rule.id not in seen:
                    seen.add(rule.id)
                    selected.append(rule)
    return selected


def _print_rules(rules: list[Rule], fmt: str) -> int:
    print(render_rule_list(rules, fmt))
    return EXIT_CLEAN


def _trace_analysis(
    trace: str,
    stats: ParseStats,
    trace_name: str,
    rules: list[Rule],
    max_events: int | None,
    min_severity: str | None,
) -> Analysis | None:
    """Read the trace and run the analysis over it.

    Returns None (after printing an error) if the trace cannot be read,
    cannot be parsed or contains no parsable events.
    """
    try:
        if trace == "-":
            trace_format, events = iter_lines_trace(sys.stdin, stats)
        else:
            trace_format, events = iter_trace(Path(trace), stats)
    except TraceError as exc:
        print(f"error: {trace_name}: {exc}", file=sys.stderr)
        return None
    except OSError as exc:
        print(f"error: cannot read trace {trace}: {exc}", file=sys.stderr)
        return None
    try:
        analysis: Analysis = run_analysis(
            events,
            trace_format,
            trace_name,
            rules,
            max_events=max_events,
            min_severity=min_severity,
        )
    except TraceError as exc:
        print(f"error: {trace_name}: {exc}", file=sys.stderr)
        return None
    except OSError as exc:
        print(f"error: cannot read trace {trace_name}: {exc}", file=sys.stderr)
        return None
    if analysis.event_count == 0:
        print(f"error: {trace_name}: trace contains no parsable syscall events", file=sys.stderr)
        return None
    if stats.unknown_lines:
        analysis.warnings.append(
            f"{stats.unknown_lines} trace line(s) were not understood and were skipped"
        )
    if stats.unfinished_lines:
        analysis.warnings.append(
            f"{stats.unfinished_lines} unfinished syscall line(s) were dropped; "
            "sequence evidence may be incomplete"
        )
    if stats.resumed_lines:
        analysis.warnings.append(
            f"{stats.resumed_lines} resumed syscall line(s) were dropped; "
            "sequence evidence may be incomplete"
        )
    return analysis


def _analyze_file(args: argparse.Namespace, fmt: str) -> int:
    try:
        rules = load_rules(args.rules)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    baseline = None
    if getattr(args, "baseline", None) is not None:
        try:
            baseline = load_baseline(args.baseline)
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.list_rules:
        return _print_rules(rules, fmt)
    if args.command != "analyze":
        print("error: a command is required: analyze <trace> or --list-rules", file=sys.stderr)
        return EXIT_ERROR

    try:
        selected = _select_rules(rules, args.only_rule)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.max_events < 0:
        print("error: --max-events must be zero or a positive number", file=sys.stderr)
        return EXIT_ERROR

    stats = ParseStats()
    trace_name = "<stdin>" if args.trace == "-" else str(args.trace)
    analysis = _trace_analysis(
        args.trace,
        stats,
        trace_name,
        selected,
        max_events=args.max_events or None,
        min_severity=args.min_severity,
    )
    if analysis is None:
        return EXIT_ERROR
    if baseline is not None:
        payload = render_baseline_report(analysis, baseline)
        print(json.dumps(payload, indent=2))
    elif fmt == "json":
        print(json.dumps(render_json(analysis), indent=2))
    elif fmt == "markdown":
        print(render_markdown(analysis, selected))
    elif fmt == "sarif":
        print(json.dumps(render_sarif(analysis, rules), indent=2))
    elif fmt == "html":
        print(render_html(analysis, selected))
    else:
        print(render_text(analysis, selected))
    if analysis.truncated:
        print(
            f"warning: {trace_name}: trace truncated at {args.max_events} events; "
            "results are incomplete. Raise --max-events to analyze more.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    return EXIT_HIGH if _reaches_fail_on(analysis, args.fail_on) else EXIT_CLEAN


def _write_baseline(args: argparse.Namespace) -> int:
    """Run the analysis for ``args.trace`` and write its JSON report."""
    try:
        rules = load_rules(getattr(args, "rules", None))
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    stats = ParseStats()
    trace_name = "<stdin>" if args.trace == "-" else str(args.trace)
    analysis = _trace_analysis(
        args.trace,
        stats,
        trace_name,
        rules,
        max_events=None,
        min_severity=None,
    )
    if analysis is None:
        return EXIT_ERROR
    payload = render_json(analysis)
    try:
        args.write_baseline.write_text(
            json.dumps(payload, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        print(f"error: cannot write baseline {args.write_baseline}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_HIGH if analysis.has_high else EXIT_CLEAN


def _diff_files(antiguo: str, nuevo: str) -> int:
    """Run the ``diff`` subcommand: compare two JSON report payloads."""
    try:
        old_payload = load_baseline(Path(antiguo))
        new_payload = load_baseline(Path(nuevo))
    except BaselineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(render_diff(old_payload, new_payload))
    return EXIT_CLEAN


def _compare_trace(trace: str, rules: list[Rule]) -> Analysis | None:
    """Analyze one trace for the compare command, rejecting malformed lines."""
    stats = ParseStats()
    trace_name = "<stdin>" if trace == "-" else trace
    analysis = _trace_analysis(
        trace,
        stats,
        trace_name,
        rules,
        max_events=None,
        min_severity=None,
    )
    if analysis is None:
        return None
    if stats.unknown_lines:
        print(
            f"error: {trace_name}: {stats.unknown_lines} trace line(s) were not "
            "understood; compare needs clean traces",
            file=sys.stderr,
        )
        return None
    return analysis


def _compare_files(args: argparse.Namespace) -> int:
    """Run the ``compare`` subcommand on two traces."""
    try:
        rules = load_rules(getattr(args, "rules", None))
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    fmt = getattr(args, "format", None) or "text"
    old = _compare_trace(args.viejo, rules)
    if old is None:
        return EXIT_ERROR
    new = _compare_trace(args.nuevo, rules)
    if new is None:
        return EXIT_ERROR
    payload = compare_findings(old, new)
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(render_compare(payload))
    return EXIT_CLEAN if not payload["has_changes"] else EXIT_HIGH


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns 0 when clean, 1 on high findings, 2 on errors."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "command", None) == "rules":
        try:
            rules = load_rules(getattr(args, "rules", None))
        except RuleError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        fmt = getattr(args, "format", None) or "text"
        print(render_rules_list(rules, fmt))
        return EXIT_CLEAN
    if getattr(args, "command", None) == "diff":
        return _diff_files(args.antiguo, args.nuevo)
    if getattr(args, "command", None) == "baseline":
        return _write_baseline(args)
    if getattr(args, "command", None) == "compare":
        return _compare_files(args)
    fmt = args.format or "text"
    return _analyze_file(args, fmt)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
