"""CLI tests: exit codes, formats, filters and rule listing."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from syscall_tracer import __version__
from syscall_tracer.cli import build_parser, main
from syscall_tracer.parser import TraceError
from syscall_tracer.report import format_time
from syscall_tracer.rules import load_rules
from tests.helpers import TRACES


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_clean_trace_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["analyze", str(TRACES / "clean.trace")], capsys)
    assert code == 0
    assert "Findings: 0" in out
    assert "none" in out
    assert err == ""


def test_high_findings_exit_one(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace")], capsys)
    assert code == 1
    assert "ST-001" in out
    assert "Process scores" in out
    assert "score 100/100" in out


def test_medium_only_findings_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "rule_ST-009.trace")], capsys)
    assert code == 0
    assert "ST-009" in out
    assert "medium 1" in out


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--format", "json"], capsys)
    assert code == 1
    payload = json.loads(out)
    assert payload["tool"] == "syscall-tracer"
    assert payload["summary"]["findings"] == 9
    assert payload["summary"]["high"] >= 1
    assert payload["summary"]["processes"] == 1
    assert payload["findings"][0]["evidence"]
    assert payload["processes"][0]["score"] == 100
    assert "start_seconds" in payload["findings"][0]


def test_markdown_output(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--format", "markdown"], capsys)
    assert code == 1
    assert out.startswith("# syscall-tracer 1.8.0")
    assert "## Findings" in out
    assert "| Regla | Severidad | Proceso | Técnica ATT&CK |" in out
    assert "| ST-001 | HIGH | pid 4242 | TA0006 |" in out
    assert "## Chains" in out
    assert "Sensitive credential read" in out


def test_markdown_clean_has_short_empty_sections(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "clean.trace"), "--format", "markdown"], capsys)
    assert code == 0
    assert "No findings." in out
    assert "No chains." in out


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_min_severity_high_filters_all_formats(
    fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "multi.trace"),
            "--format",
            fmt,
            "--min-severity",
            "high",
        ],
        capsys,
    )
    assert code == 1
    if fmt == "json":
        payload = json.loads(out)
        assert all(finding["severity"] == "high" for finding in payload["findings"])
        assert payload["summary"]["medium"] == 0
        assert all(
            step["rule_id"] not in {"ST-006", "ST-009"}
            for chain in payload["chains"]
            for step in chain["steps"]
        )
    else:
        assert "ST-001" in out
        assert "ST-006" not in out
        assert "ST-009" not in out


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", "low"),
        ("baja", "low"),
        ("2", "medium"),
        ("media", "medium"),
        ("3", "high"),
        ("alta", "high"),
        ("4", "critical"),
        ("crítica", "critical"),
        ("critica", "critical"),
        ("critical", "critical"),
    ],
)
def test_min_severity_accepts_number_and_name(value: str, expected: str) -> None:
    args = build_parser().parse_args(["analyze", "trace.log", "--min-severity", value])
    assert args.min_severity == expected


def test_bad_min_severity_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["analyze", "trace.log", "--min-severity", "urgente"])
    assert exc.value.code == 2
    assert "baja, media, alta" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["4", "critical", "crítica", "critica"])
def test_critical_threshold_hides_every_bundled_finding(
    value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--min-severity", value], capsys)
    assert code == 0
    assert "Findings: 0" in out


def test_min_severity_high_hides_medium_only(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "rule_ST-009.trace"),
            "--min-severity",
            "high",
        ],
        capsys,
    )
    assert code == 0
    assert "Findings: 0" in out


def test_json_before_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["--format", "json", "analyze", str(TRACES / "clean.trace")], capsys)
    assert code == 0
    assert json.loads(out)["summary"]["findings"] == 0


def test_missing_file_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["analyze", "does-not-exist.trace"], capsys)
    assert code == 2
    assert "cannot read trace" in err


def test_unparsable_file_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "junk.trace"
    path.write_text("hello world\n", encoding="utf-8")
    code, _, err = run(["analyze", str(path)], capsys)
    assert code == 2
    assert "no parsable syscall events" in err


def test_missing_rules_file_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(
        ["analyze", str(TRACES / "clean.trace"), "--rules", str(tmp_path / "missing.yaml")],
        capsys,
    )
    assert code == 2
    assert "cannot read rule file" in err


def test_only_rule_selects_one_rule(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "multi.trace"),
            "--only-rule",
            "ST-008",
            "--format",
            "json",
        ],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert [finding["rule_id"] for finding in payload["findings"]] == ["ST-008"]
    assert payload["summary"]["rules_loaded"] == 1


def test_only_rule_without_match_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        ["analyze", str(TRACES / "multi.trace"), "--only-rule", "ST-005"],
        capsys,
    )
    assert code == 0
    assert "Findings: 0" in out


def test_unknown_rule_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["analyze", str(TRACES / "clean.trace"), "--only-rule", "NOPE"], capsys)
    assert code == 2
    assert "unknown rule id 'NOPE'" in err


def test_list_rules_text(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["--list-rules"], capsys)
    assert code == 0
    assert "31 rules" in out
    for rule in load_rules():
        assert rule.id in out


def test_empty_trace_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["analyze", str(TRACES / "empty.trace")], capsys)
    assert code == 2
    assert "no parsable syscall events" in err


def test_clean_trace_has_no_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "clean.trace"), "--format", "json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["summary"]["findings"] == 0


def test_rule_fires_at_window_boundary(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "rule_ST-024_boundary.trace")], capsys)
    assert code == 1
    assert "ST-024" in out


def test_list_rules_json(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["--list-rules", "--format", "json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert len(payload["rules"]) == 31
    rule = payload["rules"][0]
    assert rule["steps"]
    assert rule["severity"] in {"low", "medium", "high"}


def test_messy_trace_warns_and_does_not_crash(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "messy.trace"
    path.write_text(
        "\n".join(
            [
                "strace: Process 4242 attached",
                "garbage line before events",
                '4242  openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 3</etc/shadow>',
                '4242  read(3</etc/shadow>, "root:*", 6) = 6',
                '4242  execve("/bin/sh", ["/bin/sh", "-c", "true"], 0x7ffd) <unfinished ...>',
                "4242  <... execve resumed>) = 0",
                '4242  openat(AT_FDCWD, "/tmp/x"',
                "this is garbage",
                "4242  --- SIGCHLD {si_signo=SIGCHLD} ---",
                "4242  +++ exited with 0 +++",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    code, out, _ = run(["analyze", str(path), "--format", "json"], capsys)
    payload = json.loads(out)
    assert code in (0, 1)
    assert payload["summary"]["events"] == 2
    warnings = " ".join(payload["warnings"])
    assert "not understood" in warnings
    assert "unfinished" in warnings
    assert "resumed" in warnings


def test_list_rules_with_after_subcommand_rules_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(
        """
version: 1
rules:
  - id: C-1
    name: custom
    description: custom rule
    severity: low
    match: {syscall: openat}
""",
        encoding="utf-8",
    )
    code, out, _ = run(["analyze", str(TRACES / "clean.trace"), "--rules", str(path)], capsys)
    assert code == 0
    assert "rules 1" in out


def test_no_command_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run([], capsys)
    assert code == 2
    assert "a command is required" in err


def test_auditd_input(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "auditd.trace")], capsys)
    assert code == 1
    assert "auditd" in out
    assert "ST-008" in out


def test_version_flag_exits_zero() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0


def test_unknown_architecture_warns(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "unknown.trace"
    path.write_text(
        "type=SYSCALL msg=audit(1700000000.100:1): arch=deadbeef syscall=42 "
        "success=yes exit=0 a0=3 a1=0 a2=16 a3=0 pid=92 tid=92\n",
        encoding="utf-8",
    )
    code, out, _ = run(["analyze", str(path)], capsys)
    assert code == 0
    assert "unsupported architecture 'deadbeef'" in out
    assert "syscall_<n>" in out


def test_unknown_architecture_warning_in_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "unknown.trace"
    path.write_text(
        "type=SYSCALL msg=audit(1700000000.100:1): arch=deadbeef syscall=42 "
        "success=yes exit=0 a0=3 a1=0 a2=16 a3=0 pid=92 tid=92\n",
        encoding="utf-8",
    )
    code, out, _ = run(["analyze", str(path), "--format", "json"], capsys)
    payload = json.loads(out)
    assert code == 0
    assert payload["warnings"]
    assert "deadbeef" in payload["warnings"][0]


def test_stdin_input(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    trace = (
        '9 1700000000.100000 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 3</etc/hosts>\n'
        "9 1700000000.200000 close(3) = 0\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(trace))
    code, out, _ = run(["analyze", "-", "--format", "json"], capsys)
    payload = json.loads(out)
    assert code == 0
    assert payload["trace"] == "<stdin>"
    assert payload["summary"]["events"] == 2


def test_max_events_truncates_and_warns(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["analyze", str(TRACES / "multi.trace"), "--max-events", "2"], capsys)
    assert code == 2
    assert "truncated at 2 events" in err
    assert "Warning: trace truncated at 2 events" in out


def test_max_events_zero_means_no_limit(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(["analyze", str(TRACES / "multi.trace"), "--max-events", "0"], capsys)
    assert code == 1
    assert "truncated" not in err
    assert "Events:  9" in out


def test_negative_max_events_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["analyze", str(TRACES / "clean.trace"), "--max-events", "-1"], capsys)
    assert code == 2
    assert "--max-events" in err


def test_format_time_variants() -> None:
    assert format_time(None) == "-"
    assert format_time(1700000000.5).startswith("2023-11-14T22:13:20")
    assert format_time(3661.25).startswith("01:01:01")
    assert format_time(12.5, "seconds") == "12.500000"


def test_html_output(capsys: pytest.CaptureFixture[str]) -> None:
    from syscall_tracer.rules import load_rules

    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--format", "html"], capsys)
    assert code == 1
    assert out.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in out
    assert "</html>" in out
    assert "<h2>Summary</h2>" in out
    assert "<h2>Findings</h2>" in out
    assert "<h2>Rule details</h2>" in out
    assert "<h2>Findings detail</h2>" in out
    assert "Findings: 9 (critical 0, high 6, medium 3, low 0)" in out
    # one row per finding in the findings table
    assert out.count("<tr><td>") == 9
    expected_ids = [
        "ST-001",
        "ST-002",
        "ST-004",
        "ST-009",
        "ST-007",
        "ST-008",
        "ST-013",
        "ST-006",
        "ST-012",
    ]
    for rule_id in expected_ids:
        assert f"<tr><td>{rule_id}</td>" in out
    assert "<tr><td>ST-001</td><td>HIGH</td><td>pid 4242</td><td>TA0006</td></tr>" in out
    # every bundled rule appears in the rule details
    for rule in load_rules():
        assert f"<h3>{rule.id} - {rule.name}</h3>" in out


def test_html_clean_trace(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "clean.trace"), "--format", "html"], capsys)
    assert code == 0
    assert "No findings." in out
    assert "<h2>Findings detail</h2>" in out


def test_html_trace_with_unknown_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "unknown.trace"
    path.write_text(
        '4242 1700000100.000000 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 3</etc/shadow>\n'
        "garbage line\n",
        encoding="utf-8",
    )
    code, out, _ = run(["analyze", str(path), "--format", "html"], capsys)
    assert code == 1
    assert "Warning: 1 trace line(s) were not understood and were skipped" in out


def test_version_flag_prints_the_real_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert out.strip() == f"syscall-tracer {__version__}"


def test_exit_code_zero_without_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["analyze", str(TRACES / "clean.trace")], capsys)
    assert code == 0
    assert "Findings: 0" in out


def test_exit_code_one_with_high_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, _ = run(["analyze", str(TRACES / "multi.trace")], capsys)
    assert code == 1


def test_exit_code_two_on_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(["analyze", "missing.trace"], capsys)
    assert code == 2
    assert "error" in err


def test_only_rule_skips_empty_and_duplicate_tokens(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "multi.trace"),
            "--only-rule",
            "ST-008,,ST-008",
            "--format",
            "json",
        ],
        capsys,
    )
    payload = json.loads(out)
    assert code == 1
    assert payload["summary"]["rules_loaded"] == 1
    assert [finding["rule_id"] for finding in payload["findings"]] == ["ST-008"]


def test_compare_missing_rules_file_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(
        [
            "compare",
            str(TRACES / "compare_clean.trace"),
            str(TRACES / "compare_rule.trace"),
            "--rules",
            "missing-rules.yaml",
        ],
        capsys,
    )
    assert code == 2
    assert "cannot read rule file" in err


def test_compare_bad_second_trace_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(
        ["compare", str(TRACES / "compare_clean.trace"), "does-not-exist.trace"],
        capsys,
    )
    assert code == 2
    assert "cannot read trace" in err


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (TraceError("bad trace"), "bad trace"),
        (OSError("disk gone"), "cannot read trace"),
    ],
)
def test_engine_errors_exit_two(
    error: Exception,
    message: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def boom(*args: object, **kwargs: object) -> object:
        raise error

    monkeypatch.setattr("syscall_tracer.cli.run_analysis", boom)
    code, _, err = run(["analyze", str(TRACES / "clean.trace")], capsys)
    assert code == 2
    assert message in err
