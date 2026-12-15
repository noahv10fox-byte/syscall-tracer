"""Tests for --fail-on: choose the severity that sets exit code 1."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from syscall_tracer.cli import build_parser, main
from tests.helpers import TRACES


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("none", "none"),
        ("NONE", "none"),
        ("1", "low"),
        ("baja", "low"),
        ("2", "medium"),
        ("media", "medium"),
        ("3", "high"),
        ("alta", "high"),
        ("4", "critical"),
        ("crítica", "critical"),
    ],
)
def test_fail_on_accepts_levels(value: str, expected: str) -> None:
    args = build_parser().parse_args(["analyze", "trace.log", "--fail-on", value])
    assert args.fail_on == expected


def test_fail_on_defaults_to_high() -> None:
    args = build_parser().parse_args(["analyze", "trace.log"])
    assert args.fail_on == "high"


def test_bad_fail_on_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["analyze", "trace.log", "--fail-on", "urgente"])
    assert exc.value.code == 2
    assert "none" in capsys.readouterr().err


def test_default_fails_on_high_and_ignores_medium(capsys: pytest.CaptureFixture[str]) -> None:
    high_code, _, _ = run(["analyze", str(TRACES / "multi.trace")], capsys)
    medium_code, _, _ = run(["analyze", str(TRACES / "rule_ST-009.trace")], capsys)
    assert high_code == 1
    assert medium_code == 0


def test_fail_on_medium_fails_on_a_medium_finding(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["analyze", str(TRACES / "rule_ST-009.trace"), "--fail-on", "medium"],
        capsys,
    )
    assert code == 1
    assert "ST-009" in out
    assert err == ""


def test_fail_on_low_fails_on_a_low_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    trace = tmp_path / "low.trace"
    trace.write_text(
        '4242 1700000100.000000 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 3</etc/hosts>\n',
        encoding="utf-8",
    )
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        """
version: 1
rules:
  - id: C-1
    name: custom low rule
    description: custom low rule for tests
    severity: low
    match: {syscall: openat}
""",
        encoding="utf-8",
    )
    default_code, _, _ = run(["analyze", str(trace), "--rules", str(rules)], capsys)
    low_code, out, _ = run(
        ["analyze", str(trace), "--rules", str(rules), "--fail-on", "low"],
        capsys,
    )
    medium_code, _, _ = run(
        ["analyze", str(trace), "--rules", str(rules), "--fail-on", "medium"],
        capsys,
    )
    assert default_code == 0
    assert low_code == 1
    assert "C-1" in out
    assert medium_code == 0


def test_fail_on_none_never_fails_on_high_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--fail-on", "none"],
        capsys,
    )
    assert code == 0
    assert "ST-001" in out
    assert "Findings: 9" in out
    assert err == ""


def test_fail_on_critical_ignores_high_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        ["analyze", str(TRACES / "multi.trace"), "--fail-on", "critical"],
        capsys,
    )
    assert code == 0
    assert "high 6" in out


def test_fail_on_json_keeps_the_payload(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "rule_ST-009.trace"),
            "--format",
            "json",
            "--fail-on",
            "medium",
        ],
        capsys,
    )
    payload = json.loads(out)
    assert code == 1
    assert payload["summary"]["medium"] == 1
    assert payload["findings"][0]["rule_id"] == "ST-009"


def test_min_severity_hides_findings_before_fail_on(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "rule_ST-009.trace"),
            "--min-severity",
            "high",
            "--fail-on",
            "medium",
        ],
        capsys,
    )
    assert code == 0
    assert "Findings: 0" in out


def test_truncated_trace_still_exits_two_with_fail_on_none(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _, err = run(
        [
            "analyze",
            str(TRACES / "multi.trace"),
            "--max-events",
            "2",
            "--fail-on",
            "none",
        ],
        capsys,
    )
    assert code == 2
    assert "truncated at 2 events" in err
