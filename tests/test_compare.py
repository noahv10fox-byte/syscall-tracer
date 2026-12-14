"""Tests for the compare subcommand."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest

from syscall_tracer.cli import main
from syscall_tracer.model import Finding
from syscall_tracer.report import compare_findings, render_compare
from syscall_tracer.rules import load_rules
from tests.helpers import analyze_file

ROOT = Path(__file__).resolve().parent.parent
TRACES = ROOT / "tests" / "traces"
COMPARE_SCHEMA = ROOT / "schema" / "compare.schema.json"


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_compare_new_rule_appears(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(TRACES / "compare_clean.trace"), str(TRACES / "compare_rule.trace")],
        capsys,
    )
    assert code == 1
    assert "Reglas nuevas:" in out
    assert "- ST-001" in out
    assert "Reglas que desaparecen:" in out
    assert "Ninguna" in out
    assert err == ""


def test_compare_rule_disappears(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(TRACES / "compare_rule.trace"), str(TRACES / "compare_clean.trace")],
        capsys,
    )
    assert code == 1
    assert "Reglas que desaparecen:" in out
    assert "- ST-001" in out
    assert "Ninguna" in out
    assert err == ""


def test_compare_identical_traces(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(TRACES / "compare_rule.trace"), str(TRACES / "compare_same.trace")],
        capsys,
    )
    assert code == 0
    assert "Sin diferencias." in out
    assert err == ""


def test_compare_json(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        [
            "compare",
            str(TRACES / "compare_clean.trace"),
            str(TRACES / "compare_rule.trace"),
            "--format",
            "json",
        ],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["schema_version"] == "1.2"
    assert payload["old"] == str(TRACES / "compare_clean.trace")
    assert payload["new"] == str(TRACES / "compare_rule.trace")
    assert payload["new_rules"] == ["ST-001"]
    assert payload["removed_rules"] == []
    assert payload["severity_changes"] == []
    assert payload["has_changes"] is True
    schema = json.loads(COMPARE_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)


def test_compare_json_no_changes(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        [
            "compare",
            str(TRACES / "compare_rule.trace"),
            str(TRACES / "compare_same.trace"),
            "--format",
            "json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["new_rules"] == []
    assert payload["removed_rules"] == []
    assert payload["severity_changes"] == []
    assert payload["has_changes"] is False


def test_compare_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(tmp_path / "missing.trace"), str(TRACES / "clean.trace")],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_compare_malformed_line(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(TRACES / "bad_line.trace"), str(TRACES / "clean.trace")],
        capsys,
    )
    assert code == 2
    assert "error:" in err
    assert "Traceback" not in err


def test_compare_repeated_syscalls(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        [
            "compare",
            str(TRACES / "compare_clean.trace"),
            str(TRACES / "repeated_syscalls.trace"),
        ],
        capsys,
    )
    assert code == 0
    assert "Sin diferencias." in out
    assert len(out.splitlines()) < 6


def test_compare_unordered_timestamps(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["compare", str(TRACES / "unordered.trace"), str(TRACES / "clean.trace")],
        capsys,
    )
    assert code == 0
    assert "Sin diferencias." in out


def _fake_finding(rule_id: str, severity: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_name=rule_id,
        severity=severity,
        pid=1,
        tid=1,
        start=0.0,
        end=0.0,
        evidence=[],
    )


def test_compare_severity_increase() -> None:
    rules = load_rules()
    base = analyze_file("clean.trace", rules)
    old = replace(base, findings=[_fake_finding("ST-001", "low")])
    new = replace(base, findings=[_fake_finding("ST-001", "medium")])
    payload = compare_findings(old, new)
    assert payload["severity_changes"] == [{"rule_id": "ST-001", "from": "low", "to": "medium"}]
    assert payload["has_changes"] is True
    assert "- ST-001 (low -> medium)" in render_compare(payload)


def test_compare_no_severity_change_when_equal() -> None:
    rules = load_rules()
    base = analyze_file("clean.trace", rules)
    old = replace(base, findings=[_fake_finding("ST-001", "medium")])
    new = replace(base, findings=[_fake_finding("ST-001", "medium")])
    payload = compare_findings(old, new)
    assert payload["severity_changes"] == []
    assert payload["has_changes"] is False
