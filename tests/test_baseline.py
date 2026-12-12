"""Tests for the --baseline option."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from syscall_tracer.cli import main
from tests.helpers import TRACES


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_baseline_new_findings_are_shown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(["analyze", str(TRACES / "clean.trace"), "--format", "json"], capsys)
    assert code == 0
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text(out, encoding="utf-8")

    code, out, _ = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["baseline_removed"] == 0
    assert payload["summary"]["findings"] == 9
    assert len(payload["findings"]) == 9


def test_baseline_no_change_shows_nothing_new(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--format", "json"], capsys)
    assert code == 1
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text(out, encoding="utf-8")

    code, out, _ = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["findings"] == []
    assert payload["summary"]["findings"] == 0
    assert payload["summary"]["baseline_removed"] == 0


def test_baseline_reports_removed_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(["analyze", str(TRACES / "multi.trace"), "--format", "json"], capsys)
    assert code == 1
    baseline = json.loads(out)
    expected_removed = len({(f["rule_id"], f["pid"]) for f in baseline["findings"]})
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text(out, encoding="utf-8")

    code, out, _ = run(
        ["analyze", str(TRACES / "clean.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["findings"] == []
    assert payload["summary"]["findings"] == 0
    assert payload["summary"]["baseline_removed"] == expected_removed


def test_baseline_missing_file_fails(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", "missing.json"],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_invalid_json_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text("{not json", encoding="utf-8")
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_wrong_shape_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text('{"foo": 1}', encoding="utf-8")
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_finding_without_rule_id_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text('{"findings": [{"pid": 1}]}', encoding="utf-8")
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_command_writes_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline_file = tmp_path / "base.json"
    code, out, err = run(
        ["baseline", str(TRACES / "clean.trace"), "--write-baseline", str(baseline_file)],
        capsys,
    )
    assert code == 0
    assert baseline_file.exists()
    payload = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert payload["summary"]["findings"] == 0


def test_baseline_command_then_analyze_shows_all_new(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline_file = tmp_path / "base.json"
    code, out, err = run(
        ["baseline", str(TRACES / "clean.trace"), "--write-baseline", str(baseline_file)],
        capsys,
    )
    assert code == 0
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["findings"] == 9
    assert len(payload["findings"]) == 9


def test_baseline_command_all_known(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    baseline_file = tmp_path / "base.json"
    code, out, err = run(
        ["baseline", str(TRACES / "multi.trace"), "--write-baseline", str(baseline_file)],
        capsys,
    )
    assert code == 1
    code, out, err = run(
        ["analyze", str(TRACES / "multi.trace"), "--baseline", str(baseline_file)],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["findings"] == []
    assert payload["summary"]["findings"] == 0
    assert payload["summary"]["baseline_removed"] == 0


def test_baseline_command_missing_trace_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(
        [
            "baseline",
            str(tmp_path / "missing.trace"),
            "--write-baseline",
            str(tmp_path / "base.json"),
        ],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_command_bad_rules_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(
        [
            "--rules",
            str(tmp_path / "missing.yaml"),
            "baseline",
            str(TRACES / "clean.trace"),
            "--write-baseline",
            str(tmp_path / "base.json"),
        ],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_command_unwritable_baseline_path_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(
        ["baseline", str(TRACES / "clean.trace"), "--write-baseline", str(tmp_path)],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_baseline_command_trace_without_events_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = tmp_path / "empty.trace"
    empty.write_text("this is not a syscall line\n", encoding="utf-8")
    code, out, err = run(
        ["baseline", str(empty), "--write-baseline", str(tmp_path / "base.json")],
        capsys,
    )
    assert code == 2
    assert "error:" in err


def test_analyze_without_baseline_shows_all_findings(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = run(
        ["analyze", str(TRACES / "multi.trace"), "--format", "json"],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["findings"] == 9
    assert len(payload["findings"]) == 9
