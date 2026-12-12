"""Tests for the diff subcommand."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from syscall_tracer.cli import main


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def write_payload(path: Path, rule_ids: list[str]) -> None:
    payload = {
        "tool": "syscall-tracer",
        "schema_version": "1.0",
        "findings": [{"rule_id": rid, "pid": 1} for rid in rule_ids],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_diff_reports_new_and_removed_rules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old_file = tmp_path / "old.json"
    new_file = tmp_path / "new.json"
    write_payload(old_file, ["ST-001", "ST-002"])
    write_payload(new_file, ["ST-001", "ST-003"])

    code, out, err = run(["diff", str(old_file), str(new_file)], capsys)
    assert code == 0
    assert "Reglas nuevas:" in out
    assert "- ST-003" in out
    assert "Reglas que desaparecen:" in out
    assert "- ST-002" in out
    assert err == ""


def test_diff_no_change(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old_file = tmp_path / "old.json"
    new_file = tmp_path / "new.json"
    write_payload(old_file, ["ST-001"])
    write_payload(new_file, ["ST-001"])

    code, out, err = run(["diff", str(old_file), str(new_file)], capsys)
    assert code == 0
    assert "Ninguna" in out


def test_diff_missing_file_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        ["diff", str(tmp_path / "missing.json"), str(tmp_path / "missing2.json")], capsys
    )
    assert code == 2
    assert "error:" in err
