"""Tests for --only-rule with comma-separated lists and glob patterns."""

from __future__ import annotations

import json

import pytest

from syscall_tracer.cli import main
from tests.helpers import TRACES


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_only_rule_comma_separated(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "clean.trace"),
            "--only-rule",
            "ST-001,ST-002",
            "--format",
            "json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["summary"]["rules_loaded"] == 2
    assert {finding["rule_id"] for finding in payload["findings"]} == set()


def test_only_rule_glob_prefix(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        [
            "analyze",
            str(TRACES / "clean.trace"),
            "--only-rule",
            "ST-0*",
            "--format",
            "json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["summary"]["rules_loaded"] == 30


def test_only_rule_unknown_id_in_list_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(
        ["analyze", str(TRACES / "clean.trace"), "--only-rule", "ST-001,NOPE"],
        capsys,
    )
    assert code == 2
    assert "unknown rule id 'NOPE'" in err
