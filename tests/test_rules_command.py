"""Tests for the `rules` command."""

from __future__ import annotations

import re

import pytest

from syscall_tracer.cli import main


def test_rules_command_lists_18_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules"])
    out = capsys.readouterr().out
    assert code == 0
    lines = [line for line in out.strip().split("\n") if line]
    assert len(lines) == 24
    ids: list[str] = []
    for line in lines:
        parts = line.split("  ", 3)
        assert len(parts) == 4
        rule_id, severity, attack, description = parts
        assert re.fullmatch(r"ST-\d{3}", rule_id)
        assert severity in {"low", "medium", "high", "critical"}
        assert re.fullmatch(r"TA\d{4}", attack)
        assert description.strip()
        ids.append(rule_id)
    assert len(set(ids)) == 24


def test_rules_command_output_has_id_severity_attack_and_description(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["rules"])
    out = capsys.readouterr().out
    lines = [line for line in out.strip().split("\n") if line]
    assert len(lines) == 24
    for line in lines:
        parts = line.split("  ", 3)
        assert len(parts) == 4
        assert parts[0].startswith("ST-")
        assert parts[1] in {"low", "medium", "high", "critical"}
        assert parts[2].startswith("TA")
        assert parts[3]


def test_rules_command_bad_rules_file_fails(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules", "--rules", "missing.yaml"])
    captured = capsys.readouterr()
    assert code == 2
    assert "error:" in captured.err
