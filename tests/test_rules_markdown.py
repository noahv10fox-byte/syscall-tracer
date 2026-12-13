"""Tests for the `rules --format markdown` output."""

from __future__ import annotations

from pathlib import Path

import pytest

from syscall_tracer.cli import main


def readme_rules_table() -> list[str]:
    """Return the rules table lines from the README."""
    text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    lines = [line.rstrip("\r") for line in text.split("\n")]
    start = next(
        index
        for index, line in enumerate(lines)
        if line.startswith("| ID | Severity | Detects | Typical false positives |")
    )
    table: list[str] = []
    for line in lines[start:]:
        if not line.startswith("|"):
            break
        table.append(line.rstrip())
    return table


def test_rules_markdown_output_matches_readme_table(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules", "--format", "markdown"])
    out = capsys.readouterr().out
    assert code == 0
    lines = [line.rstrip("\r") for line in out.split("\n") if line.strip()]
    assert lines == readme_rules_table()
