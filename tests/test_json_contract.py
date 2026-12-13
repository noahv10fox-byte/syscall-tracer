"""The JSON report contract is frozen since 1.0.0."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from syscall_tracer.cli import main

GOLDEN = Path(__file__).resolve().parent / "golden" / "json_contract.json"
TRACE = "tests/traces/multi.trace"
REPO_ROOT = Path(__file__).resolve().parent.parent


def assert_json_equal(got: object, expected: object) -> None:
    """Compare JSON values: keys, list lengths, types and values."""
    if isinstance(expected, dict):
        assert isinstance(got, dict), f"expected dict, got {type(got).__name__}"
        assert set(got) == set(expected), f"keys differ: {set(got) ^ set(expected)}"
        for key in expected:
            assert_json_equal(got[key], expected[key])
    elif isinstance(expected, list):
        assert isinstance(got, list), f"expected list, got {type(got).__name__}"
        assert len(got) == len(expected), f"length {len(got)} != {len(expected)}"
        for item_got, item_expected in zip(got, expected, strict=True):
            assert_json_equal(item_got, item_expected)
    else:
        assert type(got) is type(expected), (
            f"{got!r} is {type(got).__name__}, expected {expected!r} of {type(expected).__name__}"
        )
        assert got == expected


def test_json_report_matches_golden(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    code = main(["analyze", TRACE, "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1
    payload = json.loads(out)
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert_json_equal(payload, expected)
