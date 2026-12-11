"""Validate the JSON report against the published schema."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from syscall_tracer.engine import analyze
from syscall_tracer.parser import iter_trace
from syscall_tracer.rules import Rule

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "schema" / "report.schema.json"


@pytest.mark.parametrize("trace", ["intrusion.trace", "clean.trace"])
def test_report_matches_schema(trace: str, rules: list[Rule]) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    fmt, events = iter_trace(ROOT / "examples" / trace)
    analysis = analyze(events, fmt, f"examples/{trace}", rules)
    payload = analysis.to_dict()
    assert payload["schema_version"] == schema["properties"]["schema_version"]["const"]
    jsonschema.validate(instance=payload, schema=schema)
