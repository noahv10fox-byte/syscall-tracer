"""SARIF output: schema validation and rule ids."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest

from syscall_tracer.cli import main
from syscall_tracer.model import Finding
from syscall_tracer.report import render_sarif
from syscall_tracer.rules import load_rules
from tests.helpers import TRACES, analyze_file

ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA = ROOT / "schema" / "sarif-2.1.0.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out


def test_sarif_output_validates_against_schema(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)
    assert payload["version"] == "2.1.0"


def test_sarif_declares_one_rule_per_bundled_rule(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    driver = payload["runs"][0]["tool"]["driver"]
    assert len(driver["rules"]) == 31
    ids = [rule["id"] for rule in driver["rules"]]
    assert len(set(ids)) == 31


def test_sarif_results_carry_valid_rule_ids(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    run_obj = payload["runs"][0]
    rule_ids = {rule["id"] for rule in run_obj["tool"]["driver"]["rules"]}
    severity_by_id = {rule.id: rule.severity for rule in load_rules()}
    results = run_obj["results"]
    assert results
    trace_uri = str(TRACES / "multi.trace")
    for result in results:
        assert result["ruleId"] in rule_ids
        assert result["level"] == LEVELS[severity_by_id[result["ruleId"]]]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == trace_uri


def test_sarif_clean_trace_has_no_results(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["analyze", str(TRACES / "clean.trace"), "--format", "sarif"], capsys)
    assert code == 0
    payload = json.loads(out)
    run_obj = payload["runs"][0]
    assert len(run_obj["tool"]["driver"]["rules"]) == 31
    assert run_obj["results"] == []


def test_render_sarif_without_findings() -> None:
    rules = load_rules()
    analysis = analyze_file("clean.trace", rules)
    payload = render_sarif(analysis, rules)
    run_obj = payload["runs"][0]
    assert run_obj["results"] == []
    assert len(run_obj["tool"]["driver"]["rules"]) == 31


def test_render_sarif_unknown_severity() -> None:
    rules = load_rules()
    analysis = analyze_file("clean.trace", rules)
    fake = Finding(
        rule_id="ST-001",
        rule_name="Fake rule",
        severity="unknown",
        pid=1,
        tid=1,
        start=0.0,
        end=1.0,
        evidence=[],
        score=0,
    )
    analysis = replace(analysis, findings=[fake])
    payload = render_sarif(analysis, rules)
    result = payload["runs"][0]["results"][0]
    assert result["ruleId"] == "ST-001"
    assert result["level"] == "warning"


def test_render_sarif_empty_trace() -> None:
    rules = load_rules()
    analysis = analyze_file("clean.trace", rules)
    empty = replace(
        analysis,
        event_count=0,
        pids=[],
        thread_count=0,
        findings=[],
        processes=[],
        chains=[],
    )
    payload = render_sarif(empty, rules)
    run_obj = payload["runs"][0]
    assert run_obj["results"] == []
    assert len(run_obj["tool"]["driver"]["rules"]) == 31


def test_sarif_rule_descriptors_carry_id_name_severity_and_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    driver = payload["runs"][0]["tool"]["driver"]
    by_id = {rule["id"]: rule for rule in driver["rules"]}
    for rule in load_rules():
        assert rule.id in by_id
        descriptor = by_id[rule.id]
        assert descriptor["name"]
        assert descriptor["shortDescription"]["text"]
        assert descriptor["fullDescription"]["text"]
        assert descriptor["help"]["text"] == rule.description
        assert descriptor["defaultConfiguration"]["level"] == LEVELS[rule.severity]


def test_sarif_document_declares_schema_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    assert payload["$schema"].endswith("sarif-2.1.0.json")
    assert payload["version"] == "2.1.0"
    assert payload["runs"]


def test_sarif_results_match_findings_and_carry_start_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out = run(["analyze", str(TRACES / "multi.trace"), "--format", "sarif"], capsys)
    assert code == 1
    payload = json.loads(out)
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)
    run_obj = payload["runs"][0]
    driver = run_obj["tool"]["driver"]
    rules = load_rules()
    severity_by_id = {rule.id: rule.severity for rule in rules}
    rule_ids = {rule["id"] for rule in driver["rules"]}
    analysis = analyze_file("multi.trace", rules)
    assert len(run_obj["results"]) == len(analysis.findings)
    for result in run_obj["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] == LEVELS[severity_by_id[result["ruleId"]]]
        assert result["locations"]
        physical = result["locations"][0]["physicalLocation"]
        assert physical["artifactLocation"]["uri"]
        region = physical.get("region")
        assert isinstance(region, dict)
        assert isinstance(region["startLine"], int)
        assert region["startLine"] >= 1
