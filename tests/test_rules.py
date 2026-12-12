"""Rule loading and validation tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from syscall_tracer.rules import (
    RuleError,
    describe_rule,
    find_rule,
    load_rules,
    parse_rules,
    rule_targets,
)


def rule_doc(**overrides: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": "T-1",
        "name": "test rule",
        "description": "a test rule",
        "severity": "high",
        "match": {"syscall": "openat", "args": {"path": {"glob": ["/etc/*"]}}},
    }
    rule.update(overrides)
    return {"version": 1, "rules": [rule]}


def test_bundled_rules_are_valid(rules: list) -> None:
    assert len(rules) == 22
    assert len({rule.id for rule in rules}) == len(rules)
    for rule in rules:
        assert rule.severity in {"low", "medium", "high"}
        assert rule.description
        assert rule.steps
        assert all(step.syscalls for step in rule.steps)
    assert any(rule.is_sequence for rule in rules)
    assert any(rule.within > 0 for rule in rules)


def test_unknown_severity_is_rejected() -> None:
    with pytest.raises(RuleError, match="severity must be"):
        parse_rules(rule_doc(severity="urgente"))


def test_critical_severity_is_valid() -> None:
    rule = parse_rules(rule_doc(severity="critical"))[0]
    assert rule.severity == "critical"


def test_valid_custom_rule_parses() -> None:
    rules = parse_rules(rule_doc())
    assert len(rules) == 1
    rule = rules[0]
    assert rule.id == "T-1"
    assert rule.steps[0].syscalls == ("openat",)
    assert rule.steps[0].conditions[0].op == "glob"
    assert rule_targets(rule) == ["openat"]


def test_contains_accepts_a_list() -> None:
    rule = parse_rules(
        rule_doc(
            match={
                "syscall": "execve",
                "args": {"argv": {"contains": ["-c", "curl"]}},
            }
        )
    )[0]
    assert rule.steps[0].conditions[0].value == ["-c", "curl"]


def test_sequence_rule_and_capture() -> None:
    doc = rule_doc(
        match=None,
        sequence=[
            {"syscall": "openat", "capture": {"path": "staged"}},
            {"syscall": "execve", "args": {"path": {"from": "staged"}}},
        ],
        within=30,
    )
    doc["rules"][0].pop("match")
    rule = parse_rules(doc)[0]
    assert rule.is_sequence
    assert rule.within == 30
    assert rule.steps[0].capture == ("path", "staged")
    assert rule.steps[1].conditions[0].op == "from"


def test_load_rules_from_file(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(
        """
version: 1
rules:
  - id: X-1
    name: one
    description: one rule
    severity: low
    match:
      syscall: [openat]
""",
        encoding="utf-8",
    )
    rules = load_rules(path)
    assert [rule.id for rule in rules] == ["X-1"]


def test_load_rules_missing_file(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="cannot read"):
        load_rules(tmp_path / "nope.yaml")


def test_load_rules_bad_yaml(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("version: [\n", encoding="utf-8")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rules(path)


@pytest.mark.parametrize(
    "doc",
    [
        {"rules": []},
        {"version": 2, "rules": []},
        {"version": 1, "rules": []},
        {"version": 1, "rules": "nope"},
        {"version": 1, "rules": ["nope"]},
    ],
)
def test_bad_documents(doc: dict[str, Any]) -> None:
    with pytest.raises(RuleError):
        parse_rules(doc)


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": ""},
        {"name": ""},
        {"description": ""},
        {"severity": ""},
        {"within": -1},
        {"within": "soon"},
        {"tags": "persistence"},
        {"cross_thread": "yes"},
        {"match": None},
        {"match": {"syscall": 5}},
        {"match": {"syscall": []}},
        {"match": {"syscall": "openat", "args": []}},
        {"match": {"syscall": "openat", "args": {"path": {"fuzzy": ["x"]}}}},
        {"match": {"syscall": "openat", "args": {"path": {"regex": "("}}}},
        {"match": {"syscall": "openat", "args": {"path": {"glob": 5}}}},
        {"match": {"syscall": "openat", "args": {"path": {"glob": [5]}}}},
        {"match": {"syscall": "openat", "args": {"path": {"any_bits": "zzz"}}}},
        {"match": {"syscall": "openat", "args": {"argv": {"contains": 5}}}},
        {
            "match": {
                "syscall": "openat",
                "args": {"path": {"from": "missing"}},
            }
        },
        {
            "sequence": [
                {"syscall": "openat", "capture": {"a": "x", "b": "y"}},
                {"syscall": "execve"},
            ]
        },
    ],
)
def test_bad_rules(overrides: dict[str, Any]) -> None:
    with pytest.raises(RuleError):
        parse_rules(rule_doc(**overrides))


def test_rule_with_match_and_sequence_is_rejected() -> None:
    doc = rule_doc(sequence=[{"syscall": "openat"}, {"syscall": "execve"}])
    with pytest.raises(RuleError, match="either"):
        parse_rules(doc)


def test_sequence_needs_two_steps() -> None:
    doc = rule_doc(match=None, sequence=[{"syscall": "openat"}])
    doc["rules"][0].pop("match")
    with pytest.raises(RuleError, match="at least two"):
        parse_rules(doc)


def test_duplicate_ids_are_rejected() -> None:
    doc = rule_doc()
    doc["rules"].append(dict(doc["rules"][0]))
    with pytest.raises(RuleError, match="duplicate"):
        parse_rules(doc)


def test_unknown_rule_id() -> None:
    with pytest.raises(RuleError, match="unknown rule"):
        find_rule([], "NOPE")


def test_severity_order_and_description(rules: list) -> None:
    rule = find_rule(rules, "ST-010")
    assert rule.within == 30
    assert describe_rule(rule).startswith("ST-010  high")
    assert "within" in describe_rule(rule)
    assert describe_rule(find_rule(rules, "ST-001")).startswith("ST-001  high")
