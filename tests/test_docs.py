"""The YAML example in the rule guide must pass validation."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from syscall_tracer.rules import parse_rules

DOCS = Path(__file__).resolve().parent.parent / "docs" / "rules.md"


def test_docs_rule_example_is_valid() -> None:
    text = DOCS.read_text(encoding="utf-8")
    marked = text.split("<!-- rules-example-start -->")[1].split("<!-- rules-example-end -->")[0]
    example = re.search(r"```yaml\n(.*?)```", marked, re.DOTALL)
    assert example is not None
    rules = parse_rules(yaml.safe_load(example.group(1)))
    assert len(rules) == 1
    assert rules[0].id == "EX-001"
    assert rules[0].is_sequence
    assert rules[0].within == 60
