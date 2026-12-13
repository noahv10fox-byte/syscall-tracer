"""Declarative rules: loading, validation and matching helpers."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from syscall_tracer.model import SEVERITIES, Event


class RuleError(Exception):
    """Raised when the rule file is missing, malformed or invalid."""


@dataclass(frozen=True)
class Condition:
    """One constraint on a normalized syscall argument."""

    field: str
    op: str
    value: Any


@dataclass(frozen=True)
class Step:
    """One syscall (or set of syscalls) in a rule."""

    syscalls: tuple[str, ...]
    conditions: tuple[Condition, ...]
    capture: tuple[str, str] | None = None


@dataclass(frozen=True)
class Rule:
    """A validated behavior rule."""

    id: str
    name: str
    description: str
    severity: str
    tags: tuple[str, ...]
    steps: tuple[Step, ...]
    within: float = 0.0
    cross_thread: bool = False
    attack: str | None = None
    detects: str = ""
    false_positives: str = ""

    @property
    def is_sequence(self) -> bool:
        return len(self.steps) > 1


_KNOWN_OPS = {
    "glob",
    "not_glob",
    "regex",
    "equals",
    "from",
    "has_all",
    "has_any",
    "not",
    "in",
    "not_in",
    "any_bits",
    "contains",
    "present",
}

_REQUIRED_RULE_FIELDS = ("id", "name", "description", "severity")


def default_rules_path() -> Path:
    """Return the bundled rule file path."""
    return Path(__file__).resolve().parent / "rules" / "syscall_rules.yaml"


def load_rules(path: Path | str | None = None) -> list[Rule]:
    """Load and validate rules from a YAML file."""
    rule_path = Path(path) if path is not None else default_rules_path()
    try:
        text = rule_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleError(f"cannot read rule file {rule_path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"invalid YAML in {rule_path}: {exc}") from exc
    return parse_rules(data, source=str(rule_path))


def _parse_conditions(args: Any) -> tuple[Condition, ...]:
    if args is None:
        return ()
    if not isinstance(args, dict):
        raise RuleError("'args' must be a mapping of argument name to condition")
    conditions: list[Condition] = []
    for field, spec in args.items():
        if not isinstance(field, str) or not field:
            raise RuleError("argument names must be non-empty strings")
        if isinstance(spec, str):
            conditions.append(Condition(field, "glob", [spec]))
            continue
        if isinstance(spec, list):
            if not all(isinstance(item, str) for item in spec):
                raise RuleError(f"condition for '{field}' must contain strings")
            conditions.append(Condition(field, "glob", list(spec)))
            continue
        if not isinstance(spec, dict) or not spec:
            raise RuleError(f"condition for '{field}' must be a string, list or mapping")
        unknown = set(spec) - _KNOWN_OPS
        if unknown:
            raise RuleError(f"unknown condition operator(s) for '{field}': {sorted(unknown)}")
        for op, value in spec.items():
            if op in {"glob", "not_glob"}:
                patterns = [value] if isinstance(value, str) else value
                if not isinstance(patterns, list) or not all(
                    isinstance(item, str) for item in patterns
                ):
                    raise RuleError(f"'{op}' for '{field}' must be a string or list of strings")
                conditions.append(Condition(field, op, list(patterns)))
            elif op == "regex":
                if not isinstance(value, str):
                    raise RuleError(f"'regex' for '{field}' must be a string")
                try:
                    re.compile(value)
                except re.error as exc:
                    raise RuleError(f"invalid regex for '{field}': {exc}") from exc
                conditions.append(Condition(field, op, value))
            elif op in {"has_all", "has_any", "not", "in", "not_in"}:
                if not isinstance(value, list):
                    raise RuleError(f"'{op}' for '{field}' must be a list")
                conditions.append(Condition(field, op, value))
            elif op == "any_bits":
                bits: list[int] = []
                for item in value if isinstance(value, list) else [value]:
                    if isinstance(item, int):
                        bits.append(item)
                    elif isinstance(item, str):
                        try:
                            bits.append(int(item, 0))
                        except ValueError as exc:
                            raise RuleError(f"invalid bit mask for '{field}': {item}") from exc
                    else:
                        raise RuleError(f"invalid bit mask for '{field}': {item!r}")
                conditions.append(Condition(field, op, bits))
            elif op == "contains":
                items = [value] if isinstance(value, str) else value
                if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
                    raise RuleError(f"'contains' for '{field}' must be a string or list of strings")
                conditions.append(Condition(field, op, list(items)))
            elif op == "present":
                conditions.append(Condition(field, op, bool(value)))
            elif op == "from":
                if not isinstance(value, str):
                    raise RuleError(f"'from' for '{field}' must be a capture name")
                conditions.append(Condition(field, op, value))
            elif op == "equals":
                conditions.append(Condition(field, op, value))
    return tuple(conditions)


def _parse_step(raw: Any, index: int) -> Step:
    if not isinstance(raw, dict):
        raise RuleError(f"sequence step {index + 1} must be a mapping")
    syscalls = raw.get("syscall")
    if isinstance(syscalls, str):
        names = [syscalls]
    elif (
        isinstance(syscalls, list) and syscalls and all(isinstance(item, str) for item in syscalls)
    ):
        names = list(syscalls)
    else:
        raise RuleError(f"sequence step {index + 1} needs 'syscall' (string or list)")
    capture = raw.get("capture")
    capture_pair: tuple[str, str] | None = None
    if capture is not None:
        if (
            not isinstance(capture, dict)
            or len(capture) != 1
            or not all(
                isinstance(key, str) and isinstance(value, str) for key, value in capture.items()
            )
        ):
            raise RuleError(
                f"sequence step {index + 1} 'capture' must map one argument to one name"
            )
        capture_pair = next(iter(capture.items()))
    return Step(
        syscalls=tuple(names),
        conditions=_parse_conditions(raw.get("args")),
        capture=capture_pair,
    )


def _parse_rule(raw: Any, position: int) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"rule {position} must be a mapping")
    for field in _REQUIRED_RULE_FIELDS:
        if not isinstance(raw.get(field), str) or not raw[field].strip():
            raise RuleError(f"rule {position} needs a non-empty '{field}'")
    rule_id = str(raw["id"]).strip()
    severity = str(raw["severity"]).strip().lower()
    if severity not in SEVERITIES:
        raise RuleError(f"rule {rule_id}: severity must be one of {', '.join(SEVERITIES)}")
    if "match" in raw and "sequence" in raw:
        raise RuleError(f"rule {rule_id}: use either 'match' or 'sequence', not both")
    steps: tuple[Step, ...]
    if "match" in raw:
        steps = (_parse_step(raw["match"], 0),)
    elif "sequence" in raw:
        sequence = raw["sequence"]
        if not isinstance(sequence, list) or len(sequence) < 2:
            raise RuleError(f"rule {rule_id}: 'sequence' must have at least two steps")
        steps = tuple(_parse_step(step, index) for index, step in enumerate(sequence))
    else:
        raise RuleError(f"rule {rule_id}: missing 'match' or 'sequence'")

    within = raw.get("within", 0)
    if not isinstance(within, (int, float)) or isinstance(within, bool) or within < 0:
        raise RuleError(f"rule {rule_id}: 'within' must be a non-negative number of seconds")
    capture_names = {step.capture[1] for step in steps if step.capture}
    for step in steps:
        for condition in step.conditions:
            if condition.op == "from" and condition.value not in capture_names:
                raise RuleError(
                    f"rule {rule_id}: condition references unknown capture '{condition.value}'"
                )
    tags = raw.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise RuleError(f"rule {rule_id}: 'tags' must be a list of strings")
    cross_thread = raw.get("cross_thread", False)
    if not isinstance(cross_thread, bool):
        raise RuleError(f"rule {rule_id}: 'cross_thread' must be true or false")
    attack = raw.get("attack")
    if attack is not None and (not isinstance(attack, str) or not attack.strip()):
        raise RuleError(f"rule {rule_id}: 'attack' must be a non-empty string")
    detects = raw.get("detects", "")
    if not isinstance(detects, str):
        raise RuleError(f"rule {rule_id}: 'detects' must be a string")
    false_positives = raw.get("false_positives", "")
    if not isinstance(false_positives, str):
        raise RuleError(f"rule {rule_id}: 'false_positives' must be a string")
    return Rule(
        id=rule_id,
        name=str(raw["name"]).strip(),
        description=" ".join(str(raw["description"]).split()),
        severity=severity,
        tags=tuple(tags),
        steps=steps,
        within=float(within),
        cross_thread=cross_thread,
        attack=attack.strip() if attack is not None else None,
        detects=detects,
        false_positives=false_positives,
    )


def parse_rules(data: Any, source: str = "<rules>") -> list[Rule]:
    """Validate a loaded YAML document and return rules."""
    if not isinstance(data, dict):
        raise RuleError(f"{source}: top level must be a mapping")
    if data.get("version") != 1:
        raise RuleError(f"{source}: unsupported rule file version (expected 1)")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise RuleError(f"{source}: 'rules' must be a non-empty list")
    rules = [_parse_rule(raw, position + 1) for position, raw in enumerate(raw_rules)]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"{source}: duplicate rule id '{rule.id}'")
        seen.add(rule.id)
    return rules


def find_rule(rules: list[Rule], rule_id: str) -> Rule:
    """Return one rule by id or raise RuleError."""
    for rule in rules:
        if rule.id == rule_id:
            return rule
    raise RuleError(f"unknown rule id '{rule_id}'")


def matches_step(event: Event, step: Step, captures: dict[str, str]) -> bool:
    """Return True when an event satisfies every condition of a step."""
    if event.syscall not in step.syscalls:
        return False
    return all(_matches_condition(event, condition, captures) for condition in step.conditions)


def _matches_condition(event: Event, condition: Condition, captures: dict[str, str]) -> bool:
    value = event.get(condition.field)
    if condition.op == "present":
        present = value is not None
        return present is condition.value
    if condition.op == "from":
        if value is None:
            return False
        return str(value) == captures.get(str(condition.value))

    if condition.op == "glob":
        if not isinstance(value, str):
            return False
        return any(fnmatch.fnmatchcase(value, pattern) for pattern in condition.value)
    if condition.op == "not_glob":
        if not isinstance(value, str):
            return False
        return not any(fnmatch.fnmatchcase(value, pattern) for pattern in condition.value)
    if condition.op == "regex":
        if not isinstance(value, str):
            return False
        return re.search(str(condition.value), value) is not None
    if condition.op == "equals":
        return str(value) == str(condition.value)
    if condition.op in {"has_all", "has_any"}:
        if not isinstance(value, list):
            return False
        words = {str(item) for item in value}
        wanted = {str(item) for item in condition.value}
        if condition.op == "has_all":
            return wanted.issubset(words)
        return bool(words & wanted)
    if condition.op == "not":
        if not isinstance(value, list):
            return True
        words = {str(item) for item in value}
        return not words & {str(item) for item in condition.value}
    if condition.op in {"in", "not_in"}:
        contained = value in condition.value
        if condition.op == "in":
            return contained
        return value is not None and not contained
    if condition.op == "any_bits":
        if not isinstance(value, int):
            return False
        return any(value & int(mask) for mask in condition.value)
    if condition.op == "contains":
        needles = [str(item) for item in condition.value]
        if isinstance(value, list):
            return any(needle in str(item) for needle in needles for item in value)
        if isinstance(value, str):
            return any(needle in value for needle in needles)
        return False
    return False


def rule_targets(rule: Rule) -> list[str]:
    """Return the syscalls a rule looks at, for display."""
    names: list[str] = []
    for step in rule.steps:
        for name in step.syscalls:
            if name not in names:
                names.append(name)
    return names


def describe_rule(rule: Rule) -> str:
    """One-line description for ``--list-rules``."""
    chain = " -> ".join("|".join(step.syscalls) for step in rule.steps)
    window = f", within {rule.within:g}s" if rule.is_sequence else ""
    return f"{rule.id}  {rule.severity:<6} {rule.name}  [{chain}{window}]"
