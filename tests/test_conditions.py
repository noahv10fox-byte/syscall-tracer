"""Condition operators must match only the values the rule asks for."""

from __future__ import annotations

from typing import Any

import pytest

from syscall_tracer.model import Event
from syscall_tracer.rules import Condition, Step, matches_step


def make_event(**args: Any) -> Event:
    return Event(index=0, timestamp=0.0, pid=1, tid=1, syscall="openat", args=args, raw="raw")


@pytest.mark.parametrize(
    ("op", "condition", "value", "expected"),
    [
        ("not_glob", ["/tmp/*"], "/etc/passwd", True),
        ("not_glob", ["/tmp/*"], "/tmp/x", False),
        ("regex", "shadow", "/etc/shadow", True),
        ("regex", "shadow", 5, False),
        ("equals", "/etc/shadow", "/etc/shadow", True),
        ("equals", "/etc/shadow", "/etc/passwd", False),
        ("has_all", ["a", "b"], ["a"], False),
        ("has_any", ["a"], ["b"], False),
        ("not", ["a"], "not-a-list", True),
        ("not", ["a"], ["b"], True),
        ("in", [1, 2], 2, True),
        ("not_in", ["x"], "y", True),
        ("not_in", ["x"], None, False),
        ("any_bits", [2], 1, False),
        ("any_bits", [2], "nope", False),
        ("contains", ["sh"], ["bash", "-c"], True),
        ("contains", ["z"], ["a"], False),
        ("contains", ["z"], 5, False),
        ("present", True, None, False),
        ("present", False, None, True),
        ("bogus", "x", "/etc/shadow", False),
    ],
)
def test_condition_operators(op: str, condition: Any, value: Any, expected: bool) -> None:
    step = Step(("openat",), (Condition("path", op, condition),))
    assert matches_step(make_event(path=value), step, {}) is expected


def test_from_needs_a_captured_value() -> None:
    step = Step(("openat",), (Condition("path", "from", "staged"),))
    assert not matches_step(make_event(path="/tmp/x"), step, {})
    assert not matches_step(make_event(path="/tmp/x"), step, {"staged": "/tmp/y"})
    assert matches_step(make_event(path="/tmp/x"), step, {"staged": "/tmp/x"})
