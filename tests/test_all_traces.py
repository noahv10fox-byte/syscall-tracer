"""Every trace in tests/traces/ must analyze without crashing."""

from __future__ import annotations

import pytest

from syscall_tracer.cli import main
from tests.helpers import TRACES

DOCUMENTED_EXIT_CODES = {0, 1, 2}


def test_every_trace_returns_a_documented_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    traces = sorted(TRACES.glob("*.trace"))
    assert traces
    for trace in traces:
        code = main(["analyze", str(trace)])
        assert code in DOCUMENTED_EXIT_CODES, f"{trace.name}: exit {code}"
        capsys.readouterr()
