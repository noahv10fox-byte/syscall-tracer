"""End-to-end tests that run strace on this machine.

The tests skip only when strace is not installed. CI has a dedicated
ubuntu-22.04 job that installs strace and runs this file.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from syscall_tracer.cli import main

STRACE = shutil.which("strace")

pytestmark = pytest.mark.skipif(
    STRACE is None or sys.platform != "linux",
    reason="needs a Linux strace (the Cygwin strace cannot trace native processes)",
)


def _trace(tmp_path: Path, name: str, code: str) -> Path:
    trace = tmp_path / f"{name}.log"
    completed = subprocess.run(
        [str(STRACE), "-f", "-o", str(trace), sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if completed.returncode != 0:
        pytest.fail(f"strace run failed: {completed.stderr}")
    if not trace.exists() or trace.stat().st_size == 0:
        pytest.fail("strace produced an empty trace")
    return trace


def test_real_clean_trace_has_no_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "clean.txt"
    trace = _trace(tmp_path, "clean", f"open({str(target)!r}, 'w').close()")
    code = main(["analyze", str(trace), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["summary"]["findings"] == 0
    assert payload["summary"]["events"] > 0


def test_real_provoked_trace_finds_patterns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    program = (
        "import os\n"
        "try:\n"
        "    open('/etc/shadow').read()\n"
        "except OSError:\n"
        "    pass\n"
        "os.execv('/bin/sh', ['/bin/sh', '-c', 'true'])\n"
    )
    trace = _trace(tmp_path, "provoked", program)
    code = main(["analyze", str(trace), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    fired = {finding["rule_id"] for finding in payload["findings"]}
    assert "ST-001" in fired, f"credential read not detected: {sorted(fired)}"
    if "ST-006" not in fired:
        exec_lines = [
            line for line in trace.read_text(errors="replace").splitlines() if "execve" in line
        ][:5]
        pytest.fail(f"shell exec not detected: {sorted(fired)}; execve lines: {exec_lines}")
