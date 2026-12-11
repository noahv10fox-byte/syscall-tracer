"""Large generated trace: the run must finish and stay within a memory budget."""

from __future__ import annotations

import ctypes
import json
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from syscall_tracer.cli import main

LINES = 200_000
BLOCKS = LINES // 4
MAX_SECONDS = 180.0
MAX_PEAK_BYTES = 128 * 1024 * 1024


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _peak_memory_bytes() -> int:
    """Peak resident memory for this process, without per-allocation tracing."""
    if sys.platform.startswith("linux"):
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    if sys.platform == "win32":
        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        ok = psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        )
        if not ok:
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.PeakWorkingSetSize)
    raise pytest.skip("no peak memory API for this platform")


def _write_trace(path: Path) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for index in range(BLOCKS):
            stamp = 1_700_000_000.0 + index * 0.001
            name = f"/tmp/syscall-tracer-large/f{index}.txt"
            handle.write(
                f'4242  {stamp:.6f} openat(AT_FDCWD, "{name}", '
                f"O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3<{name}>\n"
            )
            handle.write(f'4242  {stamp + 0.0001:.6f} write(3<{name}>, "data", 4) = 4\n')
            handle.write(f"4242  {stamp + 0.0002:.6f} close(3) = 0\n")
            handle.write(f'4242  {stamp + 0.0003:.6f} chmod("{name}", 0644) = 0\n')


def test_large_trace_finishes_with_bounded_memory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "large.trace"
    _write_trace(path)
    with path.open(encoding="utf-8") as handle:
        assert sum(1 for _ in handle) == LINES

    started = time.perf_counter()
    code = main(["analyze", str(path), "--format", "json"])
    elapsed = time.perf_counter() - started
    peak = _peak_memory_bytes()

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["summary"]["events"] == LINES
    assert payload["summary"]["findings"] == 0
    assert elapsed < MAX_SECONDS, f"analysis took {elapsed:.1f}s"
    assert peak < MAX_PEAK_BYTES, f"peak memory was {peak / (1024 * 1024):.1f} MB"
