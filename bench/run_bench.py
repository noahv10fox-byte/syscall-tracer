"""Benchmark: parse and analyze a synthetic trace with 1,000,000 syscalls."""

from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from syscall_tracer.engine import analyze  # noqa: E402
from syscall_tracer.parser import ParseStats, iter_trace  # noqa: E402
from syscall_tracer.rules import load_rules  # noqa: E402

TOTAL = 1_000_000
TRACE_PATH = Path(__file__).resolve().parent / "trace_1m.log"
RESULTS_PATH = Path(__file__).resolve().parent / "RESULTS.md"

SYNOPS = [
    'read(0, "data", 16) = 16',
    'write(1, "data", 16) = 16',
    'openat(AT_FDCWD, "/usr/share/doc", O_RDONLY) = 3',
    "close(3) = 0",
    "getuid() = 0",
    "lseek(0, 0, SEEK_CUR) = 0",
    "fstat(0) = 0",
    "mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0",
]


def trace_line(index: int) -> str:
    seconds = 1700000000 + index // 1000
    micros = (index % 1000) * 1000
    timestamp = f"{seconds}.{micros:06d}"
    return f"4242 {timestamp} {SYNOPS[index % len(SYNOPS)]}"


def generate_trace(path: Path, total: int = TOTAL) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for index in range(total):
            handle.write(trace_line(index) + "\n")


def count_events(path: Path) -> int:
    stats = ParseStats()
    _fmt, events = iter_trace(path, stats)
    count = 0
    for _ in events:
        count += 1
    return count


def analyze_once(path: Path, rules: list) -> tuple[int, int]:
    stats = ParseStats()
    fmt, events = iter_trace(path, stats)
    analysis = analyze(events, fmt, str(path), rules)
    return analysis.event_count, len(analysis.findings)


def measure_parse(path: Path) -> tuple[float, int, int]:
    start = time.perf_counter()
    count = count_events(path)
    elapsed = time.perf_counter() - start
    tracemalloc.start()
    count_again = count_events(path)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert count_again == count
    return elapsed, count, peak // 1024


def measure_analyze(path: Path, rules: list) -> tuple[float, int, int, int]:
    start = time.perf_counter()
    event_count, finding_count = analyze_once(path, rules)
    elapsed = time.perf_counter() - start
    tracemalloc.start()
    event_count_again, finding_count_again = analyze_once(path, rules)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert event_count_again == event_count
    assert finding_count_again == finding_count
    return elapsed, event_count, finding_count, peak // 1024


def write_results(
    parse_time: float,
    parse_events: int,
    parse_rss: int,
    analyze_time: float,
    analyze_events: int,
    analyze_findings: int,
    analyze_rss: int,
) -> None:
    lines = []
    lines.append("# Bench results")
    lines.append("")
    display_path = TRACE_PATH.relative_to(TRACE_PATH.parent.parent).as_posix()
    lines.append("Synthetic trace: " + display_path)
    lines.append("")
    lines.append("Total syscalls in the trace: " + str(TOTAL))
    lines.append("")
    lines.append("## Timings")
    lines.append("")
    lines.append("| Paso | Eventos | Tiempo (s) | Memoria máxima (tracemalloc, KB) |")
    lines.append("|---|---|---|---|")
    lines.append(f"| Parseo | {parse_events} | {parse_time:.3f} | {parse_rss} |")
    lines.append(f"| Análisis | {analyze_events} | {analyze_time:.3f} | {analyze_rss} |")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append(
        "El límite por defecto de --max-events (2000000) no se persigue: "
        f"la traza tiene {TOTAL} syscalls, por lo que el análisis no se trunca."
    )
    lines.append("")
    RESULTS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    generate_trace(TRACE_PATH)
    rules = load_rules()
    parse_time, parse_events, parse_rss = measure_parse(TRACE_PATH)
    analyze_time, analyze_events, analyze_findings, analyze_rss = measure_analyze(TRACE_PATH, rules)
    write_results(
        parse_time,
        parse_events,
        parse_rss,
        analyze_time,
        analyze_events,
        analyze_findings,
        analyze_rss,
    )
    print(f"parse: {parse_time:.3f}s, {parse_events} events, peak {parse_rss} KB")
    print(
        f"analyze: {analyze_time:.3f}s, {analyze_events} events, "
        f"{analyze_findings} findings, peak {analyze_rss} KB"
    )
    print("results written to " + str(RESULTS_PATH))


if __name__ == "__main__":
    main()
