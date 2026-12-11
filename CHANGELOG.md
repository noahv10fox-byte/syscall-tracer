# Changelog

## [0.2.1] - 2026-12-11

### Added

- Rules ST-017 (systemd unit or drop-in opened for writing) and ST-018
  (`LD_PRELOAD=` in the `execve`/`execveat` environment), with one trace per
  rule.
- Parser warnings for unknown, unfinished and resumed lines. The CLI reports
  them in text and JSON instead of dropping them silently.
- Per-process chains: findings in time order with a short narrative, in the
  text `Chains` section and the JSON `chains` field.
- JSON Schema for the report in `schema/report.schema.json`, checked by a test.
- Fuzz test with 2,000 random, mutated and valid parser lines.
- Text snapshots for the clean and intrusion example reports.

### Changed

- Process score: one isolated finding counts 75%, so a single event does not
  rank a process as a full intrusion.
- Coverage gate raised to 90%; the suite is at 92%.
- CI runs `mypy --strict` on the parser and engine, and Python 3.12 tests with
  `-X dev`.

### Fixed

- `tkill` read the PID from the signal argument; it now reads the first
  argument.
- The CLI no longer crashes with `TraceError` on an auditd log without usable
  `type=SYSCALL` records; it exits with code 2.

## [0.2.0] - 2026-12-11

### Added

- aarch64 syscall table for auditd input, next to the x86_64 table.
- Warning in text and JSON output when an auditd record uses an architecture
  outside the bundled tables. The syscall keeps the `syscall_<n>` name.
- Real `strace -f -o` traces in CI: a clean command must give no findings, and a
  provoked command must give `ST-001` and `ST-006`. The test skips only when
  strace is not available.
- Streaming parser: strace input is read line by line and is not loaded into
  memory as a whole.
- `analyze -` reads the trace from stdin.
- `--max-events N` limit (default 2,000,000, `0` = no limit). A longer trace is
  cut with a warning and exit code 2.
- 200,000-line generated trace test with a time and memory budget.

### Changed

- strace output without `-tt` is accepted. Line order gives the event time.

## [0.1.0] - 2026-12-10

### Added

- `syscall-tracer analyze <trace>` with `--format text|json`.
- Declarative YAML rule engine with 16 behavior rules, sliding time windows and
  argument conditions.
- strace `-f -tt -y` parser and auditd `type=SYSCALL` parser.
- Per-process score and per-thread grouping.
- `--list-rules` and `--only-rule ID`.
- Test suite with one trace per rule, a clean trace and a multi-behavior trace.
- CI on Python 3.10, 3.11 and 3.12 for Ubuntu 22.04 and 24.04.

[0.2.1]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.2.1
[0.2.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.1.0
