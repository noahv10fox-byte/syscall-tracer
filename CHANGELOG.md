# Changelog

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

[0.1.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.1.0
