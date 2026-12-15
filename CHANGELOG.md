# Changelog

## [1.8.0] - 2026-12-15

### Added

- `analyze --fail-on LEVEL`: choose the severity that sets exit code 1.
  It accepts `none`, `1`-`4` or a Spanish or English severity name
  (`baja`, `media`, `alta`, `crítica`, `low`, `medium`, `high`,
  `critical`). The default is `high`, so the exit code without the flag
  does not change. `--fail-on none` never fails on findings, but a
  truncated trace still exits 2.
- Tests for each level, Spanish and numeric aliases, an invalid value,
  `--fail-on` with `--min-severity`, `--fail-on none` with a high trace
  and with a truncated trace.

### Changed

- Version bump to 1.8.0 in `pyproject.toml`,
  `src/syscall_tracer/__init__.py`, the README and the snapshots.
- The JSON report shape and `schema_version` are unchanged.

## [1.7.0] - 2026-12-15

### Added

- Campaigns: pids are grouped into process trees. A campaign has a
  root pid and all pids reachable from it through the clone/fork/
  vfork parent-child links. The text, markdown and HTML reports and
  the JSON payload include a `campaigns` array.

### Changed

- Version bump to 1.7.0 in `pyproject.toml`,
  `src/syscall_tracer/__init__.py`, the README and the snapshots.
- `schema_version` in JSON reports is now "1.3"; the report schema
  requires and defines the `campaigns` array.

## [1.6.0] - 2026-12-14

### Added

- New rule ST-031: a `setns` call with CLONE_NEWUSER, another route
  to escape the container view.

- Tests for ST-031: positive and negative `setns` lines, and several
  hits merged into one finding.

### Changed

- Version bump to 1.6.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- The parser now records `flags` for `setns` lines with more than two
  arguments.
- `summary.rules_loaded` is now 31.

## [1.5.0] - 2026-12-14

### Added

- New rule ST-030: a `mmap` with `PROT_EXEC` and `MAP_ANONYMOUS`,
  executable anonymous memory without a file on disk.

- Tests for ST-030: positive and negative `mmap` lines, and several
  hits merged into one finding.

### Changed

- Version bump to 1.5.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- The parser now records `prot` and `flags` for `mmap` lines.
- `summary.rules_loaded` is now 30.

## [1.4.0] - 2026-12-14

### Added

- New rule ST-029: `execve`/`execveat` of a binary that lives in /tmp,
  /var/tmp or /dev/shm.

### Changed

- Version bump to 1.4.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- `summary.rules_loaded` is now 29.

## [1.3.0] - 2026-12-14

### Changed

- Version bump to 1.3.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- `schema_version` in JSON reports is now "1.2"; process entries gained
  `children` and `parents`.

### Added

- Cross-process links: for `clone`, `fork` and `vfork` without `CLONE_THREAD`,
  the child pid is recorded from the syscall return. Each process lists its
  children, and each child process lists its parents.

## [1.2.0] - 2026-12-14

### Changed

- Version bump to 1.2.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- Findings are deduplicated: a rule that matches several events in the same
  process is reported once, and the merged finding keeps all matching
  evidence lines (start is the first event time, end the last).
- `schema_version` in JSON reports is now "1.1"; the compare payload uses
  the same version.

### Added

- Tests for the deduplication and the boundary cases: empty trace, a rule
  that matches several times, a process without children, a malformed line.

## [1.1.0] - 2026-12-13

### Added

- Version bump to 1.1.0 in `pyproject.toml`, `src/syscall_tracer/__init__.py`,
  the README and the snapshots.
- Four new rules, each with an example trace in `tests/traces/`:
  - ST-025: `ptrace` with `PTRACE_TRACEME` (anti-debug).
  - ST-026: `unlink` of the own binary in execution.
  - ST-027: read of `/proc/self/maps` or `/proc/<pid>/status` with
    `O_RDONLY`.
  - ST-028: `memfd_create` followed by `fexecve` on that descriptor.
- `fexecve` now exposes its file descriptor argument to the rule engine.
- Test that two distinct rules can fire in the same trace and that the
  report orders findings by severity, not by order of appearance.

### Changed

- Findings in the report (JSON and text) are ordered by severity first,
  then by order of appearance.
- The JSON golden for `tests/traces/multi.trace` is regenerated:
  `summary.rules_loaded` is 28 instead of 24. Keys, types and values
  otherwise unchanged.

### Stability

- The JSON contract stays as is: keys, types and values are frozen by
  `tests/test_json_contract.py`.

## [1.0.0] - 2026-12-13

### Added

- Version contract freeze: the CLI and the JSON output are now guaranteed not
  to break in 1.0.0.
- JSON contract test: `tests/test_json_contract.py` compares the JSON
  report of `tests/traces/multi.trace` against the golden file
  `tests/golden/json_contract.json` (keys, types and values).
- `--version` test: it must print the real version.
- Exit code tests: 0 without high or critical findings, 1 with them,
  2 for usage errors.
- Test that runs `analyze` on every trace in `tests/traces/` and fails on
  a crash or an undocumented exit code.

### Stability

- The JSON output is stable since 1.0.0: existing keys, types and values
  are frozen by the golden test. New fields are added without breaking
  the contract.

## [0.9.0] - 2026-12-13

### Added

- `rules --format markdown`: prints the rules as a markdown table
  (ID, Severity, Detects, Typical false positives), ready to paste in the
  README.
- `--only-rule` now also accepts a comma-separated list and glob
  patterns (for example `ST-0*` or `ST-001,ST-002`). An unknown id
  still fails with exit code 2.
- Two new traces: `tests/traces/unknown_syscalls.trace` (auditd
  syscalls missing from the x86_64/aarch64 tables; reported as
  `syscall_<n>`) and `tests/traces/same_timestamp.trace` (all
  events share one timestamp).

### Changed

- Version bumped to 0.9.0.

## [0.8.0] - 2026-12-13

### Added

- `compare <viejo> <nuevo>` subcommand: compares two traces of the same
  binary and lists only the rules that appear, the rules that disappear,
  and the rules whose severity goes up. `--format json` writes a payload
  (with `schema_version`) validated against `schema/compare.schema.json`.
  Exit codes: 0 if there are no differences, 1 if there are, 2 if a
  trace cannot be read or has a malformed line.
- Hand-made traces for the compare tests: `tests/traces/compare_clean.trace`,
  `tests/traces/compare_rule.trace` and `tests/traces/compare_same.trace`.
- `schema/compare.schema.json` describing the compare JSON output.

### Changed

- Version bumped to 0.8.0.

## [0.7.0] - 2026-12-12

### Added

- SARIF 2.1.0 rule metadata: each rule descriptor now includes its severity
  (via `defaultConfiguration.level`) and a `help` text, and each finding
  carries its location in the trace (artifactLocation.uri). The SARIF
  output is validated against the published schema in tests.
- A `sarif` job in the CI workflow that generates the SARIF from
  `examples/intrusion.trace` and uploads it to code scanning with
  `github/codeql-action/upload-sarif@v4`.
- `baseline` subcommand: `syscall-tracer baseline <trace> --write-baseline FILE`
  writes the current JSON report to FILE.
- Two new bundled rules: ST-023 Proc sys kernel write
  (`open`/`openat`/`openat2` on a path under `/proc/sys/kernel` with write
  flags) and ST-024 LD_PRELOAD library load
  (`setenv("LD_PRELOAD", ...)` followed by `execve` within 30 seconds),
  with synthetic traces and ficha entries in `docs/rules.md`.

### Changed

- Version bumped to 0.7.0.
- Parser support for `setenv` arguments (`name` and `value`).
- Rule count assertions updated from 22 to 24.

## [0.6.0] - 2026-12-12

### Added

- Four new bundled rules: ST-019 kernel-module-load
  (`init_module`/`finit_module`), ST-020 ptrace-inject
  (`PTRACE_POKETEXT`/`PTRACE_SETREGS` against another pid), ST-021 memfd-exec
  (`memfd_create` followed by `execveat` on that fd within 30 seconds) and
  ST-022 namespace-escape (`unshare` with `CLONE_NEWUSER` followed by a
  `mount` over `/proc` within 30 seconds).
- `--format html`: a one-page HTML report with the summary, the findings
  table and the rule details for each finding.
- Synthetic trace tests for each new rule (positive, negative and
  boundary cases) and rule ficha entries in `docs/rules.md`.
- Bench: `bench/run_bench.py` parses and analyzes a synthetic trace with
  1,000,000 syscalls; results are in `bench/RESULTS.md`.

### Changed

- Version bumped to 0.6.0.
- Parser support for `init_module`, `finit_module`, `unshare`, `setns`,
  `mount` and `memfd_create` arguments.

## [0.5.0] - 2026-12-12

### Added

- `--format markdown` now prints one findings table with the rule, severity,
  process and ATT&CK technique, after the summary.
- `diff <antiguo.json> <nuevo.json>`: compare two JSON reports and list the
  rules that appear or disappear.

## [0.4.0] - 2026-12-11

### Added

- `--baseline <file.json>`: compare with a previous JSON report and only
  show the findings that are new (matched by rule id and process). The
  summary gains `baseline_removed` with the number of findings that are
  gone compared to the baseline.
- `.github/workflows/scan.yml`: run the tool on `examples/intrusion.trace`,
  upload the SARIF with `github/codeql-action/upload-sarif` and stay green.
- SARIF tests for the rare paths: no findings, an unknown severity (falls
  back to the `warning` level) and an empty trace.

### Changed

- Version bumped to 0.4.0.
- Coverage gate raised to 94%.

## [0.3.0] - 2026-12-11

### Added

- `--format markdown`: a short report with a findings table per process and
  one chain per process.
- `--min-severity` accepts numbers 1-4 and the names baja, media, alta,
  crítica, low, medium, high; it filters findings before scores and
  chains.
- Fourth severity `critical` (weight 60); the 18 original rules keep low,
  medium and high.
- `schema_version` ("1.0") in JSON reports; the JSON schema allows
  `critical` in findings and summary.
- docs/rules.md: rule guide with fields, conditions, windows and a complete
  example checked by a test.
- CI matrix on Python 3.11, 3.12 and 3.13 for Ubuntu 22.04 and 24.04;
  CodeQL workflow; dependabot stays.
- README "Ejemplo real" section with real output, limits and what the rules
  do not cover.
- py.typed declared as package data; tests check that the pyproject,
  package and schema versions agree.
- AGENTS.md updated with commands, Python 3.11+ and the coverage gate.
- `--format sarif`: SARIF 2.1.0 output. It declares one rule per each of the
  18 rules, maps each severity to a SARIF level (critical and high to `error`,
  medium to `warning`, low to `note`), and puts the trace location in each
  result `locations`. The output validates against `schema/sarif-2.1.0.json`.
- `syscall-tracer rules` command: lists the 18 rules with id, severity, ATT&CK
  tactic and a phrase of what each detects. Rules can declare an `attack`
  field with the ATT&CK tactic.

### Changed

- Coverage gate raised to 93%; the suite is at 93.73%.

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

[0.5.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.5.0
[0.4.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.4.0
[0.3.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.3.0
[0.2.1]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.2.1
[0.2.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/syscall-tracer/releases/tag/v0.1.0
