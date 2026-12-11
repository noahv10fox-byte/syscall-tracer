# syscall-tracer

Defensive analysis for Linux syscall traces. Give it an `strace -f -tt -y` log
(or a simple auditd log) and it tells you which process behaved like malware:
credential reads, persistence writes, shells, odd outbound connections,
SUID changes, self-copies, process injection, log deletion and service installs.

It is built for incident responders and sysadmins who already have a trace and
need a fast, repeatable first pass. It is not an EDR, it does not hook the kernel
and it does not block anything. It reads a file and reports evidence.

- Python 3.10+, standard library plus PyYAML.
- 16 declarative YAML rules with argument conditions and time windows.
- Sliding-window engine, per-process score, per-thread grouping.
- Exit code that fits a shell script or CI job.
- One trace per rule in the test suite, plus clean and multi-behavior traces.

## Install

```console
python -m pip install -e .
```

For development:

```console
python -m pip install -e ".[dev]"
```

## Quick start

Capture a trace (root is needed for other users' processes):

```console
strace -f -tt -y -o trace.log -s 256 ./suspect
```

Analyze it:

```console
syscall-tracer analyze trace.log
syscall-tracer analyze trace.log --format json
syscall-tracer analyze trace.log --only-rule ST-008
cat trace.log | syscall-tracer analyze -
syscall-tracer --list-rules
```

The parser reads the trace line by line, so a large file is not loaded into
memory. `analyze -` reads from stdin. `--max-events N` stops after N events
(default 2000000, `0` means no limit) and prints a warning; the exit code is
then 2 because the result is incomplete.

Exit codes:

| Code | Meaning |
| ---- | ------- |
| 0 | No findings, or findings below high severity |
| 1 | At least one high-severity finding |
| 2 | Trace or rule file cannot be read, has no parsable syscall events, or was truncated by `--max-events` |

Only high findings set exit code 1 on purpose. Medium and low findings still
appear in the report and in the process score.

## Example

Input: [`examples/suspicious.trace`](examples/suspicious.trace) (9 events, one
process, two threads; a thread reads `/proc/<pid>/mem` after the main thread
writes a cron job, changes permissions, connects to port 4444 and deletes a log).

```console
$ syscall-tracer analyze examples/suspicious.trace
syscall-tracer 0.2.0
Trace:   examples/suspicious.trace (strace)
Events:  9 | processes 1 | threads 2 | rules 16 | span 2023-11-14T23:03:20.050000Z -> 2023-11-14T23:03:20.800000Z
Findings: 9 (high 6, medium 3, low 0)

Findings
[HIGH  ] ST-001 Sensitive credential read | pid 4242 tid 4242 | 2023-11-14T23:03:20.100000Z
         paths=/etc/shadow
         4242  1700003000.100000 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 3</etc/shadow>

[HIGH  ] ST-002 Configuration write under /etc | pid 4242 tid 4242 | 2023-11-14T23:03:20.200000Z
         paths=/etc/cron.d/updater
         4242  1700003000.200000 openat(AT_FDCWD, "/etc/cron.d/updater", O_WRONLY|O_CREAT, 0644) = 4</etc/cron.d/updater>

[HIGH  ] ST-004 Cron or at job written | pid 4242 tid 4242 | 2023-11-14T23:03:20.200000Z
         paths=/etc/cron.d/updater
         4242  1700003000.200000 openat(AT_FDCWD, "/etc/cron.d/updater", O_WRONLY|O_CREAT, 0644) = 4</etc/cron.d/updater>

[MEDIUM] ST-009 SUID or SGID bit set | pid 4242 tid 4242 | 2023-11-14T23:03:20.300000Z
         paths=/tmp/.k
         4242  1700003000.300000 chmod("/tmp/.k", 04755) = 0

[MEDIUM] ST-007 Outbound connection to an unusual port | pid 4242 tid 4242 | 2023-11-14T23:03:20.500000Z
         ports=4444
         4242  1700003000.500000 connect(5, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("203.0.113.9")}, 16) = 0

[HIGH  ] ST-008 Outbound connection to a known C2 port | pid 4242 tid 4242 | 2023-11-14T23:03:20.500000Z
         ports=4444
         4242  1700003000.500000 connect(5, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("203.0.113.9")}, 16) = 0

[HIGH  ] ST-013 Log or shell history deletion | pid 4242 tid 4242 | 2023-11-14T23:03:20.600000Z
         paths=/var/log/syslog
         4242  1700003000.600000 unlink("/var/log/syslog") = 0

[MEDIUM] ST-006 Shell spawned with a command | pid 4242 tid 4242 | 2023-11-14T23:03:20.700000Z
         paths=/bin/sh
         4242  1700003000.700000 execve("/bin/sh", ["/bin/sh", "-c", "echo pwned"], 0x7ffd3a1b2c30) = 0

[HIGH  ] ST-012 Write to another process memory | pid 4242 tid 4243 | 2023-11-14T23:03:20.800000Z
         paths=/proc/4242/mem
         4243  1700003000.800000 openat(AT_FDCWD, "/proc/4242/mem", O_RDWR) = 6</proc/4242/mem>

Process scores
  pid 4242    score 100/100 [high] findings 9 rules ST-001,ST-002,ST-004,ST-006,ST-007,ST-008,ST-009,ST-012,ST-013
```

`--format json` returns the same data as a document with `summary`,
`findings` and `processes`:

```json
{
  "tool": "syscall-tracer",
  "trace": "examples/suspicious.trace",
  "format": "strace",
  "summary": {
    "events": 9,
    "processes": 1,
    "threads": 2,
    "rules_loaded": 16,
    "findings": 9,
    "high": 6,
    "medium": 3,
    "low": 0,
    "max_score": 100,
    "start": "2023-11-14T23:03:20.050000Z",
    "end": "2023-11-14T23:03:20.800000Z"
  },
  "findings": [
    {
      "rule_id": "ST-001",
      "rule_name": "Sensitive credential read",
      "severity": "high",
      "pid": 4242,
      "tid": 4242,
      "start": "2023-11-14T23:03:20.100000Z",
      "end": "2023-11-14T23:03:20.100000Z",
      "start_seconds": 1700003000.1,
      "end_seconds": 1700003000.1,
      "duration_seconds": 0.0,
      "score": 40,
      "evidence": [
        "4242  1700003000.100000 openat(AT_FDCWD, \"/etc/shadow\", O_RDONLY) = 3</etc/shadow>"
      ],
      "paths": ["/etc/shadow"]
    }
  ],
  "processes": [
    {
      "pid": 4242,
      "tids": [4242, 4243],
      "score": 100,
      "severity": "high",
      "findings": 9,
      "rules": ["ST-001", "ST-002", "ST-004", "ST-006", "ST-007", "ST-008", "ST-009", "ST-012", "ST-013"]
    }
  ]
}
```

The real JSON document has all findings; this excerpt is shortened to keep the
README readable.

## Rules

Rules live in
[`src/syscall_tracer/rules/syscall_rules.yaml`](src/syscall_tracer/rules/syscall_rules.yaml).
Pass `--rules path.yaml` to use another file. `--list-rules` prints the loaded
set and `--only-rule ID` runs one rule at a time (repeat the flag for several).

| ID | Detects | Typical false positives |
| --- | --- | --- |
| ST-001 | Read of `/etc/shadow`, SSH/AWS/Docker/Kube credentials or `authorized_keys` | Backup tools and admin sessions that read `/etc/shadow`; apps that read their own token |
| ST-002 | Write, create or truncate a file under `/etc` | Package managers, editors and config management that write `/etc` |
| ST-003 | Rename, link or symlink a file into `/etc` | Package upgrades and config tools that replace files |
| ST-004 | Cron table, cron drop-in or at job opened for writing | Installers and admin scripts that add jobs |
| ST-005 | `crontab` utility executed | Admin scripts and cron setup |
| ST-006 | Shell spawned with `-c` | Wrappers and build scripts that call `sh -c` |
| ST-007 | TCP connect to a port outside 22/53/80/123/443, not loopback | Services on custom ports; test labs |
| ST-008 | TCP connect to a known C2 port (1337, 4443, 4444, 6667, 9001, 9999, 12345, 31337) | Services and tests that use these ports |
| ST-009 | SUID or SGID bit set | Package installs and admin `chmod u+s` |
| ST-010 | File written under `/tmp`, `/dev/shm` or `/var/tmp`, then executed (30 s) | Build scripts and installers that stage in `/tmp` |
| ST-011 | `ptrace` attach, seize or write requests | Debuggers, profilers and container runtimes |
| ST-012 | `/proc/<pid>/mem` opened for writing | Debuggers and process inspection tools |
| ST-013 | Log file or shell history unlinked/truncated | Log rotation and cleanup scripts |
| ST-014 | `systemctl`/`update-rc.d`/`chkconfig`/`service` enable or start | Service install scripts |
| ST-015 | `/proc/self/exe` read, own binary opened, copy written (20 s) | Self-updating applications |
| ST-016 | `authorized_keys` opened for writing | Config management that adds deploy keys |
| ST-017 | systemd unit or drop-in opened for writing under `/etc/systemd`, `/lib/systemd` or `/usr/lib/systemd` | Package post-install scripts that write unit files |
| ST-018 | `execve`/`execveat` with `LD_PRELOAD=` in the environment | Profilers, GPU shims and wrappers that use `LD_PRELOAD` |

### Rule format

A single-event rule:

```yaml
- id: ST-008
  name: Outbound connection to a known C2 port
  description: Process connects to a port used by backdoors and botnets.
  severity: high
  tags: [command-and-control]
  match:
    syscall: [connect]
    args:
      port: {in: [1337, 4443, 4444]}
```

A sequence rule with a capture:

```yaml
- id: ST-010
  name: Drop and execute from a world-writable directory
  description: Process creates a file under /tmp and executes it.
  severity: high
  within: 30
  sequence:
    - syscall: [openat, open]
      args:
        path: {glob: ["/tmp/*", "/dev/shm/*"]}
        flags: {has_all: [O_CREAT]}
      capture: {path: staged}
    - syscall: [execve, execveat]
      args:
        path: {from: staged}
```

Supported argument conditions: `glob`, `not_glob`, `regex`, `equals`, `from`,
`has_all`, `has_any`, `not`, `in`, `not_in`, `any_bits`, `contains`, `present`.
A step can set `cross_thread: true` on the rule to match events from different
threads of the same process.

## How the engine works

1. The parser turns each syscall into an `Event` with `pid`, `tid`, time and
   normalized arguments (`path`, `flags`, `mode`, `port`, `ip`, `argv`, ...).
   `openat` paths are resolved with `AT_FDCWD`, `-y` directory fds and the fd map.
   With `strace -f`, `clone(CLONE_THREAD)` links a new thread id to its process.
2. Rules run in one pass over the event stream. Sequence rules keep partial
   matches per process and per thread and drop them when they leave `within`.
   The engine keeps only active partial matches and findings, not the events.
3. Each finding keeps its evidence lines. A process score is the sum of rule
   weights (high 40, medium 15, low 5) plus 5 per extra distinct rule, capped at
   100. Bands: 70+ high, 30+ medium, above 0 low.

## auditd input

`type=SYSCALL` records are accepted too. The parser groups records by audit id,
reads paths from `type=PATH`, argv from `type=EXECVE` and addresses from
`type=SOCKADDR` (IPv4 and IPv6). Syscall numbers are decoded with the bundled
x86_64 and aarch64 tables. An architecture outside those tables stays as
`syscall_<n>`, and the report prints a warning with the architecture id.

## Known limits

- The engine reads a file or stdin; it does not join a live trace.
- Memory grows with the number of findings and active partial matches, not with
  the number of lines. The default `--max-events 2000000` caps the work per run;
  a longer trace is cut with a warning and exit code 2.
- Heuristics can miss obfuscated behavior and can flag legitimate admin work.
  Treat findings as leads, not proof.
- auditd decodes syscall numbers only for x86_64 and aarch64. Other
  architectures appear as `syscall_<n>` and produce a warning.
- Thread to process grouping needs `clone(CLONE_THREAD)` in the trace. Without
  that line, each thread id looks like a separate process.
- Without `-y`, fd-relative paths stay relative and some path rules can miss.
- `strace -tt` clock-only traces have no date, so the report shows clock time.
- The real trace tests run strace on the CI runner. They check that the parser
  and the rules work on real output, but they do not replace a trace from a
  compromised machine.
- auditd support is best-effort: it needs `type=SYSCALL`, and it does not decode
  every syscall's arguments (only the ones the rules use). auditd records are
grouped by audit id, so an auditd trace is read into memory as a whole; the
line-by-line streaming applies to strace input.

## Development

```console
ruff check .
ruff format --check .
mypy src
pytest --cov=syscall_tracer --cov-fail-under=85
```

The suite has one trace per rule in `tests/traces/`, a clean trace that must
produce no findings, a multi-behavior trace, and parser/CLI/rule-validation
cases. `tests/test_real_traces.py` runs `strace -f -o` on a clean command and on
a provoked one, and skips only when strace is not installed.
`tests/test_large_trace.py` generates a 200,000-line trace and checks that the
run finishes within a time and memory budget. CI runs the four commands on
Python 3.10, 3.11 and 3.12, on Ubuntu 22.04 and Ubuntu 24.04, plus a real trace
job on Ubuntu 22.04.

## License

MIT. See [LICENSE](LICENSE).
