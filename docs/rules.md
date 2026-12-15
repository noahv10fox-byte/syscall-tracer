# Writing a rule

Rules are YAML. The bundled set is in
[`src/syscall_tracer/rules/syscall_rules.yaml`](../src/syscall_tracer/rules/syscall_rules.yaml).
Use `--rules path.yaml` to load your own file:

```console
syscall-tracer analyze trace.log --rules my-rules.yaml
```

A broken rule file stops the run with exit code 2 and an error message.

## File shape

```yaml
version: 1
rules:
  - id: EX-001
    name: Short name
    description: One or two sentences about the behavior.
    severity: high
    tags: [persistence]
    match:
      syscall: openat
```

`version` must be `1`. `rules` must be a non-empty list. Rule IDs must be
unique.

## Rule fields

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Stable ID, for example `EX-001`. |
| `name` | yes | Short name shown in the report. |
| `description` | yes | What the rule detects, in one or two sentences. |
| `severity` | yes | `low`, `medium`, `high` or `critical`. |
| `tags` | no | List of strings, for example `[persistence, execution]`. |
| `match` | one of | One syscall step. |
| `sequence` | one of | Two or more steps that must happen in order. |
| `within` | no | Time window in seconds for a sequence. `0` means no limit. |
| `cross_thread` | no | `true` lets the steps match across threads of one process. Default `false`. |
| `detects` | no | Short phrase of what the rule detects; used by `rules --format markdown`. |
| `false_positives` | no | Typical false positives; used by `rules --format markdown`. |

Use `match` or `sequence`, not both.

## A step

```yaml
syscall: [open, openat, openat2, creat]
args:
  path:
    glob: ["/etc/*"]
  flags:
    has_any: [O_WRONLY, O_RDWR, O_CREAT]
```

`syscall` is a name or a list of names. `args` maps a normalized argument to a
condition. The parser supplies `path`, `path2`, `flags`, `mode`, `port`, `ip`,
`argv`, `env`, `fd`, `fd_path`, `request`, `target_pid`, `family`, `unix_path`
and a few more.

## Conditions

| Operator | Value | True when |
| --- | --- | --- |
| `glob` | string or list | The value matches one pattern. |
| `not_glob` | string or list | The value matches no pattern. |
| `regex` | string | The pattern matches part of the value. |
| `equals` | any | The value equals the given value. |
| `in` | list | The value is in the list. |
| `not_in` | list | The value is not in the list. |
| `has_all` | list | The list value contains every item. |
| `has_any` | list | The list value contains at least one item. |
| `not` | list | The list value contains none of the items. |
| `any_bits` | int or list | The integer value has any of the bits. |
| `contains` | string or list | A string value or a list item contains one of the strings. |
| `present` | bool | The argument exists (`true`) or does not exist (`false`). |
| `from` | capture name | The value equals the value saved by an earlier step. |

A plain string or a list of strings is a shortcut for `glob`.

## Sequences and captures

A sequence needs at least two steps. Save a value with `capture`, then compare
it later with `from`:

```yaml
sequence:
  - syscall: openat
    args:
      path:
        glob: ["/tmp/*"]
    capture:
      path: staged
  - syscall: execve
    args:
      path:
        from: staged
```

`within` limits the time between the first and the last step:

```yaml
within: 30
```

The engine keeps only the latest 256 partial matches for each rule, process and
thread.

## Full example

This rule reports a script written under a web root and then executed within
one minute.

<!-- rules-example-start -->
```yaml
version: 1
rules:
  - id: EX-001
    name: Web script written and executed
    description: >-
      Process writes a script under a web root and then executes that same file
      within one minute.
    severity: high
    tags: [persistence, execution]
    within: 60
    sequence:
      - syscall: [open, openat, openat2, creat]
        args:
          path:
            glob: ["/var/www/*", "/srv/www/*"]
          flags:
            has_any: [O_WRONLY, O_RDWR, O_CREAT]
        capture:
          path: staged
      - syscall: [execve, execveat]
        args:
          path:
            from: staged
```
<!-- rules-example-end -->

Check the rule file before a run:

```console
syscall-tracer analyze examples/clean.trace --rules my-rules.yaml --list-rules
```

`--list-rules` validates the file and prints the loaded rules.

## Finding deduplication

A rule that matches several events in the same process is reported once:
the merged finding keeps all matching evidence lines, from the first to the
last event.

## Process links

For `clone`, `fork` and `vfork` without `CLONE_THREAD`, the child pid is
recorded from the syscall return. Each process lists its `children`, and
each child process lists its `parents`.

## Campaigns

Pids are grouped into campaigns. A campaign has a root pid (a pid with
no parent link) and all pids reachable from it through the child
links. Each pid belongs to a campaign: a pid without links is a
campaign of its own.

## Bundled rule ficha

The bundled rules in
[`src/syscall_tracer/rules/syscall_rules.yaml`](../src/syscall_tracer/rules/syscall_rules.yaml)
each have this summary: what they detect, the ATT&CK technique, the known
false positives and an example trace.

### ST-019 - Kernel module load or unload (TA0003, high)

What it does: reports `init_module` or `finit_module` calls, a rare syscall
pair used to load or unload a kernel module.

ATT&CK: TA0003 (Persistence).

False positives known: none for normal system activity; the rule fires on
any process that calls these syscalls (the boot-process condition is not
checked in this simplified match).

Example trace:

```console
4242 1700000100.000000 init_module("/tmp/foo.ko") = 0
```

### ST-020 - ptrace memory or register injection (TA0005, high)

What it does: reports `ptrace` calls with `PTRACE_POKETEXT` or
`PTRACE_SETREGS` against a target pid, another process of the same host.

ATT&CK: TA0005 (Defense Evasion).

False positives known: `PTRACE_ATTACH` or `PTRACE_SEIZE` do not fire this
rule (ST-011 covers them).

Example trace:

```console
4242 1700000100.000000 ptrace(PTRACE_POKETEXT, 9876, addr, 1) = 0
```

### ST-021 - memfd executed (TA0002, high)

What it does: reports a `memfd_create` followed by an `execveat` on a file
under `/proc/self/fd` within 30 seconds, loading code from an anonymous file.

ATT&CK: TA0002 (Execution).

False positives known: an `execveat` on `/proc/self/fd` without a
preceding `memfd_create` does not fire.

Example trace:

```console
4242 1700000100.000000 memfd_create("m", 0) = 5
4242 1700000100.500000 execveat(AT_FDCWD, "/proc/self/fd/5", ["m"], NULL) = 0
```

### ST-022 - Namespace escape via mount over /proc (TA0005, high)

What it does: reports `unshare` with `CLONE_NEWUSER` followed by a `mount`
over `/proc` within 30 seconds, an escape out of a container view.

ATT&CK: TA0005 (Defense Evasion).

False positives known: a `mount` over `/proc` without
`unshare(CLONE_NEWUSER)` does not fire.

Example trace:

```console
4242 1700000100.000000 unshare(CLONE_NEWUSER) = 0
4242 1700000100.500000 mount(NULL, "/proc", "proc", 0, NULL) = 0
```

### ST-023 - Proc sys kernel write (TA0003, high)

What it does: reports `open`/`openat`/`openat2` calls that open a path under
`/proc/sys/kernel` for writing, creating or truncating, which changes
kernel settings.

ATT&CK: TA0003 (Persistence).

False positives known: opens under `/proc/sys/kernel` for reading do not
fire.

Example trace:

```console
4242 1700000100.000000 openat(AT_FDCWD, "/proc/sys/kernel/hostname", O_WRONLY) = 3
```

### ST-024 - LD_PRELOAD library load (TA0002, high)

What it does: reports a `setenv("LD_PRELOAD", ...)` followed by an
`execve` within 30 seconds, loading the library via LD_PRELOAD.

ATT&CK: TA0002 (Execution).

False positives known: an `execve` without a preceding `setenv` for
`LD_PRELOAD` does not fire.

Example trace:

```console
4242 1700000100.000000 setenv("LD_PRELOAD", "/tmp/libevil.so") = 0
4242 1700000100.500000 execve("/bin/sh", ["/bin/sh"], NULL) = 0
```

### ST-025 - ptrace TRACEME (TA0005, high)

What it does: reports `ptrace` calls with `PTRACE_TRACEME`, an anti-debug
technique that stops the analysis of the process.

ATT&CK: TA0005 (Defense Evasion).

False positives known: `PTRACE_ATTACH`, `PTRACE_SEIZE` or
`PTRACE_POKETEXT`/`PTRACE_SETREGS` do not fire.

Example trace:

```console
1111  1700001200.000000 ptrace(PTRACE_TRACEME, 0, NULL, NULL) = 0
```

### ST-026 - Binary unlink (TA0005, high)

What it does: reports a `readlink("/proc/self/exe", ...)` followed by an
`unlink` of that own binary within 30 seconds, removing the dropper on the
fly.

ATT&CK: TA0005 (Defense Evasion).

False positives known: an `unlink` of any other path does not fire, and the
own binary is only unlinked after the `/proc/self/exe` readlink capture.

Example trace:

```console
1115  1700001500.100000 readlink("/proc/self/exe", "/usr/local/bin/dropper", 4096) = 26
1115  1700001500.300000 unlink("/usr/local/bin/dropper") = 0
```

### ST-027 - Proc maps or status read (TA0005, medium)

What it does: reports `open`/`openat`/`openat2` calls that read
`/proc/self/maps` or a `/proc/<pid>/status` file.

ATT&CK: TA0005 (Defense Evasion).

False positives known: other `/proc/<pid>` files and opens without
`O_RDONLY` do not fire.

Example trace:

```console
1111  1700001400.000000 open("/proc/self/maps", O_RDONLY) = 3
```

### ST-028 - memfd executed via fexecve (TA0002, high)

What it does: reports a `memfd_create` followed by `fexecve` on the same
file descriptor within 30 seconds, loading code from an anonymous file.

ATT&CK: TA0002 (Execution).

False positives known: an `execve` or `execveat` on `/proc/self/fd/<fd>`
without a preceding `memfd_create` does not fire.

Example trace:

```console
4242 1700001500.000000 memfd_create("m", 0) = 5
4242 1700001500.500000 fexecve(5, NULL, [], NULL) = 0
```

### ST-029 - Payload executed from a temp directory (TA0002, high)

What it does: reports an `execve` or `execveat` whose path is under
`/tmp`, `/var/tmp` or `/dev/shm`, so a binary that lives in a temporary
directory is executed.

ATT&CK: TA0002 (Execution).

False positives known: an `execve` or `execveat` of any other path does
not fire, even when a file is staged under `/tmp` first (ST-010 covers
the stage and execute sequence).

Example trace:

```console
1109 1700000300.100000 execve("/tmp/.cache/payload", ["/tmp/.cache/payload"], 0x7ffd3a1b2c30) = 0
```

### ST-030 - Process maps executable anonymous memory (TA0002, high)

What it does: reports a `mmap` whose prot argument contains `PROT_EXEC`
and whose flags argument contains `MAP_ANONYMOUS`, a common way malware
loads code into anonymous memory without a file on disk.

ATT&CK: TA0002 (Execution).

False positives known: a `mmap` without `PROT_EXEC`, without `MAP_ANONYMOUS`,
or with `PROT_EXEC` but a file-backed mapping does not fire.

Example trace:

```console
1107 1700000400.100000 mmap(NULL, 8192, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0
```

### ST-031 - Process enters a user namespace with setns (TA0005, high)

What it does: reports a `setns` call whose flags contain `CLONE_NEWUSER`,
another route to escape the container view.

ATT&CK: TA0005 (Defense Evasion).

False positives known: a `setns` without that flag does not fire
(ST-022 covers the `unshare(CLONE_NEWUSER)` route).

Example trace:

```console
1106 1700000500.100000 setns(3, "/proc/self/ns/user", CLONE_NEWUSER) = 0
```
