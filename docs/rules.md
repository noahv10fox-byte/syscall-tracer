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
