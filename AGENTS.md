# AGENTS.md

## Install

```
python -m pip install -e ".[dev]"
```

Python 3.10 or newer. Runtime dependencies: PyYAML only.

## Test

```
ruff check .
ruff format --check .
mypy src
pytest --cov=syscall_tracer --cov-fail-under=85
```

Tests must assert real behavior. Add a trace under `tests/traces/` when you add a
rule.

## Style

- Python 3.10+, full type hints, `from __future__ import annotations`.
- Line length 100. Ruff and mypy must pass without ignores.
- Rules live in `src/syscall_tracer/rules/syscall_rules.yaml`. Keep ids stable,
  use `ST-NNN`, and write a description that an analyst can act on.
- Keep the parser tolerant: skip lines you cannot parse instead of crashing.
- Standard library first. No new runtime dependencies without a strong reason.
