# AGENTS.md

## Install

```
python -m pip install -e ".[dev]"
```

Python 3.11 or newer. Runtime dependencies: PyYAML only.

## Check

```
ruff check .
ruff format --check .
mypy src
mypy --strict src/syscall_tracer/parser.py src/syscall_tracer/engine.py
pytest --cov=syscall_tracer --cov-fail-under=93
```

Tests must assert real behavior. Add a trace under `tests/traces/` when you add
a rule. The README example and `tests/snapshots/` must match real output.

## Style

- Python 3.11+, full type hints, `from __future__ import annotations`.
- Line length 100. Ruff and mypy must pass without ignores.
- Rules live in `src/syscall_tracer/rules/syscall_rules.yaml`. Keep ids stable,
  use `ST-NNN`, and write a description that an analyst can act on.
- Keep the parser tolerant: skip lines you cannot parse instead of crashing.
- Standard library first. No new runtime dependencies without a strong reason.

## Releases

- Do not publish releases or push tags unless you are asked.
- Change `pyproject.toml` and `src/syscall_tracer/__init__.py` together.
- Any change to the JSON shape needs `SCHEMA_VERSION` and
  `schema/report.schema.json` updates.
