"""Module entry point: ``python -m syscall_tracer``."""

from __future__ import annotations

from syscall_tracer.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
