"""Package metadata must stay consistent with the package itself."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from syscall_tracer import __version__
from syscall_tracer.model import SCHEMA_VERSION

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_version_matches_package() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_py_typed_is_present_and_packaged() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert (ROOT / "src" / "syscall_tracer" / "py.typed").is_file()
    assert "py.typed" in project["tool"]["setuptools"]["package-data"]["syscall_tracer"]


def test_schema_version_matches_report_schema() -> None:
    schema = json.loads((ROOT / "schema" / "report.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION
