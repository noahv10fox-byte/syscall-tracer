"""Edge cases: rule validation errors, parser oddities and CLI errors."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from syscall_tracer.cli import main
from syscall_tracer.parser import TraceError, iter_trace, parse_strace, parse_trace
from syscall_tracer.rules import RuleError, find_rule, load_rules, parse_rules

BASE: dict[str, Any] = {
    "id": "T-1",
    "name": "test rule",
    "description": "a test rule",
    "severity": "high",
    "match": {"syscall": "openat"},
}


def doc(rule: dict[str, Any] | None = None, **rule_fields: Any) -> dict[str, Any]:
    item = dict(BASE) if rule is None else rule
    item.update(rule_fields)
    return {"version": 1, "rules": [item]}


INVALID_RULE_DOCS = [
    [],
    {"version": 2, "rules": [BASE]},
    {"version": 1, "rules": []},
    {"version": 1, "rules": ["not a mapping"]},
    doc(name=""),
    doc(severity="critical"),
    doc(match={"syscall": "openat"}, sequence=[{"syscall": "openat"}]),
    {"version": 1, "rules": [{key: value for key, value in BASE.items() if key != "match"}]},
    doc(sequence=[{"syscall": "openat"}]),
    doc(sequence=["not a step", {"syscall": "openat"}]),
    doc(match={"syscall": []}),
    doc(match={"syscall": "openat", "capture": {"a": "b", "c": "d"}}),
    doc(
        sequence=[
            {"syscall": "openat", "args": {"path": {"from": "missing"}}},
            {"syscall": "execve"},
        ]
    ),
    doc(within=-1),
    doc(within=True),
    doc(cross_thread="yes"),
    doc(tags="persistence"),
    doc(match={"syscall": "openat", "args": []}),
    doc(match={"syscall": "openat", "args": {"path": 5}}),
    doc(match={"syscall": "openat", "args": {"path": {"unknown": 1}}}),
    doc(match={"syscall": "openat", "args": {"path": {"glob": [1]}}}),
    doc(match={"syscall": "openat", "args": {"path": {"regex": 5}}}),
    doc(match={"syscall": "openat", "args": {"path": {"regex": "["}}}),
    doc(match={"syscall": "openat", "args": {"path": {"has_any": "x"}}}),
    doc(match={"syscall": "openat", "args": {"path": {"any_bits": "zz"}}}),
    doc(match={"syscall": "openat", "args": {"path": {"any_bits": [None]}}}),
    doc(match={"syscall": "openat", "args": {"path": {"contains": 5}}}),
    doc(match={"syscall": "openat", "args": {"path": {"from": 5}}}),
    {"version": 1, "rules": [BASE, BASE]},
]


@pytest.mark.parametrize("invalid_doc", INVALID_RULE_DOCS)
def test_invalid_rule_documents_raise(invalid_doc: dict[str, Any]) -> None:
    with pytest.raises(RuleError):
        parse_rules(invalid_doc)


def test_find_rule_unknown_id() -> None:
    with pytest.raises(RuleError, match="unknown rule id"):
        find_rule([], "NOPE")


def test_load_rules_invalid_yaml(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("version: [\n", encoding="utf-8")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rules(path)


def test_parse_argv_non_list_and_empty() -> None:
    events = parse_strace(
        [
            '1 1700000000.100000 execve("/bin/true", 0x7ffd, 0x7ffe) = 0',
            '1 1700000000.200000 execve("/bin/false", [], []) = 0',
        ]
    )
    assert events[0].args["argv"] == []
    assert events[0].args["env"] == []
    assert events[1].args["argv"] == []
    assert events[1].args["env"] == []


def test_unix_sockaddr_and_signal_targets() -> None:
    events = parse_strace(
        [
            '1 1700000000.100000 connect(3, {sa_family=AF_UNIX, sun_path="/tmp/s.sock"}, 110) = 0',
            "1 1700000000.200000 tkill(123, SIGTERM) = 0",
            "1 1700000000.300000 tgkill(1, 456, SIGKILL) = 0",
        ]
    )
    assert events[0].args["unix_path"] == "/tmp/s.sock"
    assert events[1].args["target_pid"] == 123
    assert events[2].args["target_pid"] == 456


def test_open_creat_fchmodat_and_relative_dirfd() -> None:
    events = parse_strace(
        [
            '1 1700000000.100000 open("/tmp/a", O_WRONLY) = 3</tmp/a>',
            '1 1700000000.200000 creat("/tmp/b", 0644) = 4</tmp/b>',
            '1 1700000000.300000 fchmodat(AT_FDCWD, "/tmp/c", 04755) = 0',
            '1 1700000000.400000 openat(99, "rel.txt", O_RDONLY) = 5',
        ]
    )
    assert events[0].args["flags"] == ["O_WRONLY"]
    assert events[1].args["flags"] == ["O_WRONLY", "O_CREAT", "O_TRUNC"]
    assert events[2].args["mode"] == 0o4755
    assert events[3].args["path"] == "rel.txt"


def test_auditd_bad_values_and_unknown_syscall() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=999 "
            "success=yes exit=0 a0=0 a1=0 a2=zz a3=0 pid=71 tid=71",
            "type=SYSCALL msg=audit(1700000000.200:2): arch=c000003e syscall=257 "
            "success=yes exit=3 a0=ffffff9c a1=0 a2=zz a3=0 pid=72 tid=72",
            "type=SYSCALL msg=audit(1700000000.300:3): arch=c000003e syscall=42 "
            "success=yes exit=0 a0=3 a1=0 a2=16 a3=0 pid=73 tid=73",
            "type=SOCKADDR msg=audit(1700000000.300:3): saddr=0100",
        ]
    )
    events = parse_trace(text).events
    assert events[0].syscall == "syscall_999"
    assert events[1].args["flags"] == []
    assert events[2].syscall == "connect"
    assert "port" not in events[2].args


def test_auditd_without_usable_records_raises() -> None:
    with pytest.raises(TraceError, match="no usable"):
        parse_trace("type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=1\n")


def test_iter_trace_reads_auditd_file(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text(
        "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=2 "
        'success=yes exit=3 a0=1 a1=0 a2=0 a3=0 pid=81 tid=81 exe="/bin/cat"\n'
        'type=PATH msg=audit(1700000000.100:1): item=0 name="/etc/hosts"\n',
        encoding="utf-8",
    )
    fmt, events = iter_trace(path)
    parsed = list(events)
    assert fmt == "auditd"
    assert len(parsed) == 1
    assert parsed[0].args["path"] == "/etc/hosts"


def test_cli_no_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "command is required" in capsys.readouterr().err


def test_cli_auditd_without_usable_records(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "audit.log"
    path.write_text(
        "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=1\n",
        encoding="utf-8",
    )
    assert main(["analyze", str(path)]) == 2
    assert "no usable" in capsys.readouterr().err


def test_module_main_runs_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["syscall-tracer", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("syscall_tracer", run_name="__main__")
    assert exc.value.code == 0


def test_module_entry_point_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "syscall_tracer", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "syscall-tracer 0.2.1"
