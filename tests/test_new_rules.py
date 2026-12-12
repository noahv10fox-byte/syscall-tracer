"""Tests for the ST-019..ST-024 rules: positive, negative and boundary."""

from __future__ import annotations

from syscall_tracer.engine import analyze
from syscall_tracer.parser import parse_strace
from syscall_tracer.rules import load_rules

RULES = load_rules()


def fired(rule_id: str, lines: list[str]) -> bool:
    events = parse_strace(lines)
    analysis = analyze(events, "strace", "synthetic", RULES)
    return any(finding.rule_id == rule_id for finding in analysis.findings)


def test_st019_init_module_fires() -> None:
    assert fired(
        "ST-019",
        ['4242 1700000100.000000 init_module("/tmp/foo.ko") = 0'],
    )


def test_st019_finit_module_fires() -> None:
    assert fired(
        "ST-019",
        ['4242 1700000100.000000 finit_module("/tmp/foo.ko") = 0'],
    )


def test_st019_negative_openat() -> None:
    assert not fired(
        "ST-019",
        ['4242 1700000100.000000 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 0'],
    )


def test_st020_ptrace_poke_text_with_target_fires() -> None:
    assert fired(
        "ST-020",
        ["4242 1700000100.000000 ptrace(PTRACE_POKETEXT, 9876, addr, 1) = 0"],
    )


def test_st020_ptrace_set_regs_with_target_fires() -> None:
    assert fired(
        "ST-020",
        ["4242 1700000100.000000 ptrace(PTRACE_SETREGS, 9876, addr, addr) = 0"],
    )


def test_st020_negative_attach_does_not_fire() -> None:
    assert not fired(
        "ST-020",
        ["4242 1700000100.000000 ptrace(PTRACE_ATTACH, 9876, NULL, NULL) = 0"],
    )


def test_st020_negative_without_target() -> None:
    assert not fired(
        "ST-020",
        ["4242 1700000100.000000 ptrace(PTRACE_POKETEXT, -1, addr, 1) = 0"],
    )


def test_st021_memfd_then_execveat_fires() -> None:
    assert fired(
        "ST-021",
        [
            '4242 1700000100.000000 memfd_create("m", 0) = 5',
            '4242 1700000100.500000 execveat(AT_FDCWD, "/proc/self/fd/5", ["m"], NULL) = 0',
        ],
    )


def test_st021_negative_execveat_without_memfd() -> None:
    assert not fired(
        "ST-021",
        ['4242 1700000100.000000 execveat(AT_FDCWD, "/proc/self/fd/5", ["m"], NULL) = 0'],
    )


def test_st021_boundary_outside_window() -> None:
    assert not fired(
        "ST-021",
        [
            '4242 1700000100.000000 memfd_create("m", 0) = 5',
            '4242 1700000140.000000 execveat(AT_FDCWD, "/proc/self/fd/5", ["m"], NULL) = 0',
        ],
    )


def test_st022_unshare_clonenu_user_then_mount_proc_fires() -> None:
    assert fired(
        "ST-022",
        [
            "4242 1700000100.000000 unshare(CLONE_NEWUSER) = 0",
            '4242 1700000100.500000 mount(NULL, "/proc", "proc", 0, NULL) = 0',
        ],
    )


def test_st022_negative_mount_proc_without_unshare() -> None:
    assert not fired(
        "ST-022",
        ['4242 1700000100.000000 mount(NULL, "/proc", "proc", 0, NULL) = 0'],
    )


def test_st022_negative_unshare_without_mount_proc() -> None:
    assert not fired(
        "ST-022",
        ["4242 1700000100.000000 unshare(CLONE_NEWUSER) = 0"],
    )


def test_st022_boundary_mount_other_target() -> None:
    assert not fired(
        "ST-022",
        [
            "4242 1700000100.000000 unshare(CLONE_NEWUSER) = 0",
            '4242 1700000100.500000 mount(NULL, "/tmp", "tmpfs", 0, NULL) = 0',
        ],
    )


def test_st023_proc_sys_kernel_write_fires() -> None:
    assert fired(
        "ST-023",
        ['4242 1700000100.000000 openat(AT_FDCWD, "/proc/sys/kernel/hostname", O_WRONLY) = 3'],
    )


def test_st023_negative_openat_other_path() -> None:
    assert not fired(
        "ST-023",
        ['4242 1700000100.000000 openat(AT_FDCWD, "/etc/shadow", O_WRONLY) = 3'],
    )


def test_st023_boundary_read_only_does_not_fire() -> None:
    assert not fired(
        "ST-023",
        ['4242 1700000100.000000 openat(AT_FDCWD, "/proc/sys/kernel/hostname", O_RDONLY) = 3'],
    )


def test_st024_setenv_ld_preload_then_execve_fires() -> None:
    assert fired(
        "ST-024",
        [
            '4242 1700000100.000000 setenv("LD_PRELOAD", "/tmp/libevil.so") = 0',
            '4242 1700000100.500000 execve("/bin/sh", ["/bin/sh"], NULL) = 0',
        ],
    )


def test_st024_negative_execve_without_setenv() -> None:
    assert not fired(
        "ST-024",
        ['4242 1700000100.000000 execve("/bin/sh", ["/bin/sh"], NULL) = 0'],
    )


def test_st024_negative_setenv_other_var() -> None:
    assert not fired(
        "ST-024",
        [
            '4242 1700000100.000000 setenv("PATH", "/usr/bin") = 0',
            '4242 1700000100.500000 execve("/bin/sh", ["/bin/sh"], NULL) = 0',
        ],
    )


def test_st024_boundary_outside_window() -> None:
    assert not fired(
        "ST-024",
        [
            '4242 1700000100.000000 setenv("LD_PRELOAD", "/tmp/libevil.so") = 0',
            '4242 1700000140.000000 execve("/bin/sh", ["/bin/sh"], NULL) = 0',
        ],
    )
