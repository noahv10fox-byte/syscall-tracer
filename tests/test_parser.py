"""Parser tests for strace and auditd inputs."""

from __future__ import annotations

import pytest

from syscall_tracer.parser import TraceError, parse_strace, parse_trace
from tests.helpers import read_trace


def test_strace_pid_prefix_and_fd_paths() -> None:
    lines = [
        '1101  1700000100.100000 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 3</etc/shadow>',
        '1101  1700000100.200000 read(3</etc/shadow>, "root:*", 4096) = 6',
    ]
    events = parse_strace(lines)
    assert len(events) == 2
    first, second = events
    assert (first.pid, first.tid) == (1101, 1101)
    assert first.syscall == "openat"
    assert first.args["path"] == "/etc/shadow"
    assert first.args["flags"] == ["O_RDONLY"]
    assert first.timestamp == pytest.approx(1700000100.1)
    assert second.args["fd_path"] == "/etc/shadow"
    assert second.args["size"] == 4096


def test_strace_without_timestamps_is_parsed() -> None:
    lines = [
        '1234  openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT, 0644) = 3</tmp/x>',
        "1234  close(3) = 0",
    ]
    events = parse_strace(lines)
    assert len(events) == 2
    assert events[0].pid == 1234
    assert events[0].args["path"] == "/tmp/x"
    assert events[0].timestamp == 0.0
    assert events[1].timestamp > events[0].timestamp


def test_strace_clock_timestamp_and_bracket_pid() -> None:
    events = parse_strace(['[pid   77] 23:45:12.500000 write(1, "hi\\n", 3) = 3'])
    assert len(events) == 1
    assert events[0].pid == 77
    assert events[0].timestamp == pytest.approx(23 * 3600 + 45 * 60 + 12.5)


def test_strace_at_fdcwd_cwd_and_numeric_dirfd() -> None:
    lines = [
        '9 1700000000.100000 openat(AT_FDCWD</home/alice>, "notes.txt", O_RDONLY)'
        " = 3</home/alice/notes.txt>",
        '9 1700000000.200000 openat(3</home/alice>, "data.bin", O_RDONLY)'
        " = 4</home/alice/data.bin>",
    ]
    events = parse_strace(lines)
    assert events[0].args["path"] == "/home/alice/notes.txt"
    assert events[1].args["path"] == "/home/alice/data.bin"


def test_strace_fd_map_cleared_by_close() -> None:
    lines = [
        '9 1700000000.100000 openat(AT_FDCWD, "/srv", O_RDONLY) = 3</srv>',
        "9 1700000000.200000 close(3) = 0",
        '9 1700000000.300000 openat(3, "file", O_RDONLY) = 4</file>',
    ]
    events = parse_strace(lines)
    assert events[2].args["path"] == "file"


def test_strace_execve_environment() -> None:
    lines = [
        '5 1700000000.100000 execve("/usr/bin/curl", ["curl"], '
        '["PATH=/usr/bin", "LD_PRELOAD=/tmp/hide.so"]) = 0',
    ]
    events = parse_strace(lines)
    assert events[0].args["env"] == ["PATH=/usr/bin", "LD_PRELOAD=/tmp/hide.so"]


def test_strace_skips_noise_and_unfinished_calls() -> None:
    lines = [
        "111  1700000000.100000 +++ exited with 0 +++",
        "111  1700000000.200000 --- SIGCHLD {si_signo=SIGCHLD} ---",
        '111  1700000000.300000 openat(AT_FDCWD, "/etc/hosts", O_RDONLY <unfinished ...>',
        "111  1700000000.400000 <... openat resumed>) = 3</etc/hosts>",
        "not a trace line",
        "strace: Process 111 attached",
    ]
    assert parse_strace(lines) == []


def test_strace_connect_ipv6() -> None:
    lines = [
        "5 1700000000.100000 connect(3, {sa_family=AF_INET6, "
        'sin6_port=htons(8443), sin6_addr=inet_pton(AF_INET6, "2001:db8::1")}, 28) = 0'
    ]
    args = parse_strace(lines)[0].args
    assert args["family"] == "AF_INET6"
    assert args["port"] == 8443
    assert args["ip"] == "2001:db8::1"


def test_strace_execve_argv_and_readlink_target() -> None:
    lines = [
        '5 1700000000.100000 execve("/bin/sh", ["/bin/sh", "-c", "id -u"], 0x7ffd) = 0',
        '5 1700000000.200000 readlink("/proc/self/exe", "/opt/app/agent", 4096) = 14',
    ]
    events = parse_strace(lines)
    assert events[0].args["path"] == "/bin/sh"
    assert events[0].args["argv"] == ["/bin/sh", "-c", "id -u"]
    assert events[1].args["target"] == "/opt/app/agent"


def test_strace_chmod_rename_and_symlink() -> None:
    lines = [
        '5 1700000000.100000 chmod("/tmp/x", 04755) = 0',
        '5 1700000000.200000 rename("/tmp/a", "/etc/passwd") = 0',
        '5 1700000000.300000 symlinkat("ld.so.preload", 4</etc>, "ld.so.preload") = 0',
    ]
    events = parse_strace(lines)
    assert events[0].args["mode"] == 0o4755
    assert events[1].args["path"] == "/tmp/a"
    assert events[1].args["path2"] == "/etc/passwd"
    assert events[2].args["path"] == "ld.so.preload"
    assert events[2].args["path2"] == "/etc/ld.so.preload"


def test_strace_ptrace_and_kill_targets() -> None:
    lines = [
        "5 1700000000.100000 ptrace(PTRACE_ATTACH, 9876, NULL, NULL) = 0",
        "5 1700000000.200000 kill(9876, SIGKILL) = 0",
    ]
    events = parse_strace(lines)
    assert events[0].args["request"] == "PTRACE_ATTACH"
    assert events[0].args["target_pid"] == 9876
    assert events[1].args["target_pid"] == 9876


def test_auditd_records_are_normalized() -> None:
    parsed = parse_trace(read_trace("auditd.trace"))
    assert parsed.fmt == "auditd"
    events = parsed.events
    assert [event.syscall for event in events] == ["execve", "connect", "openat"]
    assert events[0].args["path"] == "/bin/sh"
    assert events[0].args["argv"] == ["sh", "-c", "id"]
    assert events[1].args["port"] == 4444
    assert events[1].args["ip"] == "93.184.211.162"
    assert events[2].args["path"] == "/etc/cron.d/persist"
    assert "O_CREAT" in events[2].args["flags"]
    assert events[2].pid == 3002


def test_auditd_tid_and_relative_path() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=257 "
            "success=yes exit=3 a0=ffffff9c a1=1 a2=2 items=1 pid=44 tid=45 "
            'exe="/bin/cat" comm="cat"',
            'type=CWD msg=audit(1700000000.100:1): cwd="/srv/app"',
            'type=PATH msg=audit(1700000000.100:1): item=0 name="config.yml" nametype=NORMAL',
        ]
    )
    event = parse_trace(text).events[0]
    assert (event.pid, event.tid) == (44, 45)
    assert event.args["path"] == "/srv/app/config.yml"


def test_auditd_ptrace_and_unknown_arch() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=101 "
            'success=yes exit=0 a0=10 a1=2730 a2=0 a3=0 pid=50 tid=50 exe="/bin/x"',
            "type=SYSCALL msg=audit(1700000000.200:2): arch=c00000b7 syscall=999 "
            'success=yes exit=0 a0=0 a1=0 a2=0 a3=0 pid=51 tid=51 exe="/bin/y"',
        ]
    )
    events = parse_trace(text).events
    assert events[0].args["request"] == "PTRACE_ATTACH"
    assert events[0].args["target_pid"] == 0x2730
    assert events[1].syscall == "syscall_999"


def test_auditd_ipv6_sockaddr_and_missing_sockaddr() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=42 "
            "success=yes exit=0 a0=3 a1=0 a2=28 a3=0 pid=60 tid=60",
            "type=SOCKADDR msg=audit(1700000000.100:1): "
            "saddr=0A001F900000000020010DB800000000000000000000000100000000",
            "type=SYSCALL msg=audit(1700000000.200:2): arch=c000003e syscall=42 "
            "success=yes exit=-1 a0=4 a1=0 a2=16 a3=0 pid=61 tid=61",
        ]
    )
    events = parse_trace(text).events
    assert events[0].args["family"] == "AF_INET6"
    assert events[0].args["port"] == 8080
    assert events[0].args["ip"] == "2001:db8::1"
    assert "port" not in events[1].args


def test_auditd_chmod_mode_and_rename_paths() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=90 "
            "success=yes exit=0 a0=0 a1=1ed a2=0 a3=0 items=1 pid=70 tid=70",
            'type=PATH msg=audit(1700000000.100:1): item=0 name="/tmp/x"',
            "type=SYSCALL msg=audit(1700000000.200:2): arch=c000003e syscall=82 "
            "success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=2 pid=70 tid=70",
            'type=PATH msg=audit(1700000000.200:2): item=0 name="/tmp/a"',
            'type=PATH msg=audit(1700000000.200:2): item=1 name="/etc/passwd"',
        ]
    )
    events = parse_trace(text).events
    assert events[0].args["mode"] == 0o755
    assert events[0].args["path"] == "/tmp/x"
    assert events[1].args["path"] == "/tmp/a"
    assert events[1].args["path2"] == "/etc/passwd"


def test_x86_64_execve_is_decoded() -> None:
    event = parse_trace(read_trace("auditd.trace")).events[0]
    assert event.syscall == "execve"
    assert event.get("arch") == "x86_64"


def test_aarch64_execve_is_decoded() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c00000b7 syscall=221 "
            'success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=1 pid=90 tid=90 exe="/bin/sh"',
            'type=EXECVE msg=audit(1700000000.100:1): argc=3 a0="sh" a1="-c" a2="id"',
        ]
    )
    event = parse_trace(text).events[0]
    assert event.syscall == "execve"
    assert event.get("arch") == "aarch64"
    assert event.get("arch_supported") is None
    assert event.args["argv"] == ["sh", "-c", "id"]


def test_aarch64_openat_path_is_decoded() -> None:
    text = "\n".join(
        [
            "type=SYSCALL msg=audit(1700000000.100:1): arch=c00000b7 syscall=56 "
            "success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 pid=91 tid=91",
            'type=PATH msg=audit(1700000000.100:1): item=0 name="/etc/shadow"',
        ]
    )
    event = parse_trace(text).events[0]
    assert event.syscall == "openat"
    assert event.args["path"] == "/etc/shadow"
    assert event.args["flags"] == ["O_RDONLY"]


def test_unknown_architecture_is_flagged() -> None:
    text = (
        "type=SYSCALL msg=audit(1700000000.100:1): arch=deadbeef syscall=42 "
        "success=yes exit=0 a0=3 a1=0 a2=16 a3=0 pid=92 tid=92"
    )
    event = parse_trace(text).events[0]
    assert event.syscall == "syscall_42"
    assert event.get("arch") == "deadbeef"
    assert event.get("arch_supported") is False


def test_empty_and_invalid_traces_raise() -> None:
    with pytest.raises(TraceError):
        parse_trace("")
    with pytest.raises(TraceError):
        parse_trace("this is not a trace\n")
    with pytest.raises(TraceError):
        parse_trace("type=SYSCALL msg=audit(1700000000.100:1): arch=c000003e syscall=1\n")


def test_strace_missing_close_paren_is_skipped() -> None:
    assert parse_strace(['1 1700000000.100000 openat(AT_FDCWD, "/x"']) == []


def test_strace_groups_clone_threads_into_one_process() -> None:
    lines = [
        "40 1700000000.100000 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD, 0) = 41",
        '41 1700000000.200000 openat(AT_FDCWD, "/tmp/x", O_RDONLY) = 3</tmp/x>',
        "42 1700000000.300000 fork() = 43",
        '43 1700000000.400000 openat(AT_FDCWD, "/tmp/y", O_RDONLY) = 4</tmp/y>',
    ]
    events = parse_strace(lines)
    assert (events[1].pid, events[1].tid) == (40, 41)
    assert (events[3].pid, events[3].tid) == (43, 43)


def test_new_syscalls_argument_parsing() -> None:
    lines = [
        '4242 1700000100.000000 init_module("/tmp/foo.ko") = 0',
        '4242 1700000101.000000 finit_module("/tmp/foo.ko") = 0',
        "4242 1700000102.000000 unshare(CLONE_NEWUSER|CLONE_VM) = 0",
        '4242 1700000103.000000 setns("/proc/self/ns/user") = 0',
        '4242 1700000104.000000 mount(NULL, "/proc", "proc", 0, NULL) = 0',
        '4242 1700000105.000000 memfd_create("m", 0) = 5',
    ]
    events = parse_strace(lines)
    assert len(events) == 6
    by_syscall = {event.syscall: event for event in events}
    assert by_syscall["init_module"].args["path"] == "/tmp/foo.ko"
    assert by_syscall["finit_module"].args["path"] == "/tmp/foo.ko"
    assert by_syscall["unshare"].args["flags"] == ["CLONE_NEWUSER", "CLONE_VM"]
    assert by_syscall["setns"].args["path"] == "/proc/self/ns/user"
    assert by_syscall["mount"].args["path"] == "/proc"
    assert by_syscall["memfd_create"].args["path"] == "m"
    assert by_syscall["memfd_create"].args["fd"] == "5"
