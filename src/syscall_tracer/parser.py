"""Parsers for ``strace -f -tt -y`` output and Linux auditd ``type=SYSCALL`` logs."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import chain, islice
from pathlib import Path
from typing import Any

from syscall_tracer.model import Event


class TraceError(Exception):
    """Raised when a trace file cannot be parsed into syscall events."""


@dataclass(frozen=True)
class ParsedTrace:
    """Parsed trace: the detected format and its ordered events."""

    fmt: str
    events: list[Event]


@dataclass
class ParseStats:
    """Counts of skipped strace lines, reported as warnings."""

    unknown_lines: int = 0
    unfinished_lines: int = 0
    resumed_lines: int = 0


_STRACE_LINE = re.compile(
    r"^(?:\[pid\s+(?P<bracket>\d+)\]\s*)?"
    r"(?:(?P<pid>\d+)\s+)?"
    r"(?P<ts>\d{1,2}:\d{2}:\d{2}(?:\.\d+)?|\d{9,}(?:\.\d+)?)\s+"
    r"(?P<body>\S.*)$"
)

_STRACE_LINE_NO_TS = re.compile(
    r"^(?:\[pid\s+(?P<bracket>\d+)\]\s*)?"
    r"(?:(?P<pid>\d+)\s+)?"
    r"(?P<body>[A-Za-z_][A-Za-z0-9_]*\(.*)$"
)

_AT_FDCWD = re.compile(r"AT_FDCWD(?:<(?P<cwd>[^>]*)>)?")
_DIRFD = re.compile(r"^(?P<fd>\d+)<(?P<path>[^>]*)>$")
_SOCKADDR_FAMILY = re.compile(r"sa_family=([A-Za-z0-9_]+)")
_SOCKADDR_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
_SOCKADDR_INET = re.compile(r'inet_addr\("([^"]+)"\)')
_SOCKADDR_INET6 = re.compile(r'inet_pton\(AF_INET6, "([^"]+)"')
_FD_RESULT = re.compile(r"^(?P<fd>\d+)<(?P<path>[^>]*)>")
_FD_ARG = re.compile(r"^(?P<fd>\d+)(?:<(?P<path>[^>]*)>)?$")
_FLAG_TOKEN = re.compile(r"O_[A-Z][A-Z0-9_]*")
_PTRACE_REQUESTS = {
    0: "PTRACE_TRACEME",
    1: "PTRACE_PEEKTEXT",
    2: "PTRACE_PEEKDATA",
    3: "PTRACE_PEEKUSER",
    4: "PTRACE_POKETEXT",
    5: "PTRACE_POKEDATA",
    6: "PTRACE_POKEUSER",
    7: "PTRACE_CONT",
    8: "PTRACE_KILL",
    9: "PTRACE_SINGLESTEP",
    12: "PTRACE_GETREGS",
    13: "PTRACE_SETREGS",
    16: "PTRACE_ATTACH",
    17: "PTRACE_DETACH",
    24: "PTRACE_SYSCALL",
    31: "PTRACE_SYSEMU",
    33: "PTRACE_SYSEMU_SINGLESTEP",
    16896: "PTRACE_SEIZE",
    16897: "PTRACE_INTERRUPT",
}

_PATH_ARGS: dict[str, int] = {
    "open": 0,
    "stat": 0,
    "lstat": 0,
    "access": 0,
    "unlink": 0,
    "chmod": 0,
    "chown": 0,
    "truncate": 0,
    "mkdir": 0,
    "rmdir": 0,
    "readlink": 0,
    "openat": 1,
    "openat2": 1,
    "statx": 1,
    "newfstatat": 1,
    "fstatat": 1,
    "faccessat": 1,
    "unlinkat": 1,
    "mkdirat": 1,
    "readlinkat": 1,
    "fchmodat": 1,
    "fchownat": 1,
}

_DIRFD_CALLS = {
    "openat",
    "openat2",
    "statx",
    "newfstatat",
    "fstatat",
    "faccessat",
    "unlinkat",
    "mkdirat",
    "readlinkat",
    "fchmodat",
    "fchownat",
}


def _parse_timestamp(value: str) -> float:
    if ":" in value:
        hour, minute, second = value.split(":")
        return int(hour) * 3600 + int(minute) * 60 + float(second)
    return float(value)


def _strip_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return text


def _split_args(text: str) -> list[str]:
    """Split a syscall argument list on top-level commas."""
    items: list[str] = []
    current: list[str] = []
    depth = 0
    quote = ""
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
            current.append(char)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _find_close(text: str, start: int) -> int:
    """Return the index of the ``)`` that closes the ``(`` at *start*."""
    depth = 0
    quote = ""
    for index in range(start, len(text)):
        char = text[index]
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _parse_flags(text: str) -> list[str]:
    return _FLAG_TOKEN.findall(text)


def _parse_octal(text: str) -> int | None:
    cleaned = text.strip().removeprefix("0o").removeprefix("0O")
    if re.fullmatch(r"[0-7]+", cleaned):
        return int(cleaned, 8)
    return None


def _parse_sockaddr(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    family = _SOCKADDR_FAMILY.search(text)
    if family:
        result["family"] = family.group(1)
    port = _SOCKADDR_PORT.search(text)
    if port:
        result["port"] = int(port.group(1))
    ip = _SOCKADDR_INET.search(text)
    if ip:
        result["ip"] = ip.group(1)
    ip6 = _SOCKADDR_INET6.search(text)
    if ip6:
        result["ip"] = ip6.group(1)
    unix = re.search(r'sun_path="([^"]+)"', text)
    if unix:
        result["unix_path"] = unix.group(1)
    return result


def _parse_argv(text: str) -> list[str]:
    stripped = text.strip()
    if not (stripped.startswith("[") and stripped.endswith("]")):
        return []
    body = stripped[1:-1].strip()
    if not body:
        return []
    return [_strip_quotes(part) for part in _split_args(body)]


def _resolve_path(raw: str, dirfd: str | None, fds: dict[int, str]) -> str:
    path = _strip_quotes(raw)
    if not path or path.startswith("/"):
        return path
    base = ""
    if dirfd:
        match = _DIRFD.match(dirfd.strip())
        if match:
            base = match.group("path")
        else:
            at_fdcwd = _AT_FDCWD.match(dirfd.strip())
            if at_fdcwd and at_fdcwd.group("cwd"):
                base = at_fdcwd.group("cwd")
            elif dirfd.strip().isdigit():
                base = fds.get(int(dirfd.strip()), "")
    if not base:
        return path
    joined = posixpath.normpath(posixpath.join(base, path))
    return joined


def _normalize(
    syscall: str,
    args: list[str],
    ret: str,
    fds: dict[int, str],
) -> dict[str, Any]:
    values: dict[str, Any] = {}
    dirfd: str | None = None
    if syscall in _DIRFD_CALLS and args:
        dirfd = args[0]

    path_index = _PATH_ARGS.get(syscall)
    if syscall == "openat2":
        path_index = 1
    if path_index is not None and len(args) > path_index:
        values["path"] = _resolve_path(args[path_index], dirfd, fds)
    elif syscall in {"creat"} and args:
        values["path"] = _resolve_path(args[0], None, fds)
    elif syscall == "execve" and args:
        values["path"] = _strip_quotes(args[0])
    elif syscall == "execveat" and len(args) > 1:
        values["path"] = _resolve_path(args[1], args[0], fds)
    elif syscall in {"rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat"}:
        if syscall == "rename" and len(args) > 1:
            values["path"] = _strip_quotes(args[0])
            values["path2"] = _strip_quotes(args[1])
        elif syscall in {"renameat", "renameat2"} and len(args) > 3:
            values["path"] = _resolve_path(args[1], args[0], fds)
            values["path2"] = _resolve_path(args[3], args[2], fds)
        elif syscall == "symlinkat" and len(args) > 2:
            values["path"] = _strip_quotes(args[0])
            values["path2"] = _resolve_path(args[2], args[1], fds)
        elif syscall == "linkat" and len(args) > 3:
            values["path"] = _resolve_path(args[1], args[0], fds)
            values["path2"] = _resolve_path(args[3], args[2], fds)
        elif len(args) > 1:
            values["path"] = _strip_quotes(args[0])
            values["path2"] = _strip_quotes(args[1])

    if syscall in {"open", "openat", "openat2", "creat"}:
        if syscall == "open" and len(args) > 1:
            values["flags"] = _parse_flags(args[1])
        elif syscall in {"openat", "openat2"} and len(args) > 2:
            values["flags"] = _parse_flags(args[2])
        elif syscall == "creat":
            values["flags"] = ["O_WRONLY", "O_CREAT", "O_TRUNC"]
        else:
            values["flags"] = []

    if syscall in {"chmod", "fchmod"} and len(args) > 1:
        values["mode"] = _parse_octal(args[1])
    elif syscall == "fchmodat" and len(args) > 2:
        values["mode"] = _parse_octal(args[2])
    elif syscall == "openat" and len(args) > 3:
        values["mode"] = _parse_octal(args[3])

    if syscall == "execve" and len(args) > 1:
        values["argv"] = _parse_argv(args[1])
        if len(args) > 2:
            values["env"] = _parse_argv(args[2])
    elif syscall == "execveat" and len(args) > 2:
        values["argv"] = _parse_argv(args[2])
        if len(args) > 3:
            values["env"] = _parse_argv(args[3])
    if syscall == "fexecve" and args:
        values["fd"] = args[0].strip()

    if syscall == "setenv" and args:
        values["name"] = _strip_quotes(args[0])
    if syscall == "setenv" and len(args) > 1:
        values["value"] = _strip_quotes(args[1])

    if syscall == "connect" and len(args) > 1:
        values.update(_parse_sockaddr(args[1]))

    if syscall == "ptrace" and len(args) > 1:
        values["request"] = args[0].strip()
        target = args[1].strip()
        if target.isdigit():
            values["target_pid"] = int(target)

    if syscall in {"kill", "tkill", "tgkill"} and args:
        target = args[1] if syscall == "tgkill" and len(args) > 1 else args[0]
        if target.strip().isdigit():
            values["target_pid"] = int(target.strip())

    if syscall == "readlink" and len(args) > 1 and not ret.startswith("-1"):
        target = args[1].strip()
        if target[:1] in "\"'":
            values["target"] = _strip_quotes(target)

    if syscall in {"read", "write", "close"} and args:
        fd_match = _FD_ARG.match(args[0].strip())
        if fd_match:
            fd = int(fd_match.group("fd"))
            values["fd"] = fd
            fd_path = fd_match.group("path") or fds.get(fd)
            if fd_path:
                values["fd_path"] = fd_path
    if syscall in {"read", "write"} and len(args) > 2:
        size = args[2].strip()
        if size.isdigit():
            values["size"] = int(size)
    if syscall in {"init_module", "finit_module"} and args:
        values["path"] = _strip_quotes(args[0])
    if syscall == "unshare" and args:
        values["flags"] = [flag for flag in re.split(r"[|,]", args[0].strip()) if flag]
    if syscall == "setns" and args:
        values["path"] = _strip_quotes(args[0])
    if syscall == "setns" and len(args) > 2:
        flags = args[2].strip()
        values["flags"] = [flag for flag in re.split(r"\|", flags) if flag]
    if syscall == "mmap" and len(args) > 2:
        prot = args[2].strip()
        values["prot"] = [flag for flag in re.split(r"\|", prot) if flag]
    if syscall == "mmap" and len(args) > 3:
        flags = args[3].strip()
        values["flags"] = [flag for flag in re.split(r"\|", flags) if flag]
    if syscall == "mount" and len(args) > 1:
        values["path"] = _strip_quotes(args[1])
    if syscall == "memfd_create" and args:
        values["path"] = _strip_quotes(args[0])
    if syscall == "memfd_create" and ret.strip().isdigit():
        values["fd"] = ret.strip()
    return values


def _note_skipped(text: str, stats: ParseStats) -> None:
    stripped = text.strip()
    if not stripped or stripped.startswith(("+++", "---", "strace:")):
        return
    if stripped.startswith("<...") or " resumed>" in stripped:
        stats.resumed_lines += 1
    elif "<unfinished" in stripped:
        stats.unfinished_lines += 1
    else:
        stats.unknown_lines += 1


def iter_strace(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[Event]:
    """Yield one Event per strace line. Unparsable lines are skipped and counted."""
    stats = stats if stats is not None else ParseStats()
    index = 0
    fds: dict[int, dict[int, str]] = {}
    # strace -f prints the thread id in the pid column. clone(CLONE_THREAD)
    # tells us which process (tgid) that thread belongs to.
    owners: dict[int, int] = {}
    for line in lines:
        text = line.rstrip("\r\n")
        match = _STRACE_LINE.match(text)
        if match:
            body = match.group("body").strip()
            pid_text = match.group("bracket") or match.group("pid") or "0"
            timestamp = _parse_timestamp(match.group("ts"))
        else:
            fallback = _STRACE_LINE_NO_TS.match(text)
            if not fallback:
                _note_skipped(text, stats)
                continue
            body = fallback.group("body").strip()
            pid_text = fallback.group("bracket") or fallback.group("pid") or "0"
            # strace without -tt has no time column. Keep line order with a
            # tiny monotonic step so windows still work.
            timestamp = index * 1e-6
        if not body:
            continue
        if body.startswith("<..."):
            stats.resumed_lines += 1
            continue
        if body.startswith(("+++", "---", "strace:")):
            continue
        if "<unfinished" in body:
            stats.unfinished_lines += 1
            continue
        open_index = body.find("(")
        if open_index <= 0:
            stats.unknown_lines += 1
            continue
        name = body[:open_index].strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            stats.unknown_lines += 1
            continue
        close_index = _find_close(body, open_index)
        if close_index < 0:
            stats.unknown_lines += 1
            continue
        args_text = body[open_index + 1 : close_index]
        tail = body[close_index + 1 :].strip()
        ret = ""
        if "=" in tail:
            ret = tail.split("=", 1)[1].strip()
        elif "<unfinished" in tail:
            stats.unfinished_lines += 1
            continue
        else:
            stats.unknown_lines += 1
            continue

        tid = int(pid_text)
        pid = owners.get(tid, tid)
        args = _split_args(args_text)
        process_fds = fds.setdefault(pid, {})
        values = _normalize(name, args, ret, process_fds)
        event = Event(
            index=index,
            timestamp=timestamp,
            pid=pid,
            tid=tid,
            syscall=name,
            args=values,
            raw=text.strip(),
        )
        index += 1

        result = _FD_RESULT.match(ret)
        if result and name in {"open", "openat", "openat2", "creat", "accept", "socket"}:
            process_fds[int(result.group("fd"))] = result.group("path")
        elif name == "close" and values.get("fd") is not None:
            process_fds.pop(int(values["fd"]), None)

        if name in {"clone", "fork", "vfork"}:
            child_text = ret.strip()
            if child_text.isdigit() and int(child_text) > 0:
                child = int(child_text)
                if name == "clone" and "CLONE_THREAD" in args_text:
                    owners[child] = pid
                else:
                    owners[child] = child
                    if "child" not in values:
                        values["child"] = child
        yield event


def parse_strace(lines: Iterable[str]) -> list[Event]:
    """Parse strace lines into a list (tests and in-memory input)."""
    return list(iter_strace(lines))


# --- auditd ---------------------------------------------------------------

_AUDIT_RECORD = re.compile(
    r"^type=(?P<type>[A-Z0-9_]+)\s+msg=audit\((?P<id>\d+\.\d+:\d+)\):\s*(?P<body>.*)$"
)
_AUDIT_KV = re.compile(r'([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|\S+)')

_X86_64_SYSCALLS = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    4: "stat",
    5: "fstat",
    6: "lstat",
    7: "poll",
    8: "lseek",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    12: "brk",
    13: "rt_sigaction",
    14: "rt_sigprocmask",
    15: "rt_sigreturn",
    16: "ioctl",
    17: "pread64",
    18: "pwrite64",
    19: "readv",
    20: "writev",
    21: "access",
    22: "pipe",
    23: "select",
    24: "sched_yield",
    32: "dup",
    33: "dup2",
    39: "getpid",
    41: "socket",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    46: "sendmsg",
    47: "recvmsg",
    49: "bind",
    50: "listen",
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    61: "wait4",
    62: "kill",
    72: "fcntl",
    74: "fsync",
    75: "fdatasync",
    76: "truncate",
    77: "ftruncate",
    78: "getdents",
    80: "chdir",
    82: "rename",
    83: "mkdir",
    84: "rmdir",
    85: "creat",
    87: "unlink",
    88: "symlink",
    89: "readlink",
    90: "chmod",
    91: "fchmod",
    92: "chown",
    93: "fchown",
    94: "lchown",
    101: "ptrace",
    105: "setuid",
    106: "setgid",
    107: "seteuid",
    108: "setegid",
    117: "setresuid",
    122: "setresgid",
    157: "prctl",
    158: "arch_prctl",
    160: "setrlimit",
    165: "mount",
    166: "umount2",
    175: "init_module",
    176: "delete_module",
    217: "getdents64",
    231: "exit_group",
    233: "epoll_wait",
    257: "openat",
    258: "mkdirat",
    259: "mknodat",
    260: "fchownat",
    261: "futimesat",
    262: "newfstatat",
    263: "unlinkat",
    264: "renameat",
    265: "linkat",
    266: "symlinkat",
    267: "readlinkat",
    268: "fchmodat",
    269: "faccessat",
    280: "utimensat",
    288: "accept4",
    292: "dup3",
    293: "pipe2",
    297: "rt_tgsigqueueinfo",
    299: "recvmmsg",
    316: "renameat2",
    322: "execveat",
    332: "statx",
    424: "pidfd_send_signal",
    427: "pidfd_open",
    434: "pidfd_open",
    435: "clone3",
    437: "openat2",
    438: "pidfd_getfd",
}

_AARCH64_SYSCALLS = {
    0: "io_setup",
    19: "eventfd2",
    23: "dup",
    24: "dup3",
    29: "ioctl",
    33: "mknodat",
    34: "mkdirat",
    35: "unlinkat",
    36: "symlinkat",
    37: "linkat",
    38: "renameat",
    39: "umount2",
    40: "mount",
    45: "truncate",
    46: "ftruncate",
    48: "faccessat",
    49: "chdir",
    51: "chroot",
    52: "fchmod",
    53: "fchmodat",
    54: "fchownat",
    55: "fchown",
    56: "openat",
    57: "close",
    59: "pipe2",
    61: "getdents64",
    62: "lseek",
    63: "read",
    64: "write",
    65: "readv",
    66: "writev",
    67: "pread64",
    68: "pwrite64",
    73: "ppoll",
    76: "splice",
    78: "readlinkat",
    79: "newfstatat",
    80: "fstat",
    81: "sync",
    82: "fsync",
    83: "fdatasync",
    88: "utimensat",
    93: "exit",
    94: "exit_group",
    95: "waitid",
    96: "set_tid_address",
    97: "unshare",
    98: "futex",
    101: "nanosleep",
    105: "init_module",
    106: "delete_module",
    113: "clock_gettime",
    116: "syslog",
    117: "ptrace",
    124: "sched_yield",
    129: "kill",
    130: "tkill",
    131: "tgkill",
    134: "rt_sigaction",
    135: "rt_sigprocmask",
    139: "rt_sigreturn",
    144: "setgid",
    146: "setuid",
    147: "setresuid",
    149: "setresgid",
    160: "uname",
    163: "getrlimit",
    164: "setrlimit",
    167: "prctl",
    172: "getpid",
    173: "getppid",
    174: "getuid",
    175: "geteuid",
    176: "getgid",
    177: "getegid",
    178: "gettid",
    198: "socket",
    199: "socketpair",
    200: "bind",
    201: "listen",
    202: "accept",
    203: "connect",
    204: "getsockname",
    205: "getpeername",
    206: "sendto",
    207: "recvfrom",
    208: "setsockopt",
    209: "getsockopt",
    210: "shutdown",
    211: "sendmsg",
    212: "recvmsg",
    214: "brk",
    215: "munmap",
    216: "mremap",
    220: "clone",
    221: "execve",
    222: "mmap",
    226: "mprotect",
    233: "madvise",
    240: "rt_tgsigqueueinfo",
    242: "accept4",
    243: "recvmmsg",
    260: "wait4",
    261: "prlimit64",
    269: "sendmmsg",
    270: "process_vm_readv",
    271: "process_vm_writev",
    276: "renameat2",
    277: "seccomp",
    278: "getrandom",
    279: "memfd_create",
    280: "bpf",
    281: "execveat",
    285: "copy_file_range",
    291: "statx",
    424: "pidfd_send_signal",
    425: "io_uring_setup",
    434: "pidfd_open",
    435: "clone3",
    436: "close_range",
    437: "openat2",
    438: "pidfd_getfd",
    439: "faccessat2",
    441: "epoll_pwait2",
}

_ARCH_TABLES: dict[str, dict[int, str]] = {
    "x86_64": _X86_64_SYSCALLS,
    "aarch64": _AARCH64_SYSCALLS,
}

_ARCH_IDS: dict[str, str] = {"c000003e": "x86_64", "c00000b7": "aarch64"}

_OPEN_BITS: list[tuple[int, str]] = [
    (0o100, "O_CREAT"),
    (0o200, "O_EXCL"),
    (0o400, "O_NOCTTY"),
    (0o1000, "O_TRUNC"),
    (0o2000, "O_APPEND"),
    (0o4000, "O_NONBLOCK"),
    (0o10000, "O_DSYNC"),
    (0o20000, "O_DIRECTORY"),
    (0o40000, "O_NOFOLLOW"),
    (0o200000, "O_CLOEXEC"),
    (0o2000000, "O_CLOEXEC"),
    (0o400000, "O_DIRECT"),
]


def _audit_kv(body: str) -> dict[str, str]:
    return {match.group(1): _strip_quotes(match.group(2)) for match in _AUDIT_KV.finditer(body)}


def _audit_flags(value: str | None) -> list[str]:
    if value is None:
        return []
    try:
        number = int(value, 16)
    except ValueError:
        return []
    access = {0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}.get(number & 3)
    flags = [access] if access else []
    for bit, name in _OPEN_BITS:
        if number & bit and name not in flags:
            flags.append(name)
    return flags


def _audit_int(value: str | None, base: int = 10) -> int | None:
    if value is None:
        return None
    try:
        return int(value, base)
    except ValueError:
        return None


def _audit_sockaddr(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    try:
        packed = bytes.fromhex(value)
    except ValueError:
        return {}
    if len(packed) < 2:
        return {}
    family = int.from_bytes(packed[0:2], "little")
    if family == 2 and len(packed) >= 8:
        port = int.from_bytes(packed[2:4], "big")
        return {
            "family": "AF_INET",
            "port": port,
            "ip": ".".join(str(byte) for byte in packed[4:8]),
        }
    if family == 10 and len(packed) >= 28:
        port = int.from_bytes(packed[2:4], "big")
        address = ipaddress.IPv6Address(packed[8:24])
        return {"family": "AF_INET6", "port": port, "ip": str(address)}
    return {}


def _audit_argv(records: list[dict[str, str]]) -> list[str]:
    argv: list[tuple[int, str]] = []
    for record in records:
        for key, value in record.items():
            if re.fullmatch(r"a\d+", key):
                argv.append((int(key[1:]), value))
    return [value for _, value in sorted(argv)]


def _audit_event(
    audit_id: str,
    records: list[tuple[str, dict[str, str]]],
    index: int,
) -> Event | None:
    syscall_record = next((kv for kind, kv in records if kind == "SYSCALL"), None)
    if syscall_record is None or "pid" not in syscall_record:
        return None
    pid = _audit_int(syscall_record.get("pid")) or 0
    tid = _audit_int(syscall_record.get("tid")) or pid
    arch_id = syscall_record.get("arch", "")
    arch_name = _ARCH_IDS.get(arch_id)
    number = _audit_int(syscall_record.get("syscall"))
    if arch_name is not None and number is not None:
        syscall = _ARCH_TABLES[arch_name].get(number, f"syscall_{number}")
    else:
        syscall = f"syscall_{number}" if number is not None else "unknown"

    paths: list[str] = []
    cwd = ""
    sockaddr: dict[str, Any] = {}
    exec_records: list[dict[str, str]] = []
    for kind, kv in records:
        if kind == "PATH" and kv.get("name"):
            paths.append(kv["name"])
        elif kind == "CWD":
            cwd = kv.get("cwd", "")
        elif kind == "SOCKADDR":
            sockaddr = _audit_sockaddr(kv.get("saddr"))
        elif kind == "EXECVE":
            exec_records.append(kv)

    def resolve(path: str) -> str:
        if path.startswith("/") or not cwd:
            return path
        return posixpath.normpath(posixpath.join(cwd, path))

    paths = [resolve(path) for path in paths]
    values: dict[str, Any] = {"arch": arch_name or arch_id or "unknown"}
    if arch_name is None:
        values["arch_supported"] = False
    if paths:
        values["path"] = paths[0]
        if len(paths) > 1:
            values["path2"] = paths[1]

    if syscall in {"open", "openat", "openat2", "creat"}:
        flag_key = "a2" if syscall == "openat" else "a1"
        values["flags"] = _audit_flags(syscall_record.get(flag_key))
        mode_key = "a3" if syscall == "openat" else "a2"
        values["mode"] = _audit_int(syscall_record.get(mode_key), 16)
    elif syscall in {"chmod", "fchmod"}:
        values["mode"] = _audit_int(syscall_record.get("a1"), 16)
    elif syscall == "fchmodat":
        values["mode"] = _audit_int(syscall_record.get("a2"), 16)

    if syscall == "execve":
        values["path"] = syscall_record.get("exe", values.get("path", ""))
        values["argv"] = _audit_argv(exec_records)
    elif syscall == "execveat":
        values["argv"] = _audit_argv(exec_records)

    if syscall == "connect":
        values.update(sockaddr)

    if syscall == "ptrace":
        request = _audit_int(syscall_record.get("a0"), 16)
        target = _audit_int(syscall_record.get("a1"), 16)
        if request is not None:
            values["request"] = _PTRACE_REQUESTS.get(request, f"PTRACE_{request}")
        if target is not None:
            values["target_pid"] = target

    timestamp = float(audit_id.split(":")[0])
    raw = f"type=SYSCALL msg=audit({audit_id}): " + " ".join(
        f"{key}={value}" for key, value in syscall_record.items()
    )
    return Event(
        index=index,
        timestamp=timestamp,
        pid=pid,
        tid=tid,
        syscall=syscall,
        args=values,
        raw=raw,
    )


def parse_auditd(lines: list[str]) -> list[Event]:
    """Parse auditd records, grouping them by audit id."""
    groups: dict[str, list[tuple[str, dict[str, str]]]] = {}
    for line in lines:
        match = _AUDIT_RECORD.match(line.strip())
        if not match:
            continue
        groups.setdefault(match.group("id"), []).append(
            (match.group("type"), _audit_kv(match.group("body")))
        )
    events: list[Event] = []
    for audit_id, records in groups.items():
        event = _audit_event(audit_id, records, len(events))
        if event is not None:
            events.append(event)
    events.sort(key=lambda event: (event.timestamp, event.pid))
    for index, event in enumerate(events):
        if event.index != index:
            events[index] = Event(
                index=index,
                timestamp=event.timestamp,
                pid=event.pid,
                tid=event.tid,
                syscall=event.syscall,
                args=event.args,
                raw=event.raw,
            )
    return events


def parse_trace(text: str) -> ParsedTrace:
    """Parse a trace file, detecting auditd or strace format."""
    lines = text.splitlines()
    if any("type=SYSCALL" in line and "msg=audit(" in line for line in lines):
        events = parse_auditd(lines)
        if not events:
            raise TraceError("auditd log has no usable SYSCALL records")
        return ParsedTrace(fmt="auditd", events=events)
    events = parse_strace(lines)
    if not events:
        raise TraceError("trace contains no parsable syscall events")
    return ParsedTrace(fmt="strace", events=events)


def iter_lines_trace(
    lines: Iterable[str], stats: ParseStats | None = None
) -> tuple[str, Iterator[Event]]:
    """Detect the format from the first lines and stream the events."""
    iterator = iter(lines)
    head = list(islice(iterator, 64))
    if any("msg=audit(" in line for line in head):
        parsed = parse_trace("".join(head) + "".join(iterator))
        return parsed.fmt, iter(parsed.events)
    return "strace", iter_strace(chain(head, iterator), stats)


def iter_trace(path: Path, stats: ParseStats | None = None) -> tuple[str, Iterator[Event]]:
    """Open a trace file and stream its events line by line."""
    handle = path.open("r", encoding="utf-8", errors="replace")
    try:
        head = list(islice(handle, 64))
        if any("msg=audit(" in line for line in head):
            try:
                parsed = parse_trace("".join(head) + "".join(handle))
            finally:
                handle.close()
            return parsed.fmt, iter(parsed.events)
    except Exception:
        handle.close()
        raise

    def stream() -> Iterator[Event]:
        try:
            yield from iter_strace(chain(head, handle), stats)
        finally:
            handle.close()

    return "strace", stream()
