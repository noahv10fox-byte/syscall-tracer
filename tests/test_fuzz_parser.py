"""Light fuzz test: random lines must never raise from the strace parser."""

from __future__ import annotations

import random
import string

from syscall_tracer.parser import ParseStats, iter_strace

VALID = [
    '9 1700000000.100000 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 3</etc/hosts>',
    '9 1700000000.200000 read(3</etc/hosts>, "127.0.0.1 localhost", 21) = 21',
    "9 1700000000.300000 close(3) = 0",
    '9 1700000000.400000 execve("/bin/sh", ["/bin/sh", "-c", "id"], 0x7ffd) = 0',
    "9 1700000000.500000 clone(child_stack=NULL, flags=CLONE_THREAD, 0) = 10",
    "10 1700000000.600000 connect(3, {sa_family=AF_INET, sin_port=htons(443), "
    'sin_addr=inet_addr("198.51.100.1")}, 16) = 0',
    "9 1700000000.700000 --- SIGCHLD {si_signo=SIGCHLD} ---",
    "9 1700000000.800000 +++ exited with 0 +++",
]

PRINTABLE = string.printable.replace("\r", "").replace("\n", "")


def _garbage(rng: random.Random) -> str:
    length = rng.randint(0, 100)
    return "".join(rng.choice(PRINTABLE) for _ in range(length))


def _mutate(rng: random.Random, line: str) -> str:
    cut = rng.randint(1, len(line))
    text = line[:cut]
    if rng.random() < 0.5:
        position = rng.randint(0, len(text))
        text = text[:position] + rng.choice(PRINTABLE) + text[position:]
    return text


def test_fuzz_parser_handles_random_lines() -> None:
    rng = random.Random(20261211)
    lines: list[str] = []
    for _ in range(2000):
        roll = rng.random()
        if roll < 0.25:
            lines.append(rng.choice(VALID))
        elif roll < 0.5:
            lines.append(_mutate(rng, rng.choice(VALID)))
        else:
            lines.append(_garbage(rng))

    stats = ParseStats()
    events = list(iter_strace(lines, stats))

    assert events, "valid lines should still produce events"
    assert stats.unknown_lines + stats.unfinished_lines + stats.resumed_lines > 0
    assert all(event.syscall for event in events)
