# Security

## What a finding is

A finding is one rule match in a trace. It names the rule, the process, the
time and the evidence lines from the trace. A high finding makes the CLI exit
with code 1.

## Findings are leads, not proof

The rules are heuristics. A finding shows that a process did something that
malware often does. It does not prove that the process is malware. Admin tools,
installers and backup jobs can do the same syscalls.

Always read the evidence lines and the process context before you act.

## Report a false positive

Open an issue at
https://github.com/noahv10fox-byte/syscall-tracer/issues and include:

- the rule ID (for example `ST-017`);
- the evidence line or a short trace excerpt;
- why the behavior is normal in your case;
- the OS and `strace` version.

Remove secrets, hostnames and personal data from the excerpt. Do not attach a
live malware sample or a full production trace.

## Report a tool security problem

If the problem is in the tool itself, open an issue with the details. Do not
include real credentials or sensitive trace data.
