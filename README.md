# KernelGuard

KernelGuard is a Linux command-line tool that uses eBPF and BCC to observe process execution, TCP connection attempts, and file writes. It records Linux execve events, including the process ID, parent process ID, user ID, command name, and filename passed to execve; tcp_connect events with the process ID, user ID, command name, address family, destination address, and destination port; and regular-file vfs_write events with the process ID, user ID, command name, file path, and byte count. Its doctor command checks whether the environment has the prerequisites for tracing.

## Requirements

Linux, including WSL2 running Ubuntu. Run the commands inside Ubuntu/WSL, not in Windows PowerShell.
Root access to run the tracer.
BCC and its Python bindings installed from Ubuntu system packages.
Kernel BTF at /sys/kernel/btf/vmlinux is sufficient for BCC to compile the eBPF program; doctor checks this.
Python 3.10 or newer.

## Install

On Ubuntu or WSL2 Ubuntu, install BCC and its Python bindings:

sudo apt update
sudo apt install bpfcc-tools python3-bpfcc

Kernel BTF at /sys/kernel/btf/vmlinux is enough; doctor checks for it. Run commands from the KernelGuard project directory with sudo python3 -m kernelguard ....

## Usage

Check the environment before tracing. doctor reports Linux, kernel version, root, BCC import, and whether BTF data or kernel headers are present:

sudo python3 -m kernelguard doctor

Start tracing execve, tcp_connect, and regular-file vfs_write events and stop with Ctrl-C:

sudo python3 -m kernelguard trace

When stopped with Ctrl-C, the tracer prints the number of events seen and lost, the count for each event type, the elapsed runtime, and parse errors. Write events store up to eight dentry-name components in fixed 32-byte slots and include a truncated flag when the path is incomplete. If the kernel does not allow the tracer to read the dentry ancestry, it falls back to the file's base name and marks the path as truncated. The tracer skips zero-byte writes, non-regular files, and writes from its own process.

The trace command accepts these options:

--output FILE: append event lines to a file.
--pid PID: trace only the specified positive process ID. The process must exist when tracing starts.
--follow-children: when used with --pid, also trace processes it spawns, recursively.
--quiet: suppress event lines in the terminal; startup and final summary messages remain.
--debug: print the constants substituted into the BPF source.
--format text|json: choose text output (the default) or one JSON object per event line. JSON formatting applies to event lines.

For example, append JSON event lines to a file without printing the event lines in the terminal:

sudo python3 -m kernelguard trace --output events.jsonl --quiet --format json

Trace a process and its descendants:

sudo python3 -m kernelguard trace --pid 1234 --follow-children

## Status

execve, tcp_connect, and vfs_write logging work today. Single-PID filtering with --pid works and is covered by tests; optional child-process following is available with --follow-children. The tracer is currently observational: syscall blocking, policy enforcement, and cgroups integration are planned, not implemented.

## Known limitations

vfs_write paths on mounts outside the normal root mount, including /proc, /sys, and WSLg mounts, may show a path without the mount prefix.
vfs_write can be very noisy on a busy system.
In a tight loop of tens of thousands of writes, the tracer lost about 84% of write events, as counted in events lost in the trace summary. See docs/LATENCY.md for details and reproduction instructions.

For a description of the current components and event flow, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
