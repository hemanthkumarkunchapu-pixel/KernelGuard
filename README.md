# KernelGuard

KernelGuard is a Linux command-line tool that uses eBPF and BCC to observe process execution and TCP connection attempts. It records Linux `execve` events, including the process ID, parent process ID, user ID, command name, and filename passed to `execve`, and `tcp_connect` events with the process ID, user ID, command name, address family, destination address, and destination port. Its `doctor` command checks whether the environment has the prerequisites for tracing.

## Requirements

- Linux, including WSL2 running Ubuntu. Run the commands inside Ubuntu/WSL, not in Windows PowerShell.
- Root access to run the tracer.
- BCC and its Python bindings installed from Ubuntu system packages.
- Kernel BTF at `/sys/kernel/btf/vmlinux` is sufficient for BCC to compile the eBPF program; `doctor` checks this.
- Python 3.10 or newer.

## Install

On Ubuntu or WSL2 Ubuntu, install BCC and its Python bindings:

```sh
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc
```

Kernel BTF at `/sys/kernel/btf/vmlinux` is enough; `doctor` checks for it. Run commands from the KernelGuard project directory with `sudo python3 -m kernelguard ...`.

## Usage

Check the environment before tracing. `doctor` reports Linux, kernel version, root, BCC import, and whether BTF data or kernel headers are present:

```sh
sudo python3 -m kernelguard doctor
```

Start tracing `execve` and `tcp_connect` events and stop with Ctrl-C:

```sh
sudo python3 -m kernelguard trace
```

When stopped with Ctrl-C, the tracer prints the number of events seen and lost, the count for each event type, the elapsed runtime, and parse errors. For example:

```text
Trace summary: events seen=6, events lost=0, execve=5, connect=1, runtime=66.006s, parse_errors=0
```

The `trace` command accepts these options:

- `--output FILE`: append event lines to a file.
- `--quiet`: suppress event lines in the terminal; startup and final summary messages remain.
- `--format text|json`: choose text output (the default) or one JSON object per event line. JSON formatting applies to event lines.

For example, append JSON event lines to a file without printing the event lines in the terminal:

```sh
sudo python3 -m kernelguard trace --output events.jsonl --quiet --format json
```

## Status

`execve` and `tcp_connect` logging work today. `vfs_write`, PID filtering, blocking, and policies are planned and are not implemented.

For a description of the current components and event flow, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
