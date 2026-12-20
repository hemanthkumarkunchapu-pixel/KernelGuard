# KernelGuard

KernelGuard is a Linux command-line tool that uses eBPF and BCC to observe process execution and TCP connection attempts. It records Linux `execve` events, including the process ID, parent process ID, user ID, command name, and filename passed to `execve`, and `tcp_connect` events with the process ID, user ID, command name, address family, destination address, and destination port. Its `doctor` command checks whether the environment has the prerequisites for tracing.

## Requirements

- Linux, including WSL2 running Ubuntu. Run the commands inside Ubuntu/WSL, not in Windows PowerShell.
- Root access to run the tracer.
- BCC and its Python bindings installed from Ubuntu system packages.
- Kernel BTF data or matching kernel headers for BCC to compile the eBPF program.
- Python 3.10 or newer.

## Install

On Ubuntu or WSL2 Ubuntu, install BCC and the headers for the running kernel:

```sh
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r) python3-venv
```

From the KernelGuard project directory, create a virtual environment that can also see Ubuntu's system-installed BCC bindings, then install KernelGuard:

```sh
python3 -m venv --system-site-packages .venv
. .venv/bin/activate
python -m pip install -e .
```

## Usage

Check the environment before tracing. `doctor` reports Linux, kernel version, root, BCC import, and whether BTF data or kernel headers are present:

```sh
sudo python3 -m kernelguard doctor
```

Start tracing `execve` and `tcp_connect` events and stop with Ctrl-C:

```sh
sudo python3 -m kernelguard trace
```

When stopped with Ctrl-C, the tracer prints the number of events seen and lost, the count for each event type, and the elapsed runtime. For example:

```text
Trace summary: events seen=13, events lost=0, execve=9, connect=4, runtime=32.654s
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
