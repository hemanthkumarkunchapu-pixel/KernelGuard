# KernelGuard

KernelGuard is a Linux command-line tool that uses eBPF and BCC to observe process execution, outbound TCP connection attempts, and regular-file writes.

It is observational: KernelGuard reports events but does not block or modify them. It is intended for debugging, auditing, and security investigation.

## Features

- **Process execution:** logs `execve` events with PID, parent PID, UID, command name, and filename.
- **Network connections:** logs outbound `tcp_connect` events with PID, UID, command name, address family, destination address, and destination port.
- **File writes:** logs regular-file `vfs_write` events with PID, UID, command name, file path, byte count, and truncation status.
- **Environment checks:** the `doctor` command validates Linux, kernel version, root access, BCC, BTF data, and kernel headers.
- **Process filtering:** trace one PID, optionally including its descendants.
- **Flexible output:** emit human-readable text or JSON Lines to the terminal and/or an append-only output file.
- **Trace summary:** report elapsed time, event counts, lost events, and parse errors when tracing stops.

## Requirements

- Linux, including Ubuntu running in WSL2.
- Python 3.10 or newer.
- Root access.
- BCC and its Python bindings from Ubuntu system packages.

Kernel BTF at `/sys/kernel/btf/vmlinux` is sufficient for BCC to compile the eBPF program.

## Installation

Run all commands from Ubuntu or WSL2 Ubuntu, not Windows PowerShell:

```bash
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc
