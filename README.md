# KernelGuard

**A Linux kernel tracing project using eBPF and BCC to build runtime security observability.**

[![Platform](https://img.shields.io/badge/Platform-Linux%20Kernel%20(eBPF)-blue)](#architecture-flow)
[![Stack](https://img.shields.io/badge/Stack-Python%20%7C%20C%20%7C%20BCC-informational)](#core-modules)
[![Status](https://img.shields.io/badge/Status-Week%201%20In%20Progress-yellow)](#development-roadmap)

---

## Executive Overview

By default, Python scripts and third-party dependencies execute with the full operating-system privileges of the invoking user, making it difficult to observe or restrict unauthorized file writes, process spawns, and outbound network connections.

**KernelGuard** currently provides Linux kernel tracing for process execution via **eBPF (Extended Berkeley Packet Filter)** and **BCC (BPF Compiler Collection)**. Week 1 delivers `execve` logging; enforcement, blocking, PID/cgroup filtering, and policy handling are planned rather than implemented.

---

## Architecture Flow

The planned architecture separates **Policy & Lifecycle Management (User Space)** from **Syscall Interception & Enforcement (Kernel Space)**:

```text
                         USER SPACE (Controller & CLI)
┌────────────────────────────────────────────────────────────────────────────┐
│ Security CLI (planned: kernelguard run untrusted.py --block-network)        │
│   ├──► Python BPF Controller (bcc) ──► Loads the execve hook (done)        │
│   └──► JSON Policy Engine (planned) ──► Allowed PIDs, IPs & paths         │
└───────────────────────────────┬──────────────────────────▲─────────────────┘
                                │                          │
               Loads execve probe │                          │ Streams
               Policy maps (planned) │                         │ execve logs
                                ▼                          │
                         KERNEL SPACE (Ring 0 / eBPF)
┌────────────────────────────────────────────────────────────────────────────┐
│ eBPF Syscall Hooks: execve (done) │ tcp_connect (planned) │ vfs_write (planned) │
│   ├──► Scope Filter (planned): Target Python PID / cgroup                  │
│   └──► Policy Check (planned): Match against eBPF Policy Maps              │
│          ├── [Authorized] (planned) ──► Allow syscall ──► OS (Files / Net / Proc) │
│          └── [Unauthorized] (planned) ──► Block (-EPERM) ──► Notify Controller │
└───────────────────────────────▲────────────────────────────────────────────┘
                                │
                                │ Invokes raw syscalls
                                │
                 ┌──────────────┴──────────────┐
                 │    Target Python Process    │
                 │     (Untrusted Script)      │
                 └─────────────────────────────┘
```

### How the Flow Works
1. **Invocation goal:** Launching a Python script through the Security CLI alongside a JSON policy (or CLI flags such as `--block-network`) is planned.
2. **Kernel Instrumentation:** The Python BCC controller currently compiles the eBPF C program and attaches the `execve` hook. Hooks for `tcp_connect` and `vfs_write` are planned.
3. **Process Isolation goal:** Passing target PIDs and `cgroups` into eBPF maps for scoped instrumentation is planned.
4. **Zero-Trust Enforcement goal:** The planned design will evaluate intercepted syscalls in kernel space before they reach OS resources. Unauthorized actions are planned to be blocked with `-EPERM` (*Operation Not Permitted*) and reported as real-time alerts.


---

## Core Modules

| Component | Layer | Responsibility |
| :--- | :--- | :--- |
| **eBPF C Probes** | Kernel Space (Ring 0) | The current low-level C hook traces `execve`; `tcp_connect` and `vfs_write` hooks are planned. |
| **Python BPF Controller** | User Space (`bcc`) | Compiles and injects the `execve` eBPF C program, collects event logs, and exposes the `kernelguard trace` and `kernelguard doctor` commands. |
| **cgroups & PID Filter** | Kernel / User Space | Planned scope filtering for targeted Python process trees. |
| **JSON Policy Engine** | User Space | Planned allowlists for permitted file paths, IP addresses, and execution rules *(planned in Week 3)*. |
| **Security CLI** | User Space | `kernelguard trace` and `kernelguard doctor` are available; launching sandboxed scripts and surfacing colored alerts are planned. |

---

## Key Design Principles

* **Kernel-Level Visibility goal:** Future syscall tracing would observe raw syscalls below Python and C-extension user-space wrappers.
* **IDS-to-IPS goal:** KernelGuard currently provides passive `execve` auditing; progression to active `-EPERM` enforcement is planned.
* **Zero-Cloud & Edge-Ready:** A local Linux-hosted design remains a goal, with no external broker or virtualization requirement claimed for the Week 1 implementation.
* **Developer-First Observability:** The current terminal workflow provides `execve` interception logs; expanded structured output and clear alert formatting are planned.

---


## Current status (Week 1)

- [x] `execve` interception through bcc on Linux
- [x] `kernelguard trace`
- [x] `kernelguard doctor`
- [ ] `tcp_connect` hook (planned)
- [ ] `vfs_write` hook (planned)
- [ ] PID filtering (planned)
- [ ] Blocking with `-EPERM` (planned)
- [ ] JSON policy engine (planned)
- [ ] systemd packaging (planned)
- [ ] Colored alerts (planned)

### Trace usage

```sh
sudo python3 -m kernelguard trace [--output FILE] [--quiet]
```

`--output FILE` appends event lines to a file, and `--quiet` suppresses event
lines in the terminal while keeping the startup message and summary.

## Development Roadmap

**Current status:** Week 1 provides `execve` tracing and the `trace`/`doctor` CLI commands.

| Milestone | Kernel Engineering (C / eBPF) | Python Controller (`bcc` / CLI) | Status |
| :--- | :--- | :--- | :--- |
| **Week 1** | **eBPF Foundations:** Implemented the base eBPF C program that traces `execve` process execution. | **BCC Integration:** Implemented the Python `bcc` loader, `kernelguard trace`, and `kernelguard doctor`. | Done |
| **Week 2** | **Syscall Hooking:** Expand eBPF probes to hook `tcp_connect` (network) and `vfs_write` (filesystem). | **PID Filtering:** Pass target PIDs to the kernel so monitoring is isolated to the target process. | Planned |
| **Week 3** | **Active Blocking:** Upgrade hooks from IDS (logging) to IPS (blocking) returning `-EPERM` on policy violations. | **Policy Engine:** Implement JSON policy engine for allowed IP addresses and filesystem paths. | Planned |
| **Week 4** | **Daemon Packaging:** Package as a `systemd` service with graceful kernel hook cleanup on shutdown. | **CLI Polish:** Finalize the colored terminal CLI and security alert formatting. | Planned |
