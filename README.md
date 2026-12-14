# KernelGuard

**An eBPF-powered, kernel-level runtime security sandbox for executing untrusted Python code.**

[![Platform](https://img.shields.io/badge/Platform-Linux%20Kernel%20(eBPF)-blue)](#architecture-flow)
[![Stack](https://img.shields.io/badge/Stack-Python%20%7C%20C%20%7C%20BCC-informational)](#core-modules)
[![Status](https://img.shields.io/badge/Status-Week%201%20In%20Progress-yellow)](#development-roadmap)

---

## Executive Overview

By default, Python scripts and third-party dependencies execute with the full operating-system privileges of the invoking user, making it difficult to observe or restrict unauthorized file writes, process spawns, and outbound network connections.

**KernelGuard** eliminates the need for fragile user-space sandboxing by enforcing security directly inside **Ring 0 (Linux Kernel space)** via **eBPF (Extended Berkeley Packet Filter)** and **BCC (BPF Compiler Collection)**. Operating invisibly beneath the Python interpreter, KernelGuard monitors and enforces fine-grained system call policies per process ID (PID) and cgroup—without modifying the target script, requiring cloud infrastructure, or introducing heavy virtualization overhead.

---

## Architecture Flow

KernelGuard separates **Policy & Lifecycle Management (User Space)** from **Syscall Interception & Enforcement (Kernel Space)**:

```text
                         USER SPACE (Controller & CLI)
┌────────────────────────────────────────────────────────────────────────────┐
│ Security CLI (kernelguard run untrusted.py --block-network)                │
│   ├──► Python BPF Controller (bcc) ──► Compiles & loads eBPF C hooks       │
│   └──► JSON Policy Engine          ──► Writes allowed PIDs, IPs & paths    │
└───────────────────────────────┬──────────────────────────▲─────────────────┘
                                │                          │
              Loads probes &    │                          │ Streams syscall
              policy maps       │                          │ logs & -EPERM alerts
                                ▼                          │
                         KERNEL SPACE (Ring 0 / eBPF)
┌────────────────────────────────────────────────────────────────────────────┐
│ eBPF Syscall Hooks:  execve  │  tcp_connect  │  vfs_write                  │
│   ├──► Scope Filter: Target Python PID / cgroup                            │
│   └──► Policy Check: Match against eBPF Policy Maps                        │
│          ├── [Authorized]   ──► Allow syscall  ──► OS (Files / Net / Proc) │
│          └── [Unauthorized] ──► Block (-EPERM) ──► Notify Controller       │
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
1. **Invocation:** The operator launches a Python script through the Security CLI alongside a JSON policy (or CLI flags such as `--block-network`).
2. **Kernel Instrumentation:** The Python BCC controller compiles the eBPF C program and attaches hooks directly to kernel system calls (`execve`, `tcp_connect`, `vfs_write`).
3. **Process Isolation:** Target PIDs and `cgroups` are passed into eBPF maps so instrumentation applies strictly to the sandboxed workload rather than the entire host.
4. **Zero-Trust Enforcement:** Every intercepted syscall is evaluated in kernel space before reaching OS resources. Allowed operations proceed normally (`< 1ms` target latency); unauthorized actions are blocked immediately with `-EPERM` (*Operation Not Permitted*) and streamed back to the console as real-time alerts.

---

## Core Modules

| Component | Layer | Responsibility |
| :--- | :--- | :--- |
| **eBPF C Probes** | Kernel Space (Ring 0) | Low-level C hooks attached to `execve`, `tcp_connect`, and `vfs_write` to inspect and enforce syscall behavior. |
| **Python BPF Controller** | User Space (`bcc`) | Compiles and injects eBPF C programs into the kernel, collects event logs, and cleans up kernel hooks on exit. |
| **cgroups & PID Filter** | Kernel / User Space | Scopes tracing and enforcement exclusively to targeted Python process trees. |
| **JSON Policy Engine** | User Space | Defines allowlists for permitted file paths, IP addresses, and execution rules *(planned in Week 3)*. |
| **Security CLI** | User Space | Terminal interface for launching sandboxed scripts and surfacing color-coded security alerts *(e.g., `kernelguard run untrusted.py --block-network`)*. |

---

## Key Design Principles

* **Kernel-Level Visibility:** Intercepting raw syscalls at Ring 0 prevents untrusted Python code or C-extensions from bypassing user-space wrappers.
* **IDS-to-IPS Progression:** Transitions cleanly from passive syscall auditing (Intrusion Detection) to active `-EPERM` enforcement (Intrusion Prevention).
* **Zero-Cloud & Edge-Ready:** Runs natively on local Linux hosts and constrained edge devices without external brokers, containers, or managed cloud services.
* **Developer-First Observability:** Terminal-driven workflow designed for developers and sysadmins with structured interception logs and clear alert output.

---

## Development Roadmap

**Current Status:** `Week 1 in progress`

| Milestone | Kernel Engineering (C / eBPF) | Python Controller (`bcc` / CLI) | Status |
| :--- | :--- | :--- | :--- |
| **Week 1** | **eBPF Foundations:** Implement base eBPF C program intercepting the `execve` (process execution) syscall. | **BCC Integration:** Build Python `bcc` loader to inject the C program and stream intercept logs to console. | In Progress |
| **Week 2** | **Syscall Hooking:** Expand eBPF probes to hook `tcp_connect` (network) and `vfs_write` (filesystem). | **PID Filtering:** Pass target PIDs to the kernel so monitoring is isolated to the target process. | Planned |
| **Week 3** | **Active Blocking:** Upgrade hooks from IDS (logging) to IPS (blocking) returning `-EPERM` on policy violations. | **Policy Engine:** Implement JSON policy engine for allowed IP addresses and filesystem paths. | Planned |
| **Week 4** | **Daemon Packaging:** Package as a `systemd` service with graceful kernel hook cleanup on shutdown. | **CLI Polish:** Finalize the colored terminal CLI and security alert formatting. | Planned |
