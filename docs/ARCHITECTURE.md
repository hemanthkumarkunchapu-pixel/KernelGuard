# Architecture

KernelGuard has a small user-space CLI and a BCC loader that attaches an eBPF C program to the Linux kernel's `execve` system-call entry tracepoint and `tcp_connect` kprobe. The program sends event data back to the loader, which formats and prints it, and can append event lines to a file.

```text
 User
  |
  | kernelguard doctor / kernelguard trace
  v
 CLI (Python)
  |-- doctor: check Linux, kernel version, root, BCC, and BTF/headers
  |
  `-- trace --> BCC loader (Python)
                  | compile and load
                  v
             eBPF C program
             sys_enter_execve + tcp_connect
                  |
                  | execve: pid, ppid, uid, comm, filename
                  | connect: pid, uid, comm, family, destination, port
                  v
             BCC perf buffer
                  |
                  v
             Loader formats event lines
                  |--> terminal
                  `--> optional append-only output file
```

The CLI in `kernelguard/cli.py` provides the `doctor` and `trace` commands. `doctor` runs environment checks and returns a failing exit status if any check fails. `trace` calls the controller in `kernelguard/controller.py`.

The controller imports the system `bcc` Python bindings, then asks BCC to compile and load `kernelguard/ebpf/execve_trace.c`. That C program hooks the `sys_enter_execve` tracepoint and the `tcp_connect` kernel function, submitting perf-buffer events with process and event-specific details. TCP destinations support IPv4 and IPv6, and the reported port is converted from network byte order. The controller formats each event as text or JSON, prints it unless `--quiet` is used, and appends event lines when `--output` is specified. On Ctrl-C, it cleans up BCC resources and prints totals by event type and a trace summary.

This describes the current implementation only. The program logs `execve` and `tcp_connect` events; it does not monitor file writes, filter by PID, block operations, or enforce policies.
