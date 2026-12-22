# Architecture

KernelGuard has a small user-space CLI and a BCC loader that attaches an eBPF C program to the Linux kernel's `execve` system-call entry tracepoint and `tcp_connect` and `vfs_write` kprobes. The program sends event data back to the loader, which formats and prints it, and can append event lines to a file.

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
             sys_enter_execve + tcp_connect + vfs_write
                  |
                  | execve: pid, ppid, uid, comm, filename
                  | connect: pid, uid, comm, family, destination, port
                  | write: pid, uid, comm, file path, byte count, truncated
                  v
             BCC perf buffer
                  |
                  v
             Loader formats event lines
                  |--> terminal
                  `--> optional append-only output file
```

The CLI in `kernelguard/cli.py` provides the `doctor` and `trace` commands. `doctor` runs environment checks and returns a failing exit status if any check fails. `trace` calls the controller in `kernelguard/controller.py`.

The controller imports the system `bcc` Python bindings, then asks BCC to compile and load `kernelguard/ebpf/execve_trace.c`. That C program hooks the `sys_enter_execve` tracepoint and the `tcp_connect` and `vfs_write` kernel functions, submitting perf-buffer events with process and event-specific details. Write events are limited to regular files, ignore zero-byte writes and the tracer's own process, and read up to eight dentry names into fixed 32-byte slots. The controller joins those slots into a bounded path and reports truncation if the walk reaches eight components or a name exceeds its slot; if ancestry cannot be read, the kernel program falls back to the base name. TCP destinations support IPv4 and IPv6, and the reported port is converted from network byte order. The controller formats each event as text or JSON, prints it unless `--quiet` is used, and appends event lines when `--output` is specified. On Ctrl-C, it cleans up BCC resources and prints totals by event type and a trace summary.

`trace --pid PID` filters events to one process. With `--follow-children`, a BPF hash map tracks tasks forked by the selected process and its descendants; the map is consulted by each event hook and entries are removed when tasks exit. Threads of the original process are included by checking its TGID. This option is opt-in and does not change ordinary `--pid` tracing.

This describes the current implementation only. The program logs `execve`, `tcp_connect`, and `vfs_write` events; syscall blocking, policy enforcement, and cgroups integration are planned and are not implemented.
