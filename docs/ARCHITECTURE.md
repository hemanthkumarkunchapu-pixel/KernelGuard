# Architecture

KernelGuard has a Python CLI and a BCC loader that attaches an eBPF C program to the Linux kernel. The program observes `execve`, `tcp_connect`, and `vfs_write` events and sends them to the loader through a BCC perf buffer.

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
             sys_enter_execve + tcp_connect kprobe + vfs_write kprobe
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

The CLI in `kernelguard/cli.py` provides `doctor` and `trace`. `doctor` runs environment checks and returns a failing exit status if any check fails. `trace` calls the controller in `kernelguard/controller.py`.

The controller imports the system `bcc` Python bindings, then asks BCC to compile and load `kernelguard/ebpf/execve_trace.c`. That C program hooks the `sys_enter_execve` tracepoint and the `tcp_connect` and `vfs_write` kernel functions, submitting perf-buffer events with process and event-specific details. Write events are limited to regular files, ignore zero-byte writes and the tracer's own process, and read up to eight dentry names into fixed 32-byte slots. The controller joins those slots into a bounded path and reports truncation if the walk reaches eight components or a name exceeds its slot; if ancestry cannot be read, the kernel program falls back to the base name. The controller formats each event as text or JSON, prints it unless `--quiet` is used, and appends event lines when `--output` is specified.

The controller receives perf-buffer lost counts, cleans up BCC resources, and prints lost-event counts and totals by event type on Ctrl-C. `--output` also supplies the output file's inode and device to the BPF program so writes to that file can be skipped.

`trace --pid PID` filters events to one process. With `--follow-children`, a BPF hash map tracks tasks forked by the selected process and its descendants; the map is consulted by each event hook and entries are removed when tasks exit. Threads of the original process are included by checking its TGID. This option is opt-in and does not change ordinary `--pid` tracing.

This describes the current implementation only. The program logs `execve`, `tcp_connect`, and `vfs_write` events; syscall blocking, policy enforcement, and cgroups integration are planned and are not implemented.
