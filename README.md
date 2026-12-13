# KernelGuard

KernelGuard is an eBPF-powered runtime security sandbox for Python. Untrusted Python code currently runs with the user's full permissions, making it difficult to observe or control its access to operating-system resources.

## 4-week plan

- Week 1: `execve` interception and a BCC loader.
- Week 2: `tcp_connect` and `vfs_write` hooks and PID filtering.
- Week 3: blocking with `-EPERM` and a JSON policy engine.
- Week 4: systemd packaging and a colored CLI.

Status: Week 1 in progress
