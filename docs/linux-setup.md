# Linux setup

KernelGuard requires Linux, root privileges, BCC, and either kernel BTF
data or matching kernel headers.

## Ubuntu

Run this setup on Ubuntu. WSL can run the `doctor` checks, but whether BPF
tracing works depends on the WSL kernel's eBPF support and permissions.

If the project is open in Windows VS Code and you run commands from a
PowerShell terminal, enter WSL before using Linux commands:

```powershell
wsl
```

Then change to the project inside WSL:

```sh
cd "/mnt/c/INTERNSHIP INFO TACT/KernelGuard"
```

Do not run `cd "/mnt/c/..."` or `sudo python3 ...` directly in PowerShell;
PowerShell does not interpret WSL mount paths or Linux `sudo` commands.
If tracing fails with `Permission denied`, the kernel does not allow this
BPF program to load; use a WSL kernel with eBPF support enabled or run on a
native Linux host or Linux virtual machine.

Install BCC and the headers for the running kernel:

```sh
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

If `/sys/kernel/btf/vmlinux` and `/lib/modules/$(uname -r)/build` are
both missing after installation, reboot, then verify that the selected
kernel package is supported by this Ubuntu release.

From the project directory, verify the environment with the system Python:

```sh
sudo python3 -m kernelguard doctor
```

Every check should report `PASS`. Then run the tracer:

```sh
sudo python3 -m kernelguard trace [--output FILE] [--pid PID]
                                [--follow-children] [--quiet] [--debug]
                                [--format text|json]
```

`--output FILE` appends event lines to a file, and `--quiet` suppresses event
lines in the terminal while keeping the startup message and summary.
`--debug` prints the tracer TGID and output file inode/device constants passed
to the BPF compiler. To include a selected process's descendants, use
`--pid PID --follow-children`.

Press `Ctrl-C` to stop tracing.

## Results on my machine

### Verified `execve` tracing on WSL2 Ubuntu

```
Tracing execve events; press Ctrl-C to stop.
TIME          PID   PPID  UID  PROCESS          FILENAME
12:22:11.128  774   568   1000 bash             /usr/bin/ls
12:22:16.748  775   568   1000 bash             /usr/bin/whoami
12:22:25.461  779   568   1000 bash             /usr/bin/date
```

`<<Trace summary: events seen=13, events lost=0, runtime=212.937s>>`

The `Relay` lines are WSL helper processes and the compiler warnings are harmless.

## Requirements

- A Linux kernel with the `syscalls:sys_enter_execve` tracepoint.
- BCC Python bindings from the Linux distribution packages (the `bcc` package
  must not be installed only inside a virtual environment).
- Root privileges.
- Kernel BTF data at `/sys/kernel/btf/vmlinux`, or matching kernel headers.
