KernelGuard
KernelGuard is a Linux command-line tool that uses eBPF and BCC to observe process execution, TCP connection attempts, and file writes. It records Linux execve events, including the process ID, parent process ID, user ID, command name, and filename passed to execve; tcp_connect events with the process ID, user ID, command name, address family, destination address, and destination port; and regular-file vfs_write events with the process ID, user ID, command name, file path, and byte count. Its doctor command checks whether the environment has the prerequisites for tracing.
KernelGuard is observational. It reports events and does not block them, so it is well suited to inspecting what programs do on a system rather than enforcing policy.
Project overview
Understanding what a program actually does on a Linux system, such as which commands it launches, which hosts it connects to, and which files it writes, is useful for debugging, auditing, and security investigation. KernelGuard attaches eBPF probes to kernel functions to capture these events as they happen, and it provides a command-line interface for starting, filtering, and recording traces.
Objectives
• Observe process execution, outbound TCP connection attempts, and regular-file writes from the Linux kernel.
• Provide a simple command-line interface for starting, filtering, and recording traces.
• Check the environment for the prerequisites that eBPF tracing depends on.
• Produce output as human-readable text or as machine-readable JSON lines.
Features
• execve events: process ID, parent process ID, user ID, command name, and the filename passed to execve.
• tcp_connect events: process ID, user ID, command name, address family, destination address, and destination port.
• vfs_write events: process ID, user ID, command name, file path, and byte count, for regular files only.
• doctor command: checks Linux, kernel version, root access, BCC import, and whether BTF data or kernel headers are present.
• Single-PID filtering: trace only one process, optionally including its descendants.
• Flexible output: text or JSON, to the terminal or to a file, with an option to suppress terminal event lines.
• Summary on exit: when stopped, the tracer reports events seen and lost, counts per event type, elapsed runtime, and parse errors.
Requirements
• Linux, including WSL2 running Ubuntu. Run the commands inside Ubuntu/WSL, not in Windows PowerShell.
• Root access to run the tracer.
• BCC and its Python bindings installed from Ubuntu system packages.
• Kernel BTF at /sys/kernel/btf/vmlinux is sufficient for BCC to compile the eBPF program; doctor checks this.
• Python 3.10 or newer.
Install
On Ubuntu or WSL2 Ubuntu, install BCC and its Python bindings:
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc
Kernel BTF at /sys/kernel/btf/vmlinux is enough; doctor checks for it. Run commands from the KernelGuard project directory with sudo python3 -m kernelguard ....
Usage
Check the environment before tracing. doctor reports Linux, kernel version, root, BCC import, and whether BTF data or kernel headers are present:
sudo python3 -m kernelguard doctor
Start tracing execve, tcp_connect, and regular-file vfs_write events and stop with Ctrl-C:
sudo python3 -m kernelguard trace
When stopped with Ctrl-C, the tracer prints the number of events seen and lost, the count for each event type, the elapsed runtime, and parse errors. Write events store up to eight dentry-name components in fixed 32-byte slots and include a truncated flag when the path is incomplete. If the kernel does not allow the tracer to read the dentry ancestry, it falls back to the file’s base name and marks the path as truncated. The tracer skips zero-byte writes, non-regular files, and writes from its own process.
The trace command accepts these options:
• --output FILE: append event lines to a file.
• --pid PID: trace only the specified positive process ID. The process must exist when tracing starts.
• --follow-children: when used with --pid, also trace processes it spawns, recursively.
• --quiet: suppress event lines in the terminal; startup and final summary messages remain.
• --debug: print the constants substituted into the BPF source.
• --format text|json: choose text output (the default) or one JSON object per event line. JSON formatting applies to event lines.
For example, append JSON event lines to a file without printing the event lines in the terminal:
sudo python3 -m kernelguard trace --output events.jsonl --quiet --format json
Trace a process and its descendants:
sudo python3 -m kernelguard trace --pid 1234 --follow-children
Technical documentation
Event types
Event	Source	Fields
execve	Process execution	PID, parent PID, UID, command name, filename passed to execve
tcp_connect	Outbound TCP connection attempts	PID, UID, command name, address family, destination address, destination port
vfs_write	Regular-file writes	PID, UID, command name, file path, byte count, truncated flag
Path reconstruction for writes
For vfs_write events, the file path is assembled from up to eight dentry-name components, each stored in a fixed 32-byte slot. If the path cannot be fully reconstructed, the event is marked truncated. When the kernel does not permit the tracer to read the dentry ancestry, the tracer reports only the file’s base name and marks the path as truncated. Paths on mounts outside the normal root mount, such as /proc, /sys, and WSLg mounts, may appear without the mount prefix (see Known limitations).
Filtering rules for writes
The tracer ignores:
• Zero-byte writes.
• Writes to anything other than regular files.
• Writes performed by the tracer’s own process.
Process following
--follow-children applies only together with --pid. It extends tracing to the specified process and every process it spawns, recursively.
Status
execve, tcp_connect, and vfs_write logging work today. Single-PID filtering with --pid works and is covered by tests; optional child-process following is available with --follow-children. The tracer is currently observational: syscall blocking, policy enforcement, and cgroups integration are planned, not implemented.
Known limitations
• vfs_write paths on mounts outside the normal root mount, including /proc, /sys, and WSLg mounts, may show a path without the mount prefix.
• vfs_write can be very noisy on a busy system.
• In a tight loop of tens of thousands of writes, the tracer lost about 84% of write events, as counted in events lost in the trace summary. See docs/LATENCY.md for details and reproduction instructions.
For a description of the current components and event flow, see docs/ARCHITECTURE.md.
