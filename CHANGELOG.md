# Changelog

## Week 1

- Added the initial Python package, command-line interface, and eBPF program for `execve` event tracing.
- Added `kernelguard doctor` checks for Linux, kernel version, root access, BCC, and BTF data or kernel headers.
- Fixed eBPF verifier issues and enabled verified `execve` tracing on WSL.
- Added event details, lost-event counting, and clean shutdown with a trace summary.
- Added `trace --output` to append event lines to a file and `trace --quiet` to suppress event lines in the terminal.
- Added `trace --format json` output and suppressed eBPF compiler warnings.
- Documented that only `execve` logging is implemented; network and file-write hooks, filtering, blocking, and policies remain planned.
