# Changelog

## Recursive child-process tracing

- Added the opt-in `trace --pid PID --follow-children` option to trace a process and its descendants.
- Kept `--pid PID` behavior unchanged when `--follow-children` is not used.
- Added CLI/controller tests and updated usage documentation.

## PID filtering

- Added `trace --pid PID` to log events for one existing process.
- Added PID validation and included the selected PID in the startup message and Ctrl-C summary.
- At that time, child processes were not followed; blocking and policies remained planned.

## vfs_write logging

- Added logging for regular-file `vfs_write` events, including the file path, byte count, and path-truncation status.
- Added text and JSON output and Ctrl-C event counts for writes.
- Skip zero-byte writes and the tracer's own process to reduce noise and avoid tracing `--output` writes.
- Updated the documented status; blocking and policies remain planned.

## tcp_connect logging

- Added IPv4 and IPv6 `tcp_connect` event logging alongside `execve`.
- Added event names to text and JSON output, plus per-event counts in the Ctrl-C summary.
- Updated the documented status; blocking and policies remain planned.

## Week 1

- Added the initial Python package, command-line interface, and eBPF program for `execve` event tracing.
- Added `kernelguard doctor` checks for Linux, kernel version, root access, BCC, and BTF data or kernel headers.
- Fixed eBPF verifier issues and enabled verified `execve` tracing on WSL.
- Added event details, lost-event counting, and clean shutdown with a trace summary.
- Added `trace --output` to append event lines to a file and `trace --quiet` to suppress event lines in the terminal.
- Added `trace --format json` output and suppressed eBPF compiler warnings.
- Documented that only `execve` logging is implemented; network and file-write hooks, filtering, blocking, and policies remain planned.
