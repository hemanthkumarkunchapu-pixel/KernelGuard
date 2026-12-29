# Changelog

## Recursive child-process tracing

- Added the opt-in `trace --pid PID --follow-children` option to trace a process and its descendants.
- Kept `--pid PID` behavior unchanged when `--follow-children` is not used.
- Added CLI/controller tests and updated usage documentation.

## PID filtering

- Added `trace --pid PID` filtering for an existing process, including validation and PID details in startup and summary output.
- At that time, child processes were not followed; blocking and policies remained planned.

## Output-file self-skip

- Added `--output` self-skipping by excluding the tracer process and matching output-file writes.

## Ctrl-C handling

- Fixed clean shutdown for Ctrl-C received during polling or event callbacks, including BCC cleanup and trace summaries.

## Lost-event callback

- Added lost-event callback handling and included lost-event counts in Ctrl-C trace summaries.

## Write logging

- Added logging for regular-file `vfs_write` events, including the file path, byte count, and path-truncation status.
- Added text and JSON output and Ctrl-C event counts for writes.
- Skip zero-byte writes and the tracer's own process to reduce noise and avoid tracing `--output` writes.
- Blocking and policies remain planned.

## TCP connection logging

- Added IPv4 and IPv6 `tcp_connect` event logging alongside `execve`.
- Added event names to text and JSON output, plus per-event counts in the Ctrl-C summary.
- Blocking and policies remain planned.

## Execve logging

- Added `execve` tracepoint logging with process, parent process, user, command, and filename details.

## Latency benchmark

- Added `tools/bench_latency.py` and the latency benchmark documentation.

## Week 1

- Added the initial Python package, command-line interface, and eBPF program for `execve` event tracing.
- Added `kernelguard doctor` checks for Linux, kernel version, root access, BCC, and BTF data or kernel headers.
- Fixed eBPF verifier issues and enabled verified `execve` tracing on WSL.
- Added event details, lost-event counting, and clean shutdown with a trace summary.
- Added `trace --output` to append event lines to a file and `trace --quiet` to suppress event lines in the terminal.
- Added `trace --format json` output and suppressed eBPF compiler warnings.
- Documented that only `execve` logging was implemented at that stage; network and file-write hooks, filtering, blocking, and policies were still planned.
