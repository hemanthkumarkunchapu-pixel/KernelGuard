# Changelog

## Execve logging

- Added `execve` tracepoint logging with process, parent process, user, command, and filename details.

## TCP connection logging

- Added `tcp_connect` kprobe logging with process, user, command, destination, and port details.

## Write logging

- Added regular-file `vfs_write` logging with file paths, byte counts, and truncation status.

## Lost-event callback

- Added lost-event callback handling and included lost-event counts in Ctrl-C trace summaries.

## Ctrl-C handling

- Fixed clean shutdown for Ctrl-C received during polling or event callbacks, including BCC cleanup and trace summaries.

## Output-file self-skip

- Added `--output` self-skipping by excluding the tracer process and matching output-file writes.

## PID filtering

- Added `trace --pid PID` filtering for an existing process, including validation and PID details in startup and summary output.
- Added `--follow-children` for opt-in descendant filtering when `--pid` is set.

## Latency benchmark

- Added `tools/bench_latency.py` and the latency benchmark documentation.
