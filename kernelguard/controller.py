import ctypes
import importlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import TextIO


class ExecEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


class TraceError(RuntimeError):
    def __init__(self, message: str, exit_code: int):
        super().__init__(message)
        self.exit_code = exit_code


EVENT_HEADER = "TIME          PID  PPID  UID  PROCESS          FILENAME"


def format_event(
    timestamp: datetime,
    pid: int,
    ppid: int,
    uid: int,
    comm: str,
    filename: str,
) -> str:
    event_time = f"{timestamp:%H:%M:%S}.{timestamp.microsecond // 1000:03d}"
    return f"{event_time} {pid} {ppid} {uid} {comm} {filename}"


def format_event_json(
    timestamp: datetime,
    pid: int,
    ppid: int,
    uid: int,
    comm: str,
    filename: str,
) -> str:
    return json.dumps(
        {
            "timestamp": timestamp.isoformat(timespec="milliseconds"),
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "comm": comm,
            "filename": filename,
        }
    )


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def run_trace(
    output: str | None = None,
    quiet: bool = False,
    output_format: str = "text",
) -> None:
    output_file: TextIO | None = None
    if output is not None:
        try:
            output_file = open(output, "a", encoding="utf-8")
        except OSError as exc:
            raise TraceError(
                f"Could not open output file '{output}': {exc}",
                1,
            ) from exc
        print(f"Output file: {output}", flush=True)
    try:
        _run_trace(output_file, output, quiet, output_format)
    finally:
        if output_file is not None:
            output_file.close()


def _run_trace(
    output_file: TextIO | None,
    output: str | None,
    quiet: bool,
    output_format: str,
) -> None:
    if not _is_root():
        raise TraceError(
            "The trace command must be run as root (for example, with sudo).",
            2,
        )

    try:
        bcc = importlib.import_module("bcc")
    except ImportError as exc:
        raise TraceError(
            "BCC is not installed or could not be imported. Install the system "
            "bcc package and its Python bindings.",
            3,
        ) from exc

    program = Path(__file__).parent / "ebpf" / "execve_trace.c"
    try:
        bpf = bcc.BPF(src_file=str(program))
    except Exception as exc:
        lines = str(exc).strip().splitlines()
        details = "\n".join(
            f"  {line}" for line in (lines[:5] or [exc.__class__.__name__])
        )
        raise TraceError(
            "BPF compilation or verifier failure:\n"
            f"{details}\n"
            "Run 'kernelguard doctor' to check your BCC and kernel setup.",
            4,
        ) from exc

    event_count = 0
    lost_count = 0
    started_at = time.monotonic()
    interrupted = False

    def emit_line(line: str) -> None:
        if output_file is not None:
            try:
                output_file.write(f"{line}\n")
                output_file.flush()
            except OSError as exc:
                raise TraceError(
                    f"Could not write to output file '{output}': {exc}",
                    1,
                ) from exc
        if not quiet:
            print(line, flush=True)

    def handle_event(cpu, data, size):
        nonlocal event_count
        event = ctypes.cast(data, ctypes.POINTER(ExecEvent)).contents
        comm = event.comm.decode("utf-8", errors="replace")
        filename = event.filename.decode("utf-8", errors="replace")
        event_count += 1
        formatter = format_event_json if output_format == "json" else format_event
        emit_line(
            formatter(
                datetime.now(),
                event.pid,
                event.ppid,
                event.uid,
                comm,
                filename,
            )
        )

    def handle_lost(cpu, count):
        nonlocal lost_count
        lost_count += count

    try:
        bpf["events"].open_perf_buffer(handle_event, lost_cb=handle_lost)
        print("Tracing execve events; press Ctrl-C to stop.", flush=True)
        if output_format == "text":
            emit_line(EVENT_HEADER)
        try:
            while True:
                bpf.perf_buffer_poll()
        except KeyboardInterrupt:
            interrupted = True
    finally:
        try:
            bpf.cleanup()
        finally:
            runtime = time.monotonic() - started_at
            print(f"Events lost: {lost_count}", flush=True)
            if interrupted:
                summary = (
                    f"Trace summary: events seen={event_count}, "
                    f"events lost={lost_count}, runtime={runtime:.3f}s"
                )
                if output is not None:
                    summary += f", output={output}"
                print(summary, flush=True)
