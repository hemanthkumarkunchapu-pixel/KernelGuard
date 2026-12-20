import ctypes
import importlib
import json
import os
import socket
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO


EVENT_EXECVE = 1
EVENT_CONNECT = 2


class EventRecord(ctypes.Structure):
    _fields_ = [
        ("event_type", ctypes.c_uint32),
        ("timestamp_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
        ("family", ctypes.c_uint16),
        ("destination_port_be", ctypes.c_uint16),
        ("destination", ctypes.c_uint8 * 16),
    ]


class TraceError(RuntimeError):
    def __init__(self, message: str, exit_code: int):
        super().__init__(message)
        self.exit_code = exit_code


EVENT_HEADER = "TIME          EVENT    PID  PPID  UID  PROCESS          DETAILS"


def format_event(
    timestamp: datetime,
    pid: int,
    ppid: int,
    uid: int,
    comm: str,
    filename: str,
) -> str:
    event_time = f"{timestamp:%H:%M:%S}.{timestamp.microsecond // 1000:03d}"
    return f"{event_time} execve {pid} {ppid} {uid} {comm} {filename}"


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
            "event": "execve",
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "comm": comm,
            "filename": filename,
        }
    )


def format_connect_event(
    timestamp: datetime,
    pid: int,
    uid: int,
    comm: str,
    family: str,
    destination_address: str,
    destination_port: int,
) -> str:
    event_time = f"{timestamp:%H:%M:%S}.{timestamp.microsecond // 1000:03d}"
    endpoint = (
        f"[{destination_address}]:{destination_port}"
        if family == "IPv6"
        else f"{destination_address}:{destination_port}"
    )
    return (
        f"{event_time} connect {pid} - {uid} {comm} "
        f"{family} {endpoint}"
    )


def format_connect_event_json(
    timestamp: datetime,
    pid: int,
    uid: int,
    comm: str,
    family: str,
    destination_address: str,
    destination_port: int,
) -> str:
    return json.dumps(
        {
            "timestamp": timestamp.isoformat(timespec="milliseconds"),
            "event": "connect",
            "pid": pid,
            "uid": uid,
            "comm": comm,
            "family": family,
            "destination_address": destination_address,
            "destination_port": destination_port,
        }
    )


def parse_event(
    data,
    size: int,
    wall_clock_origin: datetime,
    monotonic_origin_ns: int,
) -> dict:
    event_size = ctypes.sizeof(EventRecord)
    if size < event_size:
        raise ValueError(f"Invalid event size: {size}")
    event = EventRecord.from_buffer_copy(ctypes.string_at(data, event_size))
    timestamp = wall_clock_origin + timedelta(
        microseconds=(event.timestamp_ns - monotonic_origin_ns) / 1000
    )

    if event.event_type == EVENT_EXECVE:
        return {
            "event": "execve",
            "timestamp": timestamp,
            "pid": event.pid,
            "ppid": event.ppid,
            "uid": event.uid,
            "comm": event.comm.decode("utf-8", errors="replace"),
            "filename": event.filename.decode("utf-8", errors="replace"),
        }

    if event.event_type == EVENT_CONNECT:
        if event.family not in (socket.AF_INET, socket.AF_INET6):
            raise ValueError(f"Unsupported address family: {event.family}")
        address_size = 4 if event.family == socket.AF_INET else 16
        family = "IPv4" if event.family == socket.AF_INET else "IPv6"
        return {
            "event": "connect",
            "timestamp": timestamp,
            "pid": event.pid,
            "uid": event.uid,
            "comm": event.comm.decode("utf-8", errors="replace"),
            "family": family,
            "destination_address": socket.inet_ntop(
                event.family, bytes(event.destination[:address_size])
            ),
            "destination_port": socket.ntohs(event.destination_port_be),
        }

    raise ValueError(f"Unknown event type: {event.event_type}")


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

    event_counts = {"execve": 0, "connect": 0}
    lost_count = 0
    parse_errors = 0
    started_at = time.monotonic()
    monotonic_origin_ns = time.monotonic_ns()
    wall_clock_origin = datetime.now()
    interrupted = False

    try:
        bpf.attach_kprobe(event="tcp_connect", fn_name="trace_tcp_connect")
    except Exception as exc:
        bpf.cleanup()
        raise TraceError(
            f"Could not attach tcp_connect kprobe: {exc}",
            4,
        ) from exc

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
        nonlocal parse_errors
        try:
            event = parse_event(
                data, size, wall_clock_origin, monotonic_origin_ns
            )
        except ValueError:
            parse_errors += 1
            return
        event_counts[event["event"]] += 1
        if event["event"] == "execve":
            formatter = (
                format_event_json if output_format == "json" else format_event
            )
            line = formatter(
                event["timestamp"],
                event["pid"],
                event["ppid"],
                event["uid"],
                event["comm"],
                event["filename"],
            )
        else:
            formatter = (
                format_connect_event_json
                if output_format == "json"
                else format_connect_event
            )
            line = formatter(
                event["timestamp"],
                event["pid"],
                event["uid"],
                event["comm"],
                event["family"],
                event["destination_address"],
                event["destination_port"],
            )
        emit_line(line)

    def handle_lost(cpu, count):
        nonlocal lost_count
        lost_count += count

    try:
        bpf["events"].open_perf_buffer(handle_event, lost_cb=handle_lost)
        print(
            "Tracing execve and tcp_connect events; press Ctrl-C to stop.",
            flush=True,
        )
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
                    f"Trace summary: events seen={sum(event_counts.values())}, "
                    f"events lost={lost_count}, "
                    f"execve={event_counts['execve']}, "
                    f"connect={event_counts['connect']}, "
                    f"runtime={runtime:.3f}s, "
                    f"parse_errors={parse_errors}"
                )
                if output is not None:
                    summary += f", output={output}"
                print(summary, flush=True)
