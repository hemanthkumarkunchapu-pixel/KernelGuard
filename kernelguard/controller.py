import ctypes
import importlib
import json
import os
import socket
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO


EVENT_EXECVE = 1
EVENT_CONNECT = 2
EVENT_WRITE = 3
PATH_COMPONENTS = 8
PATH_COMPONENT_SIZE = 32
FILENAME_SIZE = 256


class EventRecord(ctypes.Structure):
    _fields_ = [
        ("event_type", ctypes.c_uint32),
        ("path_components", ctypes.c_uint32),
        ("timestamp_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
        ("family", ctypes.c_uint16),
        ("destination_port_be", ctypes.c_uint16),
        ("destination", ctypes.c_uint8 * 16),
        ("byte_count", ctypes.c_uint64),
        ("truncated", ctypes.c_uint8),
        ("tail_padding", ctypes.c_uint8 * 7),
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


def format_write_event(
    timestamp: datetime,
    pid: int,
    uid: int,
    comm: str,
    filename: str,
    byte_count: int,
    truncated: bool,
) -> str:
    event_time = f"{timestamp:%H:%M:%S}.{timestamp.microsecond // 1000:03d}"
    suffix = " truncated=true" if truncated else ""
    return (
        f"{event_time} write {pid} - {uid} {comm} {filename} "
        f"bytes={byte_count}{suffix}"
    )


def format_write_event_json(
    timestamp: datetime,
    pid: int,
    uid: int,
    comm: str,
    filename: str,
    byte_count: int,
    truncated: bool,
) -> str:
    return json.dumps(
        {
            "timestamp": timestamp.isoformat(timespec="milliseconds"),
            "event": "write",
            "pid": pid,
            "uid": uid,
            "comm": comm,
            "filename": filename,
            "byte_count": byte_count,
            "truncated": truncated,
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

    if event.event_type == EVENT_WRITE:
        filename_bytes = ctypes.string_at(
            ctypes.addressof(event) + EventRecord.filename.offset,
            FILENAME_SIZE,
        )
        if event.path_components:
            components = [
                filename_bytes[i * PATH_COMPONENT_SIZE : (i + 1) * PATH_COMPONENT_SIZE]
                .split(b"\0", 1)[0]
                .decode("utf-8", errors="replace")
                for i in range(min(event.path_components, PATH_COMPONENTS))
            ]
            filename = "/" + "/".join(
                component for component in reversed(components) if component
            )
        else:
            filename = filename_bytes.split(b"\0", 1)[0].decode(
                "utf-8", errors="replace"
            )
        return {
            "event": "write",
            "timestamp": timestamp,
            "pid": event.pid,
            "uid": event.uid,
            "comm": event.comm.decode("utf-8", errors="replace"),
            "filename": filename,
            "byte_count": event.byte_count,
            "truncated": bool(event.truncated),
        }

    raise ValueError(f"Unknown event type: {event.event_type}")


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def run_trace(
    output: str | None = None,
    quiet: bool = False,
    output_format: str = "text",
    debug: bool = False,
    pid: int | None = None,
    follow_children: bool = False,
) -> None:
    if follow_children and pid is None:
        raise TraceError("--follow-children requires --pid.", 1)
    if pid is not None and not _pid_exists(pid):
        raise TraceError(f"Process with PID {pid} does not exist.", 1)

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
        _run_trace(
            output_file,
            output,
            quiet,
            output_format,
            debug,
            pid,
            follow_children,
        )
    finally:
        if output_file is not None:
            output_file.close()


def _run_trace(
    output_file: TextIO | None,
    output: str | None,
    quiet: bool,
    output_format: str,
    debug: bool,
    pid: int | None,
    follow_children: bool,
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
    tracer_tgid = os.getpid()
    output_inode = 0
    output_device = 0
    if output_file is not None:
        try:
            output_stat = os.fstat(output_file.fileno())
        except OSError as exc:
            raise TraceError(
                f"Could not inspect output file '{output}': {exc}",
                1,
            ) from exc
        output_inode = output_stat.st_ino
        output_device = (os.major(output_stat.st_dev) << 20) | os.minor(
            output_stat.st_dev
        )
    try:
        source = program.read_text(encoding="utf-8")
        for placeholder, value in (
            ("@TARGET_TGID@", 0 if pid is None else pid),
            ("@FOLLOW_CHILDREN@", int(follow_children)),
            ("@TRACER_TGID@", tracer_tgid),
            ("@OUTPUT_INODE@", output_inode),
            ("@OUTPUT_DEVICE@", output_device),
        ):
            source = source.replace(placeholder, str(value))
        if debug:
            print("BPF constants:", file=sys.stderr, flush=True)
            for line in source.splitlines():
                if line.startswith(("#define KERNELGUARD_", "#define KG_")):
                    print(line, file=sys.stderr, flush=True)
        bpf = bcc.BPF(text=source)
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

    if follow_children:
        try:
            bpf["target_pids"][ctypes.c_uint32(pid)] = ctypes.c_ubyte(1)
        except Exception as exc:
            bpf.cleanup()
            raise TraceError(
                f"Could not initialize PID tracking for PID {pid}: {exc}",
                4,
            ) from exc

    event_counts = {"execve": 0, "connect": 0, "write": 0}
    self_skipped = 0
    lost_count = 0
    parse_errors = 0
    output_basename = Path(output).name if output is not None else None
    started_at = time.monotonic()
    monotonic_origin_ns = time.monotonic_ns()
    wall_clock_origin = datetime.now()
    interrupted = False

    for event_name, function_name in (
        ("tcp_connect", "trace_tcp_connect"),
        ("vfs_write", "trace_vfs_write"),
    ):
        try:
            bpf.attach_kprobe(event=event_name, fn_name=function_name)
        except Exception as exc:
            bpf.cleanup()
            raise TraceError(
                f"Could not attach {event_name} kprobe: {exc}",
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
        nonlocal interrupted
        if interrupted:
            return
        try:
            process_event(cpu, data, size)
        except KeyboardInterrupt:
            interrupted = True

    def process_event(cpu, data, size):
        nonlocal parse_errors, self_skipped
        try:
            event = parse_event(
                data, size, wall_clock_origin, monotonic_origin_ns
            )
        except ValueError:
            parse_errors += 1
            return
        is_tracer_event = event["pid"] == tracer_tgid
        is_tracer_output_write = (
            event["event"] == "write"
            and is_tracer_event
            and output_basename is not None
            and event["filename"].endswith(output_basename)
        )
        if is_tracer_output_write:
            self_skipped += 1
            return
        if is_tracer_event:
            self_skipped += 1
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
        elif event["event"] == "connect":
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
        else:
            formatter = (
                format_write_event_json
                if output_format == "json"
                else format_write_event
            )
            line = formatter(
                event["timestamp"],
                event["pid"],
                event["uid"],
                event["comm"],
                event["filename"],
                event["byte_count"],
                event["truncated"],
            )
        emit_line(line)

    def handle_lost(count):
        nonlocal interrupted, lost_count
        if interrupted:
            return
        try:
            lost_count += count
        except KeyboardInterrupt:
            interrupted = True

    try:
        bpf["events"].open_perf_buffer(handle_event, lost_cb=handle_lost)
        startup = "Tracing execve, tcp_connect, and vfs_write events"
        if pid is not None:
            startup += f" for PID {pid}"
        if follow_children:
            startup += " and its child processes"
        print(f"{startup}; press Ctrl-C to stop.", flush=True)
        if output_format == "text":
            emit_line(EVENT_HEADER)
        while not interrupted:
            try:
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
                    f"write={event_counts['write']}, "
                    f"runtime={runtime:.3f}s, "
                    f"parse_errors={parse_errors}, "
                    f"self_skipped={self_skipped}"
                )
                if output is not None:
                    summary += f", output={output}"
                if pid is not None:
                    summary += f", pid={pid}"
                if follow_children:
                    summary += ", follow_children=true"
                print(summary, flush=True)
