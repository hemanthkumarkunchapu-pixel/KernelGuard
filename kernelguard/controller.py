import ctypes
from pathlib import Path


class ExecEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


def format_event(pid: int, ppid: int, comm: str, filename: str) -> str:
    return f"PID {pid} (PPID {ppid}) {comm}: execve {filename}"


def run_trace() -> None:
    from bcc import BPF

    program = Path(__file__).parent / "ebpf" / "execve_trace.c"
    try:
        bpf = BPF(src_file=str(program))
    except Exception as exc:
        detail = (
            str(exc).strip().splitlines()[-1]
            if str(exc).strip()
            else exc.__class__.__name__
        )
        raise RuntimeError(
            "Failed to load the BPF program. Check that the Linux kernel "
            "permits eBPF tracepoints and that the process has sufficient "
            f"privileges. Original error: {detail}"
        ) from exc

    def handle_event(cpu, data, size):
        event = ctypes.cast(data, ctypes.POINTER(ExecEvent)).contents
        comm = event.comm.decode("utf-8", errors="replace")
        filename = event.filename.decode("utf-8", errors="replace")
        print(format_event(event.pid, event.ppid, comm, filename), flush=True)

    bpf["events"].open_perf_buffer(handle_event)
    print("Tracing execve events; press Ctrl-C to stop.", flush=True)
    while True:
        bpf.perf_buffer_poll()
