"""Per-call latency benchmark for KernelGuard's hooks.

Usage: python3 tools/bench_latency.py LABEL [N_WRITES]

Run it with and without `kernelguard trace` running and compare the medians.
It times three kernel paths that KernelGuard hooks: write() to a regular file
(vfs_write), connect() to a local TCP listener (tcp_connect) and a process
spawn (execve). All numbers are microseconds (1 ms = 1000 us).
"""
import os
import socket
import statistics
import sys
import time

WARMUP = 1000
PACE_S = float(os.environ.get("KG_PACE_US", "0")) / 1_000_000

def report(name, samples_ns):
    s = sorted(samples_ns)
    n = len(s)
    p99 = s[min(n - 1, int(n * 0.99))]
    print(
        f"{name:<8} n={n:<7} median={statistics.median(s) / 1000:9.2f}us  "
        f"mean={statistics.fmean(s) / 1000:9.2f}us  "
        f"p99={p99 / 1000:9.2f}us  max={s[-1] / 1000:10.2f}us"
    )


def bench_write(n):
    fd = os.open("/tmp/kg_bench_write.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    now = time.perf_counter_ns
    out = []
    for i in range(n + WARMUP):
        t0 = now()
        os.write(fd, b"x")
        t1 = now()
        if i >= WARMUP:
            out.append(t1 - t0)
        if PACE_S:
            time.sleep(PACE_S)
    os.close(fd)
    return out


def bench_connect(n):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4096)
    addr = srv.getsockname()
    now = time.perf_counter_ns
    out = []
    for i in range(n + 50):
        c = socket.socket()
        t0 = now()
        c.connect(addr)
        t1 = now()
        c.close()
        if i >= 50:
            out.append(t1 - t0)
    srv.close()
    return out


def bench_spawn(n):
    now = time.perf_counter_ns
    out = []
    for i in range(n + 20):
        t0 = now()
        pid = os.posix_spawn("/bin/true", ["/bin/true"], os.environ)
        os.waitpid(pid, 0)
        t1 = now()
        if i >= 20:
            out.append(t1 - t0)
    return out


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    n_write = int(sys.argv[2]) if len(sys.argv) > 2 else 50000
    pace = f"  pace={PACE_S * 1e6:.0f}us" if PACE_S else ""
    print(f"== {label}  kernel={os.uname().release}  cpus={os.cpu_count()}{pace}")
    report("write", bench_write(n_write))
    report("connect", bench_connect(1000))
    report("spawn", bench_spawn(300))


if __name__ == "__main__":
    main()