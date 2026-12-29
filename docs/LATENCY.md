# Hook latency measurements

How much does KernelGuard slow down the system calls it hooks? Measured on
23 Dec 2026 with `tools/bench_latency.py`.

## Setup

- WSL2 Ubuntu, kernel 6.18.58.1-microsoft-standard-WSL2, 12 CPUs. This is a
  virtual machine, so timings are noisy.
- Tracer: `sudo python3 -m kernelguard trace --format json --quiet` (all
  processes, no `--output` file).
- The script times three calls from Python with `time.perf_counter_ns()`:
  `os.write()` to a regular file (`vfs_write` hook), `connect()` to a local TCP
  listener (`tcp_connect` hook), and `posix_spawn()` plus wait for `/bin/true`
  (`execve` hook).
- Each setting was run several times with the tracer off and on.
- All values are microseconds (1 ms = 1000 µs).

## Results

### write(), paced (200 µs pause between writes; the tracer kept up, 0 events lost)

| | tracer off (3 runs) | tracer on (3 runs) |
|---|---|---|
| median | 16.36, 15.02, 18.39 | 46.72, 43.06, 45.89 |
| p99 | 50.78, 69.92, 94.02 | 161.12, 146.12, 150.72 |
| max | 1592, 8404, 8914 | 1309, 507, 1077 |

About +29 µs at the median with the tracer on. The pause makes every call start
from a cold CPU, so absolute values are higher than in the burst test below.

### write(), burst (50,000 writes in a tight loop)

| | tracer off (4 runs) | tracer on (3 runs) |
|---|---|---|
| median | 0.58, 0.75, 0.74, 1.18 | 1.02, 1.14, 1.18 |
| p99 | 1.39, 2.18, 2.01, 2.02 | 5.80, 5.87, 9.90 |
| max | 134, 433, 535, 409 | 375, 780, 1152 |

The medians overlap. In this run the tracer lost most write events (see
Limitations), so the numbers describe the hook under overload.

### connect() to a local TCP listener

- Tracer off, 8 runs: 9.98, 19.67, 17.24, 18.62, 17.98, 19.05, 17.61, 18.93
- Tracer on, paced runs (no events lost): 24.45, 26.89, 23.87 (about +7 µs)
- Tracer on, burst runs (events lost): 14.13, 15.18, 13.69. These are not
  comparable because the reader was overloaded.

### Process spawn (fork + exec + exit + wait)

- Tracer off, 8 runs: 774 to 1,462 µs.
- Tracer on, 6 runs: 818 to 1,245 µs.
- The traced runs fall inside the tracer-off spread, so this test cannot
  isolate the `execve` hook cost. The largest gap between any traced median and
  the lowest tracer-off median is 472 µs.

## Conclusion

Per call, at the median and the 99th percentile, the hooks added far less than
1 ms in these tests: about +29 µs for write and +7 µs for connect (paced runs);
the write p99 stayed near 0.16 ms. Single calls longer than 1 ms occurred with the
tracer off as well (up to 8.9 ms), so worst-case values cannot be attributed to
the hooks.

## Limitations

- In the burst test (three runs, about 153,000 writes) the tracer reported
  `events seen=28719, events lost=128411`: every connect and execve event was
  captured, but about 84% of the write events were lost. In the paced runs it
  lost 0 of 67,125 events. The Python reader cannot keep up with a tight loop of
  writes. Event loss is counted in the summary, so it is never silent.
- The larger paced write overhead is probably the cost of waking the reader for
  each event. This was not verified.
- One machine, one virtual machine (WSL2), a Python reader. Numbers will differ
  elsewhere.

## Reproduce

```sh
python3 tools/bench_latency.py baseline1                       # tracer off
KG_PACE_US=200 python3 tools/bench_latency.py paced_baseline1 20000
sudo python3 -m kernelguard trace --format json --quiet        # in another tab
KG_PACE_US=200 python3 tools/bench_latency.py paced_traced1 20000
```