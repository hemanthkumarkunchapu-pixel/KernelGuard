# Known issue: `--pid` with a PID mismatch on WSL2

## Observed (25 December 2026)

While running `examples/pid_filter_demo.py` on WSL2:

- The script reported PID 780.
- The tracer recorded the same process as PID 1780.
- `--pid 1780` failed with `Process with PID 1780 does not exist.`
- In an earlier run, `--pid 523` (the PID printed by the script) recorded no events.

## Likely cause

The PID seen inside the WSL2 distribution differs from the kernel PID used by
the eBPF filter, most likely because of PID namespaces. This is not yet confirmed.

## Workaround

Trace without `--pid` and filter the output by the kernel PID:

```bash
sudo python3 -u -m kernelguard trace | grep --line-buffered " 1780 "
```

Replace `1780` with the PID shown by the tracer. This captured the demo's
connect and write events.

## Next step

Make the existence check and the eBPF filter work with the same PID view,
then verify with `sudo python3 tools/pid_filter_check.py`.

## Automated check (26 December 2026, kernel 6.18.33.2-microsoft-standard-WSL2)

- At commit faae0c7, BPF compilation failed: redefinition of 'bpf_wq'.
- With that line removed locally, tools/pid_filter_check.py recorded 0 events
  for PID 656. All three write checks and the connect check failed.
