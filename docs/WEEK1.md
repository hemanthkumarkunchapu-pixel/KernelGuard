\# Week 1: execve tracing



\- eBPF program: kernelguard/ebpf/execve\_trace.c

\- Python BCC loader: kernelguard/controller.py

\- Run: sudo python3 -m kernelguard trace

\- Tested on WSL2 kernel 6.18.33.2 with BCC 0.35.0

\- Fix: removed a duplicate bpf\_wq definition that stopped compilation



\## My output



```text

18:26:11.550 execve 2811 1960 1000 bash /usr/bin/ls

18:26:17.886 execve 2821 1960 1000 bash /usr/bin/whoami

```



Summary: execve=6, events lost=0, parse errors=0

