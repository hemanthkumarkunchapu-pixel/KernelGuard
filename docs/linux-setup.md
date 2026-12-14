# Linux setup (not tested yet)

Install BCC from Ubuntu's Linux system packages:

```sh
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc
```

From the project directory, run the tracer with the system Python:

```sh
sudo python3 -m kernelguard trace
```

The tracer requires a Linux kernel with BCC and the syscall tracepoint
`syscalls:sys_enter_execve` available.

## Results on my machine

Linux setup not tested yet
