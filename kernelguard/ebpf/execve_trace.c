/* Provide opaque layouts for types referenced by newer kernel headers. */
struct bpf_wq { __u64 __opaque[2]; } __attribute__((aligned(8)));
struct bpf_task_work { __u64 __opaque; } __attribute__((aligned(8)));

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <net/sock.h>

#define EVENT_EXECVE 1
#define EVENT_CONNECT 2

struct kernelguard_event {
    u32 event_type;
    u64 timestamp_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
    u16 family;
    u16 destination_port_be;
    u8 destination[16];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct kernelguard_event event = {};
    struct task_struct *task;
    struct task_struct *parent = NULL;

    event.event_type = EVENT_EXECVE;
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    task = (struct task_struct *)bpf_get_current_task();
    bpf_probe_read(&parent, sizeof(parent), &task->real_parent);
    bpf_probe_read(&event.ppid, sizeof(event.ppid), &parent->tgid);
    event.uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read(&event.filename, sizeof(event.filename), args->filename);
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}

int trace_tcp_connect(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct kernelguard_event event = {};

    event.event_type = EVENT_CONNECT;
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    event.uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read(&event.family, sizeof(event.family),
                   &sk->__sk_common.skc_family);
    if (event.family != AF_INET && event.family != AF_INET6)
        return 0;

    bpf_probe_read(&event.destination_port_be,
                   sizeof(event.destination_port_be),
                   &sk->__sk_common.skc_dport);
    if (event.family == AF_INET) {
        bpf_probe_read(&event.destination, sizeof(u32),
                       &sk->__sk_common.skc_daddr);
    } else {
        bpf_probe_read(&event.destination, sizeof(event.destination),
                       &sk->__sk_common.skc_v6_daddr);
    }

    events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
