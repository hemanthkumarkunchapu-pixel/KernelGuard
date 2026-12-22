/* Provide opaque layouts for types referenced by newer kernel headers. */
struct bpf_wq { __u64 __opaque[2]; } __attribute__((aligned(8)));
struct bpf_task_work { __u64 __opaque; } __attribute__((aligned(8)));

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/fs.h>
#include <linux/stat.h>
#include <net/sock.h>

#define EVENT_EXECVE 1
#define EVENT_CONNECT 2
#define EVENT_WRITE 3
#define PATH_COMPONENTS 8
#define PATH_COMPONENT_SIZE 32

#define KG_TARGET_TGID @TARGET_TGID@
#define KG_FOLLOW_CHILDREN @FOLLOW_CHILDREN@
#define KERNELGUARD_TRACER_TGID @TRACER_TGID@U
#define KERNELGUARD_OUTPUT_INODE @OUTPUT_INODE@ULL
#define KERNELGUARD_OUTPUT_DEVICE @OUTPUT_DEVICE@ULL

struct kernelguard_event {
    u32 event_type;
    u32 path_components;
    u64 timestamp_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
    u16 family;
    u16 destination_port_be;
    u8 destination[16];
    u64 byte_count;
    u8 truncated;
    u8 tail_padding[7];
};

_Static_assert(sizeof(struct kernelguard_event) == 336,
               "kernelguard_event size must match EventRecord");

BPF_PERF_OUTPUT(events);
BPF_HASH(target_pids, u32, u8, 32768);

static inline int kernelguard_should_trace(void)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 current_tid = (u32)pid_tgid;

    if (KG_TARGET_TGID == 0)
        return 1;
    if (KG_FOLLOW_CHILDREN)
        return (u32)(pid_tgid >> 32) == KG_TARGET_TGID ||
               target_pids.lookup(&current_tid) != NULL;
    return (u32)(pid_tgid >> 32) == KG_TARGET_TGID;
}

TRACEPOINT_PROBE(sched, sched_process_fork)
{
    u32 parent_tid;
    u32 child_tid;
    u32 parent_tgid;
    u8 tracked = 1;

    if (!KG_FOLLOW_CHILDREN || KG_TARGET_TGID == 0)
        return 0;

    parent_tid = (u32)bpf_get_current_pid_tgid();
    parent_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (parent_tgid != KG_TARGET_TGID &&
        !target_pids.lookup(&parent_tid))
        return 0;

    child_tid = (u32)args->child_pid;
    target_pids.update(&child_tid, &tracked);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exit)
{
    u32 exiting_tid = (u32)bpf_get_current_pid_tgid();

    if (KG_FOLLOW_CHILDREN)
        target_pids.delete(&exiting_tid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct kernelguard_event event = {};
    struct task_struct *task;
    struct task_struct *parent = NULL;

    if (!kernelguard_should_trace())
        return 0;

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
    struct sock *sk;
    struct kernelguard_event event;

    if (!kernelguard_should_trace())
        return 0;

    sk = (struct sock *)PT_REGS_PARM1(ctx);
    event = (struct kernelguard_event){};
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

int trace_vfs_write(struct pt_regs *ctx)
{
    struct file *file;
    u64 count;
    u32 pid;
    struct inode *inode = NULL;
    struct super_block *superblock = NULL;
    struct dentry *dentry = NULL;
    const unsigned char *base_name = NULL;
    unsigned long inode_number = 0;
    dev_t device_id = 0;
    u16 mode = 0;
    int depth = 0;
    int path_ok = 1;
    struct kernelguard_event event;

    if (!kernelguard_should_trace())
        return 0;

    file = (struct file *)PT_REGS_PARM1(ctx);
    count = (u64)PT_REGS_PARM3(ctx);
    pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    event = (struct kernelguard_event){};
    if (count == 0 || pid == KERNELGUARD_TRACER_TGID)
        return 0;
    bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
    if (!inode)
        return 0;
    if (KERNELGUARD_OUTPUT_INODE != 0) {
        bpf_probe_read_kernel(&inode_number, sizeof(inode_number),
                              &inode->i_ino);
        bpf_probe_read_kernel(&superblock, sizeof(superblock), &inode->i_sb);
        if (!superblock)
            return 0;
        bpf_probe_read_kernel(&device_id, sizeof(device_id),
                              &superblock->s_dev);
        if (inode_number == KERNELGUARD_OUTPUT_INODE &&
            device_id == KERNELGUARD_OUTPUT_DEVICE)
            return 0;
    }
    bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
    if (!S_ISREG(mode))
        return 0;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
    if (!dentry)
        return 0;
    bpf_probe_read_kernel(&base_name, sizeof(base_name), &dentry->d_name.name);

    event.event_type = EVENT_WRITE;
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.uid = (u32)bpf_get_current_uid_gid();
    event.byte_count = count;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    #pragma unroll
    for (int i = 0; i < PATH_COMPONENTS; i++) {
        struct dentry *parent = NULL;
        const unsigned char *name = NULL;
        u32 name_len = 0;

        if (bpf_probe_read_kernel(&parent, sizeof(parent),
                                  &dentry->d_parent) != 0) {
            path_ok = 0;
            break;
        }
        if (!parent) {
            path_ok = 0;
            break;
        }
        if (parent == dentry)
            break;
        if (bpf_probe_read_kernel(&name, sizeof(name),
                                  &dentry->d_name.name) != 0) {
            path_ok = 0;
            break;
        }
        if (!name) {
            path_ok = 0;
            break;
        }
        if (bpf_probe_read_kernel(&name_len, sizeof(name_len),
                                  &dentry->d_name.len) != 0) {
            path_ok = 0;
            break;
        }
        if (name_len > PATH_COMPONENT_SIZE - 1)
            event.truncated = 1;
        if (bpf_probe_read_kernel_str(
                &event.filename[i * PATH_COMPONENT_SIZE],
                PATH_COMPONENT_SIZE, name) <= 1) {
            path_ok = 0;
            break;
        }
        depth++;
        dentry = parent;
    }

    if (depth == PATH_COMPONENTS)
        event.truncated = 1;
    if (!path_ok || depth == 0) {
        event.filename[0] = '\0';
        event.path_components = 0;
        event.truncated = 1;
        if (!base_name ||
            bpf_probe_read_kernel_str(
                event.filename, sizeof(event.filename), base_name) <= 1)
            return 0;
    } else {
        event.path_components = depth;
    }

    events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
