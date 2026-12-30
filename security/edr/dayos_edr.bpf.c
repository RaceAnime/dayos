// DayOS Zero-Overhead Behavioral Anti-Malware Probe (eBPF CO-RE Portable)
// Compiles directly with clang -O2 -g -target bpf against libbpf-dev headers
// (no huge vmlinux.h required for tracepoint syscall ABI!).
//
// Monitors:
//   1. ptrace() cross-process injection attempts
//   2. mprotect() writable -> executable (RWX) page transitions
//   3. Rapid renameat2() storms (ransomware encrypt-and-rename burst)
//
// Emits RawEdrEvent (56 bytes, exact ABI match with crates/day-edr/src/ebpf_ringbuf.rs).

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define PROT_EXEC  0x4
#define PROT_WRITE 0x2

#define EVT_PTRACE_INJECT   1
#define EVT_MPROTECT_RWX    2
#define EVT_WRITE_BURST     3
#define EVT_RENAME_BURST    4

struct edr_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 kind;
    __u64 arg0;
    __u64 arg1;
    char comm[16];
};

struct trace_entry_hdr {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
};

struct sys_enter_ctx {
    struct trace_entry_hdr ent;
    long id;
    unsigned long args[6];
};

struct rate_state {
    __u64 window_start_ns;
    __u32 count;
    __u32 alerted;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} edr_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct rate_state);
} write_burst_map SEC(".maps");

static __always_inline void emit_event(__u32 kind, __u64 arg0, __u64 arg1) {
    struct edr_event *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
    if (!e) return;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = (__u32)pid_tgid;
    e->tgid = (__u32)(pid_tgid >> 32);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->kind = kind;
    e->arg0 = arg0;
    e->arg1 = arg1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_ptrace(struct sys_enter_ctx *ctx) {
    __u64 req = ctx->args[0];
    __u64 target_pid = ctx->args[1];
    if (req == 4 || req == 5 || req == 13 || req == 16) {
        emit_event(EVT_PTRACE_INJECT, req, target_pid);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_mprotect")
int tp_mprotect(struct sys_enter_ctx *ctx) {
    __u64 prot = ctx->args[2];
    if ((prot & PROT_WRITE) && (prot & PROT_EXEC)) {
        emit_event(EVT_MPROTECT_RWX, ctx->args[1], prot);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int tp_rename_burst(struct sys_enter_ctx *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u64 now = bpf_ktime_get_ns();
    struct rate_state *st = bpf_map_lookup_elem(&write_burst_map, &tgid);
    if (!st) {
        struct rate_state init = { .window_start_ns = now, .count = 1, .alerted = 0 };
        bpf_map_update_elem(&write_burst_map, &tgid, &init, BPF_ANY);
        return 0;
    }

    if (now - st->window_start_ns > 2000000000ULL) {
        st->window_start_ns = now;
        st->count = 1;
        st->alerted = 0;
    } else {
        st->count++;
        if (st->count >= 60 && !st->alerted) {
            st->alerted = 1;
            emit_event(EVT_RENAME_BURST, st->count, 2000);
        }
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
