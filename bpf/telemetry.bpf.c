#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "telemetry.h"

const volatile __u32 filter_pid = 0;
const volatile __u64 filter_cgroup_id = 0;
const volatile __u64 min_duration_ns = 0;
const volatile __u8 emit_events = 1;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
} exec_start_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
} wakeup_start_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} tracked_tids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct telemetry_counters);
} counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, TELEMETRY_LAT_BUCKETS);
    __type(key, __u32);
    __type(value, __u64);
} runq_latency_hist SEC(".maps");

static __always_inline struct telemetry_counters *get_counters(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&counters, &key);
}

static __always_inline __u32 log2_u64(__u64 v)
{
    __u32 r = 0;

    #pragma unroll
    for (int i = 0; i < 6; i++) {
        __u32 shift = 1U << (5 - i);
        if (v >= (1ULL << shift)) {
            v >>= shift;
            r |= shift;
        }
    }
    return r;
}

static __always_inline bool matches_filters(__u32 tid, __u32 tgid, __u32 ppid, __u64 cgroup_id)
{
    if (filter_cgroup_id != 0 && cgroup_id != filter_cgroup_id)
        return false;

    if (filter_pid == 0)
        return true;

    if (tgid == filter_pid || ppid == filter_pid)
        return true;

    return bpf_map_lookup_elem(&tracked_tids, &tid) != NULL;
}

SEC("tracepoint/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    if (filter_pid == 0)
        return 0;

    __u32 parent_pid = (__u32)ctx->parent_pid;
    __u32 child_pid = (__u32)ctx->child_pid;

    if (parent_pid == filter_pid || bpf_map_lookup_elem(&tracked_tids, &parent_pid)) {
        __u8 one = 1;
        bpf_map_update_elem(&tracked_tids, &child_pid, &one, BPF_ANY);
    }
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    __u32 tid = (__u32)id;
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    if (!matches_filters(tid, tgid, ppid, cgroup_id))
        return 0;

    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&exec_start_ns, &tgid, &now, BPF_ANY);

    struct telemetry_counters *c = get_counters();
    if (c)
        c->exec_count++;

    if (!emit_events)
        return 0;

    struct telemetry_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        if (c)
            c->ringbuf_drops++;
        return 0;
    }

    event->timestamp_ns = now;
    event->duration_ns = 0;
    event->cgroup_id = cgroup_id;
    event->pid = tgid;
    event->ppid = ppid;
    event->uid = (__u32)bpf_get_current_uid_gid();
    event->exit_code = 0;
    event->type = EVENT_EXEC;

    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    __u32 data_loc = ctx->__data_loc_filename;
    __u32 offset = data_loc & 0xFFFF;
    bpf_probe_read_kernel_str(event->filename, sizeof(event->filename), (const char *)ctx + offset);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    __u32 tid = (__u32)id;

    /* Clean per-thread wakeup/filter state even for non-leader threads. */
    bpf_map_delete_elem(&wakeup_start_ns, &tid);
    bool was_tracked = false;
    if (filter_pid != 0) {
        was_tracked = bpf_map_lookup_elem(&tracked_tids, &tid) != NULL;
        if (was_tracked)
            bpf_map_delete_elem(&tracked_tids, &tid);
    }

    /* Report process lifetime once when the thread-group leader exits. */
    if (tgid != tid)
        return 0;

    __u64 cgroup_id = bpf_get_current_cgroup_id();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    if (filter_cgroup_id != 0 && cgroup_id != filter_cgroup_id)
        return 0;
    if (filter_pid != 0 && tgid != filter_pid && ppid != filter_pid && !was_tracked)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    __u64 duration_ns = 0;
    __u64 *start_ts = bpf_map_lookup_elem(&exec_start_ns, &tgid);
    if (start_ts) {
        if (now > *start_ts)
            duration_ns = now - *start_ts;
        bpf_map_delete_elem(&exec_start_ns, &tgid);
    }

    struct telemetry_counters *c = get_counters();
    if (c)
        c->exit_count++;

    if (!emit_events || duration_ns < min_duration_ns)
        return 0;

    struct telemetry_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        if (c)
            c->ringbuf_drops++;
        return 0;
    }

    event->timestamp_ns = now;
    event->duration_ns = duration_ns;
    event->cgroup_id = cgroup_id;
    event->pid = tgid;
    event->ppid = ppid;
    event->uid = (__u32)bpf_get_current_uid_gid();
    event->exit_code = BPF_CORE_READ(task, exit_code);
    event->type = EVENT_EXIT;
    event->filename[0] = '\0';

    bpf_probe_read_kernel_str(event->comm, sizeof(event->comm), ctx->comm);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

static __always_inline int record_wakeup(__u32 pid)
{
    if (pid == 0)
        return 0;

    if (filter_pid != 0 && pid != filter_pid && !bpf_map_lookup_elem(&tracked_tids, &pid))
        return 0;

    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&wakeup_start_ns, &pid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int handle_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
    return record_wakeup((__u32)ctx->pid);
}

SEC("tracepoint/sched/sched_wakeup_new")
int handle_wakeup_new(struct trace_event_raw_sched_wakeup_template *ctx)
{
    return record_wakeup((__u32)ctx->pid);
}

SEC("tracepoint/sched/sched_switch")
int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u32 next_pid = (__u32)ctx->next_pid;
    if (next_pid == 0)
        return 0;

    __u64 *tsp = bpf_map_lookup_elem(&wakeup_start_ns, &next_pid);
    if (!tsp)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    __u64 start = *tsp;
    bpf_map_delete_elem(&wakeup_start_ns, &next_pid);

    if (now <= start)
        return 0;

    __u64 delta_ns = now - start;
    __u32 slot = log2_u64(delta_ns);
    if (slot >= TELEMETRY_LAT_BUCKETS)
        slot = TELEMETRY_LAT_BUCKETS - 1;

    __u64 *bucket = bpf_map_lookup_elem(&runq_latency_hist, &slot);
    if (bucket)
        (*bucket)++;

    struct telemetry_counters *c = get_counters();
    if (c)
        c->wakeup_samples++;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
