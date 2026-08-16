#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct exec_event {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;

    unsigned int filename;
    int pid;
    int old_pid;
};


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct exec_event *ctx)
{
    struct process_event *event;

    unsigned int data_loc = ctx->filename;
    unsigned int filename_offset = data_loc & 0xFFFF;

    char *filename_ptr =
        (char *)ctx + filename_offset;

    /*
     * Reserve space in the ring buffer.
     */
    event = bpf_ringbuf_reserve(
        &events,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;

    /*
     * Fill the event.
     */
    event->pid = ctx->pid;

    bpf_probe_read_kernel_str(
        event->filename,
        sizeof(event->filename),
        filename_ptr
    );

    /*
     * Submit the event to userspace.
     */
    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
