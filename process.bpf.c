#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct process_event *event;

    unsigned int data_loc = ctx->__data_loc_filename;
    unsigned int filename_offset = data_loc & 0xFFFF;

    char *filename_ptr =
        (char *)ctx + filename_offset;

    event = bpf_ringbuf_reserve(
        &events,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;


    event->pid = ctx->pid;

    bpf_probe_read_kernel_str(
        event->filename,
        sizeof(event->filename),
        filename_ptr
    );

   
    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
