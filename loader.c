#include <stdio.h>
#include <unistd.h>
#include "common.h"
#include <bpf/libbpf.h>

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct process_event *event = data;

    printf(
        "EXEC: PID=%d FILE=%s\n",
        event->pid,
        event->filename
    );

    return 0;
}

int main()
{
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link;
    struct bpf_map *map;
    struct ring_buffer *rb;

    /*
     * Open the eBPF object.
     */
    obj = bpf_object__open_file("process.bpf.o", NULL);

    if (!obj) {
        fprintf(stderr, "Failed to open BPF object\n");
        return 1;
    }

    printf("BPF object opened successfully\n");


    /*
     * Load the eBPF program and map into the kernel.
     */
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        bpf_object__close(obj);
        return 1;
    }

    printf("BPF object loaded successfully\n");


    /*
     * Get our eBPF program.
     */
    prog = bpf_object__next_program(obj, NULL);

    if (!prog) {
        fprintf(stderr, "Failed to find BPF program\n");
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Attach the program to sched_process_exec.
     */
    link = bpf_program__attach_tracepoint(
        prog,
        "sched",
        "sched_process_exec"
    );

    if (!link) {
        fprintf(stderr, "Failed to attach BPF program\n");
        bpf_object__close(obj);
        return 1;
    }

    printf("BPF program attached successfully\n");


    /*
     * Find the ring-buffer map.
     */
    map = bpf_object__find_map_by_name(obj, "events");

    if (!map) {
        fprintf(stderr, "Failed to find ring buffer map\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Create a userspace ring-buffer consumer.
     */
    rb = ring_buffer__new(
        bpf_map__fd(map),
        handle_event,
        NULL,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }

    printf("Ring buffer initialized\n");
    printf("Waiting for events...\n");


    /*
     * Continuously poll the ring buffer.
     */
    while (1) {
        int err = ring_buffer__poll(rb, 100);

        if (err < 0) {
            fprintf(stderr, "Ring buffer polling failed: %d\n", err);
            break;
        }
    }


    /*
     * Cleanup.
     */
    ring_buffer__free(rb);
    bpf_link__destroy(link);
    bpf_object__close(obj);

    return 0;
}
