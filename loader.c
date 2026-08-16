#include <stdio.h>
#include <unistd.h>

#include "common.h"
#include "process.skel.h"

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
    struct process_bpf *skel;
    struct ring_buffer *rb;

    skel = process_bpf__open();

    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    printf("BPF skeleton opened successfully\n");

    if (process_bpf__load(skel)) {
        fprintf(stderr, "Failed to load BPF skeleton\n");
        process_bpf__destroy(skel);
        return 1;
    }

    printf("BPF skeleton loaded successfully\n");

    if (process_bpf__attach(skel)) {
        fprintf(stderr, "Failed to attach BPF programs\n");
        process_bpf__destroy(skel);
        return 1;
    }

    printf("BPF program attached successfully\n");


    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        NULL,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        process_bpf__destroy(skel);
        return 1;
    }

    printf("Ring buffer initialized\n");
    printf("Waiting for events...\n");



    while (1) {
        int err = ring_buffer__poll(rb, 100);

        if (err < 0) {
            fprintf(stderr, "Ring buffer polling failed: %d\n", err);
            break;
        }
    }

    ring_buffer__free(rb);
    process_bpf__destroy(skel);

    return 0;
}