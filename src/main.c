#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "http_server.h"
#include "metrics.h"
#include "telemetry.h"
#include "telemetry.skel.h"

struct cli_options {
    uint32_t pid;
    uint64_t cgroup_id;
    uint64_t min_duration_ms;
    int interval_sec;
    int duration_sec;
    uint16_t metrics_port;
    bool json_output;
    bool quiet_events;
};

static volatile sig_atomic_t stop_flag = 0;

static void handle_signal(int sig)
{
    (void)sig;
    stop_flag = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static uint64_t monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [OPTIONS]\n"
            "  -p, --pid PID           Filter events and scheduler latency by PID and descendants\n"
            "  -c, --cgroup ID         Filter exec/exit events by cgroup v2 ID\n"
            "  -m, --min-dur-ms MS     Only emit exit events with duration >= MS\n"
            "  -i, --interval SEC      Summary print interval in seconds (default: 2)\n"
            "  -d, --duration SEC      Exit automatically after SEC seconds (0 = run until signal)\n"
            "  -P, --metrics-port PORT Expose Prometheus /metrics on PORT (0 = disabled)\n"
            "  -j, --json              Emit ringbuf events as JSON lines\n"
            "  -q, --quiet-events      Suppress per-event output; report aggregated metrics only\n"
            "  -h, --help              Show this help\n",
            prog);
}

static int parse_args(int argc, char **argv, struct cli_options *opts)
{
    static const struct option long_opts[] = {
        { "pid", required_argument, NULL, 'p' },
        { "cgroup", required_argument, NULL, 'c' },
        { "min-dur-ms", required_argument, NULL, 'm' },
        { "interval", required_argument, NULL, 'i' },
        { "duration", required_argument, NULL, 'd' },
        { "metrics-port", required_argument, NULL, 'P' },
        { "json", no_argument, NULL, 'j' },
        { "quiet-events", no_argument, NULL, 'q' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    memset(opts, 0, sizeof(*opts));
    opts->interval_sec = 2;

    int c;
    while ((c = getopt_long(argc, argv, "p:c:m:i:d:P:jqh", long_opts, NULL)) != -1) {
        switch (c) {
        case 'p':
            opts->pid = (uint32_t)strtoul(optarg, NULL, 10);
            break;
        case 'c':
            opts->cgroup_id = strtoull(optarg, NULL, 10);
            break;
        case 'm':
            opts->min_duration_ms = strtoull(optarg, NULL, 10);
            break;
        case 'i':
            opts->interval_sec = atoi(optarg);
            if (opts->interval_sec <= 0)
                opts->interval_sec = 1;
            break;
        case 'd':
            opts->duration_sec = atoi(optarg);
            break;
        case 'P':
            opts->metrics_port = (uint16_t)strtoul(optarg, NULL, 10);
            break;
        case 'j':
            opts->json_output = true;
            break;
        case 'q':
            opts->quiet_events = true;
            break;
        case 'h':
            print_usage(argv[0]);
            return 1;
        default:
            print_usage(argv[0]);
            return -1;
        }
    }
    return 0;
}

static int handle_ringbuf_event(void *ctx, void *data, size_t data_sz)
{
    const struct cli_options *opts = ctx;
    if (data_sz < sizeof(struct telemetry_event))
        return 0;

    const struct telemetry_event *event = data;
    if (opts->quiet_events)
        return 0;

    if (opts->json_output) {
        char line[1024];
        if (metrics_format_event_json(event, line, sizeof(line)) > 0)
            printf("%s\n", line);
        return 0;
    }

    if (event->type == EVENT_EXEC) {
        printf("EXEC pid=%-6u ppid=%-6u uid=%-5u cg=%-8llu comm=%-16s file=%s\n",
               event->pid, event->ppid, event->uid,
               (unsigned long long)event->cgroup_id, event->comm, event->filename);
    } else {
        double dur_ms = (double)event->duration_ns / 1e6;
        int code = metrics_decode_exit_status(event->exit_code);
        printf("EXIT pid=%-6u ppid=%-6u uid=%-5u cg=%-8llu comm=%-16s code=%d dur_ms=%.2f\n",
               event->pid, event->ppid, event->uid,
               (unsigned long long)event->cgroup_id, event->comm, code, dur_ms);
    }
    return 0;
}

static int collect_snapshot(struct telemetry_bpf *skel,
                            int num_cpus,
                            struct telemetry_counters *percpu_counters,
                            uint64_t *percpu_hist,
                            struct metrics_snapshot *snap)
{
    uint32_t key = 0;
    int err = bpf_map__lookup_elem(skel->maps.counters, &key, sizeof(key),
                                   percpu_counters,
                                   (size_t)num_cpus * sizeof(*percpu_counters), 0);
    if (err < 0)
        return err;

    for (uint32_t b = 0; b < TELEMETRY_LAT_BUCKETS; b++) {
        err = bpf_map__lookup_elem(skel->maps.runq_latency_hist, &b, sizeof(b),
                                   percpu_hist + ((size_t)b * (size_t)num_cpus),
                                   (size_t)num_cpus * sizeof(uint64_t), 0);
        if (err < 0)
            return err;
    }

    metrics_compute_snapshot(percpu_counters, percpu_hist, (size_t)num_cpus, snap);
    return 0;
}

static void print_summary(const struct metrics_snapshot *snap)
{
    fprintf(stderr,
            "[summary] exec=%llu exit=%llu drops=%llu runq_samples=%llu "
            "runq_p50=%.2fus runq_p95=%.2fus runq_p99=%.2fus\n",
            (unsigned long long)snap->totals.exec_count,
            (unsigned long long)snap->totals.exit_count,
            (unsigned long long)snap->totals.ringbuf_drops,
            (unsigned long long)snap->totals.wakeup_samples,
            (double)snap->p50_ns / 1000.0,
            (double)snap->p95_ns / 1000.0,
            (double)snap->p99_ns / 1000.0);
}

int main(int argc, char **argv)
{
    struct cli_options opts;
    int rc = parse_args(argc, argv, &opts);
    if (rc != 0)
        return rc > 0 ? 0 : 1;

    int num_cpus = libbpf_num_possible_cpus();
    if (num_cpus <= 0) {
        fprintf(stderr, "Failed to query possible CPU count: %d\n", num_cpus);
        return 1;
    }

    struct telemetry_counters *percpu_counters = calloc((size_t)num_cpus, sizeof(*percpu_counters));
    uint64_t *percpu_hist = calloc((size_t)num_cpus * TELEMETRY_LAT_BUCKETS, sizeof(uint64_t));
    if (!percpu_counters || !percpu_hist) {
        fprintf(stderr, "Out of memory allocating per-CPU buffers\n");
        free(percpu_counters);
        free(percpu_hist);
        return 1;
    }

    libbpf_set_print(libbpf_print_fn);
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    struct telemetry_bpf *skel = telemetry_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        free(percpu_counters);
        free(percpu_hist);
        return 1;
    }

    skel->rodata->filter_pid = opts.pid;
    skel->rodata->filter_cgroup_id = opts.cgroup_id;
    skel->rodata->min_duration_ns = opts.min_duration_ms * 1000000ULL;
    skel->rodata->emit_events = opts.quiet_events ? 0 : 1;

    /* Avoid sched_process_fork overhead when no PID filter is active. */
    bpf_program__set_autoload(skel->progs.handle_fork, opts.pid != 0);

    if (telemetry_bpf__load(skel)) {
        fprintf(stderr, "Failed to load and verify BPF program\n");
        telemetry_bpf__destroy(skel);
        free(percpu_counters);
        free(percpu_hist);
        return 1;
    }

    if (opts.pid != 0) {
        uint8_t one = 1;
        bpf_map__update_elem(skel->maps.tracked_tids, &opts.pid, sizeof(opts.pid),
                             &one, sizeof(one), BPF_ANY);
    }

    if (telemetry_bpf__attach(skel)) {
        fprintf(stderr, "Failed to attach BPF tracepoints\n");
        telemetry_bpf__destroy(skel);
        free(percpu_counters);
        free(percpu_hist);
        return 1;
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
                                              handle_ringbuf_event, &opts, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        telemetry_bpf__destroy(skel);
        free(percpu_counters);
        free(percpu_hist);
        return 1;
    }

    struct http_exporter *exporter = NULL;
    if (opts.metrics_port > 0) {
        exporter = http_exporter_start(opts.metrics_port);
        if (!exporter) {
            fprintf(stderr, "Failed to start HTTP exporter on port %u\n", opts.metrics_port);
            ring_buffer__free(rb);
            telemetry_bpf__destroy(skel);
            free(percpu_counters);
            free(percpu_hist);
            return 1;
        }
        fprintf(stderr, "Prometheus metrics listening on :%u/metrics\n", opts.metrics_port);
    }

    uint64_t start_sec = monotonic_sec();
    uint64_t last_report_sec = start_sec;
    struct metrics_snapshot snap;

    while (!stop_flag) {
        int err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "Ring buffer polling failed: %d\n", err);
            break;
        }

        uint64_t now_sec = monotonic_sec();
        if (opts.duration_sec > 0 && now_sec - start_sec >= (uint64_t)opts.duration_sec)
            break;

        if (now_sec - last_report_sec >= (uint64_t)opts.interval_sec) {
            if (collect_snapshot(skel, num_cpus, percpu_counters, percpu_hist, &snap) == 0) {
                if (exporter)
                    http_exporter_update(exporter, &snap);
                print_summary(&snap);
            }
            last_report_sec = now_sec;
        }
    }

    if (collect_snapshot(skel, num_cpus, percpu_counters, percpu_hist, &snap) == 0) {
        if (exporter)
            http_exporter_update(exporter, &snap);
        print_summary(&snap);
    }

    if (exporter)
        http_exporter_stop(exporter);
    ring_buffer__free(rb);
    telemetry_bpf__destroy(skel);
    free(percpu_counters);
    free(percpu_hist);
    return 0;
}
