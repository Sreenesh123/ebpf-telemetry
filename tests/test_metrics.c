#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "metrics.h"

static void test_reduce_counters(void)
{
    struct telemetry_counters percpu[3] = {
        { .exec_count = 10, .exit_count = 8, .wakeup_samples = 100, .ringbuf_drops = 1 },
        { .exec_count = 5,  .exit_count = 4, .wakeup_samples = 250, .ringbuf_drops = 0 },
        { .exec_count = 12, .exit_count = 9, .wakeup_samples = 50,  .ringbuf_drops = 2 },
    };

    struct telemetry_counters out;
    metrics_reduce_counters(percpu, 3, &out);

    assert(out.exec_count == 27);
    assert(out.exit_count == 21);
    assert(out.wakeup_samples == 400);
    assert(out.ringbuf_drops == 3);
}

static void test_histogram_percentiles(void)
{
    uint64_t empty[TELEMETRY_LAT_BUCKETS] = { 0 };
    assert(metrics_histogram_percentile(empty, TELEMETRY_LAT_BUCKETS, 0.50) == 0);
    assert(metrics_histogram_percentile(empty, TELEMETRY_LAT_BUCKETS, 0.99) == 0);

    /* 2 CPUs x 4 buckets flattened: [bucket * num_cpus + cpu] */
    uint64_t percpu[TELEMETRY_LAT_BUCKETS * 2] = { 0 };
    /* Bucket 10: [1024, 2047] -> 50 + 40 = 90 samples */
    percpu[10 * 2 + 0] = 50;
    percpu[10 * 2 + 1] = 40;
    /* Bucket 12: [4096, 8191] -> 6 + 4 = 10 samples */
    percpu[12 * 2 + 0] = 6;
    percpu[12 * 2 + 1] = 4;

    uint64_t reduced[TELEMETRY_LAT_BUCKETS];
    metrics_reduce_histogram(percpu, 2, TELEMETRY_LAT_BUCKETS, reduced);
    assert(reduced[10] == 90);
    assert(reduced[12] == 10);

    uint64_t p50 = metrics_histogram_percentile(reduced, TELEMETRY_LAT_BUCKETS, 0.50);
    uint64_t p95 = metrics_histogram_percentile(reduced, TELEMETRY_LAT_BUCKETS, 0.95);
    uint64_t p99 = metrics_histogram_percentile(reduced, TELEMETRY_LAT_BUCKETS, 0.99);

    assert(p50 >= 1024 && p50 <= 2047);
    assert(p95 >= 4096 && p95 <= 8191);
    assert(p99 >= p95 && p99 <= 8191);
}

static void test_exit_code_decoding(void)
{
    assert(metrics_decode_exit_status(0) == 0);
    assert(metrics_decode_exit_status(42 << 8) == 42);
    assert(metrics_decode_exit_status(9) == 137); /* SIGKILL */
}

static void test_json_formatting_and_escaping(void)
{
    struct telemetry_event ev = {
        .timestamp_ns = 123456789ULL,
        .duration_ns = 2500000ULL,
        .cgroup_id = 4096ULL,
        .pid = 1001,
        .ppid = 1000,
        .uid = 1000,
        .exit_code = (2 << 8),
        .type = EVENT_EXEC,
        .comm = "my\"app\n",
        .filename = "/usr/bin/echo\\test",
    };

    char buf[1024];
    int n = metrics_format_event_json(&ev, buf, sizeof(buf));
    assert(n > 0);
    assert(strstr(buf, "\"type\":\"exec\"") != NULL);
    assert(strstr(buf, "\"cgroup_id\":4096") != NULL);
    assert(strstr(buf, "\"comm\":\"my\\\"app\\n\"") != NULL);
    assert(strstr(buf, "\"filename\":\"/usr/bin/echo\\\\test\"") != NULL);

    ev.type = EVENT_EXIT;
    n = metrics_format_event_json(&ev, buf, sizeof(buf));
    assert(n > 0);
    assert(strstr(buf, "\"type\":\"exit\"") != NULL);
    assert(strstr(buf, "\"exit_code\":2") != NULL);
}

static void test_prometheus_formatting(void)
{
    struct telemetry_counters percpu[2] = {
        { .exec_count = 3, .exit_count = 2, .wakeup_samples = 20, .ringbuf_drops = 0 },
        { .exec_count = 4, .exit_count = 5, .wakeup_samples = 30, .ringbuf_drops = 1 },
    };
    uint64_t hist[TELEMETRY_LAT_BUCKETS * 2] = { 0 };
    hist[10 * 2 + 0] = 25;
    hist[10 * 2 + 1] = 25;

    struct metrics_snapshot snap;
    metrics_compute_snapshot(percpu, hist, 2, &snap);

    char out[8192];
    int n = metrics_format_prometheus(&snap, out, sizeof(out));
    assert(n > 0);
    assert(strstr(out, "ebpf_process_exec_total 7\n") != NULL);
    assert(strstr(out, "ebpf_process_exit_total 7\n") != NULL);
    assert(strstr(out, "ebpf_ringbuf_drops_total 1\n") != NULL);
    assert(strstr(out, "ebpf_sched_runqueue_samples_total 50\n") != NULL);
    assert(strstr(out, "ebpf_sched_runqueue_latency_bucket_ns{le=\"+Inf\"} 50\n") != NULL);
}

int main(void)
{
    test_reduce_counters();
    test_histogram_percentiles();
    test_exit_code_decoding();
    test_json_formatting_and_escaping();
    test_prometheus_formatting();
    printf("All unit tests passed.\n");
    return 0;
}
