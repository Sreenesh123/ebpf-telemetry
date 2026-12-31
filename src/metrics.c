#include "metrics.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

void metrics_reduce_counters(const struct telemetry_counters *percpu,
                             size_t num_cpus,
                             struct telemetry_counters *out)
{
    memset(out, 0, sizeof(*out));
    if (!percpu)
        return;

    for (size_t i = 0; i < num_cpus; i++) {
        out->exec_count += percpu[i].exec_count;
        out->exit_count += percpu[i].exit_count;
        out->wakeup_samples += percpu[i].wakeup_samples;
        out->ringbuf_drops += percpu[i].ringbuf_drops;
    }
}

void metrics_reduce_histogram(const uint64_t *percpu_slots,
                              size_t num_cpus,
                              size_t num_buckets,
                              uint64_t *out_buckets)
{
    memset(out_buckets, 0, num_buckets * sizeof(uint64_t));
    if (!percpu_slots)
        return;

    /* Per-CPU lookup returns [bucket][cpu] when querying one bucket, or [cpu] per key.
     * Callers pass flattened [bucket * num_cpus + cpu] across all buckets. */
    for (size_t b = 0; b < num_buckets; b++) {
        uint64_t sum = 0;
        for (size_t c = 0; c < num_cpus; c++)
            sum += percpu_slots[b * num_cpus + c];
        out_buckets[b] = sum;
    }
}

uint64_t metrics_histogram_percentile(const uint64_t *buckets,
                                      size_t num_buckets,
                                      double quantile)
{
    if (!buckets || num_buckets == 0 || quantile <= 0.0)
        return 0;
    if (quantile > 1.0)
        quantile = 1.0;

    uint64_t total = 0;
    for (size_t i = 0; i < num_buckets; i++)
        total += buckets[i];

    if (total == 0)
        return 0;

    double target = ceil(quantile * (double)total);
    uint64_t cumulative = 0;

    for (size_t i = 0; i < num_buckets; i++) {
        uint64_t prev = cumulative;
        cumulative += buckets[i];
        if ((double)cumulative >= target && buckets[i] > 0) {
            uint64_t lo = (i == 0) ? 0ULL : (1ULL << i);
            uint64_t hi = (i >= 63) ? UINT64_MAX : ((1ULL << (i + 1)) - 1ULL);
            double frac = (target - (double)prev) / (double)buckets[i];
            if (frac < 0.0)
                frac = 0.0;
            if (frac > 1.0)
                frac = 1.0;
            return lo + (uint64_t)(frac * (double)(hi - lo));
        }
    }
    return 0;
}

void metrics_compute_snapshot(const struct telemetry_counters *percpu_counters,
                              const uint64_t *percpu_hist,
                              size_t num_cpus,
                              struct metrics_snapshot *out)
{
    memset(out, 0, sizeof(*out));
    metrics_reduce_counters(percpu_counters, num_cpus, &out->totals);
    metrics_reduce_histogram(percpu_hist, num_cpus, TELEMETRY_LAT_BUCKETS, out->hist_buckets);

    for (size_t i = 0; i < TELEMETRY_LAT_BUCKETS; i++)
        out->total_samples += out->hist_buckets[i];

    out->p50_ns = metrics_histogram_percentile(out->hist_buckets, TELEMETRY_LAT_BUCKETS, 0.50);
    out->p95_ns = metrics_histogram_percentile(out->hist_buckets, TELEMETRY_LAT_BUCKETS, 0.95);
    out->p99_ns = metrics_histogram_percentile(out->hist_buckets, TELEMETRY_LAT_BUCKETS, 0.99);
}

int metrics_decode_exit_status(int32_t raw_exit_code)
{
    int sig = raw_exit_code & 0x7f;
    if (sig == 0)
        return (raw_exit_code >> 8) & 0xff;
    return 128 + sig;
}

static size_t json_escape(const char *src, char *dst, size_t dst_sz)
{
    size_t j = 0;
    if (!src || dst_sz == 0)
        return 0;

    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_sz)
                break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2 >= dst_sz)
                break;
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2 >= dst_sz)
                break;
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2 >= dst_sz)
                break;
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c < 0x20) {
            continue;
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return j;
}

int metrics_format_event_json(const struct telemetry_event *event,
                              char *buf,
                              size_t buf_sz)
{
    char comm_esc[TELEMETRY_COMM_LEN * 2 + 1];
    char path_esc[TELEMETRY_PATH_LEN * 2 + 1];

    if (!event || !buf || buf_sz == 0)
        return -1;

    json_escape(event->comm, comm_esc, sizeof(comm_esc));
    json_escape(event->filename, path_esc, sizeof(path_esc));

    const char *type_str = (event->type == EVENT_EXEC) ? "exec" : "exit";
    int code = (event->type == EVENT_EXIT) ? metrics_decode_exit_status(event->exit_code) : 0;

    int n = snprintf(
        buf, buf_sz,
        "{\"type\":\"%s\",\"ts_ns\":%llu,\"cgroup_id\":%llu,\"pid\":%u,\"ppid\":%u,\"uid\":%u,"
        "\"duration_ns\":%llu,\"exit_code\":%d,\"comm\":\"%s\",\"filename\":\"%s\"}",
        type_str,
        (unsigned long long)event->timestamp_ns,
        (unsigned long long)event->cgroup_id,
        event->pid,
        event->ppid,
        event->uid,
        (unsigned long long)event->duration_ns,
        code,
        comm_esc,
        path_esc
    );
    if (n < 0 || (size_t)n >= buf_sz)
        return -1;
    return n;
}

int metrics_format_prometheus(const struct metrics_snapshot *snap,
                              char *buf,
                              size_t buf_sz)
{
    if (!snap || !buf || buf_sz == 0)
        return -1;

    size_t off = 0;
    int n = snprintf(
        buf + off, buf_sz - off,
        "# HELP ebpf_process_exec_total Total process execve tracepoint events\n"
        "# TYPE ebpf_process_exec_total counter\n"
        "ebpf_process_exec_total %llu\n"
        "# HELP ebpf_process_exit_total Total process exit tracepoint events\n"
        "# TYPE ebpf_process_exit_total counter\n"
        "ebpf_process_exit_total %llu\n"
        "# HELP ebpf_ringbuf_drops_total Ring buffer reservations dropped due to backpressure\n"
        "# TYPE ebpf_ringbuf_drops_total counter\n"
        "ebpf_ringbuf_drops_total %llu\n"
        "# HELP ebpf_sched_runqueue_samples_total Scheduler wakeup-to-switch samples\n"
        "# TYPE ebpf_sched_runqueue_samples_total counter\n"
        "ebpf_sched_runqueue_samples_total %llu\n"
        "# HELP ebpf_sched_runqueue_latency_ns Estimated scheduler runqueue latency percentiles\n"
        "# TYPE ebpf_sched_runqueue_latency_ns gauge\n"
        "ebpf_sched_runqueue_latency_ns{quantile=\"0.5\"} %llu\n"
        "ebpf_sched_runqueue_latency_ns{quantile=\"0.95\"} %llu\n"
        "ebpf_sched_runqueue_latency_ns{quantile=\"0.99\"} %llu\n"
        "# HELP ebpf_sched_runqueue_latency_bucket_ns Cumulative runqueue latency histogram\n"
        "# TYPE ebpf_sched_runqueue_latency_bucket_ns counter\n",
        (unsigned long long)snap->totals.exec_count,
        (unsigned long long)snap->totals.exit_count,
        (unsigned long long)snap->totals.ringbuf_drops,
        (unsigned long long)snap->totals.wakeup_samples,
        (unsigned long long)snap->p50_ns,
        (unsigned long long)snap->p95_ns,
        (unsigned long long)snap->p99_ns
    );
    if (n < 0 || (size_t)n >= buf_sz - off)
        return -1;
    off += (size_t)n;

    uint64_t cumulative = 0;
    for (size_t i = 0; i < TELEMETRY_LAT_BUCKETS; i++) {
        cumulative += snap->hist_buckets[i];
        if (i < TELEMETRY_LAT_BUCKETS - 1) {
            uint64_t le = (1ULL << (i + 1)) - 1ULL;
            n = snprintf(buf + off, buf_sz - off,
                         "ebpf_sched_runqueue_latency_bucket_ns{le=\"%llu\"} %llu\n",
                         (unsigned long long)le,
                         (unsigned long long)cumulative);
        } else {
            n = snprintf(buf + off, buf_sz - off,
                         "ebpf_sched_runqueue_latency_bucket_ns{le=\"+Inf\"} %llu\n",
                         (unsigned long long)cumulative);
        }
        if (n < 0 || (size_t)n >= buf_sz - off)
            return -1;
        off += (size_t)n;
    }

    return (int)off;
}
