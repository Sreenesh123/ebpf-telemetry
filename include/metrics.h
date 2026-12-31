#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>
#include <stdint.h>
#include "telemetry.h"

struct metrics_snapshot {
    struct telemetry_counters totals;
    uint64_t hist_buckets[TELEMETRY_LAT_BUCKETS];
    uint64_t p50_ns;
    uint64_t p95_ns;
    uint64_t p99_ns;
    uint64_t total_samples;
};

void metrics_reduce_counters(const struct telemetry_counters *percpu,
                             size_t num_cpus,
                             struct telemetry_counters *out);

void metrics_reduce_histogram(const uint64_t *percpu_slots,
                              size_t num_cpus,
                              size_t num_buckets,
                              uint64_t *out_buckets);

uint64_t metrics_histogram_percentile(const uint64_t *buckets,
                                      size_t num_buckets,
                                      double quantile);

void metrics_compute_snapshot(const struct telemetry_counters *percpu_counters,
                              const uint64_t *percpu_hist,
                              size_t num_cpus,
                              struct metrics_snapshot *out);

int metrics_decode_exit_status(int32_t raw_exit_code);

int metrics_format_event_json(const struct telemetry_event *event,
                              char *buf,
                              size_t buf_sz);

int metrics_format_prometheus(const struct metrics_snapshot *snap,
                              char *buf,
                              size_t buf_sz);

#endif
