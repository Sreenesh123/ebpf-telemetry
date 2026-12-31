#ifndef TELEMETRY_H
#define TELEMETRY_H

#ifndef __bpf__
#include <linux/types.h>
#endif

#define TELEMETRY_COMM_LEN 16
#define TELEMETRY_PATH_LEN 256
#define TELEMETRY_LAT_BUCKETS 36

enum telemetry_event_type {
    EVENT_EXEC = 1,
    EVENT_EXIT = 2,
};

struct telemetry_event {
    __u64 timestamp_ns;
    __u64 duration_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __s32 exit_code;
    __u8 type;
    char comm[TELEMETRY_COMM_LEN];
    char filename[TELEMETRY_PATH_LEN];
};

struct telemetry_counters {
    __u64 exec_count;
    __u64 exit_count;
    __u64 wakeup_samples;
    __u64 ringbuf_drops;
};

#endif
