# Architecture Notes

## Pipeline

```text
sched_process_fork  --> tracked_tids (HASH, loaded only when --pid != 0)
sched_process_exec  --> exec_start_ns (HASH: tgid -> ts), counters (PERCPU_ARRAY), events (RINGBUF)
sched_process_exit  --> cleans wakeup_start_ns & tracked_tids per tid; emits exit when tgid == tid
sched_wakeup[_new]  --> wakeup_start_ns (HASH: tid -> ts)
sched_switch        --> runq_latency_hist (PERCPU_ARRAY, 36 log2 ns buckets)
```

Userspace (`src/main.c`) polls `events` via `ring_buffer__poll()`, reduces the per-CPU `counters` and `runq_latency_hist` maps across `libbpf_num_possible_cpus()` on each interval, estimates `p50`/`p95`/`p99`, and updates the snapshot served by `src/http_server.c`.

## Design Choices

### Per-CPU histograms vs. streaming everything
Context switches happen orders of magnitude more often than `exec`/`exit`. Recording wakeup-to-switch delays into a 36-bucket log2 `BPF_MAP_TYPE_PERCPU_ARRAY` avoids ring-buffer backpressure and eliminates cross-CPU cache-line bouncing on the kernel hot path. Userspace only reads `36 * num_cpus` `u64` values once per interval.

`log2_u64()` uses a `#pragma unroll` 6-step shift loop instead of floating point or a dynamic loop so the eBPF verifier can prove bounded execution across older 5.x kernels.

### Process vs. thread exit cleanup
`sched_process_exit` fires for every thread, while `sched_process_exec` replaces the process image at the thread-group level. `handle_exit` deletes `tid` from `wakeup_start_ns` and `tracked_tids` on every thread exit so threads killed while waiting in the runqueue do not leak map entries. It then filters on `tgid == tid` before computing `duration_ns` and emitting the process exit event.

### Conditional fork hook for `--pid`
`sched_wakeup` runs in the waker's context rather than the woken task's, so you cannot read the woken thread's parent/tgid directly inside `handle_wakeup`. When `--pid` is passed, `src/main.c` enables `handle_fork` (`sched_process_fork`) and seeds `tracked_tids` so forked children and threads are tracked across wakeup/switch. When `--pid` is unset, `bpf_program__set_autoload(skel->progs.handle_fork, false)` skips loading that probe.

### CO-RE and `.rodata` constants
`bpf/telemetry.bpf.c` uses `vmlinux.h` + `BPF_CORE_READ` for `task_struct->real_parent->tgid` and `task_struct->exit_code`. Filter flags (`filter_pid`, `filter_cgroup_id`, `min_duration_ns`, `emit_events`) live in `.rodata` and are written before `telemetry_bpf__load()`.

### Ring buffer sizing
`events` is `512 KiB` (~1,600 `telemetry_event` records in flight). If userspace falls behind and `bpf_ringbuf_reserve()` returns `NULL`, `counters->ringbuf_drops` increments without blocking the kernel path.

## Limits & Scaling

- `exec_start_ns` and `wakeup_start_ns` are global `BPF_MAP_TYPE_HASH` maps (`32,768` entries; `tracked_tids` is `16,384`). On high-core-count machines under extreme `fork`/`wakeup` rates, bucket spinlocks on those hash maps (not `PERCPU_ARRAY`) are the main contention point, and overflowing 32k concurrent entries drops new timestamp tracking until tasks finish.
- Processes started before `ebpf-telemetry` attaches report `duration_ns = 0` on exit.
- Inside nested PID-namespace containers (e.g. Docker Desktop), kernel `pid`/`ppid` values reflect the root VM namespace, while `cgroup_id` matches directly.
- `src/http_server.c` handles one socket at a time with `2s` timeouts and is meant for local scraping rather than direct untrusted exposure.
