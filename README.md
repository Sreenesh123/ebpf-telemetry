# ebpf-telemetry

Linux process lifecycle and scheduler runqueue latency tracer built in C with `libbpf` (CO-RE).

Attaches to `sched` tracepoints to track `exec`/`exit` lifetimes and cgroup v2 IDs over a ring buffer while aggregating scheduler wakeup-to-switch latency inside per-CPU kernel histograms. Exposes periodic summaries, JSON lines, and an optional Prometheus `/metrics` endpoint.

See [docs/architecture.md](docs/architecture.md) for map layout, scaling tradeoffs, and design notes.

## Requirements

- Linux kernel with BTF (`/sys/kernel/btf/vmlinux`) and tracefs (`/sys/kernel/tracing`)
- `clang`, `llvm`, `bpftool`, `gcc`, `make`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`

## Build & Test

```bash
make all build/workload
make test
```

If you are on Windows or macOS with Docker Desktop (WSL2/Linux VM with BTF):

```bash
docker build -t ebpf-telemetry-dev -f Dockerfile.dev .
docker run --rm --privileged -v "$PWD:/workspace" ebpf-telemetry-dev \
  bash -c "mount -t tracefs nodev /sys/kernel/tracing && make all build/workload && make test"
```

## Usage

Needs `CAP_BPF` + `CAP_PERFMON` (or `sudo`):

```bash
# Default: print exec/exit events and 2s latency summaries
sudo ./ebpf-telemetry

# Filter a PID tree, output JSON lines, expose /metrics on :9102
sudo ./ebpf-telemetry --pid 1234 --json --metrics-port 9102 --interval 2

# Filter by cgroup v2 ID and skip ringbuf event output (maps only)
sudo ./ebpf-telemetry --cgroup 731 --quiet-events --metrics-port 9102
```

Flags:
- `-p, --pid PID`: filter exec/exit and runqueue latency by `PID` and forked descendants
- `-c, --cgroup ID`: filter exec/exit events by cgroup v2 ID
- `-m, --min-dur-ms MS`: skip exit events shorter than `MS` milliseconds
- `-i, --interval SEC`: summary and exporter update interval (default: `2`)
- `-d, --duration SEC`: exit after `SEC` seconds (`0` = wait for `SIGINT`/`SIGTERM`)
- `-P, --metrics-port PORT`: serve Prometheus `/metrics` and `/healthz` on `PORT`
- `-j, --json`: format ringbuf events as JSON lines
- `-q, --quiet-events`: disable ringbuf event emission (`emit_events = 0`), keep BPF map counters/histograms

## Metrics

When `--metrics-port` is enabled, `GET /metrics` returns:
- `ebpf_process_exec_total`
- `ebpf_process_exit_total`
- `ebpf_ringbuf_drops_total`
- `ebpf_sched_runqueue_samples_total`
- `ebpf_sched_runqueue_latency_ns{quantile="0.5|0.95|0.99"}`
- `ebpf_sched_runqueue_latency_bucket_ns{le="..."}`

## Benchmarks

`bench/workload.c` and `bench/run_bench.sh` run two workloads after warmup:
1. `exec`: 3 trials x 3,000 `fork` + `execv("/bin/true")` spawns (~750-805/sec)
2. `sched`: 3 trials x 4 thread pairs x 25,000 `pipe()` ping-pong rounds (200,000 wakeups/trial, ~102k-109k/sec)

```bash
sudo ./bench/run_bench.sh 3000 3 4 25000
```

Results on `5.15.167.4-microsoft-standard-WSL2` (`ubuntu:24.04` container):

| Workload | Mode | Mean Elapsed | vs. Baseline | Events / Samples | Drops |
| --- | --- | --- | --- | --- | --- |
| `fork+exec` (3,000) | Baseline | `3.7335s` | - | - | - |
| `fork+exec` (3,000) | `--quiet-events` | `3.7604s` | `+0.72%` | 9,011 exec / 9,018 exit / 122,954 runq | `0` |
| `fork+exec` (3,000) | Full ringbuf stream | `3.9669s` | `+6.25%` | 9,011 exec / 9,018 exit / 142,870 runq | `0` |
| `pipe` storm (200k) | Baseline | `1.8805s` | - | - | - |
| `pipe` storm (200k) | `--quiet-events` | `1.9598s` | `+4.22%` | 604,497 runq (`p50=5.75us`, `p95=28.53us`) | `0` |
