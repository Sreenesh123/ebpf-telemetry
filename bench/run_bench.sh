#!/usr/bin/env bash
set -euo pipefail

EXEC_ITERS="${1:-3000}"
TRIALS="${2:-3}"
SCHED_PAIRS="${3:-4}"
SCHED_ROUNDS="${4:-25000}"
WORKLOAD="./build/workload"
TELEMETRY="./ebpf-telemetry"

if [[ ! -x "$WORKLOAD" ]] || [[ ! -x "$TELEMETRY" ]]; then
    echo "Build binaries first with: make all build/workload" >&2
    exit 1
fi

run_trials() {
    local label="$1"
    shift
    local sum="0"
    echo "=== $label (x $TRIALS trials) ===" >&2
    for t in $(seq 1 "$TRIALS"); do
        local out
        out=$("$WORKLOAD" "$@")
        echo "  trial $t: $out" >&2
        local sec
        sec=$(echo "$out" | sed -n 's/.*elapsed_s=\([0-9.]*\).*/\1/p')
        sum=$(awk -v a="$sum" -v b="$sec" 'BEGIN { printf "%.6f", a + b }')
    done
    awk -v s="$sum" -v n="$TRIALS" 'BEGIN { printf "%.4f", s / n }'
}

# Warm up before timing
$WORKLOAD exec 500 >/dev/null
$WORKLOAD sched 2 2000 >/dev/null

echo "--- Benchmark A: fork+execv(/bin/true) ($EXEC_ITERS iterations) ---"
BASE_EXEC=$(run_trials "Baseline exec (no eBPF)" exec "$EXEC_ITERS")

$TELEMETRY --quiet-events --interval 1 --duration 120 >/tmp/tele_quiet.log 2>&1 &
TPID=$!
sleep 1
QUIET_EXEC=$(run_trials "Quiet exec (--quiet-events, in-kernel maps only)" exec "$EXEC_ITERS")
kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
echo "  collector: $(grep '\[summary\]' /tmp/tele_quiet.log | tail -n 1 || true)"

$TELEMETRY --interval 1 --duration 120 >/dev/null 2>/tmp/tele_stream.log &
TPID=$!
sleep 1
STREAM_EXEC=$(run_trials "Stream exec (ringbuf event streaming)" exec "$EXEC_ITERS")
kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
echo "  collector: $(grep '\[summary\]' /tmp/tele_stream.log | tail -n 1 || true)"

echo ""
echo "--- Benchmark B: pipe ping-pong context-switch storm ($SCHED_PAIRS pairs x $SCHED_ROUNDS rounds) ---"
BASE_SCHED=$(run_trials "Baseline sched (no eBPF)" sched "$SCHED_PAIRS" "$SCHED_ROUNDS")

$TELEMETRY --quiet-events --interval 1 --duration 120 >/tmp/tele_sched.log 2>&1 &
TPID=$!
sleep 1
BPF_SCHED=$(run_trials "With ebpf-telemetry (--quiet-events)" sched "$SCHED_PAIRS" "$SCHED_ROUNDS")
kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
echo "  collector: $(grep '\[summary\]' /tmp/tele_sched.log | tail -n 1 || true)"

awk -v be="$BASE_EXEC" -v qe="$QUIET_EXEC" -v se="$STREAM_EXEC" \
    -v bs="$BASE_SCHED" -v qs="$BPF_SCHED" '
BEGIN {
    printf "\nMean elapsed summary:\n";
    printf "  [exec]  Baseline: %.4fs | Quiet: %.4fs (%+.2f%%) | Stream: %.4fs (%+.2f%%)\n",
           be, qe, ((qe - be) / be) * 100.0, se, ((se - be) / be) * 100.0;
    printf "  [sched] Baseline: %.4fs | eBPF:  %.4fs (%+.2f%%)\n",
           bs, qs, ((qs - bs) / bs) * 100.0;
}'
