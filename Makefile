CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BTF_FILE ?= /sys/kernel/btf/vmlinux

BUILD_DIR := build
VMLINUX_H := $(BUILD_DIR)/vmlinux.h
BPF_OBJ := $(BUILD_DIR)/telemetry.bpf.o
SKEL_H := $(BUILD_DIR)/telemetry.skel.h

CFLAGS := -O2 -Wall -Wextra -Werror -g -Iinclude -I$(BUILD_DIR)
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Iinclude -I$(BUILD_DIR)
LDFLAGS := -lbpf -lelf -lz -lm -lpthread

TARGET := ebpf-telemetry
TEST_BIN := $(BUILD_DIR)/test_metrics
BENCH_BIN := $(BUILD_DIR)/workload

.PHONY: all test bench clean

all: $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(VMLINUX_H): | $(BUILD_DIR)
	$(BPFTOOL) btf dump file $(BTF_FILE) format c > $@

$(BPF_OBJ): bpf/telemetry.bpf.c include/telemetry.h $(VMLINUX_H)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(SKEL_H): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

$(TARGET): src/main.c src/metrics.c src/http_server.c $(SKEL_H) include/metrics.h include/http_server.h include/telemetry.h
	$(CC) $(CFLAGS) src/main.c src/metrics.c src/http_server.c -o $@ $(LDFLAGS)

$(TEST_BIN): tests/test_metrics.c src/metrics.c include/metrics.h include/telemetry.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_metrics.c src/metrics.c -o $@ -lm

test: $(TEST_BIN)
	./$(TEST_BIN)

$(BENCH_BIN): bench/workload.c | $(BUILD_DIR)
	$(CC) -O2 -Wall -Wextra -Werror $< -o $@ -lpthread

bench: $(TARGET) $(BENCH_BIN)
	./bench/run_bench.sh

clean:
	rm -rf $(BUILD_DIR) $(TARGET)
