# Concurrent eBPF interpreter harness

This directory builds eBPF test suites, runs them concurrently through the
instrumented kernel interpreter, and saves replayable captures.

## Layout

- `harness/` contains only the userspace runner.
- `format-log.py` formats the kernel trace and final snapshots.
- `tests/` contains test suites. Each suite provides BPF C source,
  `context.h`, and `invocation.h`.
- `results/` receives capture batches and is intentionally not committed.
- `.build/` receives compiled harnesses and run-ID locks.

## Build a suite

Build every suite before running it:

```sh
cd vm_work
./build-test.sh tests/race_store_buffer
```

The script compiles each BPF C file, links the suite with stock libbpf, and
writes each `.o` and reference `.disasm` beside its source.

## Run a suite

Boot a VM with this patched kernel and mount `vm_work` at `/work`. The
running kernel must use `CONFIG_INIT_STACK_ALL_ZERO=y`.

```sh
sudo /work/run.sh -n 1000 \
  /work/tests/race_store_buffer/race_store_buffer.suite.o
```

A batch named `race_store_buffer_<ID>_1000` is created under `results/`.
Each `runN/` directory contains `.dump`, `.raw`, and `.log`.
