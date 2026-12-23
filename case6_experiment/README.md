# Case 6 experiment workload

`study.cpp` provides a known-write control and a zlib workload. Build it with
`-O0` for the control experiment and retain the disassembly, because source
statements do not necessarily correspond one-to-one with machine stores.

Examples:

```bash
g++ -O0 -g -gdwarf-4 -fno-omit-frame-pointer study.cpp -lz -o study
./study known 16 64
./study known 16 64 unaligned bad
./study zlib 4096 8192
```

The output includes the destination address, capacity, zlib result/output
length, guard status, and checksum. Use the address and capacity from the
same run when filtering a trace.

## TracerPIN interior-pointer experiment

The normal guarded layout passes `compressed` as a pointer into a larger
`malloc` allocation. TracerPIN can opt into resolving that interior pointer
with `-interior 1`. To restrict tracing to the logical section rather than the
whole allocation, provide its size with `-interior-size`:

```bash
export PIN_ROOT=/path/to/pin
STUDY_MODE=known STUDY_CAPACITY=64 \
  ../TracerPIN_modified/Tracer -fname run_known -vname compressed \
  -interior 1 -interior-size 64 -excl 0 \
  -o known_interior_guarded.trace -- ./study

STUDY_MODE=zlib STUDY_INPUT=4096 STUDY_CAPACITY=8192 \
  ../TracerPIN_modified/Tracer -fname run_zlib -vname compressed \
  -interior 1 -interior-size 8192 -excl 0 \
  -o zlib_interior_guarded.trace -- ./study
```

`-interior` is disabled by default. The containing allocation is found with
the predecessor of `std::map::upper_bound()`, giving `O(log M)` lookup for `M`
active allocations. `-interior-size` is validated so the logical section
cannot extend beyond the original allocation.

## Repeated measurements

On the research host, set the tool locations and choose a new, descriptive
output directory outside the repository. This assumes the Debian x86-64 host,
zlib development headers, `g++`, Frida and `dwgrep`. Build the tool first:

```bash
export PIN_ROOT="$HOME/tools/pin-3.30-98830-g1d7b601b3-gcc-linux"
export DYNAMORIO_ROOT="$HOME/tools/DynamoRIO-Linux-11.91.20679"
export VALGRIND_BIN="$HOME/tools/valgrind/root/usr/bin/valgrind"
make -C TracerPIN_modified PIN_ROOT="$PIN_ROOT" intel64
python3 case6_experiment/run_measurements.py \
  "$HOME/tesis-experiments/case6-YYYY-MM-DD-description"
```

The runner refuses to overwrite an existing directory. It records one warm-up
and five repetitions for the guarded control, intentional guard writes, and
zlib workload. Each run records its command, output, status,
elapsed time, maximum RSS reported by `wait4`, and raw trace. Frida runs until
the target terminates; quiet mode alone would detach prematurely. Metadata
includes the Git revision and dirty status, hashes of the workload, scripts
and Tracer.so, tool versions and CPU affinity. The runner exits nonzero if a
run fails.

Generate a summary, inspect the control and compare the zlib writes. Replace
the example path with your new directory:

```bash
RUN_DIR="$HOME/tesis-experiments/case6-YYYY-MM-DD-description"
python3 case6_experiment/summarize_measurements.py "$RUN_DIR" > "$RUN_DIR/summary.jsonl"
python3 case6_experiment/analyze_focused.py \
  "$RUN_DIR/known-guard-violation/tracerpin/run-01" tracerpin
python3 case6_experiment/compare_zlib_writes.py \
  "$RUN_DIR/zlib/tracerpin/run-01" "$RUN_DIR/zlib/frida_values/run-01/stdout.txt"
```

For DynamoRIO, first convert a raw run, then analyze it:

```bash
DR_RUN="$RUN_DIR/known-guard-violation/dynamorio/run-01"
RAW_DIR=$(find "$DR_RUN" -type d -name raw -print -quit)
mkdir "$DR_RUN/processed"
"$DYNAMORIO_ROOT/tools/bin64/drraw2trace" -indir "$RAW_DIR" \
  -out "$DR_RUN/processed" -compress none
python3 case6_experiment/analyze_focused.py "$DR_RUN" dynamorio
```

The converter and binary reader were used with DynamoRIO 11.91.20679 on
little-endian x86-64; verify the format before using another version or
architecture. A range filter includes setup and teardown events; it does not
itself attribute operations to `compress2()`.

Validate the output and trace content as well as exit codes: some tools can
exit successfully without capturing the expected events. The RSS value is for
the waited process and is not necessarily the combined peak of the Frida
client and its separately spawned target. Short-running process timings include
tool startup and are not isolated per-access overhead. In the intentional
guard-write scenario, the two guard writes occur within `known_writes()`, and
`STUDY_MONITOR_GUARDS=1` includes the guards in Frida's monitored range.
This runner does not yet implement the entire buffer-layout and input matrix in
the comparison plan. Raw traces and binaries belong outside Git; keep source,
scripts, the measurement protocol, and reviewed summaries in the repository.
