# Case 6 — Study results

## 1. Experimental setup

The experiment ran on the remote x86-64 Debian host using the same `study`
binary for every tool:

```bash
g++ -O0 -g -gdwarf-4 -fno-omit-frame-pointer \
    -rdynamic study.cpp -lz -o study
```

The study has two paths:

- `known_writes()`: a synthetic control with 12 known writes, including a
  four-byte write and a final overwrite of offset `0x08`.
- `compress2()`: the real third-party-library case, with 4096 input bytes and
  an 8192-byte destination. zlib produced 334 bytes and returned success.

`STUDY_DIRECT=1` was used so the pointer observed by TracerPIN matched the
exact pointer returned by `malloc()`. This is a requirement of the TracerPIN
configuration used here, not of zlib.

## 2. Questions

1. Which reads and writes does the library perform on the caller's buffer?
2. What byte values are read or written, and in what order?

The common target format is:

```text
order | operation | address | size | bytes | instruction | thread
```

## 3. Commands used

### TracerPIN

```bash
STUDY_MODE=zlib STUDY_INPUT=4096 STUDY_CAPACITY=8192 \
STUDY_DIRECT=1 Tracer -fname run_zlib -vname compressed -excl 0 \
    -o zlib.trace -- ./study
```

### Frida page monitor

```bash
STUDY_MODE=zlib STUDY_INPUT=4096 STUDY_CAPACITY=8192 \
STUDY_DIRECT=1 frida -f ./study -l frida_monitor.js
```

`MemoryAccessMonitor` reports the first access to monitored pages. It detects
activity, but is not an instruction-by-instruction value trace.

### Frida instruction/value prototype

```bash
STUDY_MODE=known STUDY_CAPACITY=64 STUDY_DIRECT=1 \
    frida -f ./study -l frida_value_trace.js

STUDY_MODE=zlib STUDY_INPUT=4096 STUDY_CAPACITY=8192 \
STUDY_DIRECT=1 frida -f ./study -l frida_value_trace.js
```

The original `frida_value_trace.js` combined `Interceptor` and `Stalker`: it followed the
main thread, decodes memory operands, calculates effective addresses, filters
accesses intersecting the target buffer, and executes a callout after each
instruction. Each event contains operation, address, size, bytes, instruction
address, and thread ID.

The central instrumentation is:

```javascript
const capturedAccess = operand.access === "w" ? "write" :
    operand.access === "rw" ? "readwrite" : "read";

iterator.putCallout(context => {
    recordAccess(context, instructionAddress,
                 capturedAccess, operand);
});
```

This is an experimental x86-64 implementation. The classification snippet
above describes the initial prototype, not the later corrected version below.
`bytes_after` means the
callout reads the bytes resident at the operand address after the instruction.
For a store, this verifies what was written to memory. For a normal load, it
shows the source bytes in memory, but does not expose the value later held in a
register or temporary.

### Valgrind Lackey

```bash
valgrind --tool=lackey --trace-mem=yes \
    ./study zlib 4096 8192 2> lackey.log
```

Lackey reports ordered reads and writes with addresses and sizes, but its
standard output does not include the data bytes.

### DynamoRIO

```bash
drrun -t drmemtrace -offline -outdir dr_trace -- \
    ./study zlib 4096 8192
```

`drmemtrace` reports detailed memory references. The raw trace was converted
and filtered to retain references intersecting `compressed`. DynamoRIO's
`memval_simple.c` sample is a possible basis for a future value-enabled client.

## 4. Results

### Reproduction check — 2026-12-23

The documented Intel 64 build, focused measurement runner, summary,
DynamoRIO conversion and analysis were rerun on `mmazz` in an isolated
checkout. The base revision was `a3a5997` with the study files modified;
`metadata.json` records their SHA-256 hashes and the rebuilt Tracer.so hash.
The host reported GCC 14.2.0, Frida 17.17.0, Valgrind 3.24.0 and DynamoRIO
11.91.20679. All measured runs exited successfully. In a representative
guard-control run, both TracerPIN and the Frida prototype recorded the 14
expected write offsets in order. For a representative zlib run, the comparison
script found the same 17 ordered destination writes, including sizes and
bytes. This verifies the documented workflow for this environment; it does not
establish completeness beyond these workloads.

The new artifacts are in
`~/tesis-experiments/case6-repro-validation-2026-12-23/`; the isolated source
checkout is `~/tesis-experiments/case6-repro-source-2026-12-23/`.

### Focused control and zlib comparison — 2026-12-22

The focused run uses a revised control: `known_writes()` performs twelve
destination writes followed, in the guard-violation variant, by a `0xee`
write at offset -1 and a `0xef` write at offset 64. Both addresses are
outside the 64-byte logical destination but inside the 128-byte allocation.
Frida's function-scoped scripts watch the destination plus the two 32-byte
guards. TracerPIN uses `-interior 1 -interior-size 0 -excl 0` to watch the
whole allocation. Results are in
`~/tesis-experiments/case6-2026-12-22-focused-control-zlib/` on `mmazz`;
the isolated source copy is `~/tesis-experiments/case6-focused-source-2026-12-22/`.
Each scenario and tool has one warm-up and five recorded runs. All recorded
processes exited zero. The representative analyses below refer to `run-01`;
the raw output and analysis JSON are saved in that run's directory.

| Configuration | Known writes including guards | Values | Work required |
| --- | --- | --- | --- |
| TracerPIN | 14 in expected order, including -1 and 64 | Yes: `0xee`, `0xef` | Compile caller with DWARF/frame pointers; select variable, allow library instructions, and trace containing allocation |
| Frida page monitor | One first-access callback | No | Intercept the call and register the monitored range |
| Frida Stalker prototype | 14 in expected order, including -1 and 64 | Yes: `ee`, `ef` | Custom instruction/operand decoding, address filtering and post-instruction reads |
| Valgrind Lackey | 14 expected offsets and sizes occur in the filtered whole-process trace | No | Record and filter the full trace; custom instrumentation is needed for values |
| DynamoRIO drmemtrace | 14 expected offsets and sizes occur in the filtered whole-process trace | No | Record, convert and filter the trace; a value-enabled client is needed for values |

Lackey and DynamoRIO each reported 20 writes intersecting the entire guarded
allocation in the representative control, including initialization and other
process activity; the 14 control writes appear as a contiguous sequence after
four initialization stores. Therefore a range filter alone is not a library
call filter. `analyze_focused.py` saves the selected writes but does not prove
instruction attribution on its own.

For the representative zlib run, `compress2()` returned success and 334
bytes, and both guard checks were unchanged. TracerPIN recorded 17
destination writes and no writes beginning in the guards. The original Frida
prototype reported only three writes (and 16 total events). Follow-up decoded
instruction inspection established two prototype issues:

1. Thirteen `vmovdqa64`/`vmovdqu64` memory-destination stores were labelled
   as reads by Frida's operand metadata, although the decoded instruction has a
   memory destination.
2. The prototype converted an index register to an unsigned 32-bit value. A
   two-byte store used `rdx=-2`, so its calculated address missed the buffer.
   DynamoRIO's decoded trace independently showed the two-byte store.

The updated experimental script handles those specific vector-store forms and
small signed indexes. Five corrected Frida zlib runs each produced the same
17 ordered destination writes as the representative TracerPIN run, matching
offsets, sizes and bytes using `compare_zlib_writes.py`. Five corrected Frida
control runs also produced 14 writes. The diagnostic files and comparisons
are under `~/tesis-experiments/case6-2026-12-22-zlib-write-diagnosis/`.
Frida uses explicit `compress2()` entry/exit markers; TracerPIN uses its
normal variable-lifetime filter, not an explicit call-window filter. All 17
selected TracerPIN destination writes match the Frida call-window sequence in
this workload, but the two capture windows are not identical in general.
The matching traces are evidence for this run, not independent proof of
exhaustiveness. The prototype remains architecture- and instruction-specific;
its signed-index fix is not a general 64-bit address decoder.

Lackey and DynamoRIO each reported 8,276 writes intersecting the whole guarded
allocation across the complete process, including initialization; these totals
cannot be attributed directly to zlib. The sample checks zlib's return code
and guard bytes; it does not independently decompress or verify the output.

The guard demonstration detects out-of-range writes within a larger allocated
block; it does not prove detection beyond the actual allocation. TracerPIN's
trace contains address and values but does not attach the responsible
instruction to each memory record. Frida's value tracer is an x86-64
prototype with limited instruction and thread coverage.

### Repeated guarded-buffer measurements — 2026-12-22

On `mmazz`, source revision `a3a599778b25c2ddbb3d3043465f0072d37e3506`
was used with PIN 3.30, Frida 17.17.0, and DynamoRIO 11.91.20679. The
same executable was run once as a warm-up and five times per tool for each
of the guarded control, unaligned control, intentional guard-write control,
and 4096-byte zlib scenarios. All recorded process exit codes were zero.
Commands, individual measurements, outputs and raw traces are in
`~/tesis-experiments/case6-2026-12-22-guarded-comparison/` on the research
host; `summary.jsonl` contains the automatic summary. The earlier
`case6-2026-12-22-baseline-v2` series used Frida quiet mode incorrectly and
must not be used for Frida comparisons: the client could detach before the
target completed. The corrected series uses `-t inf`.

For the aligned control, the Frida value prototype recorded 12 writes on
each of five runs, while its page monitor reported one callback each time.
The TracerPIN trace contained 29 total records; filtering one representative
run to the buffer yielded 12 writes in the expected order. The unaligned
control also produced 12 Frida value events per run. The intentional guard
test reported both guards modified for all five runs under each tool. The
guard writes happen after `known_writes()` returns, outside the function scope
of both Frida scripts; guard-byte inspection is not evidence that the
instrumentation captured those two writes. The TracerPIN logical range also
excludes the guards. Lackey and DynamoRIO traces require range and instruction
attribution before drawing conclusions about those writes.

For the zlib run, TracerPIN recorded 352 total records per run; Frida's page
monitor reported two callbacks and its value prototype reported 16 events per
run. These counts represent different instrumentation scopes and event types.

Median end-to-end seconds (five runs, including process and tool startup):

| Configuration | Known control | zlib |
| --- | ---: | ---: |
| Native | 0.0008 | 0.0008 |
| TracerPIN | 0.7704 | 0.8977 |
| Frida page monitor | 0.1534 | 0.1502 |
| Frida value prototype | 0.1780 | 0.5360 |
| Valgrind Lackey | 1.1426 | 1.4816 |
| DynamoRIO drmemtrace | 0.1679 | 0.1983 |

These are short-workload elapsed times, not per-access overhead; trace output
and setup work differ substantially. CPU affinity was recorded, not pinned.
The runner reports `wait4` peak RSS for the waited process, not a combined
peak across Frida's separate client and target. DynamoRIO raw traces have not
yet been converted and analyzed for this series. Other planned input sizes,
compression levels, page-crossing layouts, systematic value/order scoring,
and attribution of guard accesses remain outstanding.

The first table below is the original baseline, which used `STUDY_DIRECT=1`
to accommodate the previous TracerPIN pointer-resolution behavior. The updated
guarded-buffer results are reported immediately after it.

The synthetic control has these 12 expected writes:

```text
0:11, 1:22, 4:ddccbbaa,
8:08, 9:09, 10:0a, 11:0b, 12:0c, 13:0d, 14:0e, 15:0f,
8:99
```

| Tool/configuration | Known control | zlib | Values? |
| --- | ---: | ---: | --- |
| TracerPIN | 28 selected events, 12 writes | 351 selected events, 17 writes | Yes for recorded writes |
| Frida `MemoryAccessMonitor` | 1 callback | 2 callbacks: one read, one write | No; page-level notification |
| Original Frida `Stalker` value prototype | 12 ordered writes | 16 events labelled 13 reads and 3 writes; labels and coverage were later corrected | Yes for captured memory operands |
| Valgrind Lackey | 31 selected events, 14 writes | 358 selected events, 20 writes | No in standard configuration |
| DynamoRIO `drmemtrace` | 31 selected events, 14 writes | 358 selected events, 20 writes | No in standard configuration |

### Updated guarded-buffer run with interior-pointer tracking

After implementing `-interior 1` and `-interior-size`, the same normal guarded
layout was run without `STUDY_DIRECT=1`:

```text
known:  13 [W] records total = 1 pointer-variable assignment + 12 buffer writes
zlib:  352 records total    = 18 writes, including 1 pointer-variable assignment
```

The 12 `known_writes()` stores were recovered in order and the zlib run
returned success with 334 output bytes. Of the 18 zlib writes, 17 target
zlib's destination contents and one is the assignment of the `compressed`
pointer itself. The `-interior-size` limit prevents the tracked logical region
from expanding into the surrounding guard bytes.

### Why Valgrind and DynamoRIO report 14 writes

The control function itself performs exactly 12 writes. The two additional
writes are caused by the later `free(buffer.allocation)`. Because the direct
mode makes `compressed == allocation`, the allocator's bookkeeping writes can
land at the beginning of the same memory block that we selected as the target.
Valgrind and DynamoRIO trace the complete process, so they include those
allocator writes. They are not additional writes performed by
`known_writes()`.

This is an attribution issue, not a disagreement about the control sequence:

```text
known_writes():       12 application writes
free():                2 allocator writes observed in the target range
total in raw traces:  14 writes
```

The Frida value prototype avoids these two events because it activates the
target filter only while `known_writes()` or `compress2()` is executing. The
new TracerPIN run avoids them for the logical section because the interior
region is explicitly limited with `-interior-size`.

### Regression against the TracerPIN examples

The remote build was also compiled from `TracerPIN_modified/examples.cpp` with
`-O0 -g -gdwarf-4 -fno-omit-frame-pointer -pthread` and every documented
example was executed with `-interior 1`. All processes exited successfully and
the traces matched the operations in the source:

| Example | Observed trace |
| --- | --- |
| Global array | 4 writes |
| Primitive local | 2 writes, 1 read |
| Fixed stack array | 10 writes, 1 read |
| Local malloc array | 6 writes, 1 read |
| Main malloc array | 5 writes, 1 read |
| Indirection function | 6 writes |
| Two-thread array | 6 writes, split across both threads |
| Malloc string | 2 writes, 1 read |
| Pointer-to-pointer matrix | 16 read/write events |

The dynamic examples `arr`, `otherArr`, and `matrix` were repeated with
`-interior 0`; their trace lengths remained identical (7, 7, and 16 lines).
This confirms that interior-pointer tracking is opt-in and does not alter the
existing exact-pointer examples. The first exploratory global-array command
incorrectly supplied `-fname main`; the documented invocation omits `-fname`
and completed normally.

### Frida value-trace examples

The known-control output included events equivalent to:

```json
{"operation":"write", "address":"...", "size":1,
 "bytes_after":"11"}
{"operation":"write", "address":"...", "size":4,
 "bytes_after":"ddccbbaa"}
{"operation":"write", "address":"...", "size":1,
 "bytes_after":"99"}
```

For zlib, the prototype observed a one-byte write of `78`, several 32-byte
reads from the destination range, and two four-byte writes of `1309f0f2` at a
later address. The complete raw output remains on the remote host in
`~/tesis/case6_experiment/frida_value_zlib.log`.

## 5. Interpretation

The results distinguish two meanings of “Frida support”:

- Standard `MemoryAccessMonitor` answers whether monitored pages were touched.
- The new `Stalker` prototype answers the value/order question for the tested
  x86-64 instructions and buffer accesses.

Frida is therefore not inherently unable to obtain values. It requires a
custom instruction-level tracer. The cost is additional implementation work,
JavaScript callouts, architecture-specific effective-address handling, and
future coverage work for vector instructions, string instructions, split
accesses, concurrent threads, and special memory operations.

TracerPIN remains the most direct solution for “what values did this library
write to my buffer?” in this experiment. DynamoRIO is the most promising basis
for a maintainable general-purpose value tracer. Valgrind remains a useful
access baseline, but standard Lackey does not provide values.

## 6. Files and raw traces

The raw traces and filtered reports remain on the remote host under
`~/tesis/case6_experiment/`, including `known_v2.trace`, `zlib_v2.trace`,
`lackey_*_v4.log`, `dr_*_v2_processed/`, and
`frida_value_zlib.log`.
