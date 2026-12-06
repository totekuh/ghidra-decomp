# Handoff: AWT Blit Indirect Call Resolution

## Status (ghidra-decomp 1.9.3-dev)

- **Function discovery:** Working. 354 blit/convert/fill/glyph functions in libawt.so callgraph.
- **address_taken marking:** Working. 896/937 functions marked address_taken in libawt.so.
- **Two-hop reference walk:** Working. 47 DATA_INDIRECT edges total — but zero for AWT blits.
- **Table scanning:** Working. `_resolve_indirect_calls` with `_scan_table_entries` resolves
  CALLIND through pointer tables. Now tolerates up to 2 consecutive NULL/non-function gaps.
- **Table-region fallback:** NEW. `_find_table_region` in `_resolve_address_taken` scans
  backward from a data-section slot to find the table base, then queries xrefs to the base.
  Works for statically-initialized tables. Zero effect on AWT blits (see blocker below).
- **AWT blit callers resolved:** 2/354 (via existing hop-1 paths, not table dispatch)

## The actual blocker

AWT Primitives dispatch tables (`IntArgbPrimitives`, `ByteGrayPrimitives`, etc.) live in
`.data` at addresses like `001b4d60`. They're **runtime-populated** — `RegisterPrimitives`
writes function pointers into struct fields via STORE instructions during library init.

Ghidra's static analysis sees the Primitives structs as zeroed `.data` regions. No static
initializer fills them. The only Ghidra references to blit function addresses come from
`.eh_frame` and `.eh_frame_hdr` (exception handling unwind metadata), which are not
dispatch code.

### Why static approaches fail

1. **`_trace_to_load` / table scanning:** CALLIND in dispatch goes through the Primitives
   struct, but the pcode chain passes through PHI/MULTIEQUAL (switch-on-pixel-format).
   `_trace_to_load` only walks `{CAST, COPY, INT_ZEXT, INT_SEXT}`, so it bails.

2. **Two-hop reference walk:** Ghidra has no xrefs from dispatch code to individual
   Primitives struct slots (only computed offsets at runtime).

3. **Table-region fallback:** The backward memory scan from a slot address finds no function
   pointers in `.data` because the Primitives structs contain zeros statically — the
   function pointers are written by `RegisterPrimitives` at runtime.

### What would work

**Option D: STORE-based registration tracing**

Trace STORE instructions in `RegisterPrimitives` and similar init functions. When a STORE
writes a function pointer (address of a known function) into a `.data` address, record that
as a "this function pointer lives at this address." Then when CALLIND loads from that
address range, resolve through the stored pointers.

Concretely:
1. Identify init functions that STORE function addresses into `.data`/`.bss` (heuristic:
   functions named `Register*`, `Init*`, `_init`, or any function with many STORE ops
   targeting `.data` with function-address constants as values)
2. For each STORE: `STORE(space, dest_addr, func_addr)` where `func_addr` resolves to a
   known function — record `dest_addr -> func_addr`
3. Build a virtual pointer table from collected STORE targets
4. When CALLIND traces to `LOAD(struct_base + offset)` and struct_base is in `.data`,
   look up `struct_base + offset` in the virtual table

This is a fundamentally different approach from static table scanning — it recovers
runtime-initialized dispatch tables from the init code's pcode.

## Verified on libawt.so (JDK 11, x86-64)

Binary: `/usr/lib/jvm/java-11-openjdk-amd64/lib/libawt.so` (840KB, not stripped)

| Metric | Value |
|--------|-------|
| Total functions | 937 |
| address_taken | 896 |
| address_taken with callers | 194 |
| address_taken without callers | 702 |
| Blit/Convert/Fill/Glyph functions | 354 |
| Blit functions with callers | 2 |
| DATA_INDIRECT edges | 47 |
| Primitives tables in .data | 27 |
| Primitives tables runtime-populated | all 27 |

## What was done in this round

1. `_scan_table_entries` NULL gap tolerance (`_MAX_NULL_GAP = 2`) — skips up to 2
   consecutive NULLs/non-function entries in pointer tables
2. `_find_table_region` fallback in `_resolve_address_taken` — scans backward from data
   slots to find table base, queries xrefs to base address
3. Both changes have full unit test coverage (7 new tests)
4. E2E regression: existing `callgraph_indirect_x86_64` fixture still passes (7/7)
5. Full unit suite: 537 tests pass

## Priority

High. Option D (STORE-based registration tracing) is the remaining work. Everything else
is proven working.
