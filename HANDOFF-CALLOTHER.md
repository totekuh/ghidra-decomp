# HANDOFF: Resolve CALLOTHER to STORE ops in pcode export

## Status: RESOLVED in v1.9.0

Implemented as Option A. `_resolve_callother_stores()` in `pcode/analysis.py`
resolves known SSE/AVX wide-move CALLOTHER ops to equivalent STORE ops during
pcode serialization, with `callother_resolved` and `original_userop` traceability
metadata. 10 unit tests + 2 e2e tests. Commit `7b465ca`.

## Problem

GCC with `-O0` (or `__attribute__((optimize("O0")))`) vectorizes adjacent constant
integer stores into SSE `movdqu` (x86), `__builtin_strncpy`, or equivalent wide-move
instructions. Ghidra's decompiler lifts these as `CALLOTHER` ops instead of `STORE` ops
in high pcode.

binprobe's store-extent checker walks STORE and CALL ops to collect writes. CALLOTHER
is invisible to it. This causes 24 false negatives in the binprobe e2e suite — real
overflows that go undetected because the writes are hidden in CALLOTHER.

## Affected test cases (binprobe side)

- `pos_store_extent_store_group_cap32` — 12 failures (all 12 arches except x86-64 which uses native STORE)
- `pos_store_extent_beyond_struct_cap256` — 12 failures (same arch pattern)

Both cases: C code does multiple `dest->field = constant;` stores. GCC -O0 merges them
into wide moves. Ghidra emits CALLOTHER. binprobe never sees the writes.

## What CALLOTHER looks like

In Ghidra high pcode, a CALLOTHER op looks like:

```json
{
  "seq": 42,
  "op": "CALLOTHER",
  "inputs": [
    {"const": 73, "size": 4},
    {"vn": "dest_ptr", "size": 8},
    {"vn": "src_data", "size": 16}
  ],
  "output": null
}
```

`inputs[0]` is a constant ID identifying the specific instruction/intrinsic (e.g., 73
might be `movdqu` on x86). The remaining inputs vary by instruction — typically a
destination pointer and a source/value operand whose `size` indicates the write width.

## What needs to change

Ghidra already has the semantics for these instructions internally. The pcode exporter
(`--pcode` flag) should resolve CALLOTHER ops that represent memory writes into equivalent
STORE ops before serializing to JSON.

### Option A: Resolve to STORE (preferred)

Replace CALLOTHER with one or more STORE ops that model the actual memory write:

```json
{"seq": 42, "op": "STORE", "inputs": [
  {"const": 0, "size": 4},
  {"vn": "dest_ptr", "size": 8},
  {"vn": "value", "size": 16}
]}
```

This makes all downstream consumers (binprobe, any future tool) see the write without
any special handling.

### Option B: Annotate with write-effect metadata

If resolution is too complex, annotate the CALLOTHER with metadata:

```json
{
  "seq": 42,
  "op": "CALLOTHER",
  "write_effect": {
    "dest_input": 1,
    "size": 16
  },
  "inputs": [...]
}
```

This lets consumers know "input[1] is a dest pointer, 16 bytes written" without full
resolution. Easier to implement but pushes interpretation to consumers.

## Scope

The common CALLOTHER instructions that represent memory writes:

- x86: `movdqu`, `movdqa`, `movups`, `movaps` (SSE 128-bit moves)
- x86: `__builtin_strncpy` / `__builtin_memcpy` (GCC intrinsics)
- ARM: NEON wide stores (if Ghidra emits CALLOTHER for them)
- MIPS: possible similar patterns with MSA

Start with x86 SSE moves — that covers the majority of the binprobe failures.

## How to verify

After the fix, from the binprobe repo:

```bash
make e2e
```

The 24 CALLOTHER failures should flip to PASS. Specifically:
- `pos_store_extent_store_group_cap32` on all arches
- `pos_store_extent_beyond_struct_cap256` on all arches

## Context

binprobe session 20 reduced e2e failures from 48 to 29. The remaining 29 break down:
- 24 CALLOTHER (this handoff)
- 4 missing varnode type annotation (binprobe-side fix)
- 1 PowerPC-specific (binprobe-side investigation)

The CALLOTHER gap is the single largest remaining issue and can only be fixed properly
on the ghidra-decomp side.
