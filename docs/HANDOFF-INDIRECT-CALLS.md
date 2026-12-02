# Handoff: AWT Blit Indirect Call Resolution

## Status (ghidra-decomp 1.9.1)

- **Function discovery:** Working. 378 blit functions in callgraph.
- **address_taken marking:** Working. `_resolve_address_taken()` marks functions with DATA/INDIRECTION refs.
- **Two-hop reference walk:** Implemented. Found 43 DATA_INDIRECT edges total — but zero for AWT blits.
- **Table scanning:** Implemented (`_resolve_indirect_calls` with `_scan_table_entries`). Resolves CALLIND through pointer tables via PTRADD/PTRSUB patterns. A jpype `bytearray` marshaling bug that prevented memory reads was fixed in v1.9.1 by switching to per-byte `getByte()`. The small callgraph_indirect fixture now resolves 3/3 targets.

## The actual blocker

Ghidra doesn't create individual references from dispatch functions to pointer
table SLOTS. AWT dispatch accesses `table_base + computed_offset` — the offset
is a runtime value (pixel format enum). Ghidra sees one reference to the table
base address, not per-slot xrefs to each blit function's entry in the table.

The two-hop walk (`blit ← table_slot ← dispatch`) can't work because the first
hop (`table_slot ← dispatch`) doesn't exist in Ghidra's reference database.
There's no xref from the dispatch instruction to the specific table slot it
reads — only to the table base.

## Possible approaches

**Option A: Table base heuristic**
If a function LOADs from `table_base + variable_offset`, and `table_base` is in
`.data`/`.rodata`, scan the table region for function pointers. Every function
pointer found in that table is a potential indirect callee of the LOAD's
containing function. This is what vtable resolution does in C++ decompilers.

Concretely:
1. Find CALLIND ops where the target traces to `LOAD(table_base + offset)`
2. Identify `table_base` as a constant address in `.data`/`.rodata`
3. Read pointer-sized entries from `table_base` until hitting a non-function address
4. Each entry that resolves to a known function → add caller edge

**Option B: Ghidra's data type propagation**
If the pointer table has a Ghidra data type applied (array of function pointers),
Ghidra knows all entries. Query the data type at `table_base`, enumerate entries,
resolve each to a function.

**Option C: Brute force reference scan**
For each `address_taken` function with no callers, check if its address appears
as a constant anywhere in `.data`/`.rodata`. Find the containing table (aligned
pointer-sized entries before/after). Then find CODE refs to any address in that
table's range — those are the dispatch functions.

**Recommendation:** Option A. It's precise, matches the AWT pattern exactly, and
doesn't depend on Ghidra having applied data types to the tables.

## How to test

### Unit test
```c
typedef void (*blit_fn)(char *dst, const char *src, int count);

static void blit_gray(char *dst, const char *src, int count) {
    for (int i = 0; i < count; i++) dst[i] = src[i];
}

static void blit_rgb(char *dst, const char *src, int count) {
    for (int i = 0; i < count; i++) dst[i] = src[i] ^ 0xFF;
}

static blit_fn table[] = { blit_gray, blit_rgb };

void dispatch(int fmt, char *dst, const char *src, int n) {
    table[fmt](dst, src, n);
}
```

Expected: `blit_gray` and `blit_rgb` have `dispatch` in `called_by_indirect`.

### Integration test
```bash
binprobe scan /usr/lib/jvm/java-25-openjdk-amd64/lib/libawt.so -o awt --json-output --force-decomp

# Check callers populated
jq '[to_entries[] | select(.value.name | test("Convert$|Bgr$|Argb$")) | .value | (.called_by + .called_by_indirect) | length] | {with_callers: [.[] | select(. > 0)] | length, total: length}' callgraph.json

# binprobe tier impact
jq '[.[] | .finding_tier] | group_by(.) | map({(.[0]): length}) | add' awt/verified.json
# Target: confirmed-bounded < 50 (currently 159)
```

## Current numbers
| Metric | Value |
|--------|-------|
| Blits in callgraph | 378 |
| Blits with address_taken | 378 |
| Blits with actual callers | 0 |
| DATA_INDIRECT edges (all funcs) | 43 |
| confirmed-bounded (binprobe) | 159 |
| Target confirmed-bounded | <50 |

## Priority

High. This is the last step for JVM target precision. Everything downstream in
binprobe (call chains, JNI propagation, tier classification) is proven working
on direct-call functions. Only the ghidra-decomp caller edge population for
table-dispatched functions remains.
