# Output format

## Function artifacts

Each `.c` file includes a metadata header. Its adjacent JSON sidecar records body
ranges, signature and variable storage, calls, references, related strings and
globals, decompilation status, artifact paths, hashes, `similarity_hash`,
`instruction_count`, and `has_no_return`. Assembly files contain instruction
addresses, raw bytes, mnemonics, and operands.

```c
// Function: parse_config
// Address:  00010234
// Size:     284 bytes
// Calling:  __stdcall
// Params:   3

void parse_config(char *param_1, int param_2, int param_3) {
    ...
}
```

Local variables come from the decompiler's own model, so the `uVar1` you read in the
pseudocode carries its type and storage. A thunk records the name and address of what
it forwards to, and the decompiler's own warnings — "Subroutine does not return",
"Unknown calling convention" — are structured under `decompilation.warnings` instead of
being left as prose inside the C:

```json
"is_thunk": true,
"has_no_return": false,
"thunk": {"name": "getenv", "address": "EXTERNAL:00000001"},
"decompilation": {
  "status": "success",
  "polished": true,
  "warnings": [{"kind": "warning", "text": "Subroutine does not return"}]
}
```

`decompilation.polished` is `true` when the readability pipeline rewrote the
function's pseudocode and `false` under `--no-polish` or when a function fell
back to raw output. See [polish.md](polish.md).

`similarity_hash` is a 16-character hex prefix of a SHA-256 over the function's
uppercased mnemonic sequence (operands stripped). Identical functions across
binaries produce identical hashes regardless of link address. `null` when the
function has no instructions. `instruction_count` is the number of assembly
instructions. Both appear in the sidecar and in `functions.json`.

`has_no_return` is `true` when Ghidra's analysis determined the function never
returns to its caller (e.g. `exit`, `abort`, panic wrappers). `false` by default.

`basic_blocks` is the instruction-level control flow graph. Each block has a
`start` and `end` address and a list of `successors`, each with a target
`address` and flow `type` (`FALL_THROUGH`, `CONDITIONAL_JUMP`,
`UNCONDITIONAL_JUMP`, `CALL`, `COMPUTED_JUMP`, etc.):

```json
"basic_blocks": [
  {
    "start": "00401000",
    "end": "00401012",
    "successors": [
      {"address": "00401014", "type": "CONDITIONAL_JUMP"},
      {"address": "00401030", "type": "FALL_THROUGH"}
    ]
  },
  {
    "start": "00401014",
    "end": "0040102e",
    "successors": [
      {"address": "00401000", "type": "UNCONDITIONAL_JUMP"}
    ]
  }
]
```

A back-edge (successor address ≤ block start) indicates a loop. Cyclomatic
complexity = edges − blocks + 2. Empty for functions with no instructions.

## Listing comments (`--listing-comments`)

With `--listing-comments`, each function record includes a `listing_comments`
array carrying Ghidra's listing-view comments: DWARF source annotations,
analyzer findings (switch tables, calling conventions), and user comments.
The key is absent when the flag is not passed, to avoid bulk on large binaries.

```json
"listing_comments": [
  {"address": "00401000", "type": "plate", "text": "FUNCTION: main"},
  {"address": "00401008", "type": "eol", "text": "switch (4 cases)"},
  {"address": "00401010", "type": "pre", "text": "main.c:42"}
]
```

- **`type`** — one of `plate` (block header), `pre` (before instruction),
  `post` (after instruction), or `eol` (end-of-line inline).
- **`address`** — the instruction address the comment is attached to.
- **`text`** — the comment text, which may span multiple lines for plate
  comments.

Empty list when the function has no listing comments. Plate comments on data
items outside function bodies are not included (function-scoped extraction).

## Pcode export (`--pcode`)

With `--pcode`, each function also gets a `<stem>.pcode.json` sidecar, registered
in the function record's `artifacts` map as `pcode`/`pcode_sha256` next to
`pseudocode` and `assembly`. It is large and off by default; it exists so a
data-flow consumer gets Ghidra's recovered facts directly instead of
re-deriving them from the C text or disassembly. The export emits facts only —
no sink list, no slicing, no bug judgement.

Everything is sourced from the decompiler's **high** function
(`HighFunction.getPcodeOps()`), so varnodes are recovered variables and constants
are folded. One envelope per function:

```json
{
  "schema_version": 10,
  "function": "RTMPDeFragmentDataFrame",
  "entry": "00087514",
  "has_no_return": false,
  "body_ranges": [{"start": "00087514", "end": "000878ff"}],
  "arch": "MIPS:LE:32:default",
  "ops": [ ... ], "varnodes": [ ... ], "blocks": [ ... ],
  "calls": [ ... ], "locals": [ ... ], "rodata": [ ... ]
}
```

- **`ops`** — every SSA pcode op in program order. Each has a stable integer
  `seq`, the instruction `addr`, the exact Ghidra opcode `op`, an `output`
  varnode (or `null`), and `inputs` in exact operand order. Def-use is implicit:
  an op's `output.vn` id reappears as some later op's `input.vn`. Signedness is
  **not** on the varnode — it is carried by the opcode (`INT_LESS` vs
  `INT_SLESS`, `INT_ZEXT` vs `INT_SEXT`), so the opcode is kept verbatim.
  CALLOTHER ops that represent known memory writes (x86 SSE/AVX moves like
  `movdqu`, `movdqa`, etc., and GCC builtins `builtin_strncpy`/`builtin_memcpy`)
  are resolved to STORE ops with two extra fields:
  `"callother_resolved": true` and `"original_userop": "<name>"`.
- **Varnode shape** — a non-constant varnode is `{"vn", "size", "space"}` with a
  within-function stable `vn` id (`v0`, `v1`, …); `space` is
  register/unique/stack/ram/const. A ram varnode also carries its `addr`. A
  constant is inlined as `{"const": <int>, "size": <bytes>}` and has no id.
- **`varnodes`** — one entry per varnode that resolves to a recovered variable:
  its `highvar` name, `type`, `size`, and `storage` (storage comes from the
  variable's symbol; an unnamed temporary falls back to its architectural
  register). For parameters, when the decompiler infers a generic type
  (`uchar *`, `void *`) but DWARF declares a struct pointer, the DWARF type
  is used. Array types also carry `{"elem_size", "count"}`.
- **`blocks`** — the pcode basic-block CFG (not the instruction CFG). Each block
  has its index, `start`/`end`, the `seq` indices of its `ops`, and `succ`/`pred`
  block indices. Loop back-edges are detected by DFS and reported both as a raw
  `back_edges` edge list on the source block and a `loop_header` flag on the
  target.
- **`calls`** — each `CALL`/`CALLIND` with its resolved `callee`/`callee_addr`
  (null when indirect or unresolved), positional `args`, and `arg_types`. The
  arguments are the op's inputs after input[0] (the call target), i.e. Ghidra's
  own parameter analysis — no per-architecture calling-convention recovery
  downstream. `arg_types` is a parallel array to `args`: each entry is the
  caller-site `HighVariable` type display name (e.g. `"struct foo *"`), or `null`
  for constants and varnodes with no recovered type. `return_type` is the
  callee's return type as propagated by the decompiler to the output varnode,
  or `null` when the call has no output or no recovered type. `has_no_return`
  is `true` when Ghidra determined the callee never returns (e.g. `exit`,
  `abort`), `false` otherwise or when the callee is unresolved.
- **`locals`** — stack-resident variables with base `stack_offset`, byte `size`,
  and array `{"elem_size", "count"}`: stack-buffer capacity, the alloc side for
  stack overflows. Empty when a function keeps no buffers on the stack.
- **`rodata`** — ram operands resolved from provably read-only memory as
  `{"addr", "size", "value"}`. Writable globals are never resolved.

A function with no high function (a thunk, or a decompiler error) is skipped;
when a record is written for it, it carries `{"function", "error"}` instead of
the envelope, mirroring `decompilation.status`.

## Callgraph (`callgraph.json`)

A dict keyed by function hex address. Each entry records the function's calls,
callers, and indirect call metadata:

```json
{
  "00130650": {
    "address": "00130650",
    "name": "Java_sun_java2d_loops_Blit_Blit",
    "address_taken": true,
    "calls": [
      {
        "call_site": "001306a0",
        "target_address": "00120000",
        "target_function_address": "00120000",
        "target_name": "SurfaceData_IntersectBounds",
        "reference_type": "UNCONDITIONAL_CALL"
      }
    ],
    "called_by": [
      {
        "call_site": "0013d8a4",
        "address": "0013d800",
        "name": "RegisterByteGray",
        "reference_type": "DATA_INDIRECT",
        "indirect": true
      }
    ]
  }
}
```

- **`address_taken`** — `true` when the function's entry address appears as a
  constant in a DATA or INDIRECTION reference (function pointer tables, callbacks).
- **`calls[].reference_type`** — `"UNCONDITIONAL_CALL"` for direct calls,
  `"COMPUTED_CALL"` for indirect calls resolved via CALLIND pcode tracing.
- **`calls[].indirect`** — `true` on edges resolved through pointer tables or
  address_taken analysis, absent on direct calls.
- **`called_by[].reference_type`** — `"UNCONDITIONAL_CALL"` for direct callers,
  `"COMPUTED_CALL"` for pcode-resolved indirect callers, `"DATA_INDIRECT"` for
  callers found via address_taken hop walks or three-layer base detection.

Indirect call resolution uses three strategies: CALLIND pcode tracing through
LOAD/PTRADD chains, two-hop reference walks through data sections, and
three-layer struct base detection (data containment, symbol lookup, reference
scan). Table scanning tolerates up to 2 consecutive NULL gaps.

## Strings (`strings.json`)

An array of defined string constants with cross-references:

```json
{
  "address": "000e63f8",
  "value": " user %s ",
  "length": 10,
  "xrefs": [
    {
      "from_address": "000af0a0",
      "function": "oal_wan_initBpa",
      "function_address": "000af080"
    }
  ]
}
```

- **`xrefs`** — instruction-level references to the string address. Each entry
  names the instruction address (`from_address`), the containing function, and
  the function's entry point. `function` and `function_address` are `null` when
  the reference originates outside any known function.
- Addresses are hex strings without `0x` prefix, matching pcode conventions.

## Allocation map (`--alloc-map`)

With `--alloc-map`, the export produces `alloc_map.json` recording every allocation
call site in the binary — where the result pointer is stored, how it flows forward,
and the resolved size. The flag implies `--pcode`.

The map knows ~160 built-in allocators across 20 categories (libc, Linux kernel,
MediaTek/Ralink, Qualcomm, Broadcom, Intel WiFi, Realtek, FreeRTOS, Zephyr,
ESP-IDF, LiteOS, ThreadX, VxWorks, NuttX, glib, jemalloc, tcmalloc, Windows
user/kernel, Apple/XNU, C++ mangled, Rust, glibc internals, OpenSSL, SQLite).
Only catalog-matched functions produce entries — no heuristic guessing. Extend
the list with `--alloc-map-config` pointing to a JSON file that maps function
names to size-argument specs. A spec may also carry `"out_param": N` for
allocators that return the buffer through a pointer-to-pointer argument
(`os_alloc_mem(ctx, &ptr, size)`, `posix_memalign(&ptr, align, size)`) rather
than the return value. `N` is the argument index of the `&ptr` parameter.

```json
{
  "schema_version": 2,
  "entries": [
    {
      "function": "rehash",
      "function_addr": "00112200",
      "callee": "safe_malloc",
      "callee_addr": "00110640",
      "call_seq": 12,
      "size": 512,
      "size_expr": "const",
      "size_vn": null,
      "struct_type": null,
      "unwrapped_via": "safe_malloc -> calloc",
      "stores": [
        {
          "kind": "field",
          "base_type": "hashbucket",
          "field_offset": 8,
          "field_name": null,
          "store_seq": 42,
          "store_vn": "v7"
        }
      ],
      "returns": {
        "output_vn": "v3",
        "passed_to": [
          {"callee": "process_reply", "callee_addr": "00113400",
           "call_seq": 55, "arg_index": 0}
        ],
        "returned": false
      }
    }
  ]
}
```

- **`size_expr`** — `"const"` (literal), `"variable"` (runtime), or `"product"`
  (two-arg product, e.g. calloc). Catalog entries with `null` size spec (e.g.
  `strdup`, `kmem_cache_alloc`) produce `"unknown"`.
- **`size_vn`** — when `size_expr` is `"variable"`, the varnode id in this
  function's pcode that holds the size, for backward slicing.
- **`struct_type`** — when the allocator's return value is cast to or stored into a
  known struct pointer type, the struct name (e.g. `"mwifiex_private"`); `null`
  when the output is untyped or not a struct pointer.
- **`stores`** — where the allocation result pointer is written: `"field"` (struct
  field at a fixed offset), `"global"` (known address), or `"unknown"` (computed
  address). Each store carries `base_type`, `field_offset`, `store_seq` and `store_vn`.
- **`returns.passed_to`** — functions the result pointer is passed to as an argument,
  with the callee name, address, call sequence, and argument index.
- **`returns.returned`** — whether the pointer reaches a RETURN or return register.

### Stack-local allocations (schema v2)

The `stack_entries` list records fixed-size stack-local variables — allocation sites
for overflow analysis, separate from heap entries so existing consumers are unaffected.

```json
{
  "stack_entries": [
    {
      "function": "process_data",
      "function_addr": "00401000",
      "name": "buf",
      "type": "char[64]",
      "size": 64,
      "stack_offset": -72,
      "array": {"elem_size": 1, "count": 64}
    }
  ]
}
```

- **`name`** — the decompiler's name for the local variable.
- **`type`** — the decompiler's display name for the data type.
- **`stack_offset`** — signed offset from the stack pointer.
- **`array`** — present only when the data type is an array; gives `elem_size` and
  `count`.

### Allocator wrapper unwrapping

Wrapper detection scans every function's pcode for the wrapper pattern: 1-4 CALL
sites where every output is returned (not stored) and parameters are forwarded to
callees. This works on any callee — not gated on the allocator catalog — so
wrapper-of-wrapper chains are detected naturally. When a caller invokes a detected
wrapper, the alloc map resolves the size through the wrapper chain using serialized
pcode call arguments. `unwrapped_via` documents the chain
(`"safe_malloc -> calloc"`, `"opt_malloc -> safe_malloc -> calloc"`); it is `null`
for direct allocator calls.

Multi-path wrappers are supported: a function with up to 4 call sites qualifies
when every site is store-free, returns its result, and derives the same size spec.
Unwrap depth is uncapped with cycle protection.

## Struct map (`--struct-map`)

With `--struct-map`, the export produces `struct_map.json` recording every resolved
struct and union type referenced by decompiled code. The flag implies `--alloc-map`
(which implies `--pcode`).

A type is included when it appears as `struct_type` on an alloc_map entry, as
`base_type` on a store, or in function signatures (parameters, locals, return types).

When `--gdt` is also provided, all struct and union types from the applied data type
archives are included without reference filtering. This ensures the full type catalog
is available even when the binary is stripped and function signatures lack struct-level
type information.

```json
{
  "schema_version": 1,
  "structs": {
    "mwifiex_private": {
      "size": 8192,
      "kind": "struct",
      "fields": [
        {"name": "adapter", "size": 8, "type": "mwifiex_adapter *", "offset": 0},
        {"name": "wmm_ie", "size": 50, "type": "IEEEtypes_WmmParameter_t", "offset": 498},
        {"name": "wmm_enabled", "size": 1, "type": "uint8_t", "offset": 548}
      ]
    },
    "net_data": {
      "size": 8,
      "kind": "union",
      "fields": [
        {"name": "raw", "size": 8, "type": "uint8_t[8]"},
        {"name": "value", "size": 8, "type": "uint64_t"}
      ]
    }
  }
}
```

- Struct fields are sorted by `offset`. Union fields have no offset.
- Only struct/union kinds are included; enums, typedefs, and function definitions
  are filtered out.
- Pairs with `alloc_map.json` to give downstream tools field-level layout needed
  for struct-field overflow detection.

## Type records

Every type record says where it came from, how it is laid out, and who uses it, so a
consumer can tell a layout the compiler described from one Ghidra reconstructed off the
bytes before trusting an offset. `source_archive.archive_type` is `PROGRAM` for a type
recovered from this binary and `FILE` or `PROJECT` for one imported from an archive; on
`/usr/bin/true`, 11 of 28 types come from `generic_clib_64` and the other 17 from the
binary itself. `used_by` reaches back to the data and functions that use the type,
including through pointers and arrays, so `types.json` is not a dead end:

```json
{
  "kind": "struct",
  "name": "Elf32_Sym",
  "path": "/ELF/Elf32_Sym",
  "category_path": "/ELF",
  "alignment": {"value": 1, "type": "DEFAULT", "minimum": null},
  "packing": {"type": "DISABLED", "value": null},
  "source_archive": {"name": "binary", "archive_type": "PROGRAM"},
  "usage_count": 1,
  "usage_truncated": false,
  "used_by": [
    {
      "kind": "data",
      "address": ".symtab::00000000",
      "name": "Elf32_Sym_ARRAY_.symtab__00000000",
      "ordinal": null,
      "via": "Elf32_Sym[10]"
    }
  ]
}
```

`packing` and `alignment.type` are null for a kind with no members to pack. `via` is the
declaration at the use site, so a pointer or array use stays distinguishable from a
direct one. `usage_count` is always the true total; `used_by` is capped at 200 entries
and sets `usage_truncated` when it is cut, so a bounded list never reads as a small one.

## Filenames

Schema 7 artifact filenames include a stable digest and bounded ASCII components so
segmented addresses, long symbols, and platform-reserved names remain safe. Consumers
must follow the artifact paths in `functions.json` rather than constructing filenames.

## Manifest

`manifest.json` is the corpus completion marker. It fingerprints the snapshotted input
bytes and analysis configuration, records Ghidra/PyGhidra/tool versions, summarizes
function statuses, and hashes every generated index. Exports are built in a hidden
sibling staging directory whose `.run-state.json` marks that staging corpus incomplete.
The existing completed output remains untouched if analysis fails. Publication is
serialized by a destination lock and occurs only after the staged manifest, artifacts,
and indexes are durable.

## Timeout and failure

Each function receives at most the configured `--timeout`, never multiplied by worker
count or retries. A function whose decompilation completes but produces no C output is
recorded as `fallback`; a timeout, exception, low-level error, or zero-instruction
function is recorded as `failed`, which `--resume` retries on a later run. Either way
the C artifact contains the error and the normal assembly artifact remains available
for analysis.

A thunk that stands in for an imported symbol has no code in the binary, so there is
nothing to decompile. It is recorded as `external`, with a null `error`, and is not a
failure.

`successful`, `fallback`, `failed`, and `external` partition the exported functions. `skipped`
counts the reused subset and overlaps them: it answers how much work a run avoided,
not how a function ended.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | At least one function decompiled, or there was nothing to decompile |
| 1 | The run itself failed: empty or unreadable input, or a Ghidra error |
| 2 | No function could be decompiled, or `--strict` was given and at least one function is `failed`; also command-line usage errors |

A partial failure exits 0 by default. Check `counts.failed` in the manifest, or pass
`--strict`, to detect it. Reverted polish transforms never affect the exit code.
