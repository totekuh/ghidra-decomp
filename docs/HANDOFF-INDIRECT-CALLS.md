# Handoff: AWT Blit Indirect Call Resolution

## Status (ghidra-decomp 1.9.3)

- **Function discovery:** Working. 354 blit/convert/fill/glyph functions in libawt.so.
- **address_taken marking:** Working. 896/937 functions marked.
- **Three-layer base detection:** NEW in 1.9.3. Resolves 758/896 address_taken functions
  to callers (up from 194). 748 DATA_INDIRECT edges (up from 47). 345/354 blit functions
  now have callers.
- **Table scanning:** NULL-tolerant since 1.9.2 (up to 2 consecutive gaps).

## Three-layer base detection

When a function's address appears in a `.data` slot that has no direct code xrefs,
`_find_table_region` finds the containing struct/table base via three layers:

1. **Data containment** — `listing.getDataContaining(slot_addr)`. If Ghidra applied a
   composite type spanning the slot, the containing Data object's address is the base.
   Handles typed binaries with DWARF info. Zero scanning.

2. **Symbol containment** — `symbolTable.getPrimarySymbol()` backward scan. Finds the
   nearest preceding symbol label. Ghidra creates labels for all `.data` items with
   references, even without debug info.

3. **Reference containment** — backward scan for any address with code xrefs. Fallback
   for fully stripped binaries with no symbols.

Once the base is found, `getReferencesTo(base)` returns code xrefs — the registration
or dispatch functions. Results are cached per base address.

## Corrected understanding

The original handoff (v1.9.1) incorrectly stated AWT Primitives tables were
"runtime-populated" via STORE instructions. Investigation on libawt.so (JDK 11) proved
they are **statically initialized** via `R_X86_64_RELATIVE` ELF relocations. Ghidra
applies these relocations — 3,058 function pointers across 27 Primitives tables are
all visible in the reference database.

The actual blocker was that `_find_table_region` v1 used backward memory scanning for
contiguous function pointers. AWT Primitives structs are **heterogeneous** — data pointers
(SurfaceType, CompositeType) interleaved with function pointer pairs. The scan hit a
non-function data pointer and stopped immediately.

The three-layer approach bypasses memory scanning entirely, using Ghidra's own type
system and symbol table.

## Verified on libawt.so (JDK 11, x86-64)

Binary: `/usr/lib/jvm/java-11-openjdk-amd64/lib/libawt.so` (840KB, not stripped)

| Metric | v1.9.2 | v1.9.3 |
|--------|--------|--------|
| address_taken with callers | 194 | 758 |
| address_taken without callers | 702 | 138 |
| DATA_INDIRECT edges | 47 | 748 |
| Blit/Convert/Fill/Glyph with callers | 2 | 345/354 |
| ByteGray functions with callers | 0 | 62 |

Sample: `ByteGrayToIntArgbConvert` ← `RegisterByteGray`

## Remaining unresolved (138 functions)

Functions with `address_taken=True` but still no callers. Likely causes:
- ELF ceremony functions (deregister_tm_clones, frame_dummy, etc.)
- Functions referenced only from `.eh_frame` unwind tables (not dispatch)
- Functions in tables whose base has no code xrefs (only data-to-data refs)

These are diminishing returns — the 97.5% blit coverage (345/354) is sufficient
for binprobe's call chain resolution.
