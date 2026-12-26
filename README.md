# ghidra-decomp

Bulk-decompile binaries into browsable source trees using Ghidra.

Takes a binary, runs Ghidra's decompiler on every function, and produces a directory of `.c` files and JSON indexes. The output is plain files — once exported, Ghidra is no longer needed. AI agents, scripts, and human analysts all work with the same grep/read workflow they use on source code.

## Why

Reverse engineering through Ghidra's GUI or MCP means looking at one function at a time. This tool dumps everything upfront so you can treat the binary like a normal codebase: grep for patterns, trace callgraphs, map allocations, search strings. An agent with file-read tools can navigate the entire binary autonomously.

## Install

Requires [Ghidra](https://ghidra-sre.org/) 12.0+ and PyGhidra 3.0+.

```bash
# From PyPI
pipx install ghidra-decomp

# Or with pip
pip install ghidra-decomp
```

For development:

```bash
make install          # pipx install from local checkout
# or
pip install -e .
```

Set `GHIDRA_INSTALL_DIR` to your Ghidra installation, or pass `--ghidra-path`.

## Usage

```bash
ghidra-decomp ./firmware.bin -o ./firmware_decomp
```

| Flag | Description | Default |
|------|-------------|---------|
| `-o, --output` | Output directory | `<binary>_decomp/` |
| `--timeout` | Per-function decompilation timeout (seconds) | 60 |
| `--combined` | Also emit `all_functions.c` | off |
| `--listing-comments` | Include plate, pre, post and end-of-line listing comments per function. Carries DWARF annotations, analyzer findings and user comments. | off |
| `--pcode` | Also emit `<function>.pcode.json` per function: SSA high-pcode ops, def-use, block CFG, varnode storage, resolved call arguments with caller-site types, and return types | off |
| `--alloc-map` | Emit `alloc_map.json` recording every allocation call site from a 160-entry catalog, where the result pointer is stored, and how it flows forward. Detects allocator wrappers and resolves sizes through wrapper chains. Implies `--pcode`. | off |
| `--alloc-map-config` | JSON file extending the built-in allocator list for `--alloc-map` | none |
| `--struct-map` | Emit `struct_map.json` recording every resolved struct/union type referenced by decompiled code, with field layouts sorted by offset. When combined with `--gdt`, includes all GDT types unfiltered. Implies `--alloc-map`. | off |
| `--version` | Print version and exit | |
| `--ghidra-path` | Path to Ghidra install | `$GHIDRA_INSTALL_DIR` |
| `--base-addr` | Rebase binary to this address before analysis | none |
| `--entry` | Mark address as entry point before analysis | none |
| `--language` | Force Ghidra language ID (e.g. `ARM:LE:32:v7`) | auto |
| `--compiler` | Force compiler spec ID. Requires `--language`. | auto |
| `--list-languages` | List all available language/compiler IDs, then exit | |
| `--workers` | Decompiler threads | `min(4, CPU count)` |
| `--resume` | Reuse hash-valid per-function artifacts from existing output | off |
| `--include` / `--exclude` | Function name regexes. Repeatable. | all |
| `--function` | Export function at this address. Repeatable. | |
| `--gdt` | Apply a Ghidra data type archive. Repeatable. | none |
| `--pdb` | PDB source: `auto` (fetch from symbol server), `none`, or local path | detect+prompt |
| `--gzf` | Also export `program.gzf` | off |
| `--semgrep-config` | Scan pseudocode with semgrep, write `semgrep.sarif` | off |
| `--verbose-analysis` | Attach console monitor to Ghidra auto-analysis | off |
| `--mermaid` | Render call graphs as Mermaid flowcharts in `callgraphs/` | off |
| `--cpp-export` | Export single `.c` + `.h` via Ghidra's CppExporter | off |
| `--max-ram-percent` | JVM MaxRAMPercentage for heap sizing (1.0–100.0) | 50.0 |
| `--print-jvm-flags` | Print JVM flag values at startup | off |
| `--callgraph-depth` | Neighborhood hops for per-function Mermaid (1–10) | 1 |
| `--condense-threshold` | Collapse whole-graph Mermaid when edges exceed N | none |
| `--reachable FROM TO` | Check if FROM can reach TO in the call graph | none |
| `--no-polish` | Skip the readability post-processing pipeline; emit raw Ghidra output | polish on |
| `--aggressive` | Enable Ghidra's off-by-default Decompiler Parameter ID analyzer for better parameter/return types (slower) | off |
| `--max-payload-mb` | Raise Ghidra's per-function decompiler payload cap (MB) to rescue very large functions | Ghidra default (~50MB) |
| `--strict` | Exit 2 if any function failed to decompile (default: only if none could be) | off |
| `--json` | Print a machine-readable JSON summary instead of human text | off |
| `--build-kernel-gdt` | Build a `.gdt` type archive from a Linux kernel source tree. Requires `--arch` and `-o`. | |
| `--arch` | Target architecture for `--build-kernel-gdt` (`x86_64`, `x86`, `arm`, `arm64`, `mips`, `riscv64`, `ppc`) | |
| `--kernel-config` | Kernel `.config` or `autoconf.h` for `--build-kernel-gdt` | auto-detect |
| `--no-tree-headers` | Only use curated priority headers for `--build-kernel-gdt` (skip full tree scan) | scan on |

See [exit codes](docs/output-format.md#exit-codes) when scripting around the CLI.

## Kernel Type Archives

Build a Ghidra `.gdt` type archive from a Linux kernel source tree so `--struct-map` works on stripped `.ko` files (no DWARF needed):

```bash
# Build once per kernel version:
ghidra-decomp --build-kernel-gdt /usr/src/linux-source-6.1 \
  --arch x86_64 -o linux-6.1-x86_64.gdt

# Use on any .ko from that kernel:
ghidra-decomp --struct-map --gdt linux-6.1-x86_64.gdt some_driver.ko
```

The pipeline discovers ~71 curated kernel headers, then walks the full source tree for additional `.h` files under `drivers/`, `net/`, `sound/`, `fs/`, and other subsystems. This captures driver-internal structs (e.g. `mwifiex_private`) that only live outside `include/`.

Tree headers are grouped by top-level directory and preprocessed independently with `gcc -E`. If one directory group fails (e.g. a header with an unresolvable include), only that group is skipped — the rest survive. Priority headers always succeed or the entire build fails.

Pass `--no-tree-headers` to skip the tree scan and use only the curated priority headers.

Typical output: 20,000+ types (structs, unions, enums) in under 20 seconds.

The kernel source tree must have `make defconfig && make prepare` run first (or pass `--kernel-config` pointing to a `.config` or `autoconf.h`).

## Indirect Call Resolution

The callgraph resolves indirect calls through function pointer tables, including
heterogeneous structs (e.g. AWT Primitives dispatch tables where data pointers
are interleaved with function pointers). Three strategies are tried:

1. **CALLIND pcode tracing** — follows CALLIND targets through LOAD/PTRADD
   chains to pointer tables, scans entries, adds caller edges.
2. **address_taken hop walk** — when a function's address appears in `.data`,
   walks references to find the registration or dispatch site.
3. **Three-layer base detection** — when individual table slots have no code
   xrefs, finds the containing struct base via Ghidra's data type system,
   symbol table, or reference graph, then resolves code xrefs to the base.

Table scanning tolerates up to 2 consecutive NULL or non-function gaps. Results
are cached per struct base, so large dispatch tables with hundreds of slots
resolve efficiently.

## Polish

By default, decompiled pseudocode is run through a post-processing pipeline that
rewrites Ghidra's output into more readable C without changing semantics —
`while`→`for` loops, `x = x + 1`→`x += 1`, `if (c) { return 1; } return 0;`→
`return (c) != 0;`, struct-field and vtable synthesis on stripped binaries, and more.
Pass `--no-polish` to get Ghidra's raw output instead. Each function's sidecar
records whether it was polished.

See [docs/polish.md](docs/polish.md) for the full transform list and guarantees.

## Output

```
firmware_decomp/
├── manifest.json
├── functions/
│   ├── 00010000_<digest>_main.c
│   ├── 00010000_<digest>_main.json
│   ├── 00010000_<digest>_main.pcode.json   # --pcode
│   └── ...
├── assembly/
│   ├── 00010000_<digest>_main.s
│   └── ...
├── xrefs.jsonl
├── all_functions.c     # --combined
├── program.gzf         # --gzf
├── semgrep.sarif       # --semgrep-config
├── alloc_map.json      # --alloc-map
├── struct_map.json     # --struct-map
├── types.json
├── functions.json
├── callgraph.json
├── callgraphs/          # --mermaid
│   ├── callgraph.md
│   ├── endpoints.json
│   ├── reachability.json  # --reachable
│   ├── paths.md           # --reachable --mermaid
│   └── <function>.md
├── export.c             # --cpp-export
├── export.h             # --cpp-export
├── strings.json
├── imports.json
├── exports.json
├── symbols.json
├── sections.json
└── metadata.json
```

Each function's JSON sidecar includes a `similarity_hash` (16-char hex mnemonic-sequence hash for cross-binary matching), `instruction_count`, `has_no_return` flag, and `basic_blocks` (instruction-level CFG with flow-typed edges for reachability, complexity, and patch diffing). With `--listing-comments`, it also carries `listing_comments` — DWARF annotations, analyzer findings, and user comments keyed by instruction address. The pcode export also carries `has_no_return` on both function envelopes and individual call records.

See [docs/output-format.md](docs/output-format.md) for the full artifact contract, sidecar structure, type records, and manifest semantics.

## Callgraph Queries (no Ghidra needed)

Query a previous export's `callgraph.json` without starting Ghidra:

```bash
# Find root and leaf functions
ghidra-decomp-query endpoints ./firmware_decomp

# Check if main can reach encrypt_data
ghidra-decomp-query reachable ./firmware_decomp main encrypt_data

# Find all paths between two functions
ghidra-decomp-query paths ./firmware_decomp main encrypt_data --max-depth 50
```

## Docker

```bash
docker compose run --rm ghidra-decomp /input/firmware.bin -o /output/firmware_decomp
```

## Workflow

1. **Dump** the binary with `ghidra-decomp`
2. **Analyze** the output like source code — grep, glob, read
3. **Re-run** with `--resume`, or narrow with `--include`/`--function`
4. **Write back** renames/annotations to Ghidra via MCP (separate tool, not yet built)

### For AI Agents

Point any agent with file-read tools at the output directory. No MCP server or Ghidra process needed after export.

- **Vulnerability research:** Read `callgraph.json` to find paths from input to dangerous sinks, then read the `.c` files along that path. `string_args` on callgraph edges show what constants flow into each call site.
- **Allocation analysis:** `alloc_map.json` lists every heap allocation with sizes, wrapper chains, and where the pointer is stored or passed. Stack buffer entries included.
- **Data flow:** Pcode sidecars (`--pcode`) carry SSA def-use edges, varnode types, and resolved call arguments — enough for taint-style analysis without re-running Ghidra.
- **DWARF and analyzer findings:** `--listing-comments` exports Ghidra's listing comments — source file/line from DWARF, switch table detection, calling convention notes — as structured data per function.
- **Cross-binary matching:** `similarity_hash` on each function lets agents identify statically linked or copied code across different binaries.
- **Offline queries:** `ghidra-decomp-query` checks reachability and finds paths in the callgraph without Ghidra.

## Shell Completion

Tab-complete flags and arguments in your shell:

```bash
# bash (add to ~/.bashrc)
eval "$(_GHIDRA_DECOMP_COMPLETE=bash_source ghidra-decomp)"

# zsh (add to ~/.zshrc)
eval "$(_GHIDRA_DECOMP_COMPLETE=zsh_source ghidra-decomp)"

# fish (add to ~/.config/fish/completions/ghidra-decomp.fish)
_GHIDRA_DECOMP_COMPLETE=fish_source ghidra-decomp | source
```

Also works for `ghidra-decomp-query`.

## Docs

- [Output format](docs/output-format.md) — artifact contract, sidecars, types, manifest
- [Polish](docs/polish.md) — the readability post-processing pipeline and its transforms
- [Raw binaries](docs/raw-binaries.md) — language/compiler selection, rebasing, entry points
- [Development](docs/development.md) — testing, CI, fixture regeneration

## License

MIT
