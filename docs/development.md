# Development

## Makefile

```bash
make install    # pipx install --force .
make uninstall  # pipx uninstall ghidra-decomp
make test       # lint + typecheck + unit tests
make lint       # ruff check + format check only
```

## Fast checks

```bash
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/ghidra_decomp/ --ignore-missing-imports
pytest tests/test_artifacts.py tests/test_decompiler_helpers.py \
       tests/test_filters.py tests/test_parallel.py tests/test_pcode.py \
       tests/test_alloc_map.py tests/test_callgraph_rendering.py \
       tests/test_kernel_gdt.py tests/test_struct_map.py \
       tests/test_pdb.py tests/test_json_output.py tests/test_polish.py \
       tests/test_program_info.py
pytest tests/test_multiarch_e2e.py::test_checked_in_fixture_hashes_and_provenance
```

`tests/test_pcode.py`, `tests/test_alloc_map.py`, and `tests/test_decompiler_helpers.py`
drive their respective modules with fakes, so they need neither Ghidra nor Docker.
`test_decompiler_helpers.py` includes three-layer base detection tests for indirect call
resolution (data containment, symbol lookup, reference scan).

CI installs the project and pytest before running these fast unit/CLI tests and the
checked-in fixture checksum/provenance validation. It does not start embedded Ghidra.

## Package structure

```
src/ghidra_decomp/
├── __init__.py
├── cli/              main + query commands
├── decompiler/       core decompilation
│   ├── graph/        callgraph algorithms + mermaid
│   ├── extract/      function/program/type metadata extraction
│   ├── export/       artifact writing, indexes, secondary products
│   └── setup/        JVM startup, filters, resume
├── alloc_map/        allocation tracing + wrapper detection
├── artifacts/        atomic writes, staging, publication
├── kernel_gdt/       kernel type archive builder
├── pcode/            high p-code analysis + serialization
├── polish/           readability post-processing transforms
├── program_info.py   shared program property helpers (pointer size)
└── struct_map.py     struct/union type mapping
```

Soft target: ~400 lines per source file. When a file grows well past that, split
into a submodule package with `__init__.py` re-exports. Known exceptions:
`cli/main_cmd.py` (~550 lines, mostly click decorator boilerplate) and
`extract/functions.py` (~500 lines, Ghidra metadata extraction with three-layer
indirect call resolution).

## Full end-to-end suite

The complete suite starts embedded Ghidra and decompiles the original repository
fixture, the host's `true` executable, and six stored ELF fixtures covering x86-32,
ARMv7, AArch64, MIPS32LE, PowerPC32BE, and RISC-V64:

```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra pytest tests/
```

The system-binary integration test verifies manifest and artifact hashes, sidecars,
addressed assembly bytes, call-site-aware xrefs, storage metadata, stack frames, and
combined output. It skips when the host does not provide `true` or a Ghidra install.

A `make e2e` target runs the full end-to-end suite including alloc-map tests.

### `--alloc-map` end-to-end (`tests/test_alloc_map_e2e.py`)

The alloc-map e2e tests cross-compile `alloc_basic.c`, `alloc_xfunc.c`,
`alloc_complex.c`, `alloc_complex2.c`, `alloc_wrapper.c`, and `alloc_custom.c`
via Docker (`Dockerfile.crossbuild`) for 6 architectures, then run `--alloc-map`
and verify entry shapes: constant/variable/product sizes, struct field stores,
cross-function pointer flow, wrapper unwrapping chains, multi-path wrappers, and
negative cases (arithmetic on size, disagreeing params). `TestAllocCustomConfig`
verifies that `--alloc-map-config` extracts sizes through Ghidra for vendor-style
allocators at arg indices 0, 1, and 2. Tests skip when Docker is unavailable.

### `--pcode` end-to-end (`tests/test_pcode_e2e.py`)

The pcode export has three e2e layers:

- structural assertions on the checked-in `sample` binary (needs Ghidra only);
- owned-fixture assertions that **cross-compile `pcode_test.c` fresh via Docker** on every
  run (`Dockerfile.crossbuild`), so a source edit is always exercised rather than read from
  a committed blob — these skip when Docker is unavailable;
- a golden acceptance test against the real `mt_wifi.ko`, skipped unless the binary is
  present. Point it at a local copy with `GHIDRA_DECOMP_GOLDEN_KO=/path/to/mt_wifi.ko`
  (otherwise it falls back to a fixed developer path and skips if missing).

The first Docker build installs the LLVM 21 toolchain and is slow; later runs are cached,
and editing `pcode_test.c` rebuilds only the pcode layer.

See `tests/fixtures/README.md` for the pinned LLVM 21 regeneration and reproducibility
procedure for the multi-architecture binaries, and for how the pcode fixtures are compiled
in-test rather than committed.
