"""End-to-end tests for the --alloc-map export against embedded Ghidra.

Three tiers:
  - structural tests on the checked-in ``sample`` binary;
  - owned-fixture tests that cross-compile three alloc fixtures fresh via
    Docker and assert per-entry facts across architectures;
  - determinism test: same alloc_map.json regardless of worker count.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import (
    build_crossbuild_fixtures,
    load_json,
    require_docker,
    run_export_inprocess,
)

pytestmark = pytest.mark.e2e


# ── Tier 1: structural tests on the sample binary ─────────────────────


@pytest.fixture(scope="module")
def alloc_corpus(sample_struct_map) -> Path:
    return sample_struct_map


def test_alloc_map_is_produced(alloc_corpus):
    path = alloc_corpus / "alloc_map.json"
    assert path.is_file(), "alloc_map.json not written"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == 2
    assert isinstance(data["entries"], list)
    assert isinstance(data.get("stack_entries", []), list)


def test_alloc_map_entries_have_required_fields(alloc_corpus):
    data = load_json(alloc_corpus, "alloc_map.json")
    for entry in data["entries"]:
        assert "function" in entry
        assert "function_addr" in entry
        assert "callee" in entry
        assert "size_expr" in entry
        assert "stores" in entry
        assert "returns" in entry
        assert "struct_type" in entry


def test_existing_pcode_output_still_present(alloc_corpus):
    """--alloc-map must not break regular pcode sidecars."""
    records = load_json(alloc_corpus, "functions.json")
    pcode_records = [r for r in records if isinstance(r["artifacts"].get("pcode"), str)]
    assert pcode_records, "no function produced a pcode sidecar"


def test_existing_indexes_still_present(alloc_corpus):
    for name in ("functions.json", "callgraph.json", "metadata.json", "strings.json"):
        assert (alloc_corpus / name).is_file(), f"{name} missing"


# ── Tier 2: owned-fixture tests ───────────────────────────────────────

ALLOC_FIXTURES_BASIC = ("alloc_basic_x86_32", "alloc_basic_mipsel")
ALLOC_FIXTURES_XFUNC = ("alloc_xfunc_x86_32", "alloc_xfunc_mipsel")
ALLOC_FIXTURES_COMPLEX = ("alloc_complex_x86_32", "alloc_complex_mipsel")
ALLOC_FIXTURES_COMPLEX2 = ("alloc_complex2_x86_32", "alloc_complex2_mipsel")
ALLOC_FIXTURES_WRAPPER = ("alloc_wrapper_x86_32", "alloc_wrapper_mipsel")
ALLOC_FIXTURES_STACK = ("alloc_stack_x86_32", "alloc_stack_mipsel")
ALLOC_FIXTURES_CUSTOM = ("alloc_custom_x86_32", "alloc_custom_mipsel")

ALL_ALLOC_FIXTURES = (
    *ALLOC_FIXTURES_BASIC,
    *ALLOC_FIXTURES_XFUNC,
    *ALLOC_FIXTURES_COMPLEX,
    *ALLOC_FIXTURES_COMPLEX2,
    *ALLOC_FIXTURES_WRAPPER,
    *ALLOC_FIXTURES_STACK,
    *ALLOC_FIXTURES_CUSTOM,
)


@pytest.fixture(scope="module")
def compiled_alloc_fixtures(tmp_path_factory) -> Path:
    require_docker()
    dest = tmp_path_factory.mktemp("alloc-fixtures")
    return build_crossbuild_fixtures(dest, list(ALL_ALLOC_FIXTURES))


def _alloc_map(output: Path) -> dict:
    return load_json(output, "alloc_map.json")


def _entries_for(output: Path, function_name: str) -> list[dict]:
    data = _alloc_map(output)
    return [e for e in data["entries"] if e["function"] == function_name]


def _run_alloc(
    fixture_path: Path,
    output: Path,
    ghidra_path: Path,
    *,
    config: Path | None = None,
) -> Path:
    args: list[str] = ["--pcode", "--alloc-map"]
    if config is not None:
        args.extend(["--alloc-map-config", str(config)])
    run_export_inprocess(fixture_path, output, *args, ghidra_path=ghidra_path)
    return output


# ── alloc_basic ───────────────────────────────────────────────────────


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_BASIC, scope="class")
class TestAllocBasic:
    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_malloc_const_size(self):
        entries = _entries_for(self.output, "alloc_to_field")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 64
        assert e["size_expr"] == "const"
        assert any(s["kind"] == "field" for s in e["stores"]), (
            f"no field store; stores={e['stores']}"
        )

    def test_calloc_product(self):
        entries = _entries_for(self.output, "alloc_calloc")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "calloc"
        assert e["size"] == 64
        assert e["size_expr"] == "product"

    def test_realloc_size_arg(self):
        entries = _entries_for(self.output, "alloc_realloc")
        assert len(entries) >= 1
        realloc_entries = [e for e in entries if e["callee"] == "realloc"]
        assert realloc_entries, "no realloc entry found"
        e = realloc_entries[0]
        assert e["size"] == 128
        assert e["size_expr"] == "const"

    def test_variable_size(self):
        entries = _entries_for(self.output, "alloc_variable")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] is None
        assert e["size_expr"] == "variable"
        assert isinstance(e["size_vn"], str)

    def test_global_store(self):
        entries = _entries_for(self.output, "alloc_to_global")
        assert len(entries) == 1
        e = entries[0]
        assert e["size"] == 256
        assert any(s["kind"] == "global" for s in e["stores"]), (
            f"no global store; stores={e['stores']}"
        )


# ── alloc_xfunc ───────────────────────────────────────────────────────


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_XFUNC, scope="class")
class TestAllocXfunc:
    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_field_store_pattern(self):
        entries = _entries_for(self.output, "init_ctx")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 64
        assert e["stores"], "no stores recorded"
        assert any(s["kind"] == "field" for s in e["stores"])

    def test_passed_to(self):
        entries = _entries_for(self.output, "alloc_and_pass")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 256
        passed = e["returns"]["passed_to"]
        assert any(pt["callee"] == "use_buffer" for pt in passed), (
            f"use_buffer not in passed_to: {passed}"
        )
        use_buf = next(pt for pt in passed if pt["callee"] == "use_buffer")
        assert use_buf["arg_index"] == 0

    def test_returned(self):
        entries = _entries_for(self.output, "alloc_and_return")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["returns"]["returned"] is True
        assert e["returns"]["output_vn"] is not None

    def test_multiple_fields(self):
        entries = _entries_for(self.output, "init_full")
        assert len(entries) == 2
        sizes = {e["size"] for e in entries}
        assert sizes == {64, 128}
        for e in entries:
            assert any(s["kind"] == "field" for s in e["stores"]), (
                f"no field store in {e}"
            )


# ── alloc_complex ─────────────────────────────────────────────────────


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_COMPLEX, scope="class")
class TestAllocComplex:
    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_nested_field(self):
        entries = _entries_for(self.output, "alloc_nested")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 96
        assert e["stores"], "no stores"

    def test_two_allocs_one_function(self):
        entries = _entries_for(self.output, "alloc_two")
        assert len(entries) == 2
        sizes = {e["size"] for e in entries}
        assert sizes == {64, 128}

    def test_alloc_and_forward(self):
        entries = _entries_for(self.output, "alloc_and_forward")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 256
        assert e["stores"], "no stores — expected field store"

    def test_multi_alloc_three_entries(self):
        entries = _entries_for(self.output, "multi_alloc")
        assert len(entries) == 3
        sizes = sorted(e["size"] for e in entries)
        assert sizes == [32, 64, 128]


# ── alloc_complex2: edge cases ────────────────────────────────────────


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_COMPLEX2, scope="class")
class TestAllocComplex2Positive:
    """Positive edge cases: patterns that MUST produce alloc entries."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_deep_nested_3_levels(self):
        entries = _entries_for(self.output, "alloc_deep_nested")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 48
        assert e["stores"], "expected store into deeply nested field"

    def test_double_pointer_store(self):
        entries = _entries_for(self.output, "alloc_double_ptr")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 72

    def test_alloc_in_loop(self):
        """One CALL site inside a loop still produces one entry."""
        entries = _entries_for(self.output, "alloc_in_loop")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 100

    def test_conditional_alloc(self):
        entries = _entries_for(self.output, "alloc_conditional")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 200

    def test_zero_size_alloc(self):
        entries = _entries_for(self.output, "alloc_zero")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 0
        assert e["size_expr"] == "const"
        assert e["returns"]["returned"] is True

    def test_chained_malloc_realloc(self):
        """malloc + realloc in same function → two entries."""
        entries = _entries_for(self.output, "alloc_chain")
        assert len(entries) == 2
        callees = {e["callee"] for e in entries}
        assert "malloc" in callees
        assert "realloc" in callees
        malloc_e = next(e for e in entries if e["callee"] == "malloc")
        realloc_e = next(e for e in entries if e["callee"] == "realloc")
        assert malloc_e["size"] == 16
        assert realloc_e["size"] == 256

    def test_alloc_via_local_to_field(self):
        """Alloc stored to local, then to struct field — store still tracked."""
        entries = _entries_for(self.output, "alloc_via_local")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 512

    def test_alloc_fanout_to_multiple_consumers(self):
        """Alloc result passed to two different calls."""
        entries = _entries_for(self.output, "alloc_fanout")
        assert len(entries) == 1
        e = entries[0]
        assert e["callee"] == "malloc"
        assert e["size"] == 300
        passed = e["returns"]["passed_to"]
        callee_names = {pt["callee"] for pt in passed}
        assert "consume" in callee_names or "memset_fake" in callee_names, (
            f"expected at least one consumer in passed_to: {passed}"
        )


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_COMPLEX2, scope="class")
class TestAllocComplex2Negative:
    """Negative cases: patterns that must NOT produce alloc entries."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_no_alloc_function_has_no_entries(self):
        """no_alloc_at_all calls only memset_fake/consume/dealloc — no alloc entries."""
        entries = _entries_for(self.output, "no_alloc_at_all")
        assert entries == [], f"no_alloc_at_all should have zero entries: {entries}"

    def test_non_catalog_callee_produces_no_entry(self):
        """count_alloc_failures contains 'alloc' but is not in catalog — no entry."""
        entries = _entries_for(self.output, "calls_count_alloc")
        junk = [e for e in entries if e["callee"] == "count_alloc_failures"]
        assert junk == [], f"non-catalog callee should produce no entry: {junk}"

    def test_no_junk_entries(self):
        """Zero entries with size_expr='unknown' — no heuristic junk."""
        data = _alloc_map(self.output)
        junk = [e for e in data["entries"] if e["size_expr"] == "unknown"]
        assert junk == [], (
            f"found {len(junk)} junk entries: {[e['callee'] for e in junk[:5]]}"
        )


# ── Tier 2b: stack-local allocation tests ────────────────────────────


def _stack_entries_for(output: Path, function_name: str) -> list[dict]:
    data = _alloc_map(output)
    return [e for e in data.get("stack_entries", []) if e["function"] == function_name]


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_STACK)
class TestAllocStack:
    @pytest.fixture(autouse=True)
    def _output(self, tmp_path, ghidra_path, compiled_alloc_fixtures, fixture):
        self.output = _run_alloc(
            compiled_alloc_fixtures / fixture, tmp_path / fixture, ghidra_path
        )

    def test_basic_stack_buffer(self):
        """char buf[64] appears as a stack entry."""
        entries = _stack_entries_for(self.output, "stack_overflow_basic")
        sizes = {e["size"] for e in entries}
        assert 64 in sizes, f"expected 64-byte stack buffer; got sizes={sizes}"
        buf_entry = next(e for e in entries if e["size"] == 64)
        assert buf_entry["stack_offset"] is not None
        assert isinstance(buf_entry["name"], str)

    def test_multiple_stack_buffers(self):
        entries = _stack_entries_for(self.output, "stack_multi_buf")
        sizes = {e["size"] for e in entries}
        assert 32 in sizes, f"expected 32-byte name buffer; sizes={sizes}"
        assert 256 in sizes, f"expected 256-byte path buffer; sizes={sizes}"

    def test_stack_and_heap_coexist(self):
        """stack_entries and entries both populated for the same function."""
        data = _alloc_map(self.output)
        stack = [
            e
            for e in data.get("stack_entries", [])
            if e["function"] == "stack_and_heap"
        ]
        heap = [e for e in data["entries"] if e["function"] == "stack_and_heap"]
        stack_sizes = {e["size"] for e in stack}
        assert 128 in stack_sizes, (
            f"expected 128-byte stack buffer; sizes={stack_sizes}"
        )
        assert heap, "expected heap entry for malloc(256)"

    def test_stack_entries_have_required_fields(self):
        data = _alloc_map(self.output)
        stack = data.get("stack_entries", [])
        assert stack, "no stack entries found at all"
        for e in stack:
            assert "function" in e
            assert "function_addr" in e
            assert "name" in e
            assert "type" in e
            assert isinstance(e["size"], int)
            assert e["size"] > 0
            assert "stack_offset" in e

    def test_heap_entries_untouched(self):
        """Heap entries list has no stack-related keys."""
        data = _alloc_map(self.output)
        for e in data["entries"]:
            assert "callee" in e
            assert "stores" in e
            assert "returns" in e


# ── Tier 3: determinism ──────────────────────────────────────────────


def test_alloc_map_deterministic_across_workers(
    tmp_path, ghidra_path, compiled_alloc_fixtures
):
    """The alloc map must be identical for serial and parallel decompilation."""
    fixture = compiled_alloc_fixtures / "alloc_basic_x86_32"
    serial_out = tmp_path / "serial"
    parallel_out = tmp_path / "parallel"
    run_export_inprocess(
        fixture,
        serial_out,
        "--pcode",
        "--alloc-map",
        "--workers",
        "1",
        ghidra_path=ghidra_path,
    )
    run_export_inprocess(
        fixture,
        parallel_out,
        "--pcode",
        "--alloc-map",
        "--workers",
        "4",
        ghidra_path=ghidra_path,
    )
    serial = load_json(serial_out, "alloc_map.json")
    parallel = load_json(parallel_out, "alloc_map.json")
    assert serial == parallel


# ── Tier 4: wrapper unwrapping ──────────────────────────────────────


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_WRAPPER, scope="class")
class TestAllocWrapper:
    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
        )

    def test_simple_wrapper_const_size(self):
        entries = _entries_for(self.output, "use_buffer")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "safe_malloc")
        assert e["size"] == 256
        assert e["size_expr"] == "const"
        assert e["unwrapped_via"] is not None
        assert "calloc" in e["unwrapped_via"]

    def test_simple_wrapper_variable_size(self):
        entries = _entries_for(self.output, "copy_data")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "safe_malloc")
        assert e["size"] is None
        assert e["size_expr"] == "variable"
        assert e["unwrapped_via"] is not None

    def test_chain_wrapper(self):
        entries = _entries_for(self.output, "use_opt")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "opt_malloc")
        assert e["size"] == 128
        assert e["size_expr"] == "const"
        assert e["unwrapped_via"] is not None
        assert "opt_malloc" in e["unwrapped_via"]
        assert "calloc" in e["unwrapped_via"]

    def test_wrapper_field_store(self):
        entries = _entries_for(self.output, "wrapper_init_ctx")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "safe_malloc")
        assert e["size"] == 64
        assert e["unwrapped_via"] is not None
        assert e["stores"], f"expected field store; stores={e['stores']}"

    def test_calloc_wrapper_product(self):
        entries = _entries_for(self.output, "use_safe_calloc")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "safe_calloc")
        assert e["size"] == 40
        assert e["size_expr"] == "product"
        assert e["unwrapped_via"] is not None

    def test_not_wrapper_multiple_allocs(self):
        entries = _entries_for(self.output, "use_tricky")
        tricky = [e for e in entries if e["callee"] == "tricky_alloc"]
        if tricky:
            assert tricky[0]["unwrapped_via"] is None

    def test_not_wrapper_arithmetic(self):
        entries = _entries_for(self.output, "use_header")
        header = [e for e in entries if e["callee"] == "header_alloc"]
        if header:
            assert header[0]["unwrapped_via"] is None

    def test_two_path_wrapper(self):
        """Branch around two wrappers with the same size param unwraps (opt_malloc shape)."""
        entries = _entries_for(self.output, "use_two_path")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "two_path_alloc")
        assert e["size"] == 200
        assert e["size_expr"] == "const"
        assert e["unwrapped_via"] == "two_path_alloc -> safe_malloc -> calloc"

    def test_not_wrapper_different_size_params(self):
        """pick_alloc not in catalog or wrapper_db (specs disagree) — no entry."""
        entries = _entries_for(self.output, "use_pick")
        picks = [e for e in entries if e["callee"] == "pick_alloc"]
        assert picks == [], f"pick_alloc should produce no entry: {picks}"

    def test_deep_5_level_chain(self):
        entries = _entries_for(self.output, "use_deep")
        assert len(entries) >= 1
        e = next(e for e in entries if e["callee"] == "w1_alloc")
        assert e["size"] == 77
        assert e["size_expr"] == "const"
        assert e["unwrapped_via"] is not None
        assert "malloc" in e["unwrapped_via"]

    def test_unwrapped_via_present_on_all_entries(self):
        data = _alloc_map(self.output)
        for e in data["entries"]:
            assert "unwrapped_via" in e, (
                f"missing unwrapped_via on {e['function']}:{e['callee']}"
            )

    def test_direct_alloc_has_null_unwrapped_via(self):
        """Entries for known allocators (malloc/calloc inside wrappers) have null unwrapped_via."""
        data = _alloc_map(self.output)
        directs = [e for e in data["entries"] if e["callee"] in ("malloc", "calloc")]
        for e in directs:
            assert e["unwrapped_via"] is None, (
                f"direct {e['callee']} in {e['function']} should have null unwrapped_via"
            )

    def test_fnptr_allocator_not_unwrapped(self):
        """fnptr_malloc calls through a CALLIND — wrapper detection cannot resolve it."""
        entries = _entries_for(self.output, "use_fnptr")
        fnptr = [e for e in entries if e["callee"] == "fnptr_malloc"]
        # fnptr_malloc is not in the allocator catalog, so if wrapper detection
        # cannot resolve it (CALLIND), there is no entry for the caller.
        if fnptr:
            assert fnptr[0]["unwrapped_via"] is None


def test_alloc_wrapper_deterministic(tmp_path, ghidra_path, compiled_alloc_fixtures):
    fixture = compiled_alloc_fixtures / "alloc_wrapper_x86_32"
    serial_out = tmp_path / "serial"
    parallel_out = tmp_path / "parallel"
    run_export_inprocess(
        fixture,
        serial_out,
        "--pcode",
        "--alloc-map",
        "--workers",
        "1",
        ghidra_path=ghidra_path,
    )
    run_export_inprocess(
        fixture,
        parallel_out,
        "--pcode",
        "--alloc-map",
        "--workers",
        "4",
        ghidra_path=ghidra_path,
    )
    serial = load_json(serial_out, "alloc_map.json")
    parallel = load_json(parallel_out, "alloc_map.json")
    _sort_key = lambda e: (
        e.get("function", ""),
        e.get("callee", ""),
        e.get("name", ""),
    )
    serial["entries"].sort(key=_sort_key)
    parallel["entries"].sort(key=_sort_key)
    serial.get("stack_entries", []).sort(key=_sort_key)
    parallel.get("stack_entries", []).sort(key=_sort_key)
    assert serial == parallel


# ── Tier 2: custom allocator config ─────────────────────────────────


CUSTOM_ALLOC_CONFIG = {
    "vendor_alloc_3arg": {"index": 2, "out_param": 1},
    "vendor_alloc_2arg": {"index": 1},
    "vendor_alloc_1arg": {"index": 0},
}


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_CUSTOM, scope="class")
class TestAllocCustomConfig:
    """Custom allocator config extracts sizes through Ghidra."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        config_dir = tmp_path_factory.mktemp("config")
        config_file = config_dir / "custom_allocs.json"
        config_file.write_text(json.dumps(CUSTOM_ALLOC_CONFIG))
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture),
            ghidra_path,
            config=config_file,
        )

    def test_3arg_vendor_alloc_size_extracted(self):
        entries = _entries_for(self.output, "custom_3arg_const")
        assert len(entries) >= 1
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_3arg"]
        assert len(vendor) == 1
        assert vendor[0]["size"] == 0x100
        assert vendor[0]["size_expr"] == "const"

    def test_2arg_vendor_alloc_size_extracted(self):
        entries = _entries_for(self.output, "custom_2arg_const")
        assert len(entries) >= 1
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_2arg"]
        assert len(vendor) == 1
        assert vendor[0]["size"] == 0x200
        assert vendor[0]["size_expr"] == "const"

    def test_1arg_vendor_alloc_size_extracted(self):
        entries = _entries_for(self.output, "custom_1arg_const")
        assert len(entries) >= 1
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_1arg"]
        assert len(vendor) == 1
        assert vendor[0]["size"] == 0x400
        assert vendor[0]["size_expr"] == "const"

    def test_3arg_outparam_pointer_traced_to_field(self):
        """out_param tracing follows the written pointer to a struct-field store."""
        entries = _entries_for(self.output, "custom_3arg_field")
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_3arg"]
        assert len(vendor) == 1
        assert vendor[0]["size"] == 0x120
        fields = [s for s in vendor[0]["stores"] if s["kind"] == "field"]
        assert len(fields) >= 1
        assert any(s["field_offset"] == 16 for s in fields)


@pytest.mark.parametrize("fixture", ALLOC_FIXTURES_CUSTOM[:1], scope="class")
class TestAllocCustomWithoutConfig:
    """Without custom config, vendor allocators produce no entries (catalog-only)."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path, compiled_alloc_fixtures, fixture):
        cls.output = _run_alloc(
            compiled_alloc_fixtures / fixture,
            tmp_path_factory.mktemp(fixture + "-noconfig"),
            ghidra_path,
        )

    def test_3arg_vendor_alloc_absent_without_config(self):
        entries = _entries_for(self.output, "custom_3arg_const")
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_3arg"]
        assert vendor == [], "non-catalog vendor alloc should produce no entry"

    def test_2arg_vendor_alloc_absent_without_config(self):
        entries = _entries_for(self.output, "custom_2arg_const")
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_2arg"]
        assert vendor == [], "non-catalog vendor alloc should produce no entry"

    def test_1arg_vendor_alloc_absent_without_config(self):
        entries = _entries_for(self.output, "custom_1arg_const")
        vendor = [e for e in entries if e["callee"] == "vendor_alloc_1arg"]
        assert vendor == [], "non-catalog vendor alloc should produce no entry"


# ── Tier 3: golden real-binary regression tests (opt-in) ──────────────
#
# Env-gated: set GHIDRA_DECOMP_GOLDEN_CURL / GHIDRA_DECOMP_GOLDEN_KO to
# the path of libcurl.so / mt_wifi.ko. Skipped cleanly when unset.

import os

GOLDEN_CURL_ENV = "GHIDRA_DECOMP_GOLDEN_CURL"
GOLDEN_KO_ENV = "GHIDRA_DECOMP_GOLDEN_KO"


class TestGoldenCurl:
    """Curl_preconnect should produce an alloc_map entry via curl_dbg_malloc."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path):
        binary = os.environ.get(GOLDEN_CURL_ENV)
        if not binary:
            pytest.skip(f"{GOLDEN_CURL_ENV} not set")
        cls.output = _run_alloc(
            Path(binary),
            tmp_path_factory.mktemp("golden-curl"),
            ghidra_path,
        )

    def test_curl_preconnect_has_entry(self):
        entries = _entries_for(self.output, "Curl_preconnect")
        matched = [e for e in entries if e["callee"] == "curl_dbg_malloc"]
        assert matched, "no curl_dbg_malloc entry in Curl_preconnect"


class TestGoldenMtWifi:
    """os_alloc_mem entries in mt_wifi should have output_vn populated."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _output(cls, tmp_path_factory, ghidra_path):
        binary = os.environ.get(GOLDEN_KO_ENV)
        if not binary:
            pytest.skip(f"{GOLDEN_KO_ENV} not set")
        cls.output = _run_alloc(
            Path(binary),
            tmp_path_factory.mktemp("golden-mtwifi"),
            ghidra_path,
        )

    def test_os_alloc_mem_entries_have_output_vn(self):
        data = _alloc_map(self.output)
        oa = [e for e in data["entries"] if e["callee"] == "os_alloc_mem"]
        assert len(oa) > 50, f"expected 100+ os_alloc_mem entries, got {len(oa)}"
        with_vn = [e for e in oa if e["returns"]["output_vn"] is not None]
        assert len(with_vn) > len(oa) * 0.8, (
            f"expected >80% output_vn populated, got {len(with_vn)}/{len(oa)}"
        )
