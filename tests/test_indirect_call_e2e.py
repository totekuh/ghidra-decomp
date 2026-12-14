"""End-to-end tests for indirect call (CALLIND) resolution in callgraph.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES, load_json, require_ghidra, run_export_inprocess

pytestmark = pytest.mark.e2e

FIXTURE = FIXTURES / "callgraph_indirect_x86_64"
BLIT_FUNCTIONS = {"op_add", "op_sub", "op_mul"}


@pytest.fixture(scope="module")
def ghidra_path() -> Path:
    return require_ghidra()


@pytest.fixture(scope="module")
def decomp_output(tmp_path_factory, ghidra_path):
    output = tmp_path_factory.mktemp("indirect_call")
    run_export_inprocess(
        FIXTURE,
        output,
        "--language",
        "x86:LE:64:default",
        "--compiler",
        "gcc",
        "--timeout",
        "30",
        "--pcode",
        ghidra_path=ghidra_path,
    )
    return output


class TestIndirectCallResolution:
    def test_dispatch_has_indirect_call_edges(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        dispatch = None
        for entry in cg.values():
            if entry["name"] == "dispatch":
                dispatch = entry
                break
        assert dispatch is not None, "dispatch not found in callgraph"
        called_names = {c["name"] for c in dispatch["calls"]}
        resolved = called_names & BLIT_FUNCTIONS
        assert resolved, (
            f"dispatch should call at least one of {BLIT_FUNCTIONS} "
            f"through indirect call resolution, got calls: {called_names}"
        )

    def test_indirect_call_edges_are_tagged(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        dispatch = next((e for e in cg.values() if e["name"] == "dispatch"), None)
        assert dispatch is not None
        indirect_calls = [
            c
            for c in dispatch["calls"]
            if c.get("name") in BLIT_FUNCTIONS and c.get("indirect")
        ]
        assert indirect_calls, "indirect call edges should have 'indirect: true'"
        for call in indirect_calls:
            assert call["reference_type"] == "COMPUTED_CALL"

    def test_blit_functions_have_called_by_dispatch(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        for entry in cg.values():
            if entry["name"] in BLIT_FUNCTIONS:
                caller_names = {c["name"] for c in entry["called_by"]}
                if "dispatch" in caller_names:
                    return
        pytest.fail("at least one blit function should have dispatch in called_by")

    def test_direct_call_still_works(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        direct_caller = next(
            (e for e in cg.values() if e["name"] == "direct_caller"), None
        )
        assert direct_caller is not None
        called_names = {c["name"] for c in direct_caller["calls"]}
        assert "op_add" in called_names
        direct_add_calls = [c for c in direct_caller["calls"] if c["name"] == "op_add"]
        assert not any(c.get("indirect") for c in direct_add_calls)


class TestAddressTaken:
    def test_pointer_table_functions_are_address_taken(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        for entry in cg.values():
            if entry["name"] in BLIT_FUNCTIONS:
                assert entry.get("address_taken") is True, (
                    f"{entry['name']} should be address_taken (pointer table)"
                )

    def test_callgraph_entries_have_address_taken_field(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        for entry in cg.values():
            assert "address_taken" in entry, (
                f"{entry['name']} missing address_taken field"
            )


class TestTableScanMemoryRead:
    """The table scanner reads function pointers from memory via getByte.

    This guards against regressions where bulk getBytes silently returns
    zeros due to jpype buffer marshaling (the original bug).
    """

    def test_table_scan_resolves_multiple_targets(self, decomp_output):
        cg = load_json(decomp_output, "callgraph.json")
        dispatch = next((e for e in cg.values() if e["name"] == "dispatch"), None)
        assert dispatch is not None
        resolved = {
            c["name"]
            for c in dispatch["calls"]
            if c.get("indirect") and c.get("reference_type") == "COMPUTED_CALL"
        }
        assert len(resolved) >= 2, (
            f"table scanner should resolve multiple targets, got: {resolved}"
        )

    def test_rodata_values_are_nonzero(self, decomp_output):
        """If _read_unsigned works, rodata values from read-only memory are real,
        not the all-zeros that the broken getBytes path produced."""
        functions = load_json(decomp_output, "functions.json")
        pcode_records = [
            r for r in functions if isinstance(r["artifacts"].get("pcode"), str)
        ]
        all_rodata = []
        for record in pcode_records:
            pcode = json.loads(
                (decomp_output / record["artifacts"]["pcode"]).read_text(
                    encoding="utf-8"
                )
            )
            all_rodata.extend(pcode.get("rodata", []))
        if not all_rodata:
            pytest.skip("no rodata entries in this fixture")
        assert all(entry["value"] != 0 for entry in all_rodata), (
            f"rodata entry with value 0 suggests broken memory read: {all_rodata}"
        )
