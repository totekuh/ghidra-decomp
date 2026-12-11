"""E2e test: basic block CFG extraction and reachability validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES, load_json, require_ghidra, run_export_inprocess

BINARY = FIXTURES / "cfg_reachability_x86_32"

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def cfg_corpus(tmp_path_factory):
    ghidra = require_ghidra()
    output = tmp_path_factory.mktemp("cfg-reachability") / "corpus"
    run_export_inprocess(BINARY, output, ghidra_path=ghidra)
    return output


def _function_map(output: Path) -> dict[str, dict]:
    return {f["name"]: f for f in load_json(output, "functions.json")}


def _block_starts(func_record: dict) -> set[str]:
    return {b["start"] for b in func_record.get("basic_blocks", [])}


def _call_targets_in_blocks(func_record: dict) -> set[str]:
    targets = set()
    for block in func_record.get("basic_blocks", []):
        for succ in block["successors"]:
            if "CALL" in succ["type"]:
                targets.add(succ["address"])
    return targets


# -- Structural validation --


def test_basic_blocks_present(cfg_corpus):
    for func in load_json(cfg_corpus, "functions.json"):
        if func["decompilation"]["status"] != "success":
            continue
        assert isinstance(func.get("basic_blocks"), list)
        for block in func["basic_blocks"]:
            assert "start" in block
            assert "end" in block
            assert isinstance(block["successors"], list)
            for succ in block["successors"]:
                assert "address" in succ
                assert "type" in succ


def test_at_least_one_multi_block_function(cfg_corpus):
    funcs = load_json(cfg_corpus, "functions.json")
    multi = [f for f in funcs if len(f.get("basic_blocks", [])) > 1]
    assert multi, "expected at least one function with >1 basic block"


def test_cyclomatic_complexity_positive(cfg_corpus):
    for func in load_json(cfg_corpus, "functions.json"):
        blocks = func.get("basic_blocks", [])
        if not blocks:
            continue
        edge_count = sum(len(b["successors"]) for b in blocks)
        complexity = edge_count - len(blocks) + 2
        assert complexity >= 1, f"{func['name']} has invalid complexity {complexity}"


def test_sidecar_contains_blocks(cfg_corpus):
    for func in load_json(cfg_corpus, "functions.json"):
        sidecar = json.loads((cfg_corpus / func["artifacts"]["sidecar"]).read_text())
        assert sidecar["basic_blocks"] == func["basic_blocks"]


# -- Reachability validation --


def test_deep_chain_reachable(cfg_corpus):
    funcs = _function_map(cfg_corpus)

    entry = funcs["entry_deep"]
    targets_a = _call_targets_in_blocks(entry)
    assert (
        any(
            funcs["wrapper_a"]["address"] == t or "wrapper_a" in str(t)
            for t in targets_a
        )
        or funcs["wrapper_a"]["address"] in targets_a
    ), "entry_deep should call wrapper_a"

    wa = funcs["wrapper_a"]
    targets_b = _call_targets_in_blocks(wa)
    assert funcs["wrapper_b"]["address"] in targets_b, "wrapper_a should call wrapper_b"

    wb = funcs["wrapper_b"]
    targets_sink = _call_targets_in_blocks(wb)
    assert funcs["sink_dangerous"]["address"] in targets_sink, (
        "wrapper_b should call sink_dangerous"
    )


def test_branching_has_multiple_successors(cfg_corpus):
    funcs = _function_map(cfg_corpus)
    br = funcs["branching"]
    blocks = br.get("basic_blocks", [])
    all_succ_addrs = set()
    for block in blocks:
        for succ in block["successors"]:
            all_succ_addrs.add(succ["address"])
    assert len(all_succ_addrs) >= 2, (
        "branching should have edges to at least 2 distinct targets"
    )


def test_loop_has_back_edge(cfg_corpus):
    funcs = _function_map(cfg_corpus)
    loop_fn = funcs["loop_sum"]
    blocks = loop_fn.get("basic_blocks", [])
    block_starts = {b["start"] for b in blocks}
    has_back = False
    for block in blocks:
        for succ in block["successors"]:
            if succ["address"] in block_starts and succ["address"] <= block["start"]:
                has_back = True
    assert has_back, "loop_sum should have a back-edge (loop)"
