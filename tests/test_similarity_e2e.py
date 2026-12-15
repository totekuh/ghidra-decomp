"""E2e test: function similarity hashing across two binaries with shared code."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES, load_json, require_ghidra, run_export_inprocess

BINARY_A = FIXTURES / "similarity_a_x86_32"
BINARY_B = FIXTURES / "similarity_b_x86_32"
SHARED_FUNCTIONS = {"rotate_mix", "sum_positive"}


@pytest.fixture(scope="module")
def similarity_corpora(tmp_path_factory):
    ghidra = require_ghidra()
    out_a = tmp_path_factory.mktemp("similarity-a") / "corpus"
    out_b = tmp_path_factory.mktemp("similarity-b") / "corpus"
    run_export_inprocess(BINARY_A, out_a, ghidra_path=ghidra)
    run_export_inprocess(BINARY_B, out_b, ghidra_path=ghidra)
    return out_a, out_b


def _function_map(output: Path) -> dict[str, dict]:
    functions = load_json(output, "functions.json")
    return {f["name"]: f for f in functions}


def test_similarity_hash_present(similarity_corpora):
    out_a, out_b = similarity_corpora
    for output in (out_a, out_b):
        for func in load_json(output, "functions.json"):
            if func["decompilation"]["status"] != "success":
                continue
            h = func.get("similarity_hash")
            ic = func.get("instruction_count")
            assert isinstance(ic, int)
            assert ic > 0
            assert isinstance(h, str)
            assert len(h) == 16
            assert all(c in "0123456789abcdef" for c in h)
            assert isinstance(func["has_no_return"], bool)


def test_noreturn_flag(similarity_corpora):
    out_a, _out_b = similarity_corpora
    funcs_a = _function_map(out_a)
    assert funcs_a["abort_handler"]["has_no_return"] is True
    for name in ("rotate_mix", "sum_positive", "xor_fold", "triple_add"):
        if name in funcs_a:
            assert funcs_a[name]["has_no_return"] is False


def test_shared_functions_match(similarity_corpora):
    out_a, out_b = similarity_corpora
    funcs_a = _function_map(out_a)
    funcs_b = _function_map(out_b)
    for name in SHARED_FUNCTIONS:
        assert name in funcs_a, f"{name} missing from binary A"
        assert name in funcs_b, f"{name} missing from binary B"
        assert funcs_a[name]["similarity_hash"] == funcs_b[name]["similarity_hash"], (
            f"{name} hash mismatch: {funcs_a[name]['similarity_hash']} vs {funcs_b[name]['similarity_hash']}"
        )
        assert funcs_a[name]["instruction_count"] == funcs_b[name]["instruction_count"]


def test_unique_functions_differ(similarity_corpora):
    out_a, out_b = similarity_corpora
    funcs_a = _function_map(out_a)
    funcs_b = _function_map(out_b)
    unique_a = {"xor_fold", "triple_add", "entry_a"}
    unique_b = {"bit_count", "multiply_accumulate", "entry_b"}
    hashes_a = {funcs_a[n]["similarity_hash"] for n in unique_a if n in funcs_a}
    hashes_b = {funcs_b[n]["similarity_hash"] for n in unique_b if n in funcs_b}
    assert hashes_a.isdisjoint(hashes_b), (
        f"unique functions should not share hashes: {hashes_a & hashes_b}"
    )


def test_instruction_count_matches_assembly(similarity_corpora):
    out_a, _ = similarity_corpora
    for func in load_json(out_a, "functions.json"):
        if func["decompilation"]["status"] != "success":
            continue
        asm_path = out_a / func["artifacts"]["assembly"]
        asm_lines = [l for l in asm_path.read_text().splitlines() if l.strip()]
        assert func["instruction_count"] == len(asm_lines)


def test_sidecar_contains_hash(similarity_corpora):
    out_a, _ = similarity_corpora
    for func in load_json(out_a, "functions.json"):
        sidecar = json.loads((out_a / func["artifacts"]["sidecar"]).read_text())
        assert sidecar["similarity_hash"] == func["similarity_hash"]
        assert sidecar["instruction_count"] == func["instruction_count"]
