"""Unit tests for function similarity hashing."""

from __future__ import annotations

from ghidra_decomp.decompiler.extract.functions import compute_similarity_hash


def test_basic_hash():
    mnemonics = ["PUSH", "MOV", "SUB", "CALL", "ADD", "POP", "RET"]
    result = compute_similarity_hash(mnemonics)
    assert result == "73342a086bf7166c"
    assert len(result) == 16


def test_empty_returns_none():
    assert compute_similarity_hash([]) is None


def test_single_instruction():
    result = compute_similarity_hash(["RET"])
    assert result == "e961e779171076be"
    assert len(result) == 16


def test_case_insensitive():
    upper = compute_similarity_hash(["PUSH", "MOV", "SUB", "CALL", "ADD", "POP", "RET"])
    mixed = compute_similarity_hash(["push", "Mov", "SUB", "call", "Add", "POP", "ret"])
    assert upper == mixed


def test_deterministic():
    mnemonics = ["LDR", "STR", "BL", "MOV", "ADD"]
    first = compute_similarity_hash(mnemonics)
    second = compute_similarity_hash(mnemonics)
    assert first == second


def test_different_sequences_differ():
    a = compute_similarity_hash(["PUSH", "MOV", "RET"])
    b = compute_similarity_hash(["PUSH", "CALL", "RET"])
    assert a != b


def test_order_matters():
    a = compute_similarity_hash(["PUSH", "MOV", "RET"])
    b = compute_similarity_hash(["MOV", "PUSH", "RET"])
    assert a != b


def test_hex_string_format():
    result = compute_similarity_hash(["NOP", "NOP"])
    assert all(c in "0123456789abcdef" for c in result)
