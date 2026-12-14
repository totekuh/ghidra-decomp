"""Unit tests for basic block extraction serialization logic."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ghidra_decomp.decompiler.extract.functions import _extract_basic_blocks


def _mock_ref(addr, flow_type):
    return SimpleNamespace(
        getDestinationAddress=lambda: SimpleNamespace(toString=lambda: addr),
        getFlowType=lambda: SimpleNamespace(toString=lambda: flow_type),
    )


def _iter_from(items):
    it = iter(items)
    current = [None]

    def has_next():
        try:
            current[0] = next(it)
            return True
        except StopIteration:
            return False

    def get_next():
        return current[0]

    return SimpleNamespace(hasNext=has_next, next=get_next)


def _mock_block(start, end, successors=None):
    refs = [_mock_ref(a, f) for a, f in (successors or [])]
    return SimpleNamespace(
        getMinAddress=lambda: SimpleNamespace(toString=lambda: start),
        getMaxAddress=lambda: SimpleNamespace(toString=lambda: end),
        getDestinations=lambda _m: _iter_from(list(refs)),
    )


def _run_with_blocks(blocks):
    mock_model_instance = SimpleNamespace(
        getCodeBlocksContaining=lambda _body, _m: _iter_from(list(blocks))
    )
    mock_class = lambda _program: mock_model_instance
    fake_block_module = SimpleNamespace(BasicBlockModel=mock_class)
    fake_task_module = SimpleNamespace(TaskMonitor=SimpleNamespace(DUMMY="dummy"))
    fake_ghidra = SimpleNamespace(
        program=SimpleNamespace(model=SimpleNamespace(block=fake_block_module)),
        util=SimpleNamespace(task=fake_task_module),
    )
    modules = {
        "ghidra": fake_ghidra,
        "ghidra.program": fake_ghidra.program,
        "ghidra.program.model": fake_ghidra.program.model,
        "ghidra.program.model.block": fake_block_module,
        "ghidra.util": fake_ghidra.util,
        "ghidra.util.task": fake_task_module,
    }
    with patch.dict(sys.modules, modules):
        func = SimpleNamespace(getBody=lambda: "body")
        return _extract_basic_blocks("program", func)


def test_two_blocks_with_edges():
    b0 = _mock_block("00401000", "00401010", [("00401014", "CONDITIONAL_JUMP")])
    b1 = _mock_block("00401014", "00401020", [("00401000", "UNCONDITIONAL_JUMP")])
    result = _run_with_blocks([b0, b1])

    assert len(result) == 2
    assert result[0]["start"] == "00401000"
    assert result[0]["end"] == "00401010"
    assert result[0]["successors"] == [
        {"address": "00401014", "type": "CONDITIONAL_JUMP"}
    ]
    assert result[1]["successors"] == [
        {"address": "00401000", "type": "UNCONDITIONAL_JUMP"}
    ]


def test_single_block_no_successors():
    b0 = _mock_block("00401000", "00401004")
    result = _run_with_blocks([b0])
    assert len(result) == 1
    assert result[0]["successors"] == []


def test_empty_function_returns_empty():
    result = _run_with_blocks([])
    assert result == []


def test_flow_type_preserved_verbatim():
    b0 = _mock_block(
        "00401000",
        "00401010",
        [("00401014", "FALL_THROUGH"), ("00401030", "COMPUTED_JUMP")],
    )
    result = _run_with_blocks([b0])
    types = [s["type"] for s in result[0]["successors"]]
    assert types == ["FALL_THROUGH", "COMPUTED_JUMP"]


def test_extraction_failure_returns_empty():
    with pytest.raises((ModuleNotFoundError, RuntimeError)):
        _extract_basic_blocks("program", SimpleNamespace(getBody=lambda: "body"))
