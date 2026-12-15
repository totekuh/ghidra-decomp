"""Unit tests for ghidra_decomp.program_info helpers."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from ghidra_decomp.program_info import get_pointer_size


def _program(pointer_size):
    return SimpleNamespace(getDefaultPointerSize=lambda: pointer_size)


def test_get_pointer_size_returns_4_for_32bit():
    assert get_pointer_size(_program(4)) == 4


def test_get_pointer_size_returns_8_for_64bit():
    assert get_pointer_size(_program(8)) == 8


def test_get_pointer_size_returns_1():
    assert get_pointer_size(_program(1)) == 1


def test_get_pointer_size_returns_2():
    assert get_pointer_size(_program(2)) == 2


def test_get_pointer_size_raises_on_unexpected_value():
    with pytest.raises(RuntimeError, match="unexpected pointer size"):
        get_pointer_size(_program(3))


def test_get_pointer_size_raises_on_zero():
    with pytest.raises(RuntimeError, match="unexpected pointer size"):
        get_pointer_size(_program(0))


def test_get_pointer_size_raises_on_failure():
    def _boom():
        raise AttributeError("no such method")

    prog = SimpleNamespace(getDefaultPointerSize=_boom)
    with pytest.raises(RuntimeError, match="cannot determine pointer size"):
        get_pointer_size(prog)
