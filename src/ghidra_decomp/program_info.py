"""Shared helpers for querying fundamental program properties."""

from __future__ import annotations

_VALID_POINTER_SIZES = frozenset({1, 2, 4, 8})


def get_pointer_size(program) -> int:
    """Return the program's default pointer size in bytes.

    Raises ``RuntimeError`` when the size cannot be determined or is unexpected.
    """
    try:
        size = int(program.getDefaultPointerSize())
    except Exception as exc:
        raise RuntimeError(f"cannot determine pointer size: {exc}") from exc
    if size not in _VALID_POINTER_SIZES:
        raise RuntimeError(f"unexpected pointer size: {size}")
    return size
