"""Per-function allocation analysis and serialization."""

from __future__ import annotations

import logging
import threading
from typing import Any

logger = logging.getLogger(__name__)

_warned_size_mismatch: set[str] = set()
_warn_lock = threading.Lock()


def reset_size_mismatch_warnings() -> None:
    """Clear the per-callee size-mismatch dedupe set (for in-process reuse)."""
    with _warn_lock:
        _warned_size_mismatch.clear()


from ..pcode import (
    CALL_OPS,
    VarnodeNamer,
    op_inputs,
)
from .catalog import ALLOC_MAP_SCHEMA_VERSION
from .tracing import (
    _extract_struct_type,
    _find_out_param_target,
    _follow_output,
    _resolve_callee,
    _resolve_size,
)
from .wrappers import _alloc_reaches_return_register


def build_alloc_entries(
    high_function,
    func,
    program,
    namer: VarnodeNamer,
    allocators: dict[str, dict[str, Any] | None],
    ops_raw: list,
) -> list[dict[str, Any]]:
    """Analyze one function and return allocation map entries.

    Each entry records one allocation call site: the allocator, its size,
    where the result pointer is stored, and how it is forwarded.
    """
    function_manager = getattr(program, "getFunctionManager", None)
    fm = function_manager() if function_manager is not None else None

    func_name = func.getName()
    func_addr = str(func.getEntryPoint().toString())
    entries: list[dict[str, Any]] = []

    for seq, op in enumerate(ops_raw):
        mnemonic = str(op.getMnemonic())
        if mnemonic not in CALL_OPS:
            continue

        callee_name, callee_addr = _resolve_callee(op, program, fm)

        if callee_name is None or callee_name not in allocators:
            continue
        size_spec = allocators[callee_name]

        inputs = op_inputs(op)
        size_info = _resolve_size(inputs, size_spec, namer)
        if size_spec is not None and size_info["size_expr"] == "unknown":
            with _warn_lock:
                first = callee_name not in _warned_size_mismatch
                _warned_size_mismatch.add(callee_name)
            if first:
                logger.debug(
                    "%s at %s: catalog expects size at %s but call has %d args",
                    callee_name,
                    callee_addr,
                    size_spec,
                    len(inputs) - 1,
                )

        output_vn = op.getOutput()
        output_vn_id: str | None = None
        stores: list[dict[str, Any]] = []
        p_to: list[dict[str, Any]] = []
        returned = False
        struct_type: str | None = None

        if output_vn is not None:
            output_vn_id = namer.id_for(output_vn)
            struct_type = _extract_struct_type(output_vn)
            stores, p_to, returned = _follow_output(
                output_vn, ops_raw, namer, program, fm, seq
            )

        # Out-param allocators (``alloc(..., &ptr, ...)``) return the buffer
        # through a pointer argument, not the call output. Trace that pointer
        # the same way and merge its forward edges.
        out_param_idx = (
            size_spec.get("out_param") if isinstance(size_spec, dict) else None
        )
        if out_param_idx is not None:
            target = _find_out_param_target(ops_raw, seq, op, out_param_idx)
            if target is not None:
                t_stores, t_p_to, t_returned = _follow_output(
                    target, ops_raw, namer, program, fm, seq
                )
                stores = stores + t_stores
                p_to = p_to + t_p_to
                returned = returned or t_returned
                if output_vn_id is None:
                    output_vn_id = namer.id_for(target)
                if struct_type is None:
                    struct_type = _extract_struct_type(target)

        call_seq = -1
        try:
            call_seq = op.getSeqnum().getTime()
        except Exception:
            logger.warning("failed to get alloc call seqnum", exc_info=True)

        entry: dict[str, Any] = {
            "function": func_name,
            "function_addr": func_addr,
            "callee": callee_name,
            "callee_addr": callee_addr,
            "call_seq": call_seq,
            **size_info,
            "struct_type": struct_type,
            "unwrapped_via": None,
            "stores": stores,
            "returns": {
                "output_vn": output_vn_id,
                "passed_to": p_to,
                "returned": returned,
            },
        }
        if (
            not returned
            and output_vn is not None
            and _alloc_reaches_return_register(entry, ops_raw)
        ):
            entry["returns"]["returned"] = True
        entries.append(entry)

    return entries


def build_stack_alloc_entries(
    high_function,
    func,
) -> list[dict[str, Any]]:
    """Return alloc-map entries for fixed-size stack-local variables.

    Stack buffers are allocation sites for overflow analysis the same way
    heap calls are.  Returned as a separate list — never mixed into the
    heap ``entries`` list.
    """
    from ..pcode.varnodes import _array_extent, _storage_record

    symbol_map = high_function.getLocalSymbolMap()
    if symbol_map is None:
        return []

    func_name = func.getName()
    func_addr = str(func.getEntryPoint().toString())
    entries: list[dict[str, Any]] = []

    for symbol in symbol_map.getSymbols():
        storage = symbol.getStorage() if hasattr(symbol, "getStorage") else None
        storage_record = _storage_record(storage)
        if storage_record["kind"] != "stack":
            continue

        size = int(symbol.getSize())
        if size <= 0:
            continue

        data_type = symbol.getDataType()
        type_name = data_type.getDisplayName() if data_type is not None else "undefined"
        extent = _array_extent(data_type) if data_type is not None else None

        entry: dict[str, Any] = {
            "function": func_name,
            "function_addr": func_addr,
            "name": symbol.getName(),
            "type": type_name,
            "size": size,
            "stack_offset": storage_record["stack_offset"],
        }
        if extent is not None:
            entry["array"] = extent
        entries.append(entry)

    return entries


def serialize_alloc_map(
    entries: list[dict[str, Any]],
    stack_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Wrap entries in the alloc-map schema envelope."""
    data: dict[str, Any] = {
        "schema_version": ALLOC_MAP_SCHEMA_VERSION,
        "entries": entries,
    }
    if stack_entries is not None:
        data["stack_entries"] = stack_entries
    return data
