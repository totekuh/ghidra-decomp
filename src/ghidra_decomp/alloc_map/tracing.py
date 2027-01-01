"""Forward tracing from allocation call sites through pcode ops."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

_FOLLOW_OUTPUT_MAX_ITERATIONS = 10_000

from ..pcode import (
    CALL_OPS,
    VarnodeNamer,
    _varnode_key,
    op_inputs,
    space_name,
)
from ..struct_map import _strip_pointer

# Ops that forward a value unchanged (or through a trivial reinterpretation), so
# backward tracing can walk past them to the originating varnode.  Shared with
# wrappers.py, which re-imports both names from here to avoid a circular import
# (wrappers already depends on tracing).
_PASSTHROUGH_OPS = frozenset(
    {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "MULTIEQUAL"}
)


def _trace_backward(varnode, seen=None) -> Any:
    """Walk backward through COPY/CAST-only chains to the origin varnode.

    Returns the origin varnode.  Stops at the first non-passthrough defining
    op or at a varnode with no def (a function input or constant).
    """
    current = varnode
    if seen is None:
        seen = set()
    while True:
        try:
            key = _varnode_key(current)
        except Exception:
            logger.warning("failed to key varnode in backward trace", exc_info=True)
            return current
        if key in seen:
            return current
        seen.add(key)
        defop = current.getDef() if not current.isConstant() else None
        if defop is None:
            return current
        mnemonic = str(defop.getMnemonic())
        if mnemonic not in _PASSTHROUGH_OPS:
            return current
        inputs = op_inputs(defop)
        if not inputs:
            return current
        if mnemonic == "MULTIEQUAL":
            origins = []
            for inp in inputs:
                if inp is None:
                    continue
                origins.append(_trace_backward(inp, seen=set(seen)))
            if not origins:
                return current
            try:
                keys = {_varnode_key(o) for o in origins}
            except Exception:  # noqa: BLE001
                return current
            if len(keys) == 1:
                return origins[0]
            return current
        current = inputs[0]


def _const_value(arg) -> int | None:
    """Return the constant value of a size argument, else None.

    Handles a constant that reaches the call through COPY/CAST/extension ops
    (``_trace_backward``) and is not folded into a constant varnode at the call
    site, which happens on some architectures.
    """
    if arg.isConstant():
        return int(arg.getOffset())
    origin = _trace_backward(arg)
    if origin.isConstant():
        return int(origin.getOffset())
    return None


def _resolve_callee(op, program, fm) -> tuple[str | None, str | None]:
    """Resolve callee name and address from a CALL op."""
    inputs = op_inputs(op)
    callee_name: str | None = None
    callee_addr: str | None = None
    mnemonic = str(op.getMnemonic())
    if inputs and mnemonic == "CALL":
        target = inputs[0]
        try:
            addr = target.getAddress()
            callee_addr = str(addr.toString())
            if fm is not None:
                func = fm.getFunctionAt(addr)
                if func is None:
                    func = fm.getFunctionContaining(addr)
                if func is not None:
                    callee_name = func.getName()
        except Exception:
            logger.warning("failed to resolve callee address", exc_info=True)
    return callee_name, callee_addr


def _resolve_size(
    call_inputs: list, size_spec: dict[str, Any] | None, namer: VarnodeNamer
) -> dict[str, Any]:
    """Extract size/size_expr/size_vn from a CALL's arguments."""
    if size_spec is None:
        return {"size": None, "size_expr": "unknown", "size_vn": None}

    args = call_inputs[1:]  # inputs[0] is the call target

    if "index" in size_spec:
        idx = size_spec["index"]
        if idx >= len(args):
            return {"size": None, "size_expr": "unknown", "size_vn": None}
        arg = args[idx]
        const = _const_value(arg)
        if const is not None:
            return {"size": const, "size_expr": "const", "size_vn": None}
        return {
            "size": None,
            "size_expr": "variable",
            "size_vn": namer.id_for(arg),
        }

    if "product" in size_spec:
        idx_a, idx_b = size_spec["product"]
        if idx_a >= len(args) or idx_b >= len(args):
            return {"size": None, "size_expr": "unknown", "size_vn": None}
        const_a = _const_value(args[idx_a])
        const_b = _const_value(args[idx_b])
        if const_a is not None and const_b is not None:
            return {
                "size": const_a * const_b,
                "size_expr": "product",
                "size_vn": None,
            }
        return {"size": None, "size_expr": "variable", "size_vn": None}

    raise ValueError(f"unrecognized size_spec keys: {set(size_spec)}")


def _classify_store(
    store_op, matched_input_index: int, namer: VarnodeNamer, program
) -> dict[str, Any] | None:
    """Classify a STORE target as field, global, or array.

    A STORE op has inputs: [space_id, address, value].  The address varnode
    determines the store kind.  When the address was computed by a PTRADD the
    defining op gives the struct base and field offset.

    ``matched_input_index`` is the operand position at which the traced pointer
    appeared.  Only a match at the value position (2) means the pointer escaped
    *into* memory; a match at the address position (1) is a write *through* the
    buffer (``*buf = x``), which is a use of the buffer, not an escape, and must
    not be recorded as a store edge.
    """
    if matched_input_index != 2:
        return None
    inputs = op_inputs(store_op)
    if len(inputs) < 3:
        return None

    addr_vn = inputs[1]
    store_seq = -1
    try:
        store_seq = store_op.getSeqnum().getTime()
    except Exception:
        logger.warning("failed to get store op seqnum", exc_info=True)

    stored_vn = inputs[2]
    store_vn_id = namer.id_for(stored_vn) if not stored_vn.isConstant() else None

    # Check if the address was produced by a PTRADD (struct field access)
    defop = addr_vn.getDef() if not addr_vn.isConstant() else None
    if defop is not None and str(defop.getMnemonic()) == "PTRADD":
        ptradd_inputs = op_inputs(defop)
        if len(ptradd_inputs) >= 3:
            base_vn = ptradd_inputs[0]
            index_vn = ptradd_inputs[1]
            elem_size_vn = ptradd_inputs[2]

            field_offset = None
            if index_vn.isConstant() and elem_size_vn.isConstant():
                field_offset = int(index_vn.getOffset()) * int(elem_size_vn.getOffset())

            base_type = None
            field_name = None
            try:
                high = base_vn.getHigh()
                if high is not None:
                    dt = high.getDataType()
                    if dt is not None:
                        type_name = dt.getName()
                        if type_name.endswith("*"):
                            type_name = type_name[:-1].rstrip()
                        base_type = type_name
            except Exception:
                logger.warning("failed to resolve PTRADD base type", exc_info=True)

            return {
                "kind": "field",
                "base_type": base_type,
                "field_offset": field_offset,
                "field_name": field_name,
                "store_seq": store_seq,
                "store_vn": store_vn_id,
            }

    # PTRSUB: Ghidra 12.x struct field access — PTRSUB(base, byte_offset)
    if defop is not None and str(defop.getMnemonic()) == "PTRSUB":
        ptrsub_inputs = op_inputs(defop)
        if len(ptrsub_inputs) >= 2:
            base_vn = ptrsub_inputs[0]
            offset_vn = ptrsub_inputs[1]

            field_offset = None
            if offset_vn.isConstant():
                field_offset = int(offset_vn.getOffset())

            base_type = None
            field_name = None
            try:
                high = base_vn.getHigh()
                if high is not None:
                    dt = high.getDataType()
                    if dt is not None:
                        type_name = dt.getName()
                        if type_name.endswith("*"):
                            type_name = type_name[:-1].rstrip()
                        base_type = type_name
            except Exception:
                logger.warning("failed to resolve PTRSUB base type", exc_info=True)

            return {
                "kind": "field",
                "base_type": base_type,
                "field_offset": field_offset,
                "field_name": field_name,
                "store_seq": store_seq,
                "store_vn": store_vn_id,
            }

    # Ram-space address → global store
    if space_name(addr_vn) == "ram":
        global_addr = None
        try:
            global_addr = int(addr_vn.getOffset())
        except Exception:
            logger.warning("failed to read global store address", exc_info=True)
        return {
            "kind": "global",
            "base_type": None,
            "field_offset": global_addr,
            "field_name": None,
            "store_seq": store_seq,
            "store_vn": store_vn_id,
        }

    # Constant address (no defining op) → global store
    if addr_vn.isConstant():
        return {
            "kind": "global",
            "base_type": None,
            "field_offset": int(addr_vn.getOffset()),
            "field_name": None,
            "store_seq": store_seq,
            "store_vn": store_vn_id,
        }

    # Fallback: some other computed address
    return {
        "kind": "unknown",
        "base_type": None,
        "field_offset": None,
        "field_name": None,
        "store_seq": store_seq,
        "store_vn": store_vn_id,
    }


_FORWARDING_OPS = frozenset(
    {
        "COPY",
        "CAST",
        "INT_ZEXT",
        "INT_SEXT",
        "SUBPIECE",
        "PTRADD",
        "PTRSUB",
        "INT_ADD",
        "MULTIEQUAL",
    }
)


def _follow_output(
    alloc_output_vn,
    ops_raw: list,
    namer: VarnodeNamer,
    program,
    fm,
    start_seq: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Follow an allocation output forward through the function's pcode.

    Returns (stores, passed_to, returned).  Uses a fixpoint loop because
    Ghidra's high-pcode seq order does not guarantee def-before-use
    (MULTIEQUAL outputs can precede their consuming COPYs).
    """
    output_id = namer.id_for(alloc_output_vn)
    traced_ids: set[str] = {output_id}
    stores: list[dict[str, Any]] = []
    passed_to: list[dict[str, Any]] = []
    returned = False
    handled_seqs: set[int] = set()

    changed = True
    iterations = 0
    while changed:
        iterations += 1
        if iterations > _FOLLOW_OUTPUT_MAX_ITERATIONS:
            logger.warning(
                "fixpoint loop exceeded %d iterations for output %s",
                _FOLLOW_OUTPUT_MAX_ITERATIONS,
                output_id,
            )
            break
        changed = False
        for seq, op in enumerate(ops_raw):
            if seq <= start_seq or seq in handled_seqs:
                continue
            mnemonic = str(op.getMnemonic())
            inputs = op_inputs(op)

            input_matches: list[tuple[int, Any]] = []
            for i, inp in enumerate(inputs):
                if inp is not None and not inp.isConstant():
                    try:
                        if namer.id_for(inp) in traced_ids:
                            input_matches.append((i, inp))
                    except Exception:
                        logger.warning(
                            "failed to match input varnode at seq %d",
                            seq,
                            exc_info=True,
                        )

            if not input_matches:
                continue

            handled_seqs.add(seq)
            if mnemonic in _FORWARDING_OPS:
                out = op.getOutput()
                if out is not None:
                    new_id = namer.id_for(out)
                    if new_id not in traced_ids:
                        traced_ids.add(new_id)
                        changed = True
                    if mnemonic == "COPY" and space_name(out) == "ram":
                        global_addr = None
                        try:
                            global_addr = int(out.getOffset())
                        except Exception:
                            logger.warning(
                                "failed to read COPY global offset", exc_info=True
                            )
                        store_seq = -1
                        try:
                            store_seq = op.getSeqnum().getTime()
                        except Exception:
                            logger.warning(
                                "failed to get COPY store seqnum", exc_info=True
                            )
                        stores.append(
                            {
                                "kind": "global",
                                "base_type": None,
                                "field_offset": global_addr,
                                "field_name": None,
                                "store_seq": store_seq,
                                "store_vn": namer.id_for(out),
                            }
                        )
            elif mnemonic == "STORE":
                value_idx = next((i for i, _ in input_matches if i == 2), None)
                if value_idx is not None:
                    store = _classify_store(op, value_idx, namer, program)
                    if store is not None:
                        stores.append(store)
            elif mnemonic in CALL_OPS:
                for i, _inp in input_matches:
                    arg_index = i - 1
                    if arg_index < 0:
                        continue
                    callee_name, callee_addr = _resolve_callee(op, program, fm)
                    call_seq = -1
                    try:
                        call_seq = op.getSeqnum().getTime()
                    except Exception:
                        logger.warning("failed to get CALL seqnum", exc_info=True)
                    passed_to.append(
                        {
                            "callee": callee_name,
                            "callee_addr": callee_addr,
                            "call_seq": call_seq,
                            "arg_index": arg_index,
                        }
                    )
            elif mnemonic == "RETURN":
                returned = True

    return stores, passed_to, returned


def _signed_offset(value: int, size_bytes: int) -> int:
    """Interpret a raw varnode/address offset as a signed stack frame offset."""
    if size_bytes <= 0:
        return value
    bits = 8 * size_bytes
    mask = (1 << bits) - 1
    v = value & mask
    if v >= 1 << (bits - 1):
        v -= 1 << bits
    return v


def _out_param_pointee_offset(arg_vn, ptr_size: int) -> int | None:
    """Stack frame offset addressed by an ``&ptr`` out-param argument, or None.

    Handles the argument already being a stack varnode, or a pointer formed by
    ``PTRSUB(sp, const)`` / ``INT_ADD(sp, const)`` (the common ``&local`` shape).

    Limitation: heap-field out-params (``&struct->field``) are not resolved — the
    address is a heap pointer with no stack-frame offset to match against.
    """
    if arg_vn is None or arg_vn.isConstant():
        return None
    if space_name(arg_vn) == "stack":
        return _signed_offset(int(arg_vn.getOffset()), ptr_size)
    defop = arg_vn.getDef()
    if defop is None:
        return None
    if str(defop.getMnemonic()) not in ("PTRSUB", "INT_ADD", "PTRADD"):
        return None
    inputs = op_inputs(defop)
    if len(inputs) < 2 or inputs[1] is None or not inputs[1].isConstant():
        return None
    return _signed_offset(int(inputs[1].getOffset()), ptr_size)


def _find_out_param_target(ops_raw: list, call_index: int, call_op, out_param_idx: int):
    """Return the varnode holding the pointer written through an out-param arg.

    For ``alloc(..., &ptr, ...)`` the allocated pointer is not the call's return
    value; it is written to ``*ptr``.  When ``&ptr`` is a stack local, Ghidra
    models the write as an INDIRECT op (tied to the CALL) whose output is the
    stack varnode for that slot.  This matches the out-param's pointee stack
    offset to such an INDIRECT output and returns it, or None when no unambiguous
    match exists (so no spurious forward edges are recorded).

    Only stack-local out-params are supported.  When ``&ptr`` is a heap-field
    address (``&struct->field``), the pointee has no stack offset and this
    function returns None — the pointer is not traced.
    """
    inputs = op_inputs(call_op)
    args = inputs[1:]  # inputs[0] is the call target
    if out_param_idx >= len(args):
        return None
    arg_vn = args[out_param_idx]
    if arg_vn is None or arg_vn.isConstant():
        return None
    ptr_size = int(arg_vn.getSize()) or 4
    offset = _out_param_pointee_offset(arg_vn, ptr_size)
    if offset is None:
        return None

    try:
        call_time = call_op.getSeqnum().getTime()
    except Exception:
        logger.warning("failed to get CALL seqnum for out-param trace", exc_info=True)
        call_time = None

    # INDIRECT ops for a CALL's may-modify effects are emitted directly after it;
    # the iop constant (input 1) also references the causing op's sequence time.
    candidates: list = []
    for op in ops_raw[call_index + 1 :]:
        if str(op.getMnemonic()) != "INDIRECT":
            break
        candidates.append(op)
    if call_time is not None:
        for op in ops_raw:
            if str(op.getMnemonic()) != "INDIRECT":
                continue
            ii = op_inputs(op)
            if (
                len(ii) >= 2
                and ii[1] is not None
                and ii[1].isConstant()
                and int(ii[1].getOffset()) == call_time
                and op not in candidates
            ):
                candidates.append(op)

    for op in candidates:
        out = op.getOutput()
        if out is None or space_name(out) != "stack":
            continue
        if _signed_offset(int(out.getOffset()), ptr_size) == offset:
            return out
    return None


def _extract_struct_type(output_vn) -> str | None:
    """Extract struct type name when an allocation output is typed as pointer-to-struct."""
    try:
        high = output_vn.getHigh()
        if high is None:
            return None
        dt = high.getDataType()
        if dt is None:
            return None
        type_name = dt.getName()
        stripped = _strip_pointer(type_name)
        if stripped != type_name:
            return stripped
    except Exception:
        logger.warning(
            "failed to extract struct type from output varnode", exc_info=True
        )
    return None
