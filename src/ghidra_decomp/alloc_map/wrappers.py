"""Allocator wrapper candidate building from live pcode objects."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

from ..pcode import CALL_OPS, op_inputs, space_name
from .tracing import _resolve_callee, _varnode_key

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
            except Exception:
                return current
            if len(keys) == 1:
                return origins[0]
            return current
        current = inputs[0]


def _collect_param_varnodes(ops_raw: list) -> list[tuple]:
    """Identify the function's input parameter varnodes from the pcode.

    In Ghidra's high pcode, function parameters are varnodes with no defining
    op (getDef() returns None) in register or stack space.  Ram-space varnodes
    (CALL targets, globals) are excluded.  Returns a list of varnode keys.
    """
    seen: set[tuple] = set()
    params: list[tuple[tuple, int, int]] = []
    for op in ops_raw:
        for inp in op_inputs(op):
            if inp is None or inp.isConstant():
                continue
            try:
                key = _varnode_key(inp)
            except Exception:
                logger.warning(
                    "failed to key input varnode for param collection", exc_info=True
                )
                continue
            if key in seen:
                continue
            seen.add(key)
            if inp.getDef() is None and space_name(inp) != "ram":
                sn = space_name(inp)
                space_order = 0 if sn == "register" else 1
                try:
                    offset = int(inp.getOffset())
                except Exception:
                    offset = 0
                params.append((key, space_order, offset))
    params.sort(key=lambda x: (x[1], x[2]))
    return [p[0] for p in params]


def _param_index_of(varnode, params: list[tuple]) -> int | None:
    """Return the positional index of a varnode among the function's parameters."""
    try:
        key = _varnode_key(varnode)
    except Exception:
        logger.warning("failed to key varnode for param index lookup", exc_info=True)
        return None
    for i, p in enumerate(params):
        if p == key:
            return i
    return None


def _alloc_reaches_return_register(entry: dict[str, Any], ops_raw: list) -> bool:
    """Check if the alloc output reaches a register-space varnode via COPY/CAST.

    On MIPS/ARM, the return value ends up in a register without an explicit
    RETURN op consuming it in the high pcode.  This catches that pattern.
    """
    call_seq = entry.get("call_seq", -1)
    call_op = _find_alloc_call_op(ops_raw, call_seq)
    if call_op is None:
        return False
    output_vn = call_op.getOutput()
    if output_vn is None:
        return False
    current = output_vn
    seen: set[tuple] = set()
    for op in ops_raw:
        try:
            if op.getSeqnum().getTime() <= call_seq:
                continue
        except Exception:
            logger.warning(
                "failed to get op seqnum in return register check", exc_info=True
            )
            continue
        mnemonic = str(op.getMnemonic())
        if mnemonic not in _PASSTHROUGH_OPS:
            continue
        inputs = op_inputs(op)
        if not inputs:
            continue
        try:
            inp_key = _varnode_key(inputs[0])
            cur_key = _varnode_key(current)
        except Exception:
            logger.warning(
                "failed to key varnodes in return register check", exc_info=True
            )
            continue
        if inp_key == cur_key or inp_key in seen:
            out = op.getOutput()
            if out is not None:
                try:
                    seen.add(_varnode_key(out))
                except Exception:
                    logger.warning(
                        "failed to key output varnode in return register check",
                        exc_info=True,
                    )
                if space_name(out) == "register":
                    return True
                current = out
    return False


def _find_alloc_call_op(ops_raw: list, call_seq: int) -> Any:
    """Find the CALL op at a given sequence number."""
    for op in ops_raw:
        try:
            if op.getSeqnum().getTime() == call_seq:
                return op
        except Exception:
            logger.warning("failed to get op seqnum in call op search", exc_info=True)
    return None


# Upper bound on allocator call sites inside one multi-path wrapper.  Two is
# the common shape (branch around two wrappers, like dnsmasq's opt_malloc);
# the bound just keeps sprawling alloc-heavy functions out of detection.
_MAX_WRAPPER_CALLS = 4
_MAX_FIXPOINT_ITERATIONS = 10_000


def _output_is_stored(output_vn, ops_raw: list, call_seq: int) -> bool:
    """Check if a CALL output reaches a STORE op (not just forwarded/returned)."""
    if output_vn is None:
        return False
    try:
        out_key = _varnode_key(output_vn)
    except Exception:  # noqa: BLE001
        logger.warning("varnode key failed in _output_is_stored entry", exc_info=True)
        return False
    traced: set[tuple] = {out_key}
    changed = True
    iterations = 0
    while changed:
        changed = False
        iterations += 1
        if iterations > _MAX_FIXPOINT_ITERATIONS:
            logger.warning(
                "store check fixpoint exceeded %d iterations", _MAX_FIXPOINT_ITERATIONS
            )
            break
        for op in ops_raw:
            try:
                seq = op.getSeqnum().getTime()
            except Exception:
                logger.warning("failed to get op seqnum in store check", exc_info=True)
                continue
            if seq <= call_seq:
                continue
            mnemonic = str(op.getMnemonic())
            inputs = op_inputs(op)
            matched = False
            for inp in inputs:
                if inp is None or inp.isConstant():
                    continue
                try:
                    if _varnode_key(inp) in traced:
                        matched = True
                        break
                except Exception:
                    logger.warning(
                        "failed to key varnode in store check", exc_info=True
                    )
                    continue
            if not matched:
                continue
            if mnemonic == "STORE":
                return True
            if mnemonic in _PASSTHROUGH_OPS:
                out = op.getOutput()
                if out is not None:
                    try:
                        new_key = _varnode_key(out)
                        if new_key not in traced:
                            traced.add(new_key)
                            changed = True
                    except Exception:
                        logger.debug("varnode key failed in store check", exc_info=True)
    return False


def _output_is_returned(output_vn, ops_raw: list, call_seq: int) -> bool:
    """Check if a CALL output reaches a RETURN op or a return register."""
    if output_vn is None:
        return False
    try:
        out_key = _varnode_key(output_vn)
    except Exception:  # noqa: BLE001
        logger.warning("varnode key failed in _output_is_returned entry", exc_info=True)
        return False
    traced: set[tuple] = {out_key}
    changed = True
    iterations = 0
    while changed:
        changed = False
        iterations += 1
        if iterations > _MAX_FIXPOINT_ITERATIONS:
            logger.warning(
                "return check fixpoint exceeded %d iterations",
                _MAX_FIXPOINT_ITERATIONS,
            )
            break
        for op in ops_raw:
            try:
                seq = op.getSeqnum().getTime()
            except Exception:
                logger.warning("failed to get op seqnum in return check", exc_info=True)
                continue
            if seq <= call_seq:
                continue
            mnemonic = str(op.getMnemonic())
            inputs = op_inputs(op)
            matched = False
            for inp in inputs:
                if inp is None or inp.isConstant():
                    continue
                try:
                    if _varnode_key(inp) in traced:
                        matched = True
                        break
                except Exception:
                    logger.warning(
                        "failed to key varnode in return check", exc_info=True
                    )
                    continue
            if not matched:
                continue
            if mnemonic == "RETURN":
                return True
            if mnemonic in _PASSTHROUGH_OPS:
                out = op.getOutput()
                if out is not None:
                    if space_name(out) == "register":
                        return True
                    try:
                        new_key = _varnode_key(out)
                        if new_key not in traced:
                            traced.add(new_key)
                            changed = True
                    except Exception:
                        logger.debug(
                            "varnode key failed in return check", exc_info=True
                        )
    return False


def build_wrapper_candidate_from_ops(
    ops_raw: list,
    program,
) -> dict[str, Any] | None:
    """Detect if a function is a wrapper by scanning all CALL ops in its pcode.

    Returns a candidate dict if the function looks like a wrapper: 1-4 CALL
    sites, each returning its result without storing it, and parameters
    forwarded to callees.  Works on any callee — not gated on the allocator
    catalog — so wrapper-of-wrapper chains are detected naturally.
    """
    function_manager = getattr(program, "getFunctionManager", None)
    fm = function_manager() if function_manager is not None else None

    call_ops: list[tuple[int, Any, str | None, str | None]] = []
    for _idx, op in enumerate(ops_raw):
        mnemonic = str(op.getMnemonic())
        if mnemonic not in CALL_OPS:
            continue
        try:
            call_seq = op.getSeqnum().getTime()
        except Exception:
            logger.warning("failed to get seqnum for CALL op in wrapper detection", exc_info=True)
            continue
        callee_name, callee_addr = _resolve_callee(op, program, fm)
        if callee_name is None:
            continue
        call_ops.append((call_seq, op, callee_name, callee_addr))

    params = _collect_param_varnodes(ops_raw)
    if not params:
        return None

    calls: list[dict[str, Any]] = []
    for seq, op, callee_name, _callee_addr in call_ops:
        output_vn = op.getOutput()
        if not _output_is_returned(output_vn, ops_raw, seq):
            continue
        if _output_is_stored(output_vn, ops_raw, seq):
            continue

        call_inputs = op_inputs(op)
        args = call_inputs[1:]

        param_mapping: dict[int, int] = {}
        const_args: dict[int, int] = {}
        for i, arg in enumerate(args):
            origin = _trace_backward(arg)
            if origin.isConstant():
                const_args[i] = int(origin.getOffset())
                continue
            pidx = _param_index_of(origin, params)
            if pidx is not None:
                param_mapping[i] = pidx

        calls.append(
            {
                "callee": callee_name,
                "param_mapping": param_mapping,
                "const_args": const_args,
                "num_args": len(args),
            }
        )

    if not 1 <= len(calls) <= _MAX_WRAPPER_CALLS:
        return None

    return {
        **calls[0],
        "calls": calls,
    }
