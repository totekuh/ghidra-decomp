"""CFG serialization, call extraction, stack locals, and read-only memory resolution."""

from __future__ import annotations

import logging
from typing import Any

_log = logging.getLogger(__name__)

from .varnodes import (
    CALL_OPS,
    _array_extent,
    _dwarf_param_types,
    _high_name,
    _high_storage,
    _is_generic_pointer,
    _op_inputs,
    _space_name,
    _storage_record,
    _varnode_ref,
    _VarnodeNamer,
)

_CALL_OPS = CALL_OPS
_fm_warned = False


def _varnode_map(
    ops: list, namer: _VarnodeNamer, program, func=None
) -> list[dict[str, Any]]:
    """One entry per varnode that resolves to a recovered ``HighVariable``.

    Merged SSA varnodes can share a ``highvar`` name; that is kept, not collapsed,
    because it is what lets a consumer bind a varnode to the variable the
    pseudocode names.
    """
    param_types = _dwarf_param_types(func)
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for op in ops:
        varnodes = list(_op_inputs(op))
        output = op.getOutput()
        if output is not None:
            varnodes.append(output)
        for varnode in varnodes:
            if varnode is None or varnode.isConstant():
                continue
            high = varnode.getHigh()
            if high is None:
                continue
            vid = namer.id_for(varnode)
            if vid in seen:
                continue
            seen.add(vid)
            data_type = high.getDataType()
            type_name = (
                data_type.getDisplayName() if data_type is not None else "undefined"
            )
            name = _high_name(high)
            if (
                param_types
                and name in param_types
                and _is_generic_pointer(type_name)
                and not _is_generic_pointer(param_types[name])
            ):
                type_name = param_types[name]
            entry: dict[str, Any] = {
                "vn": vid,
                "highvar": name,
                "type": type_name,
                "size": int(varnode.getSize()),
                "storage": _high_storage(high, varnode, program),
            }
            extent = _array_extent(data_type) if data_type is not None else None
            if extent is not None:
                entry["array"] = extent
            out.append(entry)
    return out


def _blocks(high_function, time_to_seq: dict[int, int]) -> list[dict[str, Any]]:
    """Serialize the pcode basic-block CFG and mark loop back-edges.

    A back-edge is an edge whose head is still on the DFS recursion stack when the
    edge is walked (an edge into an ancestor). ``loop_header`` marks any block that
    is the head of such an edge.
    """
    basic_blocks = list(high_function.getBasicBlocks())

    def block_index(block, position=None) -> int:
        try:
            return int(block.getIndex())
        except Exception:
            if position is not None:
                _log.warning(
                    "failed to get block index at position %d, using position",
                    position,
                    exc_info=True,
                )
                return int(position)
            raise

    serialized: list[dict[str, Any]] = []
    adjacency: dict[int, list[int]] = {}
    for position, block in enumerate(basic_blocks):
        succ = [block_index(block.getOut(i)) for i in range(block.getOutSize())]
        pred = [block_index(block.getIn(i)) for i in range(block.getInSize())]
        ops_seq = []
        for op in list(block.getIterator()):
            seqnum = op.getSeqnum()
            if seqnum is None:
                continue
            seq = time_to_seq.get(seqnum.getTime())
            if seq is not None:
                ops_seq.append(seq)
        idx = block_index(block, position)
        adjacency[idx] = succ
        serialized.append(
            {
                "block": idx,
                "start": str(block.getStart().toString()),
                "end": str(block.getStop().toString()),
                "ops": ops_seq,
                "succ": succ,
                "pred": pred,
                "loop_header": False,
                "back_edges": [],
            }
        )

    back_edges = _find_back_edges(adjacency)
    by_index = {entry["block"]: entry for entry in serialized}
    headers: set[int] = set()
    for src, dst in back_edges:
        headers.add(dst)
        node = by_index.get(src)
        if node is not None:
            node["back_edges"].append([src, dst])
    for dst in headers:
        node = by_index.get(dst)
        if node is not None:
            node["loop_header"] = True
    return serialized


def _find_back_edges(adjacency: dict[int, list[int]]) -> list[tuple[int, int]]:
    """Detect back-edges by iterative DFS over the block graph."""
    WHITE, GREY, BLACK = 0, 1, 2
    color: dict[int, int] = dict.fromkeys(adjacency, WHITE)
    back: list[tuple[int, int]] = []
    for root in adjacency:
        if color[root] != WHITE:
            continue
        stack: list[list[int]] = [[root, 0]]
        color[root] = GREY
        while stack:
            node, cursor = stack[-1]
            successors = adjacency.get(node, [])
            if cursor >= len(successors):
                color[node] = BLACK
                stack.pop()
                continue
            stack[-1][1] += 1
            nxt = successors[cursor]
            if nxt not in color:
                continue
            if color[nxt] == GREY:
                back.append((node, nxt))
            elif color[nxt] == WHITE:
                color[nxt] = GREY
                stack.append([nxt, 0])
    return back


def _calls(ops: list, program, namer: _VarnodeNamer) -> list[dict[str, Any]]:
    """Pre-resolve each CALL/CALLIND: callee plus positional argument varnodes."""
    global _fm_warned
    function_manager = getattr(program, "getFunctionManager", None)
    fm = function_manager() if function_manager is not None else None
    if fm is None and not _fm_warned:
        _log.warning("FunctionManager unavailable — callee names will not be resolved")
        _fm_warned = True
    out: list[dict[str, Any]] = []
    for seq, op in enumerate(ops):
        mnemonic = str(op.getMnemonic())
        if mnemonic not in _CALL_OPS:
            continue
        inputs = _op_inputs(op)
        seqnum = op.getSeqnum()
        target = seqnum.getTarget() if seqnum else None
        call_site = str(target.toString()) if target is not None else None
        if call_site is None:
            continue
        callee_name: str | None = None
        callee_addr: str | None = None
        callee_no_return = False
        if inputs and mnemonic in _CALL_OPS:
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
                        callee_no_return = bool(func.hasNoReturn())
            except Exception:  # noqa: BLE001
                _log.warning(
                    "failed to resolve callee address for CALL op", exc_info=True
                )
        args: list[dict[str, Any]] = [
            _varnode_ref(vn, namer) if vn is not None else {"null": True, "size": 0}
            for vn in inputs[1:]
        ]
        for i, vn in enumerate(inputs[1:]):
            if vn is None:
                continue
            str_val = _resolve_string_arg(vn, program)
            if str_val is not None:
                args[i]["string_value"] = str_val
        arg_types: list[str | None] = []
        for vn in inputs[1:]:
            if vn is None or vn.isConstant():
                arg_types.append(None)
                continue
            high = vn.getHigh()
            if high is None:
                arg_types.append(None)
                continue
            dt = high.getDataType()
            arg_types.append(dt.getDisplayName() if dt is not None else None)
        return_type: str | None = None
        output = op.getOutput()
        if output is not None and not output.isConstant():
            high = output.getHigh()
            if high is not None:
                dt = high.getDataType()
                if dt is not None:
                    return_type = dt.getDisplayName()
        out.append(
            {
                "seq": seq,
                "call_site": call_site,
                "op": mnemonic,
                "callee": callee_name,
                "callee_addr": callee_addr,
                "has_no_return": callee_no_return,
                "args": args,
                "arg_types": arg_types,
                "return_type": return_type,
            }
        )
    return out


_MAX_WALK_DEPTH = 16
_MAX_TABLE_ENTRIES = 256
_MAX_NULL_GAP = 2
_TRANSPARENT_OPS = frozenset({"CAST", "COPY", "INT_ZEXT", "INT_SEXT"})


def _resolve_string_arg(varnode, program) -> str | None:
    """Resolve a CALL argument varnode to a string constant if possible.

    Walks the def-use chain backward through CAST/COPY/INT_ZEXT/INT_SEXT to
    find a constant address, then checks if that address points to a defined
    string in the program listing.
    """
    addr_factory_fn = getattr(program, "getAddressFactory", None)
    if addr_factory_fn is None:
        return None
    listing_fn = getattr(program, "getListing", None)
    if listing_fn is None:
        return None
    try:
        addr_factory = addr_factory_fn()
        default_space = addr_factory.getDefaultAddressSpace()
        listing = listing_fn()
    except Exception:  # noqa: BLE001
        _log.warning("failed to get address factory or listing", exc_info=True)
        return None

    offset = _walk_to_constant(varnode)
    if offset is None:
        return None
    return _read_string_at(offset, default_space, listing)


def _walk_to_constant(varnode) -> int | None:
    """Walk backward through transparent ops to find a constant offset.

    Also checks the high variable's scalar (Ghidra's constant propagation
    result) as a fallback for GOT-indirected values. Follows PTRSUB(0, addr)
    which Ghidra uses for global/rodata pointer construction.
    """
    current = varnode
    seen: set[int] = set()
    for _ in range(_MAX_WALK_DEPTH):
        if current is None:
            return None
        if current.isConstant():
            return int(current.getOffset())
        high = current.getHigh()
        if high is not None:
            get_scalar = getattr(high, "getScalar", None)
            if get_scalar is not None:
                try:
                    scalar = get_scalar()
                    if scalar is not None:
                        return int(scalar.getUnsignedValue())
                except Exception as exc:  # noqa: BLE001
                    _log.warning("high scalar lookup failed: %s", exc, exc_info=True)
        defop = current.getDef()
        if defop is None:
            return None
        op_id = id(defop)
        if op_id in seen:
            return None
        seen.add(op_id)
        mnemonic = str(defop.getMnemonic())
        if mnemonic in _TRANSPARENT_OPS:
            inputs = list(_op_inputs(defop))
            current = inputs[0] if inputs else None
            continue
        if mnemonic == "PTRSUB":
            inputs = list(_op_inputs(defop))
            if (
                len(inputs) >= 2
                and inputs[0] is not None
                and inputs[0].isConstant()
                and int(inputs[0].getOffset()) == 0
                and inputs[1] is not None
            ):
                current = inputs[1]
                continue
        return None
    return None


def _read_string_at(offset: int, default_space, listing) -> str | None:
    """Check if an address offset points to a defined string in the listing."""
    try:
        addr = default_space.getAddress(offset)
        data = listing.getDataAt(addr)
    except Exception:  # noqa: BLE001
        _log.warning("failed to resolve address %#x for string lookup", offset)
        return None
    if data is None:
        return None
    try:
        value = data.getValue()
    except Exception:  # noqa: BLE001
        _log.warning("failed to get data value at %#x", offset)
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return None


def _trace_to_load(varnode) -> Any:
    """Walk the def-use chain backward through CAST/COPY to find a LOAD op."""
    seen: set[int] = set()
    current = varnode
    for _ in range(_MAX_TABLE_ENTRIES):
        if current is None:
            return None
        defop = current.getDef()
        if defop is None:
            return None
        op_id = id(defop)
        if op_id in seen:
            return None
        seen.add(op_id)
        mnemonic = str(defop.getMnemonic())
        if mnemonic == "LOAD":
            return defop
        if mnemonic in _TRANSPARENT_OPS:
            inputs = list(_op_inputs(defop))
            current = inputs[0] if inputs else None
            continue
        return None
    return None


def _extract_table_base(load_op, program) -> tuple[int, int] | None:
    """Extract (base_address, stride) from a LOAD's address operand.

    Recognizes PTRADD(PTRSUB(0, base), index, stride),
    INT_ADD(base_const, scaled_index), and PTRSUB patterns.
    """
    from ghidra_decomp.program_info import get_pointer_size

    inputs = list(_op_inputs(load_op))
    if len(inputs) < 2:
        return None
    addr_vn = inputs[1]
    if addr_vn is None:
        return None
    if addr_vn.isConstant():
        return int(addr_vn.getOffset()), int(addr_vn.getSize())
    defop = addr_vn.getDef()
    if defop is None:
        return None
    mnemonic = str(defop.getMnemonic())
    sub_inputs = list(_op_inputs(defop))

    ptr_size = get_pointer_size(program)

    if mnemonic == "PTRADD" and len(sub_inputs) >= 3:
        base_vn = sub_inputs[0]
        stride_vn = sub_inputs[2]
        stride = int(stride_vn.getOffset()) if stride_vn.isConstant() else ptr_size
        if base_vn is not None and base_vn.isConstant():
            return int(base_vn.getOffset()), stride
        base_def = base_vn.getDef() if base_vn is not None else None
        if base_def is not None and str(base_def.getMnemonic()) == "PTRSUB":
            ptrsub_inputs = list(_op_inputs(base_def))
            if (
                len(ptrsub_inputs) >= 2
                and ptrsub_inputs[1] is not None
                and ptrsub_inputs[1].isConstant()
            ):
                return int(ptrsub_inputs[1].getOffset()), stride

    if mnemonic == "INT_ADD" and len(sub_inputs) >= 2:
        mem = program.getMemory()
        addr_factory = program.getAddressFactory()
        for vn in sub_inputs:
            if vn is not None and vn.isConstant():
                candidate = int(vn.getOffset())
                try:
                    addr = addr_factory.getAddress(f"{candidate:x}")
                    block = mem.getBlock(addr)
                except Exception:  # noqa: BLE001
                    _log.debug("INT_ADD constant %#x not resolvable", candidate)
                    continue
                if block is None or (block.isExecute() and not block.isRead()):
                    continue
                return candidate, ptr_size

    if (
        mnemonic == "PTRSUB"
        and len(sub_inputs) >= 2
        and sub_inputs[1] is not None
        and sub_inputs[1].isConstant()
    ):
        return int(sub_inputs[1].getOffset()), ptr_size

    return None


def _scan_table_entries(
    mem, fm, base_int: int, stride: int, addr_factory
) -> list[tuple[str, str]]:
    """Read pointer-sized entries from a table and resolve to functions."""
    if stride <= 0 or stride > 8:
        _log.warning("invalid table stride %d at base %#x, skipping", stride, base_int)
        return []
    results: list[tuple[str, str]] = []
    consecutive_gaps = 0
    for i in range(_MAX_TABLE_ENTRIES):
        offset = base_int + i * stride
        try:
            addr = addr_factory.getAddress(f"{offset:x}")
        except Exception:  # noqa: BLE001
            _log.warning(
                "failed to create address from offset %#x", offset, exc_info=True
            )
            continue
        value = _read_unsigned(mem, addr, stride)
        if value is None or value == 0:
            consecutive_gaps += 1
            if consecutive_gaps > _MAX_NULL_GAP:
                break
            continue
        try:
            target_addr = addr_factory.getAddress(f"{value:x}")
        except Exception:  # noqa: BLE001
            _log.warning(
                "failed to create target address from value %#x", value, exc_info=True
            )
            consecutive_gaps += 1
            if consecutive_gaps > _MAX_NULL_GAP:
                break
            continue
        func = fm.getFunctionAt(target_addr)
        if func is None:
            consecutive_gaps += 1
            if consecutive_gaps > _MAX_NULL_GAP:
                break
            continue
        consecutive_gaps = 0
        results.append((func.getEntryPoint().toString(), func.getName()))
    return results


def _resolve_indirect_calls(ops: list, program) -> list[dict[str, Any]]:
    """Resolve CALLIND targets via direct address or table scanning."""
    function_manager = getattr(program, "getFunctionManager", None)
    fm = function_manager() if function_manager is not None else None
    if fm is None:
        return []
    memory = getattr(program, "getMemory", None)
    mem = memory() if memory is not None else None
    addr_factory_fn = getattr(program, "getAddressFactory", None)
    addr_factory = addr_factory_fn() if addr_factory_fn is not None else None
    out: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str]] = set()
    for op in ops:
        mnemonic = str(op.getMnemonic())
        if mnemonic != "CALLIND":
            continue
        inputs = list(_op_inputs(op))
        if not inputs:
            continue
        target_vn = inputs[0]
        if target_vn is None or target_vn.isConstant():
            continue
        seqnum = op.getSeqnum()
        target = seqnum.getTarget() if seqnum else None
        call_site = str(target.toString()) if target is not None else None
        if call_site is None:
            continue

        if _space_name(target_vn) == "ram":
            try:
                addr = target_vn.getAddress()
                addr_str = str(addr.toString())
                func = fm.getFunctionAt(addr)
                if func is None:
                    func = fm.getFunctionContaining(addr)
                if func is not None:
                    target_entry = func.getEntryPoint().toString()
                    dedup_key = (call_site, target_entry)
                    if dedup_key not in seen_targets:
                        seen_targets.add(dedup_key)
                        out.append(
                            {
                                "call_site": call_site,
                                "target_address": addr_str,
                                "target_function_address": target_entry,
                                "target_name": func.getName(),
                                "reference_type": "COMPUTED_CALL",
                                "address": target_entry,
                                "name": func.getName(),
                                "indirect": True,
                            }
                        )
                    continue
            except Exception:  # noqa: BLE001
                _log.warning(
                    "failed to resolve ram-space indirect call target", exc_info=True
                )

        if mem is None or addr_factory is None:
            continue
        try:
            load_op = _trace_to_load(target_vn)
            if load_op is None:
                continue
            result = _extract_table_base(load_op, program)
            if result is None:
                continue
            base_int, stride = result
            entries = _scan_table_entries(mem, fm, base_int, stride, addr_factory)
            for target_entry, target_name in entries:
                dedup_key = (call_site, target_entry)
                if dedup_key in seen_targets:
                    continue
                seen_targets.add(dedup_key)
                out.append(
                    {
                        "call_site": call_site,
                        "target_address": target_entry,
                        "target_function_address": target_entry,
                        "target_name": target_name,
                        "reference_type": "COMPUTED_CALL",
                        "address": target_entry,
                        "name": target_name,
                        "indirect": True,
                    }
                )
        except Exception:  # noqa: BLE001
            _log.warning("failed to trace indirect call through table", exc_info=True)
            continue
    return out


def _stack_locals(high_function) -> list[dict[str, Any]]:
    """Stack/typed-buffer extents: the alloc side for stack overflows."""
    symbol_map = high_function.getLocalSymbolMap()
    if symbol_map is None:
        return []
    out: list[dict[str, Any]] = []
    for symbol in symbol_map.getSymbols():
        storage = symbol.getStorage() if hasattr(symbol, "getStorage") else None
        storage_record = _storage_record(storage)
        if storage_record["kind"] != "stack":
            continue
        data_type = symbol.getDataType()
        entry: dict[str, Any] = {
            "name": symbol.getName(),
            "storage": storage_record,
            "type": data_type.getDisplayName()
            if data_type is not None
            else "undefined",
            "size": int(symbol.getSize()),
        }
        extent = _array_extent(data_type) if data_type is not None else None
        if extent is not None:
            entry["array"] = extent
        out.append(entry)
    return out


def _rodata_reads(ops: list, program) -> list[dict[str, Any]]:
    """Resolve ram-space operands that live in provably read-only memory."""
    memory = getattr(program, "getMemory", None)
    mem = memory() if memory is not None else None
    if mem is None:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for op in ops:
        for varnode in _op_inputs(op):
            if varnode is None or varnode.isConstant():
                continue
            if _space_name(varnode) != "ram":
                continue
            try:
                addr = varnode.getAddress()
                addr_str = str(addr.toString())
                if addr_str in seen:
                    continue
                block = mem.getBlock(addr)
                if block is None or block.isWrite():
                    continue
                size = int(varnode.getSize())
                value = _read_unsigned(mem, addr, size)
                if value is None:
                    continue
                seen.add(addr_str)
                out.append({"addr": addr_str, "size": size, "value": value})
            except Exception:  # noqa: BLE001
                _log.warning("failed to read rodata value from varnode", exc_info=True)
                continue
    return out


def _read_unsigned(mem, addr, size: int) -> int | None:
    """Read ``size`` little-/big-endian-agnostic bytes as an unsigned int."""
    if size <= 0 or size > 8:
        return None
    # Skip null-page addresses — PDB vtable offsets that don't map to real memory.
    if addr.getOffset() < 0x1000:
        return None
    try:
        raw = bytearray(size)
        for i in range(size):
            raw[i] = mem.getByte(addr.add(i)) & 0xFF
    except Exception:  # noqa: BLE001
        _log.debug("failed to read memory bytes at address", exc_info=True)
        return None
    big_endian = bool(mem.isBigEndian())
    order = raw if big_endian else bytes(reversed(raw))
    value = 0
    for byte in order:
        value = (value << 8) | (byte & 0xFF)
    return value


_CALLOTHER_WRITE_OPS = frozenset(
    {
        "movdqu",
        "movdqa",
        "movups",
        "movaps",
        "movupd",
        "movapd",
        "vmovdqu",
        "vmovdqa",
        "vmovups",
        "vmovaps",
        "vmovupd",
        "vmovapd",
        "builtin_strncpy",
        "builtin_memcpy",
    }
)


def _resolve_callother_stores(ops: list[dict[str, Any]], program) -> None:
    """Resolve CALLOTHER ops that represent memory writes into STORE ops.

    Mutates *ops* in place.  Only userops whose lowercase name appears in
    :data:`_CALLOTHER_WRITE_OPS` are rewritten; everything else is left
    untouched.
    """
    get_language = getattr(program, "getLanguage", None)
    if get_language is None:
        return
    try:
        language = get_language()
    except Exception:  # noqa: BLE001
        _log.warning(
            "failed to get program language for CALLOTHER resolution", exc_info=True
        )
        return
    get_userop_name = getattr(language, "getUserDefinedOpName", None)
    if get_userop_name is None:
        return

    for op_dict in ops:
        if op_dict["op"] != "CALLOTHER":
            continue
        if op_dict["output"] is not None:
            continue
        inputs = op_dict["inputs"]
        if len(inputs) < 3:
            continue
        userop_input = inputs[0]
        if "const" not in userop_input:
            continue
        try:
            userop_name = str(get_userop_name(userop_input["const"]))
        except Exception:  # noqa: BLE001
            _log.warning("failed to get userop name for CALLOTHER op", exc_info=True)
            continue
        if userop_name.lower() not in _CALLOTHER_WRITE_OPS:
            continue
        op_dict["op"] = "STORE"
        op_dict["callother_resolved"] = True
        op_dict["original_userop"] = userop_name
        if len(inputs) >= 4 and "const" in inputs[3]:
            op_dict["inputs"] = [
                {"const": 0, "size": userop_input["size"]},
                inputs[1],
                inputs[2],
            ]
        else:
            op_dict["inputs"] = [
                {"const": 0, "size": userop_input["size"]},
                inputs[1],
                inputs[2],
            ]


def _arch(program) -> str | None:
    """Ghidra language id, e.g. ``MIPS:LE:32:default``."""
    try:
        return str(program.getLanguageID().toString())
    except Exception:  # noqa: BLE001
        _log.debug("primary arch ID lookup failed, trying fallback", exc_info=True)
        try:
            return str(program.getLanguage().getLanguageID().toString())
        except Exception:  # noqa: BLE001
            _log.warning("failed to determine program architecture", exc_info=True)
            return None
