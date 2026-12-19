"""Ghidra metadata extraction: per-function references, variables, records."""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from ghidra_decomp.decompiler.worker import _thunk_target

logger = logging.getLogger(__name__)


def compute_similarity_hash(mnemonics: list[str]) -> str | None:
    """SHA-256 prefix over uppercased mnemonic sequence. None if empty."""
    if not mnemonics:
        return None
    return hashlib.sha256("\n".join(m.upper() for m in mnemonics).encode()).hexdigest()[
        :16
    ]


def _disassemble_function(program, func) -> tuple[str, str | None, int]:
    """Return (assembly_text, similarity_hash, instruction_count)."""
    listing = program.getListing()
    lines: list[str] = []
    mnemonics: list[str] = []
    for instr in listing.getInstructions(func.getBody(), True):
        addr = instr.getAddress()
        raw_bytes = " ".join(f"{int(value) & 0xFF:02x}" for value in instr.getBytes())
        mnemonic = str(instr.getMnemonicString())
        mnemonics.append(mnemonic)
        num_ops = instr.getNumOperands()
        operands = ", ".join(
            instr.getDefaultOperandRepresentation(i) for i in range(num_ops)
        )
        lines.append(f"{addr}:  {raw_bytes:<24}  {mnemonic:<10} {operands}\n")
    return "".join(lines), compute_similarity_hash(mnemonics), len(mnemonics)


_COMMENT_TYPES = [
    (0, "plate"),  # CodeUnit.PLATE_COMMENT
    (1, "pre"),  # CodeUnit.PRE_COMMENT
    (2, "post"),  # CodeUnit.POST_COMMENT
    (3, "eol"),  # CodeUnit.EOL_COMMENT
]


def _extract_listing_comments(program, func) -> list[dict]:
    """Extract plate/pre/post/eol listing comments for a function's instructions."""
    listing = program.getListing()
    comments: list[dict] = []
    try:
        for instr in listing.getInstructions(func.getBody(), True):
            addr = str(instr.getAddress().toString())
            for code_unit_type, label in _COMMENT_TYPES:
                text = instr.getComment(code_unit_type)
                if text is not None:
                    comments.append(
                        {
                            "address": addr,
                            "type": label,
                            "text": str(text),
                        }
                    )
    except Exception:  # noqa: BLE001
        raise RuntimeError(
            f"listing comment extraction failed for {func.getName()} "
            f"at {func.getEntryPoint()}"
        ) from None
    return comments


def _extract_basic_blocks(program, func) -> list[dict]:
    """Extract instruction-level basic blocks and CFG edges for a function."""
    try:
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import TaskMonitor

        monitor = TaskMonitor.DUMMY
        model = BasicBlockModel(program)
        blocks: list[dict] = []
        block_iter = model.getCodeBlocksContaining(func.getBody(), monitor)
        while block_iter.hasNext():
            block = block_iter.next()
            successors: list[dict] = []
            dest_iter = block.getDestinations(monitor)
            while dest_iter.hasNext():
                ref = dest_iter.next()
                successors.append(
                    {
                        "address": str(ref.getDestinationAddress().toString()),
                        "type": str(ref.getFlowType().toString()),
                    }
                )
            blocks.append(
                {
                    "start": str(block.getMinAddress().toString()),
                    "end": str(block.getMaxAddress().toString()),
                    "successors": successors,
                }
            )
        return blocks
    except ImportError:
        raise
    except Exception:  # noqa: BLE001
        raise RuntimeError(
            f"basic block extraction failed for {func.getName()} "
            f"at {func.getEntryPoint()}"
        ) from None


def _extract_function_references(program, func) -> tuple[list[dict], list[dict]]:
    """Extract code/data references originating in a function body."""
    ref_manager = program.getReferenceManager()
    references = []
    calls = []
    seen = set()

    for source_address in ref_manager.getReferenceSourceIterator(func.getBody(), True):
        for ref in ref_manager.getReferencesFrom(source_address):
            from_address = ref.getFromAddress().toString()
            to_address = ref.getToAddress().toString()
            ref_type = ref.getReferenceType()
            key = (from_address, to_address, str(ref_type), ref.getOperandIndex())
            if key in seen:
                continue
            seen.add(key)
            item = _reference_record(program, ref, func)
            references.append(item)
            if ref_type.isCall():
                calls.append(
                    {
                        "call_site": from_address,
                        "target_address": to_address,
                        "target_function_address": item["target_function_address"],
                        "target_name": item["target_function_name"],
                        "reference_type": item["reference_type"],
                        "address": item["target_function_address"] or to_address,
                        "name": item["target_function_name"],
                    }
                )

    return references, calls


def _reference_record(program, ref, func=None) -> dict:
    """Normalize a Ghidra reference for sidecars and the global index."""
    fm = program.getFunctionManager()
    target = fm.getFunctionAt(ref.getToAddress())
    if target is None:
        target = fm.getFunctionContaining(ref.getToAddress())
    return {
        "from_address": ref.getFromAddress().toString(),
        "to_address": ref.getToAddress().toString(),
        "function_address": func.getEntryPoint().toString() if func else None,
        "function_name": func.getName() if func else None,
        "reference_type": str(ref.getReferenceType()),
        "operand_index": ref.getOperandIndex(),
        "source": str(ref.getSource()),
        "is_primary": ref.isPrimary(),
        "target_function_address": target.getEntryPoint().toString()
        if target
        else None,
        "target_function_name": target.getName() if target else None,
    }


def _extract_unowned_references(program, owned_references: list[dict]) -> list[dict]:
    """Return program references not already represented by function sidecars."""
    min_address = program.getMinAddress()
    if min_address is None:
        return []
    owned = {
        (
            item["from_address"],
            item["to_address"],
            item["reference_type"],
            item["operand_index"],
        )
        for item in owned_references
    }
    result = []
    fm = program.getFunctionManager()
    for ref in program.getReferenceManager().getReferenceIterator(min_address):
        key = (
            ref.getFromAddress().toString(),
            ref.getToAddress().toString(),
            str(ref.getReferenceType()),
            ref.getOperandIndex(),
        )
        if key in owned:
            continue
        func = fm.getFunctionContaining(ref.getFromAddress())
        result.append(_reference_record(program, ref, func))
    return result


_ADDRESS_TAKEN_REF_TYPES = frozenset({"DATA", "INDIRECTION"})
_MAX_TABLE_SCAN = 512


def _code_xrefs_to(addr, ref_manager, memory) -> list[Any]:
    """Return references to *addr* whose source is in an executable block."""
    results = []
    for ref in ref_manager.getReferencesTo(addr):
        ref_block = memory.getBlock(ref.getFromAddress())
        if ref_block is not None and ref_block.isExecute():
            results.append(ref)
    return results


def _find_table_region(
    slot_addr,
    memory,
    ref_manager,
    addr_factory,
    pointer_size: int,
    seen_table_bases: dict,
    listing,
    symbol_table,
) -> list:
    """Find code xrefs to the containing struct/table base for a data slot.

    Three layers tried in order:
    1. Data containment — Ghidra's composite type spanning the slot.
    2. Symbol containment — nearest preceding symbol label.
    3. Reference containment — nearest backward address with code xrefs.
    """
    try:
        slot_int = int(slot_addr.getOffset())
    except Exception:
        logger.warning("failed to parse slot address offset", exc_info=True)
        return []

    # Cache: check if this slot falls within a known base
    for base_int, cached_refs in seen_table_bases.items():
        if base_int <= slot_int < base_int + _MAX_TABLE_SCAN * pointer_size:
            return list(cached_refs)

    base_addr = None

    # Layer 1: data containment
    try:
        data = listing.getDataContaining(slot_addr)
        if data is not None:
            data_addr = data.getAddress()
            if data_addr is not None and int(data_addr.getOffset()) != slot_int:
                base_addr = data_addr
    except Exception:
        logger.warning("failed to get data containing address", exc_info=True)

    # Layer 2: symbol containment
    if base_addr is None:
        block = memory.getBlock(slot_addr) if memory is not None else None
        try:
            block_start = int(block.getStart().getOffset()) if block else 0
        except Exception:
            logger.warning(
                "failed to get block start offset for layer 2 scan", exc_info=True
            )
            block_start = 0
        candidate = slot_int - pointer_size
        for _ in range(_MAX_TABLE_SCAN):
            if candidate < block_start:
                break
            try:
                cand_addr = addr_factory.getAddress(f"{candidate:x}")
            except Exception:
                logger.warning(
                    "failed to create candidate address for layer 2 scan", exc_info=True
                )
                break
            try:
                sym = symbol_table.getPrimarySymbol(cand_addr)
                if sym is not None:
                    base_addr = cand_addr
                    break
            except Exception:
                logger.warning("failed to look up primary symbol", exc_info=True)
            candidate -= pointer_size

    # Layer 3: reference containment
    if base_addr is None:
        block = memory.getBlock(slot_addr) if memory is not None else None
        try:
            block_start = int(block.getStart().getOffset()) if block else 0
        except Exception:
            logger.warning(
                "failed to get block start offset for layer 3 scan", exc_info=True
            )
            block_start = 0
        candidate = slot_int - pointer_size
        for _ in range(_MAX_TABLE_SCAN):
            if candidate < block_start:
                break
            try:
                cand_addr = addr_factory.getAddress(f"{candidate:x}")
            except Exception:
                logger.warning(
                    "failed to create candidate address for layer 3 scan", exc_info=True
                )
                break
            if _code_xrefs_to(cand_addr, ref_manager, memory):
                base_addr = cand_addr
                break
            candidate -= pointer_size

    if base_addr is None:
        return []

    base_int = int(base_addr.getOffset())
    refs = _code_xrefs_to(base_addr, ref_manager, memory)
    seen_table_bases[base_int] = refs
    return list(refs)


def _resolve_address_taken(
    program, records: list[dict], record_by_address: dict[str, dict]
) -> None:
    """Mark functions whose addresses appear in pointer tables or callbacks.

    For each function, queries ``getReferencesTo()`` on its entry point.
    Sets ``address_taken=True`` when DATA/INDIRECTION refs exist.
    Adds indirect caller edges where the referring site is inside a known function.
    """
    ref_manager = program.getReferenceManager()
    fm = program.getFunctionManager()
    memory = program.getMemory()
    addr_factory = program.getAddressFactory()
    listing = program.getListing()
    symbol_table = program.getSymbolTable()
    from ghidra_decomp.program_info import get_pointer_size

    pointer_size = get_pointer_size(program)
    seen_table_bases: dict[int, list] = {}

    for record in records:
        address_taken = False
        try:
            addr = addr_factory.getAddress(record["address"])
        except Exception:
            logger.warning(
                "failed to resolve function address %s",
                record.get("address"),
                exc_info=True,
            )
            record["address_taken"] = False
            continue
        if addr is None:
            record["address_taken"] = False
            continue

        existing_callers = {
            (item["address"], item.get("call_site")) for item in record["called_by"]
        }

        for ref in ref_manager.getReferencesTo(addr):
            ref_type_str = str(ref.getReferenceType())
            if ref_type_str not in _ADDRESS_TAKEN_REF_TYPES:
                continue
            address_taken = True
            from_addr = ref.getFromAddress()
            caller = fm.getFunctionContaining(from_addr)
            if caller is not None:
                _add_indirect_caller(
                    record, record_by_address, caller, from_addr, existing_callers
                )
                continue

            block = memory.getBlock(from_addr) if memory is not None else None
            if block is not None and not block.isExecute():
                hop_found = False
                for hop_ref in ref_manager.getReferencesTo(from_addr):
                    hop_caller = fm.getFunctionContaining(hop_ref.getFromAddress())
                    if hop_caller is not None:
                        hop_found = True
                        _add_indirect_caller(
                            record,
                            record_by_address,
                            hop_caller,
                            hop_ref.getFromAddress(),
                            existing_callers,
                        )

                if not hop_found:
                    for hop_ref in _find_table_region(
                        from_addr,
                        memory,
                        ref_manager,
                        addr_factory,
                        pointer_size,
                        seen_table_bases,
                        listing,
                        symbol_table,
                    ):
                        hop_caller = fm.getFunctionContaining(hop_ref.getFromAddress())
                        if hop_caller is not None:
                            _add_indirect_caller(
                                record,
                                record_by_address,
                                hop_caller,
                                hop_ref.getFromAddress(),
                                existing_callers,
                            )

        record["address_taken"] = address_taken


def _add_indirect_caller(
    target_record: dict,
    record_by_address: dict[str, dict],
    caller_func,
    call_site_addr,
    existing_callers: set,
) -> None:
    """Append an indirect caller edge if not already present."""
    caller_address = caller_func.getEntryPoint().toString()
    call_site = call_site_addr.toString()
    if (caller_address, call_site) in existing_callers:
        return
    existing_callers.add((caller_address, call_site))

    caller_name = caller_func.getName()
    target_record["called_by"].append(
        {
            "call_site": call_site,
            "address": caller_address,
            "name": caller_name,
            "reference_type": "DATA_INDIRECT",
            "indirect": True,
        }
    )
    caller_record = record_by_address.get(caller_address)
    if caller_record is not None:
        caller_record["calls"].append(
            {
                "call_site": call_site,
                "target_address": target_record["address"],
                "target_function_address": target_record["address"],
                "target_name": target_record["name"],
                "reference_type": "DATA_INDIRECT",
                "address": target_record["address"],
                "name": target_record["name"],
                "indirect": True,
            }
        )


def _body_ranges(body) -> list[dict[str, str]]:
    """Represent all ranges in a potentially non-contiguous function body."""
    return [
        {
            "start": address_range.getMinAddress().toString(),
            "end": address_range.getMaxAddress().toString(),
        }
        for address_range in body.getAddressRanges(True)
    ]


def _storage_record(storage) -> dict:
    """Classify where a variable lives."""
    storage_kind = "unassigned"
    register = None
    stack_offset = None
    if storage is not None and not storage.isUnassignedStorage():
        if storage.isStackStorage():
            storage_kind = "stack"
            stack_offset = storage.getStackOffset()
        elif storage.isRegisterStorage():
            storage_kind = "register"
            storage_register = storage.getRegister()
            register = storage_register.getName() if storage_register else None
        elif storage.isMemoryStorage():
            storage_kind = "memory"
        else:
            storage_kind = "compound"

    return {
        "kind": storage_kind,
        "register": register,
        "stack_offset": stack_offset,
        "description": str(storage) if storage is not None else None,
    }


def _variable_record(variable) -> dict:
    """Extract a variable's type, storage, size, and provenance."""
    data_type = variable.getDataType()
    storage = variable.getVariableStorage()

    return {
        "name": variable.getName(),
        "data_type": data_type.getName() if data_type else "undefined",
        "size": variable.getLength(),
        "storage": _storage_record(storage),
        "source": str(variable.getSource()),
    }


def _symbols_at(program, address) -> list[dict]:
    """Return every symbol at an address, retaining primary/alias identity."""
    return [
        {
            "name": symbol.getName(),
            "namespace": symbol.getParentNamespace().getName(True),
            "type": symbol.getSymbolType().toString(),
            "is_primary": symbol.isPrimary(),
        }
        for symbol in program.getSymbolTable().getSymbols(address)
    ]


def _function_aliases(function_name: str, symbols: list[dict]) -> list[str]:
    """Return unique alias names, retaining non-primary same-name symbols."""
    return list(
        dict.fromkeys(
            item["name"]
            for item in symbols
            if not item["is_primary"] or item["name"] != function_name
        )
    )


def _extract_function_record(
    program, func, *, locals_: list[dict] | None = None
) -> dict:
    """Build stable function identity, body, signature, and storage metadata."""
    body = func.getBody()
    return_type = func.getReturnType()
    parameters = []
    for parameter in func.getParameters():
        item = _variable_record(parameter)
        item["ordinal"] = parameter.getOrdinal()
        parameters.append(item)

    ranges = _body_ranges(body)
    stack_frame = func.getStackFrame()
    function_symbols = _symbols_at(program, func.getEntryPoint())
    record = {
        "name": func.getName(),
        "address": func.getEntryPoint().toString(),
        "symbols": function_symbols,
        "aliases": _function_aliases(func.getName(), function_symbols),
        "body_ranges": ranges,
        "size": body.getNumAddresses(),
        "signature": {
            "return_type": return_type.getName() if return_type else "void",
            "calling_convention": func.getCallingConventionName() or "unknown",
            "source": str(func.getSignatureSource()),
            "parameters": parameters,
            "locals": (
                list(locals_)
                if locals_ is not None
                else [
                    _variable_record(variable) for variable in func.getLocalVariables()
                ]
            ),
        },
        "is_thunk": func.isThunk(),
        "has_no_return": bool(func.hasNoReturn()),
        "thunk": _thunk_target(func),
        "stack_frame": {
            "frame_size": stack_frame.getFrameSize(),
            "local_size": stack_frame.getLocalSize(),
            "parameter_offset": stack_frame.getParameterOffset(),
            "return_address_offset": stack_frame.getReturnAddressOffset(),
        },
    }
    record.update(
        {
            "end_address": ranges[-1]["end"] if ranges else record["address"],
            "return_type": record["signature"]["return_type"],
            "params": [
                {"type": item["data_type"], "name": item["name"]} for item in parameters
            ],
            "calling_convention": record["signature"]["calling_convention"],
        }
    )
    return record


from ghidra_decomp.decompiler.extract.program import (
    _extract_entry_points,
    _extract_exports,
    _extract_imports,
    _extract_sections,
    _extract_strings,
    _extract_symbols,
    json_line,
)

__all__ = [
    "_extract_entry_points",
    "_extract_exports",
    "_extract_imports",
    "_extract_sections",
    "_extract_strings",
    "_extract_symbols",
    "_resolve_address_taken",
    "json_line",
]
