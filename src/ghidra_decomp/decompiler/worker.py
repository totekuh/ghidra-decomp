"""Per-function decompilation worker and helpers."""

from __future__ import annotations

import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import click

from ghidra_decomp.alloc_map import (
    build_alloc_entries,
    build_stack_alloc_entries,
    build_wrapper_candidate_from_ops,
)
from ghidra_decomp.alloc_map.tracing import _follow_output
from ghidra_decomp.artifacts import SCHEMA_VERSION
from ghidra_decomp.decompiler.constants import (
    STATUS_EXTERNAL,
    STATUS_FAILED,
    STATUS_FALLBACK,
    STATUS_SUCCESS,
    STATUSES,
)
from ghidra_decomp.pcode import (
    CALL_OPS,
    VarnodeNamer,
    _resolve_indirect_calls,
    serialize_high_function_with_context,
)

logger = logging.getLogger(__name__)


def _failure_comment(error: object) -> str:
    """Render every fallback error line as valid C++-style commentary."""
    lines = str(error).splitlines() or ["decompilation failed"]
    return "".join(f"// DECOMPILATION FAILED: {line}\n" for line in lines)


def _is_timeout_error(error: object) -> bool:
    """Detect the decompiler's timeout message without matching other failures."""
    text = str(error).lower()
    return "timeout" in text or "timed out" in text


def _summarize_statuses(records: list[dict]) -> dict:
    """Summarize per-function outcomes into the manifest's counts block."""
    tally = dict.fromkeys(STATUSES, 0)
    skipped = 0
    for record in records:
        decompilation = record.get("decompilation", {})
        status = decompilation.get("status")
        if status in tally:
            tally[status] += 1
        else:
            tally[STATUS_FAILED] += 1
        if decompilation.get("reused"):
            skipped += 1
    return {
        "discovered": len(records),
        "successful": tally[STATUS_SUCCESS],
        "fallback": tally[STATUS_FALLBACK],
        "failed": tally[STATUS_FAILED],
        "external": tally[STATUS_EXTERNAL],
        "skipped": skipped,
    }


def _addresses_with_status(records: list[dict], status: str) -> list[str]:
    """List the addresses of every function that ended in one status."""
    return [
        record["address"]
        for record in records
        if record.get("decompilation", {}).get("status") == status
    ]


def _thunk_target(func) -> dict | None:
    """Resolve what a thunk forwards to."""
    if not func.isThunk():
        return None
    thunked = func.getThunkedFunction(True)
    if thunked is None:
        return {"name": None, "address": None}
    return {
        "name": thunked.getName(),
        "address": thunked.getEntryPoint().toString(),
    }


def _is_external_thunk(func) -> bool:
    """Tell whether a function only stands in for an imported symbol."""
    if not func.isThunk():
        return False
    thunked = func.getThunkedFunction(True)
    return thunked is not None and bool(thunked.isExternal())


def _decompiler_notes(c_code: str) -> list[dict]:
    """Extract the decompiler's own block comments as structured records."""
    notes = []
    for block in re.findall(r"/\*(.*?)\*/", c_code, re.DOTALL):
        text = " ".join(block.split())
        if not text:
            continue
        for prefix, kind in (
            ("WARNING:", "warning"),
            ("Unresolved local var:", "unresolved_local"),
        ):
            if text.startswith(prefix):
                notes.append({"kind": kind, "text": text[len(prefix) :].strip()})
                break
        else:
            notes.append({"kind": "note", "text": text})
    return notes


def _func_header_comment(func) -> str:
    """Build a metadata header comment for a decompiled function."""
    addr = func.getEntryPoint().toString()
    name = func.getName()
    body = func.getBody()
    size = body.getNumAddresses()
    convention = func.getCallingConventionName() or "unknown"
    param_count = func.getParameterCount()
    is_thunk = func.isThunk()

    lines = [
        f"// Function: {name}",
        f"// Address:  {addr}",
        f"// Size:     {size} bytes",
        f"// Calling:  {convention}",
        f"// Params:   {param_count}",
    ]
    if is_thunk:
        thunked = func.getThunkedFunction(True)
        thunk_name = thunked.getName() if thunked else "unknown"
        lines.append(f"// Thunk:    -> {thunk_name}")
    lines.append("")
    return "\n".join(lines)


def _decompile_one(
    decomp,
    monitor,
    func,
    timeout: int,
    program=None,
    pcode: bool = False,
    alloc_map: bool = False,
    allocators: dict | None = None,
) -> tuple[
    str,
    str | None,
    str,
    list[dict],
    dict | None,
    list[dict] | None,
    dict | None,
    list[dict],
    list[dict] | None,
]:
    """Decompile one function: outcome, error, C output, locals, pcode, alloc entries, wrapper info, indirect calls, stack entries."""
    try:
        result = decomp.decompileFunction(func, timeout, monitor)
    except Exception as e:
        logger.warning("decompileFunction raised for %s", func.getName(), exc_info=True)
        return STATUS_FAILED, f"exception: {e}", "", [], None, None, None, [], None

    locals_ = _high_function_locals(result)
    indirect_calls: list[dict] = []
    if result is not None and program is not None:
        try:
            hf = result.getHighFunction()
            if hf is not None:
                indirect_calls = _resolve_indirect_calls(
                    list(hf.getPcodeOps()), program
                )
        except Exception:
            logger.warning(
                "CALLIND resolution failed for %s", func.getName(), exc_info=True
            )
    pcode_payload: dict | None = None
    alloc_entries: list[dict] | None = None
    wrapper_info: dict | None = None
    stack_entries: list[dict] | None = None
    if pcode:
        pcode_payload, alloc_entries, wrapper_info, stack_entries = _serialize_pcode(
            result, func, program, alloc_map=alloc_map, allocators=allocators
        )

    if result and result.decompileCompleted():
        decomp_func = result.getDecompiledFunction()
        c_code = decomp_func.getC() if decomp_func else None
        if c_code:
            return (
                STATUS_SUCCESS,
                None,
                str(c_code),
                locals_,
                pcode_payload,
                alloc_entries,
                wrapper_info,
                indirect_calls,
                stack_entries,
            )
        return (
            STATUS_FALLBACK,
            "decompiler returned no C output",
            "",
            locals_,
            pcode_payload,
            alloc_entries,
            wrapper_info,
            indirect_calls,
            stack_entries,
        )

    error = (
        result.getErrorMessage() if result is not None else None
    ) or "decompilation did not complete"
    status = STATUS_FAILED
    return (
        status,
        str(error),
        "",
        locals_,
        pcode_payload,
        alloc_entries,
        wrapper_info,
        indirect_calls,
        stack_entries,
    )


def _serialize_pcode(
    result, func, program, *, alloc_map: bool = False, allocators: dict | None = None
) -> tuple[dict | None, list[dict] | None, dict | None, list[dict] | None]:
    """Serialize high pcode and optionally build alloc-map entries."""
    if result is None or program is None:
        return None, None, None, None
    try:
        high_function = result.getHighFunction()
    except Exception:
        logger.warning(
            "Failed to get HighFunction for %s", func.getName(), exc_info=True
        )
        return None, None, None, None
    try:
        payload, namer, ops_raw = serialize_high_function_with_context(
            high_function, func, program, schema_version=SCHEMA_VERSION
        )
    except Exception as e:
        logger.warning(
            "pcode serialization failed for %s", func.getName(), exc_info=True
        )
        return (
            {
                "function": func.getName(),
                "error": f"pcode serialization failed: {e}",
            },
            None,
            None,
            None,
        )

    alloc_entries: list[dict] | None = None
    wrapper_candidate: dict | None = None
    stack_entries: list[dict] | None = None
    if alloc_map and namer is not None and ops_raw is not None:
        try:
            alloc_entries = build_alloc_entries(
                high_function, func, program, namer, allocators or {}, ops_raw
            )
        except Exception:
            logger.warning("alloc-map failed for %s", func.getName(), exc_info=True)
            alloc_entries = None
        try:
            wrapper_candidate = build_wrapper_candidate_from_ops(ops_raw, program)
        except Exception:
            logger.warning(
                "wrapper detection failed for %s", func.getName(), exc_info=True
            )
            wrapper_candidate = None

    if alloc_map and namer is not None and ops_raw is not None and payload is not None:
        _enrich_calls_with_stores(payload, ops_raw, namer, program)

    if alloc_map:
        try:
            stack_entries = build_stack_alloc_entries(high_function, func)
        except Exception:
            logger.warning(
                "stack alloc-map failed for %s", func.getName(), exc_info=True
            )

    return payload, alloc_entries, wrapper_candidate, stack_entries


def _enrich_calls_with_stores(
    payload: dict,
    ops_raw: list,
    namer: VarnodeNamer,
    program: Any,
) -> None:
    """Attach store/forward/return data to each serialized call record."""
    function_manager = getattr(program, "getFunctionManager", None)
    fm = function_manager() if function_manager is not None else None
    calls = payload.get("calls", [])
    if not calls:
        return
    op_by_seq: dict[int, Any] = {}
    for seq, op in enumerate(ops_raw):
        mnemonic = str(op.getMnemonic())
        if mnemonic in CALL_OPS:
            op_by_seq[seq] = op
    for call_record in calls:
        seq = call_record.get("seq")
        if seq is None:
            continue
        op = op_by_seq.get(seq)
        if op is None:
            continue
        output_vn = op.getOutput()
        if output_vn is None:
            continue
        try:
            stores, passed_to, returned = _follow_output(
                output_vn, ops_raw, namer, program, fm, seq
            )
            call_record["_stores"] = stores
            call_record["_passed_to"] = passed_to
            call_record["_returned"] = returned
        except Exception:
            logger.warning(
                "store tracing failed for call at seq %d", seq, exc_info=True
            )


def _high_function_locals(result) -> list[dict]:
    """Collect the decompiler's local variables from a decompilation result."""
    if result is None:
        return []
    high_function = result.getHighFunction()
    if high_function is None:
        return []
    symbol_map = high_function.getLocalSymbolMap()
    if symbol_map is None:
        return []
    return [
        _high_local_record(symbol)
        for symbol in symbol_map.getSymbols()
        if not symbol.isParameter()
    ]


def _high_local_record(symbol) -> dict:
    """Extract one local variable as the decompiler actually modelled it."""
    data_type = symbol.getDataType()
    from ghidra_decomp.decompiler.extract.functions import _storage_record

    return {
        "name": symbol.getName(),
        "data_type": data_type.getName() if data_type else "undefined",
        "size": symbol.getSize(),
        "storage": _storage_record(symbol.getStorage()),
        "source": None,
    }


def _decompile_functions(
    program,
    functions: list,
    timeout: int,
    workers: int,
    *,
    max_payload_mb: int | None = None,
    pcode: bool = False,
    alloc_map: bool = False,
    allocators: dict | None = None,
) -> dict[
    str,
    tuple[
        str,
        str | None,
        str,
        list[dict],
        dict | None,
        list[dict] | None,
        dict | None,
        list[dict],
    ],
]:
    """Decompile every function, keyed by entry address."""
    from ghidra.app.decompiler import DecompileOptions, DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    local = threading.local()
    opened: list = []
    opened_lock = threading.Lock()

    def interface() -> tuple[Any, Any]:
        existing = getattr(local, "decomp", None)
        if existing is None:
            existing = DecompInterface()
            with opened_lock:
                opened.append(existing)
            existing.openProgram(program)
            options = DecompileOptions()
            options.grabFromProgram(program)
            if max_payload_mb is not None:
                options.setMaxPayloadMBytes(max_payload_mb)
            existing.setOptions(options)
            local.decomp = existing
            local.monitor = ConsoleTaskMonitor()
        return existing, local.monitor

    def work(func) -> tuple[str, Any]:
        decomp, monitor = interface()
        return (
            func.getEntryPoint().toString(),
            _decompile_one(
                decomp,
                monitor,
                func,
                timeout,
                program,
                pcode,
                alloc_map=alloc_map,
                allocators=allocators,
            ),
        )

    results: dict[
        str,
        tuple[
            str,
            str | None,
            str,
            list[dict],
            dict | None,
            list[dict] | None,
            dict | None,
            list[dict],
        ],
    ] = {}
    try:
        if workers <= 1:
            with click.progressbar(
                functions, label="Decompiling", show_pos=True
            ) as bar:
                for func in bar:
                    try:
                        address, outcome = work(func)
                    except Exception as exc:
                        address = func.getEntryPoint().toString()
                        logger.warning(
                            "worker raised for %s",
                            address,
                            exc_info=True,
                        )
                        outcome = (
                            STATUS_FAILED,
                            f"worker exception: {exc}",
                            "",
                            [],
                            None,
                            None,
                            None,
                            [],
                            None,
                        )
                    results[address] = outcome
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_to_addr = {}
                for func in functions:
                    f = pool.submit(work, func)
                    future_to_addr[f] = func.getEntryPoint().toString()
                try:
                    with click.progressbar(
                        length=len(future_to_addr), label="Decompiling", show_pos=True
                    ) as bar:
                        for future in as_completed(future_to_addr):
                            try:
                                address, outcome = future.result()
                            except Exception as exc:
                                address = future_to_addr[future]
                                logger.warning(
                                    "worker future raised for %s",
                                    address,
                                    exc_info=True,
                                )
                                outcome = (
                                    STATUS_FAILED,
                                    f"worker exception: {exc}",
                                    "",
                                    [],
                                    None,
                                    None,
                                    None,
                                    [],
                                    None,
                                )
                            results[address] = outcome
                            bar.update(1)
                except (Exception, KeyboardInterrupt):
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise
    finally:
        for decomp in opened:
            decomp.dispose()
    return results
