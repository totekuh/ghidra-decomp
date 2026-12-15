"""Pure-dict wrapper resolution and detection (no live Ghidra objects)."""

from __future__ import annotations

import logging
from typing import Any

_log = logging.getLogger(__name__)


def build_wrapper_entries(
    all_pcode_calls: dict[str, list[dict[str, Any]]],
    wrapper_db: dict[str, dict[str, Any]],
    allocators: dict[str, dict[str, Any] | None],
) -> list[dict[str, Any]]:
    """Build alloc-map entries for calls to detected wrapper functions.

    Iterates serialized pcode calls per function.  For each call whose callee
    is in *wrapper_db* (but not directly in *allocators*), walks the wrapper
    chain to resolve size, and produces a new alloc-map entry.
    """
    entries: list[dict[str, Any]] = []
    for func_addr, calls in all_pcode_calls.items():
        for call in calls:
            callee = call.get("callee")
            if callee is None or callee in allocators or callee not in wrapper_db:
                continue

            call_args = call.get("args", [])
            chain: list[str] = []
            current_callee = callee
            current_args = call_args

            seen_callees: set[str] = set()
            while current_callee not in seen_callees:
                seen_callees.add(current_callee)
                info = wrapper_db.get(current_callee)
                if info is None:
                    break
                chain.append(current_callee)
                wrapper_spec = info["size_spec"]
                inner_chain = info["chain"]

                size_info = _resolve_call_args(current_args, wrapper_spec)
                if size_info is None:
                    _log.debug(
                        "wrapper arg mismatch for %s via %s, skipping",
                        callee,
                        current_callee,
                    )
                if size_info is not None and inner_chain:
                    final_allocator = inner_chain[-1]
                    if final_allocator in allocators:
                        entries.append(
                            {
                                "function": call.get("_function_name"),
                                "function_addr": func_addr,
                                "callee": callee,
                                "callee_addr": call.get("callee_addr"),
                                "call_seq": call.get("seq", -1),
                                **size_info,
                                "struct_type": None,
                                "unwrapped_via": " -> ".join(chain + inner_chain),
                                "stores": call.get("_stores", []),
                                "returns": {
                                    "output_vn": None,
                                    "passed_to": call.get("_passed_to", []),
                                    "returned": call.get("_returned", False),
                                },
                            }
                        )
                        break
                    next_callee = inner_chain[0]
                    if next_callee in wrapper_db:
                        next_args = _build_forwarded_args(
                            current_args, wrapper_db[current_callee]
                        )
                        if next_args is None:
                            break
                        current_callee = next_callee
                        current_args = next_args
                        continue
                break

    return entries


def _resolve_call_args(
    args: list[dict[str, Any]], spec: dict[str, Any]
) -> dict[str, Any] | None:
    """Resolve size from serialized call arguments and a size spec."""
    if "index" in spec:
        idx = spec["index"]
        if idx >= len(args):
            return None
        arg = args[idx]
        if "const" in arg:
            return {"size": arg["const"], "size_expr": "const", "size_vn": None}
        return {"size": None, "size_expr": "variable", "size_vn": arg.get("vn")}

    if "product" in spec:
        idx_a, idx_b = spec["product"]
        if idx_a >= len(args) or idx_b >= len(args):
            return None
        arg_a, arg_b = args[idx_a], args[idx_b]
        if "const" in arg_a and "const" in arg_b:
            return {
                "size": arg_a["const"] * arg_b["const"],
                "size_expr": "product",
                "size_vn": None,
            }
        return {"size": None, "size_expr": "variable", "size_vn": None}

    if "const_size" in spec:
        return {"size": spec["const_size"], "size_expr": "const", "size_vn": None}

    return None


def _build_forwarded_args(
    caller_args: list[dict[str, Any]], cand: dict[str, Any]
) -> list[dict[str, Any]] | None:
    """Build the argument list as the inner callee sees them."""
    param_mapping = cand.get("param_mapping")
    const_args = cand.get("const_args")
    num_args = cand.get("num_args")
    if param_mapping is not None and num_args is not None:
        inner_args: list[dict[str, Any]] = []
        for i in range(num_args):
            if i in param_mapping:
                outer_idx = param_mapping[i]
                if outer_idx < len(caller_args):
                    inner_args.append(caller_args[outer_idx])
                else:
                    return None
            elif const_args and i in const_args:
                inner_args.append({"const": const_args[i], "size": 0})
            else:
                return None
        return inner_args
    spec = cand.get("size_spec") or cand.get("inner_spec")
    if spec is None:
        return None
    if "index" in spec:
        idx = spec["index"]
        if idx >= len(caller_args):
            return None
        return [caller_args[idx]]
    if "product" in spec:
        idx_a, idx_b = spec["product"]
        if idx_a >= len(caller_args) or idx_b >= len(caller_args):
            return None
        return [caller_args[idx_a], caller_args[idx_b]]
    return None


def detect_wrappers_from_candidates(
    candidates: dict[str, dict[str, Any]],
    allocators: dict[str, dict[str, Any] | None],
) -> dict[str, dict[str, Any]]:
    """Iteratively detect wrappers from candidate data until no new wrappers found.

    Returns wrapper_db mapping function name to wrapper info.
    """
    wrapper_db: dict[str, dict[str, Any]] = {}

    changed = True
    while changed:
        changed = False
        for func_name, cand in candidates.items():
            if func_name in wrapper_db:
                continue
            # A candidate may carry several allocator call sites (a
            # multi-path wrapper); every site must derive the same size
            # spec or the function is not treated as a wrapper.
            call_records = cand.get("calls") or [cand]

            wrapper_spec: dict[str, Any] | None = None
            first_spec: dict[str, Any] | None = None
            chain_prefix: list[str] = []

            for record in call_records:
                callee = record["callee"]
                spec: dict[str, Any] | None = None
                if callee in allocators:
                    spec = allocators[callee]
                    record_chain = [callee]
                elif callee in wrapper_db:
                    w = wrapper_db[callee]
                    spec = w["size_spec"]
                    record_chain = [callee] + w["chain"]
                else:
                    wrapper_spec = None
                    break

                if spec is None:
                    wrapper_spec = None
                    break

                record_spec = _derive_wrapper_spec(record, spec)
                if record_spec is None:
                    wrapper_spec = None
                    break
                if wrapper_spec is None:
                    wrapper_spec = record_spec
                    first_spec = spec
                    chain_prefix = record_chain
                elif not _specs_equivalent(wrapper_spec, record_spec):
                    wrapper_spec = None
                    break

            if wrapper_spec is None or first_spec is None:
                continue

            wrapper_db[func_name] = {
                "inner_allocator": cand["callee"],
                "inner_spec": first_spec,
                "size_spec": wrapper_spec,
                "chain": chain_prefix,
            }
            changed = True

    return wrapper_db


def _derive_wrapper_spec(
    cand: dict[str, Any], inner_spec: dict[str, Any]
) -> dict[str, Any] | None:
    """Derive the wrapper's size spec from its candidate data and inner spec."""
    param_mapping = cand["param_mapping"]
    const_args = cand["const_args"]

    if "index" in inner_spec:
        idx = inner_spec["index"]
        if idx in param_mapping:
            return {"index": param_mapping[idx]}
        if idx in const_args:
            return {"const_size": const_args[idx]}
        return None

    if "product" in inner_spec:
        idx_a, idx_b = inner_spec["product"]
        a_param = param_mapping.get(idx_a)
        b_param = param_mapping.get(idx_b)
        a_const = const_args.get(idx_a)
        b_const = const_args.get(idx_b)

        if a_const == 1 and b_param is not None:
            return {"index": b_param}
        if b_const == 1 and a_param is not None:
            return {"index": a_param}
        if a_param is not None and b_param is not None:
            return {"product": [a_param, b_param]}
        if a_const is not None and b_const is not None:
            return {"const_size": a_const * b_const}
        return None

    return None


def _specs_equivalent(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two derived size specs describe the same sizing.

    Product specs compare order-insensitively: ``product(0, 1)`` and
    ``product(1, 0)`` both mean "the product of both params".
    """
    if a == b:
        return True
    if "product" in a and "product" in b:
        return sorted(a["product"]) == sorted(b["product"])
    if "const_size" in a and "const_size" in b:
        return bool(a["const_size"] == b["const_size"])
    return False
