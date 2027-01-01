"""Unit tests for the alloc-map builder, driven entirely with fakes.

Reuses the pcode-test fake infrastructure: FakeVarnode, FakeOp, etc.
No embedded Ghidra needed.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

# ── reuse pcode fakes ────────────────────────────────────────────────────
from test_pcode import (
    FakeOp,
    FakeVarnode,
    const,
    fake_func,
    fake_high_function,
    fake_program,
)

from ghidra_decomp.alloc_map import (
    ALLOC_MAP_SCHEMA_VERSION,
    DEFAULT_ALLOCATORS,
    build_alloc_entries,
    build_stack_alloc_entries,
    build_wrapper_candidate_from_ops,
    build_wrapper_entries,
    detect_wrappers_from_candidates,
    load_allocators,
    reset_size_mismatch_warnings,
    serialize_alloc_map,
)
from ghidra_decomp.pcode import VarnodeNamer

# ── helpers ──────────────────────────────────────────────────────────────


def _callee_addr(name="malloc", addr="00406230"):
    """Make a FakeVarnode for a CALL target address."""
    vn = FakeVarnode(int(addr, 16), size=4, space="ram", addr=addr)
    return vn


def _program_with_function(name, addr):
    """Return a fake program whose function manager resolves one function."""
    func_obj = SimpleNamespace(getName=lambda: name)
    return fake_program(functions={addr: func_obj})


def _build(ops, func_name="test_func", callee_name="malloc", callee_addr="00406230"):
    """Run build_alloc_entries with a standard setup."""
    hf = fake_high_function(ops)
    func = fake_func(name=func_name)
    program = _program_with_function(callee_name, callee_addr)
    namer = VarnodeNamer()
    # Pre-populate namer by walking ops (simulates serialization ordering)
    for op in ops:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)
    return build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)


# ── allocator catalogue ──────────────────────────────────────────────────


def test_default_allocators_complete():
    expected = {
        "malloc",
        "calloc",
        "realloc",
        "kmalloc",
        "kzalloc",
        "kcalloc",
        "devm_kmalloc",
        "devm_kzalloc",
        "devm_kcalloc",
        "alloc_skb",
        "strdup",
        "strndup",
        "valloc",
        "pvalloc",
    }
    assert expected <= set(DEFAULT_ALLOCATORS)


def test_load_allocators_no_config():
    result = load_allocators(None)
    assert result == DEFAULT_ALLOCATORS


def test_load_allocators_from_config(tmp_path):
    config = tmp_path / "alloc.json"
    config.write_text(json.dumps({"my_alloc": {"index": 0}}))
    result = load_allocators(config)
    assert "my_alloc" in result
    assert "malloc" in result  # defaults preserved


def test_load_allocators_config_overrides_default(tmp_path):
    config = tmp_path / "alloc.json"
    config.write_text(json.dumps({"malloc": {"index": 1}}))
    result = load_allocators(config)
    assert result["malloc"] == {"index": 1}


# ── size resolution ──────────────────────────────────────────────────────


def test_malloc_const_size():
    target = _callee_addr()
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(64)])
    entries = _build([call])

    assert len(entries) == 1
    e = entries[0]
    assert e["callee"] == "malloc"
    assert e["size"] == 64
    assert e["size_expr"] == "const"
    assert e["size_vn"] is None


def test_calloc_product():
    target = _callee_addr("calloc", "00406240")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(16), const(4)])
    entries = _build([call], callee_name="calloc", callee_addr="00406240")

    assert len(entries) == 1
    e = entries[0]
    assert e["callee"] == "calloc"
    assert e["size"] == 64
    assert e["size_expr"] == "product"


def test_variable_size():
    target = _callee_addr()
    size_vn = FakeVarnode(0x100, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, size_vn])
    entries = _build([call])

    assert len(entries) == 1
    e = entries[0]
    assert e["size"] is None
    assert e["size_expr"] == "variable"
    assert isinstance(e["size_vn"], str)


# ── store classification ─────────────────────────────────────────────────


def test_store_to_field():
    """CALL → COPY → PTRADD → STORE traces a struct field store."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(64)])

    copied = FakeVarnode(0x201)
    copy = FakeOp("COPY", copied, [alloc_out])

    struct_ptr = FakeVarnode(0x300, space="register")
    ptradd_out = FakeVarnode(0x301)
    ptradd = FakeOp("PTRADD", ptradd_out, [struct_ptr, const(32), const(1)])

    space_id = FakeVarnode(0x1B0, size=4, space="const", const=True)
    store = FakeOp("STORE", None, [space_id, ptradd_out, copied])

    entries = _build([call, copy, ptradd, store])
    assert len(entries) == 1
    assert len(entries[0]["stores"]) == 1
    s = entries[0]["stores"][0]
    assert s["kind"] == "field"
    assert s["field_offset"] == 32


def test_store_to_global():
    """CALL → STORE to a ram-space address is a global store."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(256)])

    global_addr = FakeVarnode(0x601000, space="ram", addr="00601000")
    space_id = FakeVarnode(0x1B0, size=4, space="const", const=True)
    store = FakeOp("STORE", None, [space_id, global_addr, alloc_out])

    entries = _build([call, store])
    assert len(entries) == 1
    assert len(entries[0]["stores"]) == 1
    s = entries[0]["stores"][0]
    assert s["kind"] == "global"


# ── forward flow ─────────────────────────────────────────────────────────


def test_passed_to_call():
    """Alloc result passed as arg to a subsequent CALL."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(64)])

    use_target = _callee_addr("use_buffer", "00407000")
    fake_program(functions={"00407000": SimpleNamespace(getName=lambda: "use_buffer")})
    use_call = FakeOp("CALL", FakeVarnode(0x999), [use_target, alloc_out, const(10)])

    # Build manually to use the multi-function program
    hf = fake_high_function([call, use_call])
    func = fake_func(name="test_func")
    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00407000": SimpleNamespace(getName=lambda: "use_buffer"),
        }
    )
    namer = VarnodeNamer()
    for op in [call, use_call]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    entries = build_alloc_entries(
        hf, func, program, namer, DEFAULT_ALLOCATORS, [call, use_call]
    )
    assert len(entries) == 1
    assert len(entries[0]["returns"]["passed_to"]) >= 1
    pt = entries[0]["returns"]["passed_to"][0]
    assert pt["callee"] == "use_buffer"
    assert pt["arg_index"] == 0


def test_returned():
    """Alloc result reaching RETURN is tracked."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(64)])

    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    entries = _build([call, ret])
    assert len(entries) == 1
    assert entries[0]["returns"]["returned"] is True


# ── filtering ────────────────────────────────────────────────────────────


def test_non_allocator_ignored():
    """A CALL to printf produces no alloc map entry."""
    target = _callee_addr("printf", "00405000")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(0)])
    entries = _build([call], callee_name="printf", callee_addr="00405000")
    assert entries == []


def test_non_catalog_callee_skipped():
    """A callee not in catalog produces no entry, even if name contains 'alloc'."""
    target = _callee_addr("custom_alloc_buffer", "00408000")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(128)])

    hf = fake_high_function([call])
    func = fake_func(name="test_func")
    program = fake_program(
        functions={"00408000": SimpleNamespace(getName=lambda: "custom_alloc_buffer")}
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    for inp in call.getInputs():
        if not inp.isConstant():
            namer.id_for(inp)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert entries == []


def test_no_allocs_empty():
    """Function with no allocator calls produces empty list."""
    target = _callee_addr("printf", "00405000")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(0)])
    entries = _build([call], callee_name="printf", callee_addr="00405000")
    assert entries == []


def test_multiple_allocs():
    """Two malloc calls in one function produce two entries."""
    target1 = _callee_addr()
    out1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", out1, [target1, const(64)])

    target2 = _callee_addr()
    out2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", out2, [target2, const(128)])

    entries = _build([call1, call2])
    assert len(entries) == 2
    sizes = {e["size"] for e in entries}
    assert sizes == {64, 128}


# ── positive edge cases ──────────────────────────────────────────────────


def test_zero_size_malloc():
    """malloc(0) is a valid allocation — should produce an entry with size=0."""
    target = _callee_addr()
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(0)])
    entries = _build([call])

    assert len(entries) == 1
    e = entries[0]
    assert e["size"] == 0
    assert e["size_expr"] == "const"


def test_chained_malloc_then_realloc():
    """malloc followed by realloc in the same function → two entries."""
    malloc_target = _callee_addr("malloc", "00406230")
    realloc_target = _callee_addr("realloc", "00406240")
    p1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", p1, [malloc_target, const(16)])

    p2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", p2, [realloc_target, p1, const(256)])

    hf = fake_high_function([call1, call2])
    func = fake_func(name="alloc_chain")
    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00406240": SimpleNamespace(getName=lambda: "realloc"),
        }
    )
    namer = VarnodeNamer()
    for op in [call1, call2]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    entries = build_alloc_entries(
        hf, func, program, namer, DEFAULT_ALLOCATORS, [call1, call2]
    )
    assert len(entries) == 2
    callees = [e["callee"] for e in entries]
    assert "malloc" in callees
    assert "realloc" in callees
    malloc_entry = next(e for e in entries if e["callee"] == "malloc")
    assert malloc_entry["size"] == 16
    realloc_entry = next(e for e in entries if e["callee"] == "realloc")
    assert realloc_entry["size"] == 256


def test_alloc_through_cast():
    """CALL → CAST → STORE: alloc result flows through a CAST op."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(64)])

    casted = FakeVarnode(0x201)
    cast = FakeOp("CAST", casted, [alloc_out])

    struct_ptr = FakeVarnode(0x300, space="register")
    ptradd_out = FakeVarnode(0x301)
    ptradd = FakeOp("PTRADD", ptradd_out, [struct_ptr, const(8), const(1)])

    space_id = FakeVarnode(0x1B0, size=4, space="const", const=True)
    store = FakeOp("STORE", None, [space_id, ptradd_out, casted])

    entries = _build([call, cast, ptradd, store])
    assert len(entries) == 1
    assert len(entries[0]["stores"]) == 1
    assert entries[0]["stores"][0]["kind"] == "field"


def test_alloc_through_int_add():
    """CALL → INT_ADD → STORE: pointer arithmetic before store."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(128)])

    added = FakeVarnode(0x201)
    add = FakeOp("INT_ADD", added, [alloc_out, const(16)])

    global_addr = FakeVarnode(0x601000, space="ram", addr="00601000")
    space_id = FakeVarnode(0x1B0, size=4, space="const", const=True)
    store = FakeOp("STORE", None, [space_id, global_addr, added])

    entries = _build([call, add, store])
    assert len(entries) == 1
    assert len(entries[0]["stores"]) == 1


def test_alloc_passed_to_two_consumers():
    """Alloc result forwarded to two different calls (fan-out)."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(300)])

    consume_target = _callee_addr("consume", "00407000")
    consume_call = FakeOp("CALL", FakeVarnode(0x900), [consume_target, alloc_out])

    memset_target = _callee_addr("memset_fake", "00407100")
    memset_call = FakeOp(
        "CALL", FakeVarnode(0x901), [memset_target, alloc_out, const(0), const(300)]
    )

    hf = fake_high_function([call, consume_call, memset_call])
    func = fake_func(name="alloc_fanout")
    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00407000": SimpleNamespace(getName=lambda: "consume"),
            "00407100": SimpleNamespace(getName=lambda: "memset_fake"),
        }
    )
    namer = VarnodeNamer()
    for op in [call, consume_call, memset_call]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    entries = build_alloc_entries(
        hf, func, program, namer, DEFAULT_ALLOCATORS, [call, consume_call, memset_call]
    )
    assert len(entries) == 1
    passed = entries[0]["returns"]["passed_to"]
    callee_names = {pt["callee"] for pt in passed}
    assert "consume" in callee_names
    assert "memset_fake" in callee_names


def test_alloc_store_and_passed_to_same_entry():
    """Alloc result stored to field AND passed to a call in the same function."""
    target = _callee_addr()
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [target, const(512)])

    # Store to struct field
    copied = FakeVarnode(0x201)
    copy = FakeOp("COPY", copied, [alloc_out])
    struct_ptr = FakeVarnode(0x300, space="register")
    ptradd_out = FakeVarnode(0x301)
    ptradd = FakeOp("PTRADD", ptradd_out, [struct_ptr, const(32), const(1)])
    space_id = FakeVarnode(0x1B0, size=4, space="const", const=True)
    store = FakeOp("STORE", None, [space_id, ptradd_out, copied])

    # Also passed to memset_fake
    memset_target = _callee_addr("memset_fake", "00407100")
    memset_call = FakeOp(
        "CALL", FakeVarnode(0x901), [memset_target, copied, const(0), const(512)]
    )

    hf = fake_high_function([call, copy, ptradd, store, memset_call])
    func = fake_func(name="alloc_via_local")
    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00407100": SimpleNamespace(getName=lambda: "memset_fake"),
        }
    )
    namer = VarnodeNamer()
    for op in [call, copy, ptradd, store, memset_call]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    entries = build_alloc_entries(
        hf,
        func,
        program,
        namer,
        DEFAULT_ALLOCATORS,
        [call, copy, ptradd, store, memset_call],
    )
    assert len(entries) == 1
    assert entries[0]["stores"], "expected a field store"
    assert entries[0]["returns"]["passed_to"], "expected a passed_to entry"


def test_kernel_allocator_kzalloc():
    """kzalloc(size, flags) — size at arg 0, flags at arg 1."""
    target = _callee_addr("kzalloc", "00406300")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(4096), const(0xCC0)])

    hf = fake_high_function([call])
    func = fake_func(name="kern_init")
    program = fake_program(
        functions={
            "00406300": SimpleNamespace(getName=lambda: "kzalloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    e = entries[0]
    assert e["callee"] == "kzalloc"
    assert e["size"] == 4096
    assert e["size_expr"] == "const"


def test_devm_kmalloc_size_at_arg1():
    """devm_kmalloc(dev, size, flags) — size is arg 1, not arg 0."""
    target = _callee_addr("devm_kmalloc", "00406400")
    dev_vn = FakeVarnode(0x100, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, dev_vn, const(256), const(0xCC0)])

    hf = fake_high_function([call])
    func = fake_func(name="probe")
    program = fake_program(
        functions={
            "00406400": SimpleNamespace(getName=lambda: "devm_kmalloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(dev_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["size"] == 256
    assert entries[0]["size_expr"] == "const"


def test_kcalloc_product_with_flags():
    """kcalloc(count, size, flags) — product of args 0 and 1."""
    target = _callee_addr("kcalloc", "00406500")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(10), const(32), const(0xCC0)])

    hf = fake_high_function([call])
    func = fake_func(name="kern_alloc")
    program = fake_program(
        functions={
            "00406500": SimpleNamespace(getName=lambda: "kcalloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["size"] == 320
    assert entries[0]["size_expr"] == "product"


def test_calloc_one_variable_arg_is_variable():
    """calloc(var, 4) — one variable arg makes the whole size variable."""
    target = _callee_addr("calloc", "00406240")
    count_vn = FakeVarnode(0x100, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, count_vn, const(4)])

    hf = fake_high_function([call])
    func = fake_func(name="dyn_calloc")
    program = fake_program(
        functions={
            "00406240": SimpleNamespace(getName=lambda: "calloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(count_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["size"] is None
    assert entries[0]["size_expr"] == "variable"


# ── negative cases ───────────────────────────────────────────────────────


def test_free_not_treated_as_allocator():
    """free() must not produce an entry even though it takes a pointer."""
    target = _callee_addr("free", "00405100")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, FakeVarnode(0x100, space="register")])

    hf = fake_high_function([call])
    func = fake_func(name="cleanup")
    program = fake_program(
        functions={
            "00405100": SimpleNamespace(getName=lambda: "free"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert entries == []


def test_memcpy_not_treated_as_allocator():
    """memcpy must not match the alloc heuristic."""
    target = _callee_addr("memcpy", "00405200")
    output = FakeVarnode(0x200)
    call = FakeOp(
        "CALL",
        output,
        [
            target,
            FakeVarnode(0x100, space="register"),
            FakeVarnode(0x101, space="register"),
            const(64),
        ],
    )

    hf = fake_high_function([call])
    func = fake_func(name="copier")
    program = fake_program(
        functions={
            "00405200": SimpleNamespace(getName=lambda: "memcpy"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert entries == []


def test_dealloc_not_treated_as_allocator():
    """'dealloc' is not in the catalog — no entry produced."""
    target = _callee_addr("dealloc", "00405300")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, FakeVarnode(0x100, space="register")])

    hf = fake_high_function([call])
    func = fake_func(name="cleanup2")
    program = fake_program(
        functions={
            "00405300": SimpleNamespace(getName=lambda: "dealloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert entries == []


def test_unresolved_callee_produces_no_entry():
    """CALL with no resolved callee name → no entry (can't match allocator list)."""
    target = _callee_addr("malloc", "00406230")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(64)])

    hf = fake_high_function([call])
    func = fake_func(name="test_func")
    # Empty function manager — callee name won't resolve
    program = fake_program(functions={})
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert entries == []


def test_mixed_alloc_and_non_alloc_calls():
    """Only the malloc call produces an entry; printf and free do not."""
    malloc_target = _callee_addr("malloc", "00406230")
    printf_target = _callee_addr("printf", "00405000")
    free_target = _callee_addr("free", "00405100")

    out1 = FakeVarnode(0x200)
    call_malloc = FakeOp("CALL", out1, [malloc_target, const(64)])
    out2 = FakeVarnode(0x201)
    call_printf = FakeOp("CALL", out2, [printf_target, const(0)])
    out3 = FakeVarnode(0x202)
    call_free = FakeOp("CALL", out3, [free_target, out1])

    hf = fake_high_function([call_malloc, call_printf, call_free])
    func = fake_func(name="mixed")
    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00405000": SimpleNamespace(getName=lambda: "printf"),
            "00405100": SimpleNamespace(getName=lambda: "free"),
        }
    )
    namer = VarnodeNamer()
    for op in [call_malloc, call_printf, call_free]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    entries = build_alloc_entries(
        hf,
        func,
        program,
        namer,
        DEFAULT_ALLOCATORS,
        [call_malloc, call_printf, call_free],
    )
    assert len(entries) == 1
    assert entries[0]["callee"] == "malloc"


def test_empty_ops_list():
    """Empty function (no ops at all) → empty entries."""
    hf = fake_high_function([])
    func = fake_func(name="empty")
    program = fake_program()
    namer = VarnodeNamer()
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [])
    assert entries == []


def test_strdup_produces_entry_with_null_size():
    """strdup has no explicit size arg → size=None, size_expr=unknown."""
    target = _callee_addr("strdup", "00406600")
    str_vn = FakeVarnode(0x100, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, str_vn])

    hf = fake_high_function([call])
    func = fake_func(name="dup_str")
    program = fake_program(
        functions={
            "00406600": SimpleNamespace(getName=lambda: "strdup"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(str_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["callee"] == "strdup"
    assert entries[0]["size"] is None
    assert entries[0]["size_expr"] == "unknown"


def test_realloc_size_at_index_1():
    """realloc(ptr, size) — ptr is arg 0, size is arg 1."""
    target = _callee_addr("realloc", "00406240")
    old_ptr = FakeVarnode(0x100, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, old_ptr, const(1024)])

    hf = fake_high_function([call])
    func = fake_func(name="grow_buf")
    program = fake_program(
        functions={
            "00406240": SimpleNamespace(getName=lambda: "realloc"),
        }
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(old_ptr)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["size"] == 1024
    assert entries[0]["size_expr"] == "const"


# ── serialization ────────────────────────────────────────────────────────


def test_serialize_alloc_map_envelope():
    entries = [{"function": "foo", "callee": "malloc"}]
    result = serialize_alloc_map(entries)
    assert result["schema_version"] == ALLOC_MAP_SCHEMA_VERSION
    assert result["entries"] == entries


def test_serialize_alloc_map_empty():
    result = serialize_alloc_map([])
    assert result["schema_version"] == ALLOC_MAP_SCHEMA_VERSION
    assert result["entries"] == []


# ── wrapper detection ───────────────────────────────────────────────────


def _build_wrapper(
    ops,
    func_name="safe_malloc",
    callee_name="calloc",
    callee_addr="00406240",
    extra_functions=None,
):
    """Build alloc entries + detect wrapper info for a wrapper function."""
    hf = fake_high_function(ops)
    func = fake_func(name=func_name)
    functions = {callee_addr: SimpleNamespace(getName=lambda n=callee_name: n)}
    if extra_functions:
        functions.update(extra_functions)
    program = fake_program(functions=functions)
    namer = VarnodeNamer()
    for op in ops:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)
    cand = build_wrapper_candidate_from_ops(ops, program)
    wrapper = None
    if cand is not None:
        db = detect_wrappers_from_candidates({func_name: cand}, DEFAULT_ALLOCATORS)
        wrapper = db.get(func_name)
    return entries, wrapper


def test_detect_wrapper_simple():
    """safe_malloc(n) calling calloc(1, n) and returning is a wrapper."""
    param_n = FakeVarnode(0x100, space="register")  # function param, no def
    calloc_target = _callee_addr("calloc", "00406240")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [calloc_target, const(1), param_n])
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    entries, wrapper = _build_wrapper([call, ret])
    assert len(entries) == 1
    assert wrapper is not None
    assert wrapper["inner_allocator"] == "calloc"
    assert wrapper["size_spec"] == {"index": 0}
    assert wrapper["chain"] == ["calloc"]


def test_detect_wrapper_malloc():
    """safe_malloc(n) calling malloc(n) is a wrapper with index 0."""
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [malloc_target, param_n])
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper(
        [call, ret], callee_name="malloc", callee_addr="00406230"
    )
    assert wrapper is not None
    assert wrapper["inner_allocator"] == "malloc"
    assert wrapper["size_spec"] == {"index": 0}


def test_detect_wrapper_calloc_passthrough():
    """safe_calloc(count, size) calling calloc(count, size) is a product wrapper."""
    param_count = FakeVarnode(0x100, space="register")
    param_size = FakeVarnode(0x101, space="register")
    calloc_target = _callee_addr("calloc", "00406240")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [calloc_target, param_count, param_size])
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper([call, ret])
    assert wrapper is not None
    assert wrapper["size_spec"] == {"product": [0, 1]}


def test_detect_wrapper_copy_chain():
    """Wrapper with COPY between param and calloc arg still detects."""
    param_n = FakeVarnode(0x100, space="register")
    copied = FakeVarnode(0x101)
    copy_op = FakeOp("COPY", copied, [param_n])
    calloc_target = _callee_addr("calloc", "00406240")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [calloc_target, const(1), copied])
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper([copy_op, call, ret])
    assert wrapper is not None
    assert wrapper["size_spec"] == {"index": 0}


def test_wrapper_stores_size_through_output_still_detected():
    """A debug allocator that writes the size to a header (``*p = size``) is a wrapper.

    The alloc output is the STORE *address*, not the stored value, so the pointer
    does not escape.  Mirrors curl_dbg_malloc's ``*psVar2 = wantedsize``.
    """
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [malloc_target, param_n])
    store = FakeOp("STORE", None, [const(0), alloc_out, param_n])  # *out = size
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper(
        [call, store, ret], callee_name="malloc", callee_addr="00406230"
    )
    assert wrapper is not None
    assert wrapper["size_spec"] == {"index": 0}


def test_wrapper_stores_pointer_to_global_still_detected():
    """Recording the result pointer in a static/global table does not disqualify.

    The pointer is the STORE value but the destination is ram (allocator
    bookkeeping, e.g. a debug table), not a caller-visible location.
    """
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    alloc_out = FakeVarnode(0x200)
    global_slot = FakeVarnode(0xDEAD, space="ram", addr="0000dead")
    call = FakeOp("CALL", alloc_out, [malloc_target, param_n])
    store = FakeOp("STORE", None, [const(0), global_slot, alloc_out])  # table = p
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper(
        [call, store, ret], callee_name="malloc", callee_addr="00406230"
    )
    assert wrapper is not None
    assert wrapper["size_spec"] == {"index": 0}


def test_not_wrapper_pointer_escapes_to_param():
    """``*out_param = p`` is a genuine escape, so the function is not a wrapper."""
    param_n = FakeVarnode(0x100, space="register")
    out_param = FakeVarnode(0x104, space="register")  # the &dest argument
    malloc_target = _callee_addr("malloc", "00406230")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [malloc_target, param_n])
    store = FakeOp("STORE", None, [const(0), out_param, alloc_out])  # *out_param = p
    ret = FakeOp("RETURN", None, [const(0), alloc_out])

    _entries, wrapper = _build_wrapper(
        [call, store, ret], callee_name="malloc", callee_addr="00406230"
    )
    assert wrapper is None


def _namer_for(ops):
    namer = VarnodeNamer()
    for op in ops:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)
    return namer


def _multi_program():
    return fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00406240": SimpleNamespace(getName=lambda: "calloc"),
        }
    )


def test_two_path_wrapper_detected():
    """Branch around two wrappers with the same size param → wrapper (opt_malloc shape)."""
    param_n = FakeVarnode(0x100, space="register")
    calloc_target = _callee_addr("calloc", "00406240")
    malloc_target = _callee_addr("malloc", "00406230")
    out1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", out1, [calloc_target, const(1), param_n])
    out2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", out2, [malloc_target, param_n])
    merged = FakeVarnode(0x400)
    phi = FakeOp("MULTIEQUAL", merged, [out1, out2])
    ret = FakeOp("RETURN", None, [const(0), merged])
    ops = [call1, call2, phi, ret]

    program = _multi_program()
    cand = build_wrapper_candidate_from_ops(ops, program)
    assert cand is not None
    assert len(cand["calls"]) == 2

    db = detect_wrappers_from_candidates({"two_path_alloc": cand}, DEFAULT_ALLOCATORS)
    w = db["two_path_alloc"]
    assert w["size_spec"] == {"index": 0}
    assert w["chain"][0] == "calloc"
    assert w["chain"][-1] == "calloc"


def test_same_size_fallback_is_wrapper():
    """Two same-allocator calls with the same size param is a wrapper."""
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    out1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", out1, [malloc_target, param_n])
    ret1 = FakeOp("RETURN", None, [const(0), out1])
    out2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", out2, [malloc_target, param_n])
    ret2 = FakeOp("RETURN", None, [const(0), out2])
    ops = [call1, ret1, call2, ret2]

    program = _program_with_function("malloc", "00406230")
    cand = build_wrapper_candidate_from_ops(ops, program)
    assert cand is not None

    db = detect_wrappers_from_candidates({"fallback_alloc": cand}, DEFAULT_ALLOCATORS)
    assert db["fallback_alloc"]["size_spec"] == {"index": 0}


def test_not_wrapper_fallback_arithmetic():
    """Second call sizes with arithmetic (n/2) — rejected (tricky_alloc shape)."""
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    out1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", out1, [malloc_target, param_n])
    ret1 = FakeOp("RETURN", None, [const(0), out1])
    n_half = FakeVarnode(0x400)
    div = FakeOp("INT_DIV", n_half, [param_n, const(2)])
    out2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", out2, [malloc_target, n_half])
    ret2 = FakeOp("RETURN", None, [const(0), out2])
    ops = [call1, ret1, div, call2, ret2]

    program = _program_with_function("malloc", "00406230")
    cand = build_wrapper_candidate_from_ops(ops, program)
    db = detect_wrappers_from_candidates({"tricky_alloc": cand}, DEFAULT_ALLOCATORS)
    assert "tricky_alloc" not in db


def test_not_wrapper_different_size_params():
    """Two calls with different size params — rejected (sizes disagree)."""
    param_n = FakeVarnode(0x100, space="register")
    param_m = FakeVarnode(0x110, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    out1 = FakeVarnode(0x200)
    call1 = FakeOp("CALL", out1, [malloc_target, param_n])
    ret1 = FakeOp("RETURN", None, [const(0), out1])
    out2 = FakeVarnode(0x300)
    call2 = FakeOp("CALL", out2, [malloc_target, param_m])
    ret2 = FakeOp("RETURN", None, [const(0), out2])
    ops = [call1, ret1, call2, ret2]

    program = _program_with_function("malloc", "00406230")
    cand = build_wrapper_candidate_from_ops(ops, program)
    db = detect_wrappers_from_candidates({"pick_alloc": cand}, DEFAULT_ALLOCATORS)
    assert "pick_alloc" not in db


def test_two_path_wrapper_resolves_call_site():
    """End to end: wrapper_db from a two-path wrapper resolves a caller's site."""
    # Inner wrappers: safe_malloc -> calloc, logged_malloc -> malloc
    param_n = FakeVarnode(0x100, space="register")
    calloc_target = _callee_addr("calloc", "00406240")
    malloc_target = _callee_addr("malloc", "00406230")

    safe_out = FakeVarnode(0x200)
    safe_call = FakeOp("CALL", safe_out, [calloc_target, const(1), param_n])
    safe_ret = FakeOp("RETURN", None, [const(0), safe_out])
    logged_out = FakeVarnode(0x300)
    logged_call = FakeOp("CALL", logged_out, [malloc_target, param_n])
    logged_ret = FakeOp("RETURN", None, [const(0), logged_out])

    two_out = FakeVarnode(0x400)
    two_call1 = FakeOp(
        "CALL", two_out, [_callee_addr("safe_malloc", "00408001"), param_n]
    )
    two_ret1 = FakeOp("RETURN", None, [const(0), two_out])
    two_out2 = FakeVarnode(0x401)
    two_call2 = FakeOp(
        "CALL", two_out2, [_callee_addr("logged_malloc", "00408002"), param_n]
    )
    two_ret2 = FakeOp("RETURN", None, [const(0), two_out2])

    program = fake_program(
        functions={
            "00406230": SimpleNamespace(getName=lambda: "malloc"),
            "00406240": SimpleNamespace(getName=lambda: "calloc"),
            "00408001": SimpleNamespace(getName=lambda: "safe_malloc"),
            "00408002": SimpleNamespace(getName=lambda: "logged_malloc"),
            "00408003": SimpleNamespace(getName=lambda: "two_path_alloc"),
        }
    )

    candidates = {}
    for name, ops in (
        ("safe_malloc", [safe_call, safe_ret]),
        ("logged_malloc", [logged_call, logged_ret]),
        ("two_path_alloc", [two_call1, two_ret1, two_call2, two_ret2]),
    ):
        cand = build_wrapper_candidate_from_ops(ops, program)
        if cand is not None:
            candidates[name] = cand

    db = detect_wrappers_from_candidates(candidates, DEFAULT_ALLOCATORS)
    assert "safe_malloc" in db
    assert "logged_malloc" in db
    assert "two_path_alloc" in db

    caller_calls = {
        "00600000": [
            _make_pcode_call(
                "two_path_alloc",
                "00408003",
                [{"const": 200, "size": 4}],
                function_name="use_two_path",
            ),
        ]
    }
    entries = build_wrapper_entries(caller_calls, db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    e = entries[0]
    assert e["callee"] == "two_path_alloc"
    assert e["size"] == 200
    assert e["size_expr"] == "const"
    assert e["unwrapped_via"] == "two_path_alloc -> safe_malloc -> calloc"


def test_not_wrapper_no_return():
    """Alloc result neither returned nor stored → not a wrapper."""
    param_n = FakeVarnode(0x100, space="register")
    malloc_target = _callee_addr("malloc", "00406230")
    alloc_out = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_out, [malloc_target, param_n])
    ret = FakeOp("RETURN", None, [const(0)])

    _entries, wrapper = _build_wrapper(
        [call, ret], callee_name="malloc", callee_addr="00406230"
    )
    assert wrapper is None


# ── wrapper resolution (post-pass via serialized pcode calls) ─────────


def _make_pcode_call(callee, callee_addr, args, seq=1, function_name="caller"):
    """Build a serialized pcode call dict matching analysis.py _calls() format."""
    return {
        "seq": seq,
        "op": "CALL",
        "callee": callee,
        "callee_addr": callee_addr,
        "has_no_return": False,
        "args": args,
        "arg_types": [None] * len(args),
        "return_type": None,
        "_function_name": function_name,
    }


def test_build_wrapper_entries_const():
    """Call to safe_malloc(256) resolves to size=256 through wrapper."""
    calls = {
        "00500000": [
            _make_pcode_call(
                "safe_malloc",
                "00400100",
                [{"const": 256, "size": 4}],
                function_name="use_buffer",
            ),
        ]
    }
    wrapper_db = {
        "safe_malloc": {
            "inner_allocator": "calloc",
            "inner_spec": {"product": [0, 1]},
            "size_spec": {"index": 0},
            "chain": ["calloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    assert entries[0]["size"] == 256
    assert entries[0]["size_expr"] == "const"
    assert entries[0]["unwrapped_via"] == "safe_malloc -> calloc"
    assert entries[0]["function"] == "use_buffer"
    assert entries[0]["function_addr"] == "00500000"


def test_build_wrapper_entries_variable():
    """Call to safe_malloc(len) resolves to variable size through wrapper."""
    calls = {
        "00500100": [
            _make_pcode_call(
                "safe_malloc",
                "00400100",
                [{"vn": "v5", "size": 4, "space": "register"}],
                function_name="copy_data",
            ),
        ]
    }
    wrapper_db = {
        "safe_malloc": {
            "inner_allocator": "calloc",
            "inner_spec": {"product": [0, 1]},
            "size_spec": {"index": 0},
            "chain": ["calloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    assert entries[0]["size"] is None
    assert entries[0]["size_expr"] == "variable"
    assert entries[0]["size_vn"] == "v5"
    assert entries[0]["unwrapped_via"] == "safe_malloc -> calloc"


def test_build_wrapper_entries_chain():
    """opt_malloc(128) -> safe_malloc -> calloc resolves through 2-level chain."""
    calls = {
        "00500200": [
            _make_pcode_call(
                "opt_malloc",
                "00400200",
                [{"const": 128, "size": 4}],
                function_name="use_opt",
            ),
        ]
    }
    wrapper_db = {
        "opt_malloc": {
            "inner_allocator": "safe_malloc",
            "inner_spec": None,
            "size_spec": {"index": 0},
            "chain": ["safe_malloc"],
        },
        "safe_malloc": {
            "inner_allocator": "calloc",
            "inner_spec": {"product": [0, 1]},
            "size_spec": {"index": 0},
            "chain": ["calloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    assert entries[0]["size"] == 128
    assert entries[0]["size_expr"] == "const"
    assert entries[0]["unwrapped_via"] == "opt_malloc -> safe_malloc -> calloc"


def test_build_wrapper_entries_product():
    """safe_calloc(10, 4) resolves to size=40, product."""
    calls = {
        "00500300": [
            _make_pcode_call(
                "safe_calloc",
                "00400300",
                [{"const": 10, "size": 4}, {"const": 4, "size": 4}],
                function_name="use_safe_calloc",
            ),
        ]
    }
    wrapper_db = {
        "safe_calloc": {
            "inner_allocator": "calloc",
            "inner_spec": {"product": [0, 1]},
            "size_spec": {"product": [0, 1]},
            "chain": ["calloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    assert entries[0]["size"] == 40
    assert entries[0]["size_expr"] == "product"
    assert entries[0]["unwrapped_via"] == "safe_calloc -> calloc"


def test_build_wrapper_entries_catalog_callee_skipped():
    """Direct malloc calls don't produce wrapper entries."""
    calls = {
        "00500000": [
            _make_pcode_call(
                "malloc",
                "00406230",
                [{"const": 64, "size": 4}],
                function_name="test_func",
            ),
        ]
    }
    entries = build_wrapper_entries(calls, {}, DEFAULT_ALLOCATORS)
    assert entries == []


def test_build_wrapper_entries_no_match():
    """Calls to functions not in wrapper_db produce nothing."""
    calls = {
        "00500000": [
            _make_pcode_call(
                "tricky_alloc",
                "00400500",
                [{"const": 512, "size": 4}],
                function_name="caller",
            ),
        ]
    }
    entries = build_wrapper_entries(calls, {}, DEFAULT_ALLOCATORS)
    assert entries == []


def test_build_wrapper_entries_5_levels():
    """5-level chain: w5 -> w4 -> w3 -> w2 -> w1 -> malloc. Must resolve."""
    calls = {
        "00500000": [
            _make_pcode_call(
                "w5_alloc",
                "00400600",
                [{"const": 77, "size": 4}],
                function_name="caller",
            ),
        ]
    }
    wrapper_db = {}
    for i in range(5, 0, -1):
        name = f"w{i}_alloc"
        inner = f"w{i - 1}_alloc" if i > 1 else "malloc"
        wrapper_db[name] = {
            "inner_allocator": inner,
            "inner_spec": {"index": 0} if inner == "malloc" else None,
            "size_spec": {"index": 0},
            "chain": [inner],
        }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    assert entries[0]["size"] == 77
    assert entries[0]["size_expr"] == "const"
    assert (
        entries[0]["unwrapped_via"]
        == "w5_alloc -> w4_alloc -> w3_alloc -> w2_alloc -> w1_alloc -> malloc"
    )


def test_build_wrapper_entries_cycle_safe():
    """Cycle: a -> b -> a. Must not loop forever."""
    calls = {
        "00500000": [
            _make_pcode_call(
                "a_alloc",
                "00400700",
                [{"const": 10, "size": 4}],
                function_name="caller",
            ),
        ]
    }
    wrapper_db = {
        "a_alloc": {
            "inner_allocator": "b_alloc",
            "inner_spec": None,
            "size_spec": {"index": 0},
            "chain": ["b_alloc"],
        },
        "b_alloc": {
            "inner_allocator": "a_alloc",
            "inner_spec": None,
            "size_spec": {"index": 0},
            "chain": ["a_alloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert entries == []


def test_build_wrapper_entries_includes_function_metadata():
    """Wrapper entries carry correct function/callee/addr metadata."""
    calls = {
        "00600000": [
            _make_pcode_call(
                "safe_malloc",
                "00400100",
                [{"const": 32, "size": 4}],
                seq=42,
                function_name="my_init",
            ),
        ]
    }
    wrapper_db = {
        "safe_malloc": {
            "inner_allocator": "calloc",
            "inner_spec": {"product": [0, 1]},
            "size_spec": {"index": 0},
            "chain": ["calloc"],
        },
    }
    entries = build_wrapper_entries(calls, wrapper_db, DEFAULT_ALLOCATORS)
    assert len(entries) == 1
    e = entries[0]
    assert e["function"] == "my_init"
    assert e["function_addr"] == "00600000"
    assert e["callee"] == "safe_malloc"
    assert e["callee_addr"] == "00400100"
    assert e["call_seq"] == 42


def test_catalog_has_alloc_etherdev_mqs():
    """alloc_etherdev_mqs is in the catalog with size at arg 0."""
    assert "alloc_etherdev_mqs" in DEFAULT_ALLOCATORS
    assert DEFAULT_ALLOCATORS["alloc_etherdev_mqs"] == {"index": 0}


# ── warning-on-degraded-data tests ──────────────────────────────────────

import logging


def test_null_seqnum_on_alloc_call_logs_warning(caplog):
    """A CALL op with broken getSeqnum() still produces an entry with call_seq=-1."""
    target = _callee_addr()
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(64)])

    # Build namer first (needs working getSeqnum), then break it
    hf = fake_high_function([call])
    func = fake_func(name="test_func")
    program = _program_with_function("malloc", "00406230")
    namer = VarnodeNamer()
    for op in [call]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)

    # Return None — _varnode_key handles None gracefully (def_time=-1),
    # but builder's op.getSeqnum().getTime() will AttributeError on None.getTime()
    call.getSeqnum = lambda: None

    with caplog.at_level(logging.WARNING, logger="ghidra_decomp.alloc_map.builder"):
        entries = build_alloc_entries(
            hf, func, program, namer, DEFAULT_ALLOCATORS, [call]
        )

    assert len(entries) == 1
    assert entries[0]["call_seq"] == -1
    assert any(
        "seqnum" in r.message and r.levelno >= logging.WARNING for r in caplog.records
    )


def test_broken_callee_address_logs_warning(caplog):
    """A CALL target whose getAddress() raises still returns (None, None)."""
    target = FakeVarnode(0x100, size=4, space="ram", addr="00406230")
    target.getAddress = lambda: (_ for _ in ()).throw(AttributeError("java null"))
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(64)])

    from ghidra_decomp.alloc_map.tracing import _resolve_callee

    with caplog.at_level(logging.WARNING, logger="ghidra_decomp.alloc_map.tracing"):
        name, addr = _resolve_callee(call, None, None)

    assert name is None
    assert addr is None
    assert any(
        "callee" in r.message and r.levelno >= logging.WARNING for r in caplog.records
    )


def test_broken_ptradd_base_type_logs_warning(caplog):
    """Escaping the alloc pointer to a field whose base getHigh() is broken still
    records a field store (base_type None) and logs a warning.

    The alloc pointer is the STORE *value* (a genuine escape); the broken getHigh
    is on the destination struct base, not the buffer.
    """
    target = _callee_addr()
    alloc_output = FakeVarnode(0x200)
    call = FakeOp("CALL", alloc_output, [target, const(64)])

    # Destination struct pointer whose base-type resolution raises.
    struct_ptr = FakeVarnode(0x300)
    struct_ptr.getHigh = lambda: (_ for _ in ()).throw(AttributeError("null high"))
    index_vn = const(8)
    elem_size_vn = const(1)
    field_addr = FakeVarnode(0x400)
    ptradd = FakeOp("PTRADD", field_addr, [struct_ptr, index_vn, elem_size_vn])

    space_id = const(0)
    store = FakeOp("STORE", None, [space_id, field_addr, alloc_output])  # *field = ptr

    with caplog.at_level(logging.WARNING, logger="ghidra_decomp.alloc_map.tracing"):
        entries = _build([call, ptradd, store])

    assert len(entries) == 1
    field_stores = [s for s in entries[0]["stores"] if s["kind"] == "field"]
    assert len(field_stores) >= 1
    assert field_stores[0]["base_type"] is None
    assert field_stores[0]["field_offset"] == 8
    assert any(
        "PTRADD" in r.message and r.levelno >= logging.WARNING for r in caplog.records
    )


def test_broken_varnode_key_in_param_collection_logs_warning(caplog):
    """A varnode that raises on getOffset() is skipped during param collection."""
    good_vn = FakeVarnode(0x100, space="register")
    bad_vn = FakeVarnode(0x200, space="register")
    bad_vn.getOffset = lambda: (_ for _ in ()).throw(AttributeError("java null offset"))
    op = FakeOp("COPY", FakeVarnode(0x300), [good_vn, bad_vn])

    from ghidra_decomp.alloc_map.wrappers import _collect_param_varnodes

    with caplog.at_level(logging.WARNING, logger="ghidra_decomp.alloc_map.wrappers"):
        _collect_param_varnodes([op])

    assert any(
        "param collection" in r.message and r.levelno >= logging.WARNING
        for r in caplog.records
    )


# ── stack alloc entries ─────────────────────────────────────────────────


class FakeStorage:
    def __init__(self, kind="stack", offset=-72):
        self._kind = kind
        self._offset = offset

    def isUnassignedStorage(self):
        return False

    def isStackStorage(self):
        return self._kind == "stack"

    def isRegisterStorage(self):
        return self._kind == "register"

    def isMemoryStorage(self):
        return self._kind == "memory"

    def getStackOffset(self):
        return self._offset

    def getRegister(self):
        return None

    def __str__(self):
        return f"Stack[{self._offset}]"


class FakeDataType:
    def __init__(self, name="char[64]", num_elements=None, element_length=None):
        self._name = name
        self._num = num_elements
        self._elem_len = element_length

    def getDisplayName(self):
        return self._name

    def getName(self):
        return self._name

    def getNumElements(self):
        if self._num is not None:
            return self._num
        raise AttributeError

    def getElementLength(self):
        if self._elem_len is not None:
            return self._elem_len
        raise AttributeError


class FakeSymbol:
    def __init__(self, name, size, storage, data_type=None):
        self._name = name
        self._size = size
        self._storage = storage
        self._data_type = data_type

    def getName(self):
        return self._name

    def getSize(self):
        return self._size

    def getStorage(self):
        return self._storage

    def getDataType(self):
        return self._data_type

    def isParameter(self):
        return False


def _stack_symbol(name="buf", size=64, offset=-72, data_type=None):
    storage = FakeStorage(kind="stack", offset=offset)
    return FakeSymbol(name, size, storage, data_type=data_type)


def test_stack_alloc_char_array():
    dt = FakeDataType("char[64]", num_elements=64, element_length=1)
    sym = _stack_symbol("buf", size=64, offset=-72, data_type=dt)
    hf = fake_high_function([], symbols=[sym])
    func = fake_func(name="process_data")
    entries = build_stack_alloc_entries(hf, func)

    assert len(entries) == 1
    e = entries[0]
    assert e["function"] == "process_data"
    assert e["name"] == "buf"
    assert e["size"] == 64
    assert e["stack_offset"] == -72
    assert e["type"] == "char[64]"
    assert e["array"] == {"elem_size": 1, "count": 64}


def test_stack_alloc_non_array():
    dt = FakeDataType("int")
    sym = _stack_symbol("local_var", size=4, offset=-8, data_type=dt)
    hf = fake_high_function([], symbols=[sym])
    func = fake_func(name="compute")
    entries = build_stack_alloc_entries(hf, func)

    assert len(entries) == 1
    assert entries[0]["size"] == 4
    assert "array" not in entries[0]


def test_stack_alloc_ignores_register_symbols():
    sym = FakeSymbol("tmp", 4, FakeStorage(kind="register"))
    hf = fake_high_function([], symbols=[sym])
    func = fake_func(name="compute")
    assert build_stack_alloc_entries(hf, func) == []


def test_stack_alloc_ignores_zero_size():
    sym = _stack_symbol("phantom", size=0, offset=-4)
    hf = fake_high_function([], symbols=[sym])
    func = fake_func(name="compute")
    assert build_stack_alloc_entries(hf, func) == []


def test_stack_alloc_multiple_locals():
    dt1 = FakeDataType("char[64]", num_elements=64, element_length=1)
    dt2 = FakeDataType("int[10]", num_elements=10, element_length=4)
    sym1 = _stack_symbol("buf", size=64, offset=-72, data_type=dt1)
    sym2 = _stack_symbol("indices", size=40, offset=-120, data_type=dt2)
    hf = fake_high_function([], symbols=[sym1, sym2])
    func = fake_func(name="multi_buf")
    entries = build_stack_alloc_entries(hf, func)

    assert len(entries) == 2
    names = {e["name"] for e in entries}
    assert names == {"buf", "indices"}


def test_stack_alloc_null_symbol_map():
    hf = SimpleNamespace(
        getPcodeOps=list,
        getBasicBlocks=list,
        getLocalSymbolMap=lambda: None,
    )
    func = fake_func(name="empty_func")
    assert build_stack_alloc_entries(hf, func) == []


def test_stack_alloc_no_data_type():
    sym = _stack_symbol("unknown_buf", size=128, offset=-140, data_type=None)
    hf = fake_high_function([], symbols=[sym])
    func = fake_func(name="mysterious")
    entries = build_stack_alloc_entries(hf, func)

    assert len(entries) == 1
    assert entries[0]["type"] == "undefined"
    assert "array" not in entries[0]


def test_serialize_with_stack_entries():
    heap = [{"function": "foo", "callee": "malloc"}]
    stack = [{"function": "foo", "name": "buf", "size": 64}]
    result = serialize_alloc_map(heap, stack_entries=stack)
    assert result["schema_version"] == ALLOC_MAP_SCHEMA_VERSION
    assert result["entries"] == heap
    assert result["stack_entries"] == stack


def test_serialize_without_stack_entries():
    heap = [{"function": "foo", "callee": "malloc"}]
    result = serialize_alloc_map(heap)
    assert "stack_entries" not in result


def test_schema_version_is_2():
    assert ALLOC_MAP_SCHEMA_VERSION == 2


# ── size extraction at arg index 2+ ────────────────────────────────────


def test_posix_memalign_size_at_arg2():
    """posix_memalign(&ptr, alignment, size) — size is arg index 2."""
    target = _callee_addr("posix_memalign", "00406300")
    ptr_vn = FakeVarnode(0x100, space="register")
    align_vn = FakeVarnode(0x110, space="const")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, ptr_vn, align_vn, const(4096)])

    hf = fake_high_function([call])
    func = fake_func(name="aligned_buf")
    program = fake_program(
        functions={"00406300": SimpleNamespace(getName=lambda: "posix_memalign")}
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(ptr_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["size"] == 4096
    assert entries[0]["size_expr"] == "const"


def test_os_alloc_mem_size_at_arg2():
    """os_alloc_mem(pAd, &ptr, size) — size is arg index 2."""
    target = _callee_addr("os_alloc_mem", "00406400")
    pad_vn = FakeVarnode(0x100, space="register")
    ptr_vn = FakeVarnode(0x110, space="register")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, pad_vn, ptr_vn, const(256)])

    hf = fake_high_function([call])
    func = fake_func(name="mtk_alloc")
    program = fake_program(
        functions={"00406400": SimpleNamespace(getName=lambda: "os_alloc_mem")}
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(pad_vn)
    namer.id_for(ptr_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["callee"] == "os_alloc_mem"
    assert entries[0]["size"] == 256
    assert entries[0]["size_expr"] == "const"


# ── out-param allocator tracing (os_alloc_mem(ctx, &ptr, size)) ─────────


def _out_param_call(size=512, size_vn=None):
    """os_alloc_mem CALL with &local (PTRSUB sp-0x34) as the out-param arg."""
    sp = FakeVarnode(0x10, space="register")
    argp = FakeVarnode(0x20, space="unique")
    ptrsub = FakeOp("PTRSUB", argp, [sp, const(0xFFFFFFCC)])  # &local at sp-0x34
    target = _callee_addr("os_alloc_mem", "00406400")
    size_arg = size_vn if size_vn is not None else const(size)
    call = FakeOp("CALL", None, [target, const(0), argp, size_arg])  # out=None
    return ptrsub, call


def test_out_param_pointer_traced_to_field_store():
    """The pointer written to the out-param is followed to a struct-field store."""
    ptrsub, call = _out_param_call(size=512)
    ptr_out = FakeVarnode(-0x34, size=4, space="stack")
    prior = FakeVarnode(0x30, size=4, space="stack")
    indirect = FakeOp("INDIRECT", ptr_out, [prior, const(0)])
    struct_ptr = FakeVarnode(0x40, space="register")
    field_addr = FakeVarnode(0x41)
    ptradd = FakeOp("PTRADD", field_addr, [struct_ptr, const(16), const(1)])
    store = FakeOp("STORE", None, [const(0), field_addr, ptr_out])
    ops = [ptrsub, call, indirect, ptradd, store]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_field_alloc")
    program = _program_with_function("os_alloc_mem", "00406400")
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    e = entries[0]
    assert e["size"] == 512
    assert e["size_expr"] == "const"
    fields = [s for s in e["stores"] if s["kind"] == "field"]
    assert len(fields) == 1
    assert fields[0]["field_offset"] == 16


def test_out_param_pointer_passed_to_call():
    """The out-param pointer forwarded to another function is recorded in passed_to."""
    ptrsub, call = _out_param_call(size=128)
    ptr_out = FakeVarnode(-0x34, size=4, space="stack")
    prior = FakeVarnode(0x30, size=4, space="stack")
    indirect = FakeOp("INDIRECT", ptr_out, [prior, const(0)])
    consumer = FakeVarnode(0x406500, size=4, space="ram", addr="00406500")
    consume = FakeOp("CALL", None, [consumer, ptr_out])
    ops = [ptrsub, call, indirect, consume]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_pass_alloc")
    program = fake_program(
        functions={
            "00406400": SimpleNamespace(getName=lambda: "os_alloc_mem"),
            "00406500": SimpleNamespace(getName=lambda: "RTMPSendPacket"),
        }
    )
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    passed = entries[0]["returns"]["passed_to"]
    assert any(p["callee"] == "RTMPSendPacket" for p in passed)


def test_out_param_no_indirect_match_leaves_stores_empty():
    """With no INDIRECT at the out-param offset, size is kept but no edges invented."""
    ptrsub, call = _out_param_call(size=256)
    ops = [ptrsub, call]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_local_only")
    program = _program_with_function("os_alloc_mem", "00406400")
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    assert entries[0]["size"] == 256
    assert entries[0]["stores"] == []
    assert entries[0]["returns"]["passed_to"] == []


def test_write_through_allocated_buffer_not_recorded():
    """A write *into* the buffer (alloc pointer as STORE address) is not a store edge.

    Models the real mt_wifi shape ``*((char*)alloc_ptr + 1) = 0``: the out-param
    pointer reaches the STORE at the address operand, not the value operand, so it
    is a use of the buffer, not an escape. 1.7.5 recorded a spurious ``unknown``
    store here; it must not.
    """
    ptrsub, call = _out_param_call(size=256)
    ptr_out = FakeVarnode(-0x34, size=4, space="stack")
    prior = FakeVarnode(0x30, size=4, space="stack")
    indirect = FakeOp("INDIRECT", ptr_out, [prior, const(0)])
    waddr = FakeVarnode(0x50, space="unique")
    addop = FakeOp("INT_ADD", waddr, [ptr_out, const(1)])
    store = FakeOp("STORE", None, [const(0), waddr, const(0)])  # *(ptr+1) = 0
    ops = [ptrsub, call, indirect, addop, store]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_zero_buffer")
    program = _program_with_function("os_alloc_mem", "00406400")
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    assert entries[0]["stores"] == []


def test_pointer_stored_as_value_to_unknown_addr_still_recorded():
    """A genuine escape (pointer at the value operand) is kept even if the address
    is unclassifiable — the write-through guard must not drop real escapes."""
    ptrsub, call = _out_param_call(size=256)
    ptr_out = FakeVarnode(-0x34, size=4, space="stack")
    prior = FakeVarnode(0x30, size=4, space="stack")
    indirect = FakeOp("INDIRECT", ptr_out, [prior, const(0)])
    dest = FakeVarnode(0x60, space="unique")  # no def, not ram/const → unknown kind
    store = FakeOp("STORE", None, [const(0), dest, ptr_out])  # *dest = ptr
    ops = [ptrsub, call, indirect, store]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_escape_unknown")
    program = _program_with_function("os_alloc_mem", "00406400")
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    assert len(entries[0]["stores"]) == 1
    assert entries[0]["stores"][0]["kind"] == "unknown"
    assert entries[0]["stores"][0]["store_vn"] == namer.id_for(ptr_out)


def test_size_const_through_copy_chain():
    """A constant size laundered through COPY still resolves to const (Bug 3)."""
    size_copy = FakeVarnode(0x120, space="register")
    copy = FakeOp("COPY", size_copy, [const(1500)])
    target = _callee_addr("os_alloc_mem", "00406400")
    pad = FakeVarnode(0x100, space="register")
    ptr = FakeVarnode(0x110, space="register")
    out = FakeVarnode(0x200)
    call = FakeOp("CALL", out, [target, pad, ptr, size_copy])
    ops = [copy, call]

    hf = fake_high_function(ops)
    func = fake_func(name="mtk_copy_size")
    program = _program_with_function("os_alloc_mem", "00406400")
    namer = _namer_for(ops)
    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, ops)

    assert len(entries) == 1
    assert entries[0]["size"] == 1500
    assert entries[0]["size_expr"] == "const"


def test_out_param_config_accepted(tmp_path):
    """A user config may attach out_param to a custom allocator."""
    config = tmp_path / "c.json"
    config.write_text(json.dumps({"my_out_alloc": {"index": 2, "out_param": 1}}))
    result = load_allocators(config)
    assert result["my_out_alloc"] == {"index": 2, "out_param": 1}


def test_out_param_config_rejected_when_not_int(tmp_path):
    import pytest

    config = tmp_path / "c.json"
    config.write_text(json.dumps({"bad": {"index": 2, "out_param": "x"}}))
    with pytest.raises(ValueError, match="out_param"):
        load_allocators(config)


def test_out_param_config_rejected_when_negative(tmp_path):
    import pytest

    config = tmp_path / "c.json"
    config.write_text(json.dumps({"bad": {"index": 2, "out_param": -1}}))
    with pytest.raises(ValueError, match="out_param"):
        load_allocators(config)


def test_heap_alloc_size_at_arg2():
    """HeapAlloc(hHeap, dwFlags, dwBytes) — size is arg index 2."""
    target = _callee_addr("HeapAlloc", "00406500")
    heap_vn = FakeVarnode(0x100, space="register")
    flags_vn = FakeVarnode(0x110, space="const")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, heap_vn, flags_vn, const(2048)])

    hf = fake_high_function([call])
    func = fake_func(name="win_alloc")
    program = fake_program(
        functions={"00406500": SimpleNamespace(getName=lambda: "HeapAlloc")}
    )
    namer = VarnodeNamer()
    namer.id_for(output)
    namer.id_for(heap_vn)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["callee"] == "HeapAlloc"
    assert entries[0]["size"] == 2048
    assert entries[0]["size_expr"] == "const"


def test_pvportmalloc_freertos():
    """pvPortMalloc(size) — FreeRTOS, size at index 0."""
    target = _callee_addr("pvPortMalloc", "00406600")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(512)])

    hf = fake_high_function([call])
    func = fake_func(name="rtos_alloc")
    program = fake_program(
        functions={"00406600": SimpleNamespace(getName=lambda: "pvPortMalloc")}
    )
    namer = VarnodeNamer()
    namer.id_for(output)

    entries = build_alloc_entries(hf, func, program, namer, DEFAULT_ALLOCATORS, [call])
    assert len(entries) == 1
    assert entries[0]["callee"] == "pvPortMalloc"
    assert entries[0]["size"] == 512


def test_load_allocators_merges_custom_config(tmp_path):
    """Custom config merges with defaults, both entries accessible."""
    config = tmp_path / "custom.json"
    config.write_text(json.dumps({"my_vendor_alloc": {"index": 2}}))
    result = load_allocators(config)
    assert result["my_vendor_alloc"] == {"index": 2}
    assert "malloc" in result
    assert "os_alloc_mem" in result


def test_catalog_contains_vendor_allocators():
    """Spot-check: vendor allocators added to DEFAULT_ALLOCATORS."""
    assert DEFAULT_ALLOCATORS["os_alloc_mem"] == {"index": 2, "out_param": 1}
    assert DEFAULT_ALLOCATORS["qdf_mem_malloc"] == {"index": 0}
    assert DEFAULT_ALLOCATORS["osl_malloc"] == {"index": 1}
    assert DEFAULT_ALLOCATORS["pvPortMalloc"] == {"index": 0}
    assert DEFAULT_ALLOCATORS["HeapAlloc"] == {"index": 2}
    assert DEFAULT_ALLOCATORS["heap_caps_malloc"] == {"index": 0}
    assert DEFAULT_ALLOCATORS["_Znwm"] == {"index": 0}
    assert DEFAULT_ALLOCATORS["__rust_alloc"] == {"index": 0}
    assert DEFAULT_ALLOCATORS["ExAllocatePoolWithTag"] == {"index": 1}
    assert DEFAULT_ALLOCATORS["dma_alloc_coherent"] == {"index": 1}


# ── tracing.py fallback _varnode_key null seqnum ─────────────────────────


def test_varnode_key_fallback_null_seqnum():
    """Import-compat _varnode_key handles defop with null getSeqnum()."""
    from ghidra_decomp.alloc_map.tracing import _varnode_key

    defop = SimpleNamespace(getSeqnum=lambda: None)
    vn = FakeVarnode(0x100, size=4, space="register")
    vn._def = defop
    vn.getDef = lambda: defop

    key = _varnode_key(vn)
    assert key[3] == -1


def test_varnode_key_fallback_no_defop():
    """Import-compat _varnode_key handles varnode with no defining op."""
    from ghidra_decomp.alloc_map.tracing import _varnode_key

    vn = FakeVarnode(0x100, size=4, space="register")
    vn._def = None

    key = _varnode_key(vn)
    assert key[3] == -1


# ── _resolve_size arg shortfall warning ──────────────────────────────────


def _size_shortfall_call():
    target = FakeVarnode(int("00406230", 16), size=4, space="ram", addr="00406230")
    output = FakeVarnode(0x200)
    call = FakeOp("CALL", output, [target, const(64)])
    hf = fake_high_function([call])
    func = fake_func(name="test_func")
    func_obj = SimpleNamespace(getName=lambda: "os_alloc_mem")
    program = fake_program(functions={"00406230": func_obj})
    namer = VarnodeNamer()
    for op in [call]:
        out = op.getOutput()
        if out is not None and not out.isConstant():
            namer.id_for(out)
        for inp in op.getInputs():
            if inp is not None and not inp.isConstant():
                namer.id_for(inp)
    return hf, func, program, namer, call


def test_resolve_size_arg_shortfall_logs_debug(caplog):
    """Catalog expects size at index 2 but call has only 1 arg: debug logged."""
    reset_size_mismatch_warnings()
    allocators = {"os_alloc_mem": {"index": 2}}
    hf, func, program, namer, call = _size_shortfall_call()

    with caplog.at_level(logging.DEBUG, logger="ghidra_decomp.alloc_map.builder"):
        entries = build_alloc_entries(hf, func, program, namer, allocators, [call])

    assert len(entries) == 1
    assert entries[0]["size_expr"] == "unknown"
    matches = [r for r in caplog.records if "catalog expects size" in r.message]
    assert len(matches) == 1
    assert matches[0].levelno == logging.DEBUG


def test_resolve_size_arg_shortfall_dedupes_per_callee(caplog):
    """The size-mismatch log fires once per callee, not once per call site."""
    reset_size_mismatch_warnings()
    allocators = {"os_alloc_mem": {"index": 2}}

    with caplog.at_level(logging.DEBUG, logger="ghidra_decomp.alloc_map.builder"):
        for _ in range(3):
            hf, func, program, namer, call = _size_shortfall_call()
            build_alloc_entries(hf, func, program, namer, allocators, [call])

    matches = [r for r in caplog.records if "catalog expects size" in r.message]
    assert len(matches) == 1

    reset_size_mismatch_warnings()
    with caplog.at_level(logging.DEBUG, logger="ghidra_decomp.alloc_map.builder"):
        hf, func, program, namer, call = _size_shortfall_call()
        build_alloc_entries(hf, func, program, namer, allocators, [call])
    assert sum("catalog expects size" in r.message for r in caplog.records) == 2


def test_resolve_size_raises_on_unknown_spec_keys():
    """_resolve_size raises ValueError for unrecognized size_spec keys."""
    import pytest

    from ghidra_decomp.alloc_map.tracing import _resolve_size

    namer = VarnodeNamer()
    with pytest.raises(ValueError, match="unrecognized size_spec keys"):
        _resolve_size([const(0x400000)], {"bogus": 1}, namer)
