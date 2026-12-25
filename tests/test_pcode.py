"""Unit tests for the high-pcode serializer, driven entirely with fakes.

The serializer only calls methods on the objects passed to it, so these fakes
reproduce the slice of the Ghidra API it touches — no embedded Ghidra needed.
"""

from __future__ import annotations

from types import SimpleNamespace

from ghidra_decomp.pcode import serialize_high_function

SCHEMA = 9


class FakeStorage:
    """Variable storage; a real class so ``str(storage)`` reaches a ``__str__``."""

    def __init__(self, kind="register", register="a0", offset=None):
        self.kind = kind
        self.register = register
        self.offset = offset

    def isUnassignedStorage(self):
        return self.kind == "unassigned"

    def isStackStorage(self):
        return self.kind == "stack"

    def isRegisterStorage(self):
        return self.kind == "register"

    def isMemoryStorage(self):
        return self.kind == "memory"

    def getStackOffset(self):
        return self.offset

    def getRegister(self):
        return SimpleNamespace(getName=lambda: self.register)

    def __str__(self):
        return f"{self.register or 'Stack'}:4"


class FakeDataType:
    def __init__(self, name, *, display_name=None, elem_size=None, count=None):
        self._name = name
        self._display_name = display_name or name
        self._elem_size = elem_size
        self._count = count

    def getName(self):
        return self._name

    def getDisplayName(self):
        return self._display_name

    # Present only for array types; absence is how the serializer tells them apart.
    def getNumElements(self):
        return self._count

    def getElementLength(self):
        return self._elem_size


class FakeHighVariable:
    """A recovered variable. Storage hangs off its symbol, as in real Ghidra.

    ``symbol=None`` models an unnamed temporary, whose storage must fall back to
    the varnode's raw register.
    """

    def __init__(self, name, data_type, storage, *, has_symbol=True):
        self._name = name
        self._data_type = data_type
        self._storage = storage
        self._has_symbol = has_symbol

    def getName(self):
        return self._name

    def getDataType(self):
        return self._data_type

    def getSymbol(self):
        if not self._has_symbol:
            return None
        return SimpleNamespace(
            getName=lambda: self._name,
            getStorage=lambda: self._storage,
        )


class FakeVarnode:
    def __init__(
        self, offset, size=4, space="register", const=False, high=None, addr=None
    ):
        self._offset = offset
        self._size = size
        self._space = space
        self._const = const
        self._high = high
        self._addr = addr if addr is not None else f"{space}:{offset:x}"
        self._def = None  # wired after the defining op exists

    def isConstant(self):
        return self._const

    def getOffset(self):
        return self._offset

    def getSize(self):
        return self._size

    def getAddress(self):
        space_obj = SimpleNamespace(getName=lambda: self._space)
        addr = _FakeAddress(self._addr)
        addr.getAddressSpace = lambda: space_obj
        return addr

    def getDef(self):
        return self._def

    def getHigh(self):
        return self._high


def const(value, size=4):
    return FakeVarnode(value, size=size, space="const", const=True)


class FakeOp:
    _clock = 0

    def __init__(self, mnemonic, output, inputs, addr="00087600"):
        self._mnemonic = mnemonic
        self._output = output
        self._inputs = list(inputs)
        self._addr = addr
        FakeOp._clock += 1
        self._time = FakeOp._clock
        if output is not None and not output.isConstant():
            output._def = self

    def getMnemonic(self):
        return self._mnemonic

    def getOutput(self):
        return self._output

    def getInputs(self):
        return list(self._inputs)

    def getSeqnum(self):
        return SimpleNamespace(
            getTime=lambda: self._time,
            getTarget=lambda: SimpleNamespace(toString=lambda: self._addr),
        )


class FakeBlock:
    def __init__(self, index, ops, start, stop):
        self._index = index
        self._ops = ops
        self._start = start
        self._stop = stop
        self._out: list[FakeBlock] = []
        self._in: list[FakeBlock] = []

    def getIndex(self):
        return self._index

    def getStart(self):
        return SimpleNamespace(toString=lambda: self._start)

    def getStop(self):
        return SimpleNamespace(toString=lambda: self._stop)

    def getIterator(self):
        return list(self._ops)

    def getOutSize(self):
        return len(self._out)

    def getOut(self, i):
        return self._out[i]

    def getInSize(self):
        return len(self._in)

    def getIn(self, i):
        return self._in[i]


def fake_high_function(ops, blocks=None, symbols=None):
    return SimpleNamespace(
        getPcodeOps=lambda: list(ops),
        getBasicBlocks=lambda: list(blocks or []),
        getLocalSymbolMap=lambda: SimpleNamespace(
            getSymbols=lambda: list(symbols or [])
        ),
    )


class FakeParameter:
    def __init__(self, name, data_type, ordinal=0):
        self._name = name
        self._data_type = data_type
        self._ordinal = ordinal

    def getName(self):
        return self._name

    def getDataType(self):
        return self._data_type

    def getOrdinal(self):
        return self._ordinal


def fake_func(
    name="RTMPDeFragmentDataFrame",
    entry="00087514",
    parameters=None,
    signature_source="Analysis",
):
    body = SimpleNamespace(
        getAddressRanges=lambda _ordered: [
            SimpleNamespace(
                getMinAddress=lambda: SimpleNamespace(toString=lambda: entry),
                getMaxAddress=lambda: SimpleNamespace(toString=lambda: "000878ff"),
            )
        ]
    )
    params = list(parameters or [])
    return SimpleNamespace(
        getName=lambda: name,
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: entry),
        getBody=lambda: body,
        getParameters=lambda: list(params),
        getSignatureSource=lambda: signature_source,
        hasNoReturn=lambda: False,
    )


class FakeData:
    """A defined data item at an address in the listing."""

    def __init__(self, value):
        self._value = value

    def getValue(self):
        return self._value


class FakeListing:
    """Program listing that maps address offsets to FakeData."""

    def __init__(self, data_map=None):
        self._data = data_map or {}

    def getDataAt(self, addr):
        try:
            offset = int(addr.toString(), 16)
        except ValueError:
            return None
        return self._data.get(offset)


class FakeAddressSpace:
    """Default address space that creates _FakeAddress from offsets."""

    def getAddress(self, offset):
        return _FakeAddress(f"{offset:08x}")


def fake_program(
    functions=None,
    memory=None,
    arch="MIPS:LE:32:default",
    registers=None,
    userop_names=None,
    listing=None,
):
    functions = functions or {}
    registers = registers or {}

    def get_register(varnode):
        name = registers.get(id(varnode))
        return SimpleNamespace(getName=lambda: name) if name is not None else None

    default_space = FakeAddressSpace()

    attrs: dict = {
        "getLanguageID": lambda: SimpleNamespace(toString=lambda: arch),
        "getFunctionManager": lambda: SimpleNamespace(
            getFunctionAt=lambda addr: functions.get(addr.toString()),
            getFunctionContaining=lambda addr: functions.get(addr.toString()),
        ),
        "getMemory": lambda: memory,
        "getRegister": get_register,
        "getListing": lambda: listing if listing is not None else FakeListing(),
        "getAddressFactory": lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: default_space,
            getAddress=lambda val: _FakeAddress(val),
        ),
    }
    if userop_names is not None:

        def _get_userop_name(uid):
            name = userop_names.get(uid)
            if name is None:
                raise KeyError(uid)
            return name

        attrs["getLanguage"] = lambda: SimpleNamespace(
            getUserDefinedOpName=_get_userop_name,
            getLanguageID=lambda: SimpleNamespace(toString=lambda: arch),
        )
    return SimpleNamespace(**attrs)


# --------------------------------------------------------------------------- #


def test_none_high_function_serializes_to_none():
    assert (
        serialize_high_function(
            None, fake_func(), fake_program(), schema_version=SCHEMA
        )
        is None
    )


def test_envelope_carries_identity_and_arch():
    op = FakeOp("COPY", FakeVarnode(0x200), [FakeVarnode(0x100)])
    payload = serialize_high_function(
        fake_high_function([op]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    assert payload["schema_version"] == SCHEMA
    assert payload["function"] == "RTMPDeFragmentDataFrame"
    assert payload["entry"] == "00087514"
    assert payload["arch"] == "MIPS:LE:32:default"
    assert payload["body_ranges"] == [{"start": "00087514", "end": "000878ff"}]
    assert {"ops", "varnodes", "blocks", "calls", "locals", "rodata"} <= set(payload)


def test_def_use_resolves_through_a_shared_varnode_id():
    # INT_ADD defines a value; STORE consumes it. The same varnode object must
    # serialize to the same id in both places, or def-use is lost.
    length = FakeVarnode(0x300)
    add = FakeOp("INT_ADD", length, [FakeVarnode(0x100), const(2048)])
    store = FakeOp("STORE", None, [FakeVarnode(0x400, space="unique"), length])

    payload = serialize_high_function(
        fake_high_function([add, store]),
        fake_func(),
        fake_program(),
        schema_version=SCHEMA,
    )

    add_out = payload["ops"][0]["output"]["vn"]
    store_len = payload["ops"][1]["inputs"][1]["vn"]
    assert add_out == store_len


def test_constants_are_inlined_not_given_ids():
    add = FakeOp(
        "INT_ADD", FakeVarnode(0x300), [FakeVarnode(0x100), const(2048, size=4)]
    )
    payload = serialize_high_function(
        fake_high_function([add]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    inputs = payload["ops"][0]["inputs"]
    assert inputs[1] == {"const": 2048, "size": 4}
    assert "vn" not in inputs[1]


def test_signed_opcode_is_preserved_verbatim():
    # Signedness lives in the opcode, never the varnode; INT_SLESS must survive.
    guard = FakeOp(
        "INT_SLESS", FakeVarnode(0x500, size=1), [FakeVarnode(0x100), const(0x92A)]
    )
    payload = serialize_high_function(
        fake_high_function([guard]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    assert payload["ops"][0]["op"] == "INT_SLESS"
    assert payload["ops"][0]["inputs"][1] == {"const": 0x92A, "size": 4}


def test_varnode_map_resolves_highvariable_with_array_extent():
    buf_type = FakeDataType("uchar[64]", elem_size=1, count=64)
    high = FakeHighVariable("buf", buf_type, FakeStorage("stack", None, -72))
    varnode = FakeVarnode(0x100, size=4, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    payload = serialize_high_function(
        fake_high_function([op]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entries = {entry["highvar"]: entry for entry in payload["varnodes"]}
    assert "buf" in entries
    assert entries["buf"]["type"] == "uchar[64]"
    assert entries["buf"]["storage"]["kind"] == "stack"
    assert entries["buf"]["storage"]["stack_offset"] == -72
    assert entries["buf"]["array"] == {"elem_size": 1, "count": 64}


def test_varnode_type_includes_pointer_marker():
    ptr_type = FakeDataType("my_struct", display_name="my_struct *")
    high = FakeHighVariable("ptr", ptr_type, FakeStorage("register", "RDI"))
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    payload = serialize_high_function(
        fake_high_function([op]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entries = {entry["highvar"]: entry for entry in payload["varnodes"]}
    assert "ptr" in entries
    assert entries["ptr"]["type"] == "my_struct *"


def test_unnamed_temporary_storage_falls_back_to_its_register():
    high = FakeHighVariable("UNNAMED", FakeDataType("uint"), None, has_symbol=False)
    varnode = FakeVarnode(0x100, size=4, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])
    program = fake_program(registers={id(varnode): "a2"})

    payload = serialize_high_function(
        fake_high_function([op]), fake_func(), program, schema_version=SCHEMA
    )

    entry = next(e for e in payload["varnodes"] if e["type"] == "uint")
    assert entry["storage"]["kind"] == "register"
    assert entry["storage"]["register"] == "a2"


def test_calls_resolve_callee_and_positional_args():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    dst = FakeVarnode(0x300)
    src = FakeVarnode(0x400)
    call = FakeOp("CALL", None, [target, dst, src, const(0x40)])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "memmove", hasNoReturn=lambda: False
            )
        }
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    assert len(payload["calls"]) == 1
    entry = payload["calls"][0]
    assert entry["op"] == "CALL"
    assert entry["callee"] == "memmove"
    assert entry["callee_addr"] == "00128104"
    assert entry["has_no_return"] is False
    # input[0] is the target; the args are input[1:], in order.
    assert len(entry["args"]) == 3
    assert entry["args"][2] == {"const": 0x40, "size": 4}


def test_callind_resolves_callee_when_target_is_known():
    target_func = SimpleNamespace(
        getName=lambda: "blit_gray",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00128200"),
        hasNoReturn=lambda: False,
    )
    call = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x128200, space="ram", addr="00128200"), FakeVarnode(0x300)],
    )
    prog = fake_program(functions={"00128200": target_func})
    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), prog, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["op"] == "CALLIND"
    assert entry["callee"] == "blit_gray"
    assert entry["callee_addr"] == "00128200"
    assert len(entry["args"]) == 1


def test_callind_has_null_callee_for_unresolvable_target():
    call = FakeOp(
        "CALLIND", None, [FakeVarnode(0x100, space="register"), FakeVarnode(0x300)]
    )
    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["op"] == "CALLIND"
    assert entry["callee"] is None
    assert entry["callee_addr"] == "register:100"
    assert entry["has_no_return"] is False
    assert len(entry["args"]) == 1


def test_call_has_no_return_true_for_noreturn_callee():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "abort", hasNoReturn=lambda: True
            )
        }
    )
    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )
    entry = payload["calls"][0]
    assert entry["callee"] == "abort"
    assert entry["has_no_return"] is True


def test_call_has_no_return_false_for_normal_callee():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "printf", hasNoReturn=lambda: False
            )
        }
    )
    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )
    entry = payload["calls"][0]
    assert entry["callee"] == "printf"
    assert entry["has_no_return"] is False


def test_resolve_indirect_calls_ram_space_target():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    target_func = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00102000"),
    )
    call = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x102000, space="ram", addr="00102000"), FakeVarnode(0x300)],
        addr="00087600",
    )
    prog = fake_program(functions={"00102000": target_func})

    edges = _resolve_indirect_calls([call], prog)

    assert len(edges) == 1
    assert edges[0]["target_name"] == "op_add"
    assert edges[0]["target_function_address"] == "00102000"
    assert edges[0]["reference_type"] == "COMPUTED_CALL"
    assert edges[0]["indirect"] is True
    assert edges[0]["call_site"] == "00087600"


def test_resolve_indirect_calls_skips_register_space():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    call = FakeOp(
        "CALLIND", None, [FakeVarnode(0x100, space="register"), FakeVarnode(0x300)]
    )
    edges = _resolve_indirect_calls([call], fake_program())

    assert edges == []


def test_resolve_indirect_calls_skips_unknown_address():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    call = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x999000, space="ram", addr="00999000"), FakeVarnode(0x300)],
    )
    edges = _resolve_indirect_calls([call], fake_program())

    assert edges == []


def test_resolve_indirect_calls_multiple_targets():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00102000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00103000"),
    )
    call_a = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x102000, space="ram", addr="00102000")],
        addr="00087600",
    )
    call_b = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x103000, space="ram", addr="00103000")],
        addr="00087610",
    )
    prog = fake_program(functions={"00102000": func_a, "00103000": func_b})

    edges = _resolve_indirect_calls([call_a, call_b], prog)

    assert len(edges) == 2
    names = {e["target_name"] for e in edges}
    assert names == {"op_add", "op_sub"}


def _table_scan_program(
    functions, table_data, big_endian=False, pointer_size=8, execute=False
):
    """Build a program with memory and address factory for table scan tests."""
    memory = FakeMemory(
        table_data, writable=False, big_endian=big_endian, execute=execute
    )

    def get_address(value):
        addr = _FakeAddress(value)
        addr.getAddressSpace = lambda: SimpleNamespace(getName=lambda: "ram")
        return addr

    return SimpleNamespace(
        getLanguageID=lambda: SimpleNamespace(toString=lambda: "x86:LE:64:default"),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda addr: functions.get(addr.toString()),
            getFunctionContaining=lambda addr: functions.get(addr.toString()),
        ),
        getMemory=lambda: memory,
        getRegister=lambda varnode: None,
        getAddressFactory=lambda: SimpleNamespace(getAddress=get_address),
        getDefaultPointerSize=lambda: pointer_size,
    )


def _build_table_callind(table_base_int, stride=8, call_addr="00087600"):
    """Build a CALLIND → CAST → LOAD → PTRADD(PTRSUB(0, base), idx, stride) chain."""
    ptrsub_out = FakeVarnode(0, space="unique")
    ptrsub = FakeOp("PTRSUB", ptrsub_out, [const(0, 8), const(table_base_int, 8)])

    index_vn = FakeVarnode(0x100, space="register")
    ptradd_out = FakeVarnode(0, space="unique")
    ptradd = FakeOp("PTRADD", ptradd_out, [ptrsub_out, index_vn, const(stride, 8)])

    load_out = FakeVarnode(0, size=stride, space="unique")
    load = FakeOp("LOAD", load_out, [const(433, 4), ptradd_out])

    cast_out = FakeVarnode(0, size=stride, space="unique")
    cast = FakeOp("CAST", cast_out, [load_out])

    callind = FakeOp(
        "CALLIND",
        None,
        [cast_out, FakeVarnode(0x300)],
        addr=call_addr,
    )
    return [ptrsub, ptradd, load, cast, callind]


def test_table_scan_resolves_ptradd_pattern():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0x00401010, 8),
        "402010": (0, 8),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
        },
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    assert len(edges) == 2
    names = {e["target_name"] for e in edges}
    assert names == {"op_add", "op_sub"}
    assert all(e["indirect"] is True for e in edges)
    assert all(e["reference_type"] == "COMPUTED_CALL" for e in edges)


def test_table_scan_stops_at_non_function():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0xDEADBEEF, 8),
    }
    prog = _table_scan_program(
        functions={"00401000": func_a, "401000": func_a},
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    assert len(edges) == 1
    assert edges[0]["target_name"] == "op_add"


def test_table_scan_skips_unresolvable_chain():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    prog = _table_scan_program(functions={}, table_data={})
    call = FakeOp(
        "CALLIND", None, [FakeVarnode(0x100, space="register"), FakeVarnode(0x300)]
    )

    edges = _resolve_indirect_calls([call], prog)

    assert edges == []


def test_table_scan_handles_direct_ptrsub_pattern():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "handler",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0, 8),
    }
    prog = _table_scan_program(
        functions={"00401000": func_a, "401000": func_a},
        table_data=table_data,
    )
    ptrsub_out = FakeVarnode(0, space="unique")
    FakeOp("PTRSUB", ptrsub_out, [const(0, 8), const(0x402000, 8)])
    load_out = FakeVarnode(0, size=8, space="unique")
    FakeOp("LOAD", load_out, [const(433, 4), ptrsub_out])
    cast_out = FakeVarnode(0, size=8, space="unique")
    FakeOp("CAST", cast_out, [load_out])
    callind = FakeOp("CALLIND", None, [cast_out], addr="00087600")

    edges = _resolve_indirect_calls([callind], prog)

    assert len(edges) == 1
    assert edges[0]["target_name"] == "handler"


def test_table_scan_skips_single_null():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0, 8),
        "402010": (0x00401010, 8),
        "402018": (0, 8),
        "402020": (0, 8),
        "402028": (0, 8),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
        },
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    names = {e["target_name"] for e in edges}
    assert names == {"op_add", "op_sub"}


def test_table_scan_skips_non_function_within_tolerance():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0xDEADBEEF, 8),
        "402010": (0x00401010, 8),
        "402018": (0, 8),
        "402020": (0, 8),
        "402028": (0, 8),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
        },
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    names = {e["target_name"] for e in edges}
    assert names == {"op_add", "op_sub"}


def test_table_scan_stops_after_exceeding_gap():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0, 8),
        "402010": (0, 8),
        "402018": (0, 8),
        "402020": (0x00401010, 8),
        "402028": (0, 8),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
        },
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    assert len(edges) == 1
    assert edges[0]["target_name"] == "op_add"


def test_table_scan_resets_gap_on_valid():
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "op_sub",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    func_c = SimpleNamespace(
        getName=lambda: "op_mul",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401020"),
    )
    table_data = {
        "402000": (0x00401000, 8),
        "402008": (0, 8),
        "402010": (0x00401010, 8),
        "402018": (0, 8),
        "402020": (0x00401020, 8),
        "402028": (0, 8),
        "402030": (0, 8),
        "402038": (0, 8),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
            "00401020": func_c,
            "401020": func_c,
        },
        table_data=table_data,
    )
    ops = _build_table_callind(0x402000, stride=8)

    edges = _resolve_indirect_calls(ops, prog)

    names = {e["target_name"] for e in edges}
    assert names == {"op_add", "op_sub", "op_mul"}


def test_table_scan_32bit_stride():
    """32-bit program uses stride 4, not 8."""
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    func_a = SimpleNamespace(
        getName=lambda: "handler_a",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401000"),
    )
    func_b = SimpleNamespace(
        getName=lambda: "handler_b",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00401010"),
    )
    table_data = {
        "402000": (0x00401000, 4),
        "402004": (0x00401010, 4),
        "402008": (0, 4),
    }
    prog = _table_scan_program(
        functions={
            "00401000": func_a,
            "401000": func_a,
            "00401010": func_b,
            "401010": func_b,
        },
        table_data=table_data,
        pointer_size=4,
    )
    ops = _build_table_callind(0x402000, stride=4)

    edges = _resolve_indirect_calls(ops, prog)

    assert len(edges) == 2
    names = {e["target_name"] for e in edges}
    assert names == {"handler_a", "handler_b"}


def test_ptradd_non_constant_stride_uses_pointer_size():
    """When PTRADD stride varnode is not constant, use program pointer size."""
    from ghidra_decomp.pcode.analysis import _extract_table_base

    base_vn = const(0x402000, 4)
    index_vn = FakeVarnode(0x100, space="register")
    stride_vn = FakeVarnode(0x200, space="register")  # non-constant
    ptradd_out = FakeVarnode(0, space="unique")
    FakeOp("PTRADD", ptradd_out, [base_vn, index_vn, stride_vn])

    load_out = FakeVarnode(0, size=4, space="unique")
    load = FakeOp("LOAD", load_out, [const(433, 4), ptradd_out])

    prog_32 = SimpleNamespace(getDefaultPointerSize=lambda: 4)
    result = _extract_table_base(load, prog_32)
    assert result is not None
    base, stride = result
    assert base == 0x402000
    assert stride == 4

    prog_64 = SimpleNamespace(getDefaultPointerSize=lambda: 8)
    result = _extract_table_base(load, prog_64)
    assert result is not None
    _, stride = result
    assert stride == 8


def test_scan_table_entries_rejects_invalid_stride():
    """Invalid stride returns empty list instead of silently clamping."""
    from ghidra_decomp.pcode.analysis import _scan_table_entries

    memory = FakeMemory({"402000": (0x401000, 8)}, writable=False)

    def get_address(value):
        addr = _FakeAddress(value)
        addr.getAddressSpace = lambda: SimpleNamespace(getName=lambda: "ram")
        return addr

    fm = SimpleNamespace(
        getFunctionAt=lambda addr: None,
    )
    addr_factory = SimpleNamespace(getAddress=get_address)

    assert _scan_table_entries(memory, fm, 0x402000, 0, addr_factory) == []
    assert _scan_table_entries(memory, fm, 0x402000, -1, addr_factory) == []
    assert _scan_table_entries(memory, fm, 0x402000, 16, addr_factory) == []


def test_extract_table_base_int_add_validates_section():
    """INT_ADD constant must be in a readable, non-execute-only section."""
    from ghidra_decomp.pcode.analysis import _extract_table_base

    addr_vn = FakeVarnode(0, space="unique")
    sub_a = const(0x402000, 8)
    sub_b = FakeVarnode(0x100, space="register")
    FakeOp("INT_ADD", addr_vn, [sub_a, sub_b])

    load_out = FakeVarnode(0, size=8, space="unique")
    load = FakeOp("LOAD", load_out, [const(433, 4), addr_vn])

    def get_address(value):
        addr = _FakeAddress(value)
        addr.getAddressSpace = lambda: SimpleNamespace(getName=lambda: "ram")
        return addr

    data_mem = FakeMemory({"402000": (0x401000, 8)}, writable=False, execute=False)
    prog_data = SimpleNamespace(
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: data_mem,
        getAddressFactory=lambda: SimpleNamespace(getAddress=get_address),
    )
    result = _extract_table_base(load, prog_data)
    assert result is not None
    assert result[0] == 0x402000

    exec_mem = FakeMemory(
        {"402000": (0x401000, 8)}, writable=False, execute=True, readable=False
    )
    prog_exec = SimpleNamespace(
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: exec_mem,
        getAddressFactory=lambda: SimpleNamespace(getAddress=get_address),
    )
    result = _extract_table_base(load, prog_exec)
    assert result is None


def test_extract_table_base_int_mult_rejected():
    """INT_MULT no longer matches as a table base pattern."""
    from ghidra_decomp.pcode.analysis import _extract_table_base

    addr_vn = FakeVarnode(0, space="unique")
    sub_a = const(0x402000, 8)
    sub_b = FakeVarnode(0x100, space="register")
    FakeOp("INT_MULT", addr_vn, [sub_a, sub_b])

    load_out = FakeVarnode(0, size=8, space="unique")
    load = FakeOp("LOAD", load_out, [const(433, 4), addr_vn])

    prog = SimpleNamespace(getDefaultPointerSize=lambda: 8)
    result = _extract_table_base(load, prog)
    assert result is None


def test_blocks_expose_cfg_and_detect_back_edges():
    op0 = FakeOp(
        "INT_ADD", FakeVarnode(0x300), [FakeVarnode(0x100), const(1)], addr="0001"
    )
    op1 = FakeOp(
        "CBRANCH",
        None,
        [FakeVarnode(0x9, space="ram"), FakeVarnode(0x300)],
        addr="0002",
    )
    header = FakeBlock(0, [op0], "0001", "0001")
    body = FakeBlock(1, [op1], "0002", "0002")
    # A loop: header -> body -> header. The edge body->header is the back-edge.
    header._out = [body]
    body._out = [header]
    body._in = [header]
    header._in = [body]

    payload = serialize_high_function(
        fake_high_function([op0, op1], blocks=[header, body]),
        fake_func(),
        fake_program(),
        schema_version=SCHEMA,
    )

    blocks = {entry["block"]: entry for entry in payload["blocks"]}
    assert blocks[0]["succ"] == [1]
    assert blocks[1]["succ"] == [0]
    assert blocks[0]["ops"] == [0]
    assert blocks[1]["ops"] == [1]
    # The back-edge targets the header, which is therefore a loop header.
    assert blocks[1]["back_edges"] == [[1, 0]]
    assert blocks[0]["loop_header"] is True
    assert blocks[1]["loop_header"] is False


def test_stack_locals_report_array_capacity():
    buf_type = FakeDataType("uchar[64]", elem_size=1, count=64)
    symbol = SimpleNamespace(
        getName=lambda: "buf",
        getDataType=lambda: buf_type,
        getSize=lambda: 64,
        getStorage=lambda: FakeStorage("stack", None, -72),
    )
    scalar = SimpleNamespace(
        getName=lambda: "i",
        getDataType=lambda: FakeDataType("int"),
        getSize=lambda: 4,
        getStorage=lambda: FakeStorage("register", "a0"),
    )

    payload = serialize_high_function(
        fake_high_function([], symbols=[symbol, scalar]),
        fake_func(),
        fake_program(),
        schema_version=SCHEMA,
    )

    # Only stack-resident locals are capacity facts; the register scalar is dropped.
    assert [entry["name"] for entry in payload["locals"]] == ["buf"]
    buf = payload["locals"][0]
    assert buf["size"] == 64
    assert buf["array"] == {"elem_size": 1, "count": 64}
    assert buf["storage"]["stack_offset"] == -72


class _FakeAddress:
    """An address that supports .add(offset) and .toString()."""

    def __init__(self, name: str):
        self._name = name
        try:
            self._int = int(name, 16)
        except ValueError:
            self._int = None

    def add(self, offset):
        if self._int is None:
            return _FakeAddress(self._name)
        return _FakeAddress(f"{self._int + offset:08x}")

    def toString(self):
        return self._name

    def getOffset(self):
        return self._int


class FakeMemory:
    def __init__(
        self, values, writable, big_endian=False, execute=False, readable=True
    ):
        self._values = values  # addr string -> (int value, size)
        self._writable = writable
        self._big_endian = big_endian
        self._execute = execute
        self._readable = readable
        self._flat: dict[int, int] = {}
        for addr_str, (value, sz) in values.items():
            base = int(addr_str, 16)
            order = "big" if big_endian else "little"
            for i, b in enumerate(value.to_bytes(sz, order)):
                self._flat[base + i] = b

    def getBlock(self, addr):
        name = addr.toString()
        base = None
        try:
            addr_int = int(name, 16)
            for key in self._values:
                key_int = int(key, 16)
                _, sz = self._values[key]
                if key_int <= addr_int < key_int + sz:
                    base = key
                    break
        except ValueError:
            pass
        if base is None and name not in self._values:
            return None
        return SimpleNamespace(
            isWrite=lambda: self._writable,
            isExecute=lambda: self._execute,
            isRead=lambda: self._readable,
        )

    def getByte(self, addr):
        return self._flat.get(int(addr.toString(), 16), 0)

    def getBytes(self, addr, buf):
        value, _size = self._values[addr.toString()]
        raw = value.to_bytes(len(buf), "big" if self._big_endian else "little")
        buf[:] = raw

    def isBigEndian(self):
        return self._big_endian


def test_rodata_resolves_readonly_reads():
    operand = FakeVarnode(0x120000, size=4, space="ram", addr="00120000")
    load = FakeOp(
        "LOAD",
        FakeVarnode(0x300),
        [FakeVarnode(0x9, space="const", const=True), operand],
    )
    memory = FakeMemory({"00120000": (0x92A, 4)}, writable=False)
    payload = serialize_high_function(
        fake_high_function([load]),
        fake_func(),
        fake_program(memory=memory),
        schema_version=SCHEMA,
    )

    assert payload["rodata"] == [{"addr": "00120000", "size": 4, "value": 0x92A}]


def test_rodata_skips_writable_globals():
    operand = FakeVarnode(0x130000, size=4, space="ram", addr="00130000")
    load = FakeOp(
        "LOAD",
        FakeVarnode(0x300),
        [FakeVarnode(0x9, space="const", const=True), operand],
    )
    memory = FakeMemory({"00130000": (0x10, 4)}, writable=True)
    payload = serialize_high_function(
        fake_high_function([load]),
        fake_func(),
        fake_program(memory=memory),
        schema_version=SCHEMA,
    )

    assert payload["rodata"] == []


# ── _read_unsigned byte-level reads ───────────────────────────────────


def test_read_unsigned_reads_bytes_individually():
    """_read_unsigned uses getByte per byte, not getBytes bulk transfer."""
    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00120000": (0xDEADBEEF, 4)}, writable=False)

    def broken_getBytes(*args, **kwargs):
        raise RuntimeError("getBytes should not be called")

    memory.getBytes = broken_getBytes
    addr = _FakeAddress("00120000")
    value = _read_unsigned(memory, addr, 4)
    assert value == 0xDEADBEEF


def test_read_unsigned_respects_endianness():
    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00120000": (0x0102, 2)}, writable=False, big_endian=True)
    addr = _FakeAddress("00120000")
    assert _read_unsigned(memory, addr, 2) == 0x0102

    memory_le = FakeMemory({"00120000": (0x0102, 2)}, writable=False, big_endian=False)
    assert _read_unsigned(memory_le, _FakeAddress("00120000"), 2) == 0x0102


def test_read_unsigned_returns_none_for_invalid_size():
    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00120000": (0xFF, 1)}, writable=False)
    addr = _FakeAddress("00120000")
    assert _read_unsigned(memory, addr, 0) is None
    assert _read_unsigned(memory, addr, 9) is None


def test_read_unsigned_returns_none_when_getbyte_raises():
    from ghidra_decomp.pcode.analysis import _read_unsigned

    class _RaisingMemory:
        def getByte(self, addr):
            raise RuntimeError("unmapped")

        def isBigEndian(self):
            return False

    assert _read_unsigned(_RaisingMemory(), _FakeAddress("00999000"), 4) is None


def test_read_unsigned_8_byte_pointer():
    """64-bit pointer read — the common case for table scanning."""
    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00402000": (0x00401000, 8)}, writable=False)
    addr = _FakeAddress("00402000")
    assert _read_unsigned(memory, addr, 8) == 0x00401000


def test_read_unsigned_skips_null_page_addresses():
    """Null-page addresses short-circuit to None before any getByte call."""
    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00000008": (0xDEAD, 4)}, writable=False)

    def broken_getByte(*args, **kwargs):
        raise RuntimeError("getByte should not be called for null-page addresses")

    memory.getByte = broken_getByte
    assert _read_unsigned(memory, _FakeAddress("00000008"), 4) is None


def test_read_unsigned_null_page_boundary():
    """Offsets below 0x1000 are skipped; 0x1000 and above are read normally."""
    from ghidra_decomp.pcode.analysis import _read_unsigned

    below = FakeMemory({"00000fff": (0xAB, 1)}, writable=False)
    assert _read_unsigned(below, _FakeAddress("00000fff"), 1) is None

    at = FakeMemory({"00001000": (0xCAFE, 2)}, writable=False)
    assert _read_unsigned(at, _FakeAddress("00001000"), 2) == 0xCAFE


def test_read_unsigned_no_warning_on_null_page(caplog):
    """A skipped null-page read emits no log record (no exception path taken)."""
    import logging

    from ghidra_decomp.pcode.analysis import _read_unsigned

    memory = FakeMemory({"00000010": (0x1, 4)}, writable=False)
    with caplog.at_level(logging.DEBUG):
        assert _read_unsigned(memory, _FakeAddress("00000010"), 4) is None
    assert not caplog.records


def test_dwarf_param_type_overrides_generic_uchar_pointer():
    high = FakeHighVariable(
        "buffer", FakeDataType("uchar", display_name="uchar * *"), FakeStorage()
    )
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    struct_type = FakeDataType(
        "mwifiex_ie_types_vendor_param_set",
        display_name="mwifiex_ie_types_vendor_param_set * *",
    )
    func = fake_func(
        parameters=[FakeParameter("buffer", struct_type, ordinal=1)],
        signature_source="Imported",
    )

    payload = serialize_high_function(
        fake_high_function([op]), func, fake_program(), schema_version=SCHEMA
    )

    entries = {e["highvar"]: e for e in payload["varnodes"]}
    assert entries["buffer"]["type"] == "mwifiex_ie_types_vendor_param_set * *"


def test_dwarf_param_type_keeps_specific_high_variable_type():
    high = FakeHighVariable(
        "priv",
        FakeDataType("mwifiex_private", display_name="mwifiex_private *"),
        FakeStorage(),
    )
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    declared = FakeDataType("mwifiex_private", display_name="mwifiex_private *")
    func = fake_func(
        parameters=[FakeParameter("priv", declared, ordinal=0)],
        signature_source="Imported",
    )

    payload = serialize_high_function(
        fake_high_function([op]), func, fake_program(), schema_version=SCHEMA
    )

    entries = {e["highvar"]: e for e in payload["varnodes"]}
    assert entries["priv"]["type"] == "mwifiex_private *"


def test_dwarf_param_type_no_override_when_high_type_is_not_generic():
    high = FakeHighVariable(
        "ctx",
        FakeDataType("some_ctx", display_name="some_ctx *"),
        FakeStorage(),
    )
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    declared = FakeDataType("other_ctx", display_name="other_ctx *")
    func = fake_func(
        parameters=[FakeParameter("ctx", declared, ordinal=0)],
        signature_source="Imported",
    )

    payload = serialize_high_function(
        fake_high_function([op]), func, fake_program(), schema_version=SCHEMA
    )

    entries = {e["highvar"]: e for e in payload["varnodes"]}
    assert entries["ctx"]["type"] == "some_ctx *"


def test_dwarf_param_type_works_without_parameters():
    high = FakeHighVariable(
        "buf", FakeDataType("uchar", display_name="uchar *"), FakeStorage()
    )
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    payload = serialize_high_function(
        fake_high_function([op]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entries = {e["highvar"]: e for e in payload["varnodes"]}
    assert entries["buf"]["type"] == "uchar *"


def test_call_arg_types_from_high_variable():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    dst_high = FakeHighVariable(
        "dst", FakeDataType("my_struct", display_name="my_struct *"), FakeStorage()
    )
    src_high = FakeHighVariable(
        "src",
        FakeDataType("other_struct", display_name="other_struct *"),
        FakeStorage(),
    )
    dst = FakeVarnode(0x300, high=dst_high)
    src = FakeVarnode(0x400, high=src_high)
    call = FakeOp("CALL", None, [target, dst, src])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "do_copy", hasNoReturn=lambda: False
            )
        }
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["arg_types"] == ["my_struct *", "other_struct *"]


def test_call_arg_types_null_for_constants_and_untyped():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    typed_high = FakeHighVariable(
        "buf", FakeDataType("hci_dev", display_name="hci_dev *"), FakeStorage()
    )
    typed_vn = FakeVarnode(0x300, high=typed_high)
    untyped_vn = FakeVarnode(0x400)
    call = FakeOp("CALL", None, [target, typed_vn, const(0x40), untyped_vn])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "memcpy", hasNoReturn=lambda: False
            )
        }
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["arg_types"] == ["hci_dev *", None, None]


def test_callind_arg_types():
    typed_high = FakeHighVariable(
        "ctx", FakeDataType("net_device", display_name="net_device *"), FakeStorage()
    )
    arg = FakeVarnode(0x300, high=typed_high)
    call = FakeOp("CALLIND", None, [FakeVarnode(0x100, space="register"), arg])

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["arg_types"] == ["net_device *"]


def test_call_return_type_from_high_variable():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    ret_high = FakeHighVariable(
        "ret",
        FakeDataType("mwifiex_private", display_name="mwifiex_private *"),
        FakeStorage(),
    )
    ret_vn = FakeVarnode(0x500, size=8, high=ret_high)
    call = FakeOp("CALL", ret_vn, [target, FakeVarnode(0x300)])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "alloc_priv", hasNoReturn=lambda: False
            )
        }
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["return_type"] == "mwifiex_private *"


def test_call_return_type_null_when_no_output():
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target, FakeVarnode(0x300)])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "free", hasNoReturn=lambda: False
            )
        }
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["return_type"] is None


def test_callind_return_type():
    ret_high = FakeHighVariable(
        "ret",
        FakeDataType("net_device", display_name="net_device *"),
        FakeStorage(),
    )
    ret_vn = FakeVarnode(0x500, size=8, high=ret_high)
    call = FakeOp("CALLIND", ret_vn, [FakeVarnode(0x100, space="register")])

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), fake_program(), schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["return_type"] == "net_device *"


def test_dwarf_param_type_ignores_analysis_sourced_params():
    high = FakeHighVariable(
        "buffer", FakeDataType("uchar", display_name="uchar * *"), FakeStorage()
    )
    varnode = FakeVarnode(0x100, size=8, high=high)
    op = FakeOp("COPY", FakeVarnode(0x200), [varnode])

    struct_type = FakeDataType(
        "mwifiex_ie_types_vendor_param_set",
        display_name="mwifiex_ie_types_vendor_param_set * *",
    )
    func = fake_func(
        parameters=[FakeParameter("buffer", struct_type, ordinal=1)],
        signature_source="Analysis",
    )

    payload = serialize_high_function(
        fake_high_function([op]), func, fake_program(), schema_version=SCHEMA
    )

    entries = {e["highvar"]: e for e in payload["varnodes"]}
    assert entries["buffer"]["type"] == "uchar * *"


# ── CALLOTHER → STORE resolution ──────────────────────────────────────


def test_callother_known_write_resolved_to_store():
    dest = FakeVarnode(0x200, size=8)
    value = FakeVarnode(0x300, size=16)
    callother = FakeOp("CALLOTHER", None, [const(73), dest, value])

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "STORE"
    assert op["callother_resolved"] is True
    assert op["original_userop"] == "movdqu"
    assert op["inputs"][0] == {"const": 0, "size": 4}
    assert op["inputs"][1]["size"] == 8
    assert op["inputs"][2]["size"] == 16


def test_callother_multiple_resolved_independently():
    dest_a = FakeVarnode(0x200, size=8)
    dest_b = FakeVarnode(0x400, size=8)
    val_a = FakeVarnode(0x300, size=16)
    val_b = FakeVarnode(0x500, size=16)
    op_a = FakeOp("CALLOTHER", None, [const(73), dest_a, val_a])
    op_b = FakeOp("CALLOTHER", None, [const(74), dest_b, val_b])

    payload = serialize_high_function(
        fake_high_function([op_a, op_b]),
        fake_func(),
        fake_program(userop_names={73: "movdqu", 74: "movdqa"}),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "STORE"
    assert payload["ops"][0]["original_userop"] == "movdqu"
    assert payload["ops"][1]["op"] == "STORE"
    assert payload["ops"][1]["original_userop"] == "movdqa"


def test_callother_resolved_store_preserves_varnode_ids():
    dest = FakeVarnode(0x200, size=8)
    value = FakeVarnode(0x300, size=16)
    callother = FakeOp("CALLOTHER", None, [const(73), dest, value])
    user = FakeOp("COPY", FakeVarnode(0x600), [dest])

    payload = serialize_high_function(
        fake_high_function([callother, user]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    resolved_dest_id = payload["ops"][0]["inputs"][1]["vn"]
    copy_input_id = payload["ops"][1]["inputs"][0]["vn"]
    assert resolved_dest_id == copy_input_id


def test_callother_avx_variant_resolved():
    callother = FakeOp(
        "CALLOTHER",
        None,
        [const(90), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=32)],
    )

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={90: "vmovdqu"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "STORE"
    assert op["original_userop"] == "vmovdqu"
    assert op["inputs"][2]["size"] == 32


def test_callother_unknown_userop_stays_callother():
    callother = FakeOp(
        "CALLOTHER",
        None,
        [const(99), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=16)],
    )

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={99: "aes_encrypt"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "CALLOTHER"
    assert "callother_resolved" not in op


def test_callother_fewer_than_three_inputs_stays():
    callother = FakeOp("CALLOTHER", None, [const(73), FakeVarnode(0x200, size=8)])

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "CALLOTHER"


def test_callother_with_output_stays():
    output_vn = FakeVarnode(0x600, size=16)
    callother = FakeOp(
        "CALLOTHER",
        output_vn,
        [const(73), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=16)],
    )

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "CALLOTHER"
    assert "callother_resolved" not in payload["ops"][0]


def test_callother_no_language_api_no_crash():
    callother = FakeOp(
        "CALLOTHER",
        None,
        [const(73), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=16)],
    )

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "CALLOTHER"


def test_callother_userop_name_raises_skipped():
    good = FakeOp(
        "CALLOTHER",
        None,
        [const(73), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=16)],
    )
    bad = FakeOp(
        "CALLOTHER",
        None,
        [const(999), FakeVarnode(0x400, size=8), FakeVarnode(0x500, size=16)],
    )

    payload = serialize_high_function(
        fake_high_function([bad, good]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "CALLOTHER"
    assert payload["ops"][1]["op"] == "STORE"
    assert payload["ops"][1]["original_userop"] == "movdqu"


def test_callother_builtin_strncpy_resolved_with_explicit_length():
    dest = FakeVarnode(0x200, size=8)
    src = FakeVarnode(0x300, size=8)
    callother = FakeOp("CALLOTHER", None, [const(0x10000004), dest, src, const(16)])

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={0x10000004: "builtin_strncpy"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "STORE"
    assert op["callother_resolved"] is True
    assert op["original_userop"] == "builtin_strncpy"
    assert op["inputs"][0] == {"const": 0, "size": 4}
    assert op["inputs"][1]["size"] == 8
    assert op["inputs"][2]["size"] == 8


def test_callother_builtin_memcpy_resolved_with_explicit_length():
    dest = FakeVarnode(0x200, size=8)
    src = FakeVarnode(0x300, size=8)
    callother = FakeOp("CALLOTHER", None, [const(0x10000004), dest, src, const(32)])

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={0x10000004: "builtin_memcpy"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "STORE"
    assert op["callother_resolved"] is True
    assert op["original_userop"] == "builtin_memcpy"
    assert op["inputs"][2]["size"] == 8


def test_callother_sse_3_input_still_uses_src_size():
    dest = FakeVarnode(0x200, size=8)
    value = FakeVarnode(0x300, size=16)
    callother = FakeOp("CALLOTHER", None, [const(73), dest, value])

    payload = serialize_high_function(
        fake_high_function([callother]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    op = payload["ops"][0]
    assert op["op"] == "STORE"
    assert op["inputs"][2]["size"] == 16
    assert "const" not in op["inputs"][2] or op["inputs"][2].get("vn")


def test_normal_store_not_annotated():
    store = FakeOp(
        "STORE",
        None,
        [const(0), FakeVarnode(0x200, size=8), FakeVarnode(0x300, size=4)],
    )
    callother = FakeOp(
        "CALLOTHER",
        None,
        [const(73), FakeVarnode(0x400, size=8), FakeVarnode(0x500, size=16)],
    )

    payload = serialize_high_function(
        fake_high_function([store, callother]),
        fake_func(),
        fake_program(userop_names={73: "movdqu"}),
        schema_version=SCHEMA,
    )

    assert payload["ops"][0]["op"] == "STORE"
    assert "callother_resolved" not in payload["ops"][0]
    assert payload["ops"][1]["op"] == "STORE"
    assert payload["ops"][1]["callother_resolved"] is True


# ── string_value resolution on CALL args ─────────────────────────────


def test_call_arg_string_value_from_constant():
    """Constant arg pointing to a defined string gets string_value."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    fmt_arg = const(0x120000, size=4)
    call = FakeOp("CALL", None, [target, FakeVarnode(0x300), fmt_arg])
    listing = FakeListing({0x120000: FakeData("bpalogin user %s password %s")})
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "snprintf", hasNoReturn=lambda: False
            )
        },
        listing=listing,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["callee"] == "snprintf"
    assert entry["args"][1].get("string_value") == "bpalogin user %s password %s"
    assert "string_value" not in entry["args"][0]


def test_call_arg_string_value_through_ptrsub():
    """String resolved through PTRSUB(0, const_addr) pattern."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    ptrsub_out = FakeVarnode(0x500, space="unique")
    FakeOp("PTRSUB", ptrsub_out, [const(0, 8), const(0x120000, 8)])

    call = FakeOp(
        "CALL", None, [target, FakeVarnode(0x300), FakeVarnode(0x400), ptrsub_out]
    )
    listing = FakeListing({0x120000: FakeData("LOGIN user=%s pass=hunter2")})
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "snprintf", hasNoReturn=lambda: False
            )
        },
        listing=listing,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["args"][2].get("string_value") == "LOGIN user=%s pass=hunter2"


def test_call_arg_string_value_through_copy_chain():
    """String resolved through COPY -> CAST transparent op chain."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    inner = FakeVarnode(0x500, space="unique")
    FakeOp("COPY", inner, [const(0x120000, size=4)])
    outer = FakeVarnode(0x600, space="unique")
    FakeOp("CAST", outer, [inner])

    call = FakeOp("CALL", None, [target, outer])
    listing = FakeListing({0x120000: FakeData("cmd %s")})
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "system", hasNoReturn=lambda: False
            )
        },
        listing=listing,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    entry = payload["calls"][0]
    assert entry["args"][0].get("string_value") == "cmd %s"


def test_call_arg_no_string_value_when_not_a_string():
    """Constant pointing to non-string data has no string_value."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target, const(0x130000, size=4)])
    listing = FakeListing({0x130000: FakeData(42)})
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "foo", hasNoReturn=lambda: False
            )
        },
        listing=listing,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    assert "string_value" not in payload["calls"][0]["args"][0]


def test_call_arg_no_string_value_for_register_arg():
    """Register varnode with no def chain has no string_value."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    reg_arg = FakeVarnode(0x300, space="register")
    call = FakeOp("CALL", None, [target, reg_arg])
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "printf", hasNoReturn=lambda: False
            )
        },
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    assert "string_value" not in payload["calls"][0]["args"][0]


def test_call_arg_string_value_bytes_decoded():
    """Byte array value gets decoded as UTF-8."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target, const(0x120000, size=4)])
    listing = FakeListing({0x120000: FakeData(b"hello\x00")})
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "puts", hasNoReturn=lambda: False
            )
        },
        listing=listing,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    assert payload["calls"][0]["args"][0].get("string_value") == "hello\x00"


def test_calls_skip_op_with_null_target_seqnum():
    """CALL op whose seqnum.getTarget() returns None is skipped, not crash."""
    target_vn = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target_vn, const(0x40)])
    call.getSeqnum = lambda: SimpleNamespace(
        getTime=lambda: call._time,
        getTarget=lambda: None,
    )
    program = fake_program(
        functions={
            "00128104": SimpleNamespace(
                getName=lambda: "memmove", hasNoReturn=lambda: False
            )
        }
    )
    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )
    assert payload["calls"] == []


def test_resolve_indirect_calls_skips_null_target_seqnum():
    """CALLIND op whose seqnum.getTarget() returns None is skipped."""
    from ghidra_decomp.pcode.analysis import _resolve_indirect_calls

    call = FakeOp(
        "CALLIND",
        None,
        [FakeVarnode(0x102000, space="ram", addr="00102000"), FakeVarnode(0x300)],
    )
    call.getSeqnum = lambda: SimpleNamespace(
        getTime=lambda: 1,
        getTarget=lambda: None,
    )
    target_func = SimpleNamespace(
        getName=lambda: "op_add",
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: "00102000"),
    )
    prog = fake_program(functions={"00102000": target_func})
    edges = _resolve_indirect_calls([call], prog)
    assert edges == []


def test_call_arg_string_value_no_listing_no_crash():
    """Program without getListing does not crash."""
    target = FakeVarnode(0x128104, space="ram", addr="00128104")
    call = FakeOp("CALL", None, [target, const(0x120000, size=4)])
    program = SimpleNamespace(
        getLanguageID=lambda: SimpleNamespace(toString=lambda: "MIPS:LE:32:default"),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda addr: SimpleNamespace(
                getName=lambda: "test", hasNoReturn=lambda: False
            ),
            getFunctionContaining=lambda addr: None,
        ),
        getMemory=lambda: None,
        getRegister=lambda vn: None,
    )

    payload = serialize_high_function(
        fake_high_function([call]), fake_func(), program, schema_version=SCHEMA
    )

    assert "string_value" not in payload["calls"][0]["args"][0]


def test_space_name_returns_unique_per_broken_varnode():
    """Two varnodes that fail space resolution get distinct space names."""
    from ghidra_decomp.pcode.varnodes import _space_name

    class BrokenVarnode:
        def getAddress(self):
            raise AttributeError("java null")

    vn_a = BrokenVarnode()
    vn_b = BrokenVarnode()
    name_a = _space_name(vn_a)
    name_b = _space_name(vn_b)

    assert name_a.startswith("unknown_")
    assert name_b.startswith("unknown_")
    assert name_a != name_b
