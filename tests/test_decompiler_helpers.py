"""Focused unit tests for Ghidra extraction helpers."""

import sys
from types import ModuleType, SimpleNamespace

import click
import pytest

from ghidra_decomp.decompiler import (
    STATUS_EXTERNAL,
    STATUS_FAILED,
    STATUS_FALLBACK,
    STATUS_SUCCESS,
    TYPE_USAGE_LIMIT,
    _addresses_with_status,
    _artifact_stem,
    _body_ranges,
    _build_vm_args,
    _decompiler_notes,
    _export_cpp,
    _extract_entry_points,
    _extract_exports,
    _extract_function_references,
    _extract_imports,
    _extract_strings,
    _extract_types,
    _failure_comment,
    _func_header_comment,
    _function_aliases,
    _high_function_locals,
    _high_local_record,
    _is_external_thunk,
    _mark_entry,
    _parse_address,
    _run_analysis,
    _sanitize_name,
    _start_pyghidra,
    _summarize_statuses,
    _symbols_at,
    _thunk_target,
    _variable_record,
    decompile_binary,
)


class Address:
    def __init__(self, value):
        self.value = value
        try:
            self._int = int(value, 16)
        except (ValueError, TypeError):
            self._int = 0

    def toString(self):
        return self.value

    def __str__(self):
        return self.value

    def getOffset(self):
        return self._int

    def add(self, offset):
        return Address(f"{self._int + offset:08x}")


def test_artifact_stem_is_bounded_ascii_portable_and_collision_resistant():
    first = _artifact_stem("overlay:8000", "CON/" + "\N{SNOWMAN}" * 200)
    second = _artifact_stem("overlay:8000", "CON?" + "\N{SNOWMAN}" * 200)

    assert len(first) <= 120
    assert first.isascii()
    assert all(char.isalnum() or char in "._-" for char in first)
    assert first != second
    assert _sanitize_name("NUL") == "_NUL"


def test_multiline_failure_is_fully_commented():
    content = _failure_comment("first line\nsecond line")

    assert content.splitlines() == [
        "// DECOMPILATION FAILED: first line",
        "// DECOMPILATION FAILED: second line",
    ]


def test_parse_address_uses_string_overload_for_unsigned_high_half():
    space = SimpleNamespace(getSize=lambda: 64)
    received = []
    space.getAddress = lambda value: received.append(value) or Address(value)
    program = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space)
    )

    address = _parse_address(
        program, "0xffff800000000000", label="entry", param_hint="'--entry'"
    )

    assert address.toString() == "ffff800000000000"
    assert received == ["ffff800000000000"]


def test_parse_address_rejects_out_of_range_value():
    space = SimpleNamespace(getSize=lambda: 32)
    program = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space)
    )

    with pytest.raises(click.BadParameter, match="outside the 32-bit address space"):
        _parse_address(program, "0x100000000", label="entry", param_hint="'--entry'")


def test_mark_entry_rejects_address_outside_memory_before_transaction():
    address = Address("1000")
    space = SimpleNamespace(getSize=lambda: 32, getAddress=lambda value: address)
    program = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space),
        getMemory=lambda: SimpleNamespace(contains=lambda candidate: False),
    )

    with pytest.raises(click.ClickException, match="not in program memory"):
        _mark_entry(program, "0x1000")


def test_mark_entry_rolls_back_when_disassembly_produces_no_instruction(monkeypatch):
    address = Address("1000")
    transactions = []
    space = SimpleNamespace(getSize=lambda: 32, getAddress=lambda value: address)
    program = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space),
        getMemory=lambda: SimpleNamespace(contains=lambda candidate: True),
        getListing=lambda: SimpleNamespace(getInstructionAt=lambda candidate: None),
        startTransaction=lambda name: 7,
        endTransaction=lambda transaction, commit: transactions.append(
            (transaction, commit)
        ),
    )
    fake_flat_api = SimpleNamespace(disassemble=lambda candidate: False)
    fake_module = SimpleNamespace(FlatProgramAPI=lambda prog: fake_flat_api)
    monkeypatch.setitem(sys.modules, "ghidra.program.flatapi", fake_module)

    with pytest.raises(click.ClickException, match="could not disassemble"):
        _mark_entry(program, "0x1000")

    assert transactions == [(7, False)]


def test_empty_input_is_rejected_before_ghidra_start(tmp_path):
    binary = tmp_path / "empty.bin"
    binary.touch()

    with pytest.raises(click.ClickException, match="Input file is empty"):
        decompile_binary(binary, tmp_path / "output")

    assert not (tmp_path / "output").exists()


def test_function_references_include_offcut_sources():
    source = Address("1001")
    target = Address("2000")
    ref_type = SimpleNamespace(
        isCall=lambda: True, __str__=lambda self: "UNCONDITIONAL_CALL"
    )
    ref = SimpleNamespace(
        getFromAddress=lambda: source,
        getToAddress=lambda: target,
        getReferenceType=lambda: ref_type,
        getOperandIndex=lambda: 0,
        getSource=lambda: "ANALYSIS",
        isPrimary=lambda: True,
    )
    ref_manager = SimpleNamespace(
        getReferenceSourceIterator=lambda body, forward: [source],
        getReferencesFrom=lambda address: [ref],
    )
    function_manager = SimpleNamespace(
        getFunctionAt=lambda address: None,
        getFunctionContaining=lambda address: None,
    )
    program = SimpleNamespace(
        getReferenceManager=lambda: ref_manager,
        getFunctionManager=lambda: function_manager,
    )
    function = SimpleNamespace(
        getBody=lambda: object(),
        getEntryPoint=lambda: Address("1000"),
        getName=lambda: "offcut_caller",
    )

    references, calls = _extract_function_references(program, function)

    assert references[0]["from_address"] == "1001"
    assert calls[0]["call_site"] == "1001"


def test_imports_include_external_and_linkage_addresses():
    external = Address("EXTERNAL:1")
    external_location = SimpleNamespace(
        getAddress=lambda: Address("other:1234"),
        getLibraryName=lambda: "library",
    )
    function = SimpleNamespace(
        getName=lambda: "imported",
        getEntryPoint=lambda: external,
        getExternalLocation=lambda: external_location,
        getFunctionThunkAddresses=lambda recursive: [Address("2000"), Address("1000")],
    )
    program = SimpleNamespace(
        getFunctionManager=lambda: SimpleNamespace(
            getExternalFunctions=lambda: [function]
        )
    )

    assert _extract_imports(program) == [
        {
            "name": "imported",
            "library": "library",
            "address": "EXTERNAL:1",
            "external_address": "other:1234",
            "linkage_addresses": ["1000", "2000"],
        }
    ]


def test_strings_skip_none_and_retain_string_valued_char_arrays(monkeypatch):
    data_module = ModuleType("ghidra.program.model.data")

    class AbstractStringDataType:
        pass

    data_module.AbstractStringDataType = AbstractStringDataType
    monkeypatch.setitem(sys.modules, "ghidra.program.model.data", data_module)

    def defined_data(data_type, value, address):
        return SimpleNamespace(
            getDataType=lambda: data_type,
            getValue=lambda: value,
            getAddress=lambda: Address(address),
            getLength=lambda: 8,
        )

    items = [
        defined_data(AbstractStringDataType(), None, "1000"),
        defined_data(object(), "char array", "2000"),
        defined_data(object(), None, "3000"),
    ]
    program = SimpleNamespace(
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=lambda address: []),
        getFunctionManager=lambda: object(),
        getListing=lambda: SimpleNamespace(getDefinedData=lambda forward: items),
    )

    assert _extract_strings(program) == [
        {"address": "2000", "value": "char array", "length": 8, "xrefs": []}
    ]


def test_exports_select_one_global_primary_symbol_per_address():
    global_namespace = SimpleNamespace(
        isGlobal=lambda: True, getName=lambda qualified: "Global"
    )
    local_namespace = SimpleNamespace(
        isGlobal=lambda: False, getName=lambda qualified: "function"
    )

    def symbol(name, address, namespace, primary):
        return SimpleNamespace(
            getName=lambda: name,
            getAddress=lambda: Address(address),
            getParentNamespace=lambda: namespace,
            isPrimary=lambda: primary,
            isExternalEntryPoint=lambda: True,
        )

    symbols = [
        symbol("$x", "1000", local_namespace, False),
        symbol("exported", "1000", global_namespace, True),
        symbol("exported_alias", "1000", global_namespace, False),
        symbol(".L0", "2000", local_namespace, True),
        symbol("global_fallback", "2000", global_namespace, False),
    ]
    program = SimpleNamespace(
        getSymbolTable=lambda: SimpleNamespace(getAllSymbols=lambda forward: symbols)
    )

    assert _extract_exports(program) == [
        {
            "name": "exported",
            "address": "1000",
            "namespace": "Global",
            "is_primary": True,
        },
        {
            "name": "global_fallback",
            "address": "2000",
            "namespace": "Global",
            "is_primary": False,
        },
    ]


def test_symbols_at_preserves_primary_and_alias_symbols():
    namespace = SimpleNamespace(getName=lambda include_namespace: "global")
    symbol_type = SimpleNamespace(toString=lambda: "Label")

    def symbol(name, primary):
        return SimpleNamespace(
            getName=lambda: name,
            getParentNamespace=lambda: namespace,
            getSymbolType=lambda: symbol_type,
            isPrimary=lambda: primary,
        )

    symbols = [symbol("primary", True), symbol("alias", False)]
    program = SimpleNamespace(
        getSymbolTable=lambda: SimpleNamespace(getSymbols=lambda address: symbols)
    )

    assert _symbols_at(program, Address("1000")) == [
        {
            "name": "primary",
            "namespace": "global",
            "type": "Label",
            "is_primary": True,
        },
        {
            "name": "alias",
            "namespace": "global",
            "type": "Label",
            "is_primary": False,
        },
    ]


def test_function_aliases_are_unique_and_retain_nonprimary_same_name():
    symbols = [
        {"name": "function", "is_primary": True},
        {"name": "function", "is_primary": False},
        {"name": "alias", "is_primary": False},
        {"name": "alias", "is_primary": False},
    ]

    assert _function_aliases("function", symbols) == ["function", "alias"]


def test_manifest_entry_points_exclude_non_executable_data_exports(monkeypatch):
    exports = [{"address": value} for value in ("1000", "2000", "3000")]
    monkeypatch.setattr(
        "ghidra_decomp.decompiler.extract.program._extract_exports",
        lambda program: exports,
    )
    blocks = {
        "1000": SimpleNamespace(isExecute=lambda: False),
        "2000": SimpleNamespace(isExecute=lambda: True),
        "3000": SimpleNamespace(isExecute=lambda: False),
    }
    program = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(
            getAddress=lambda value: Address(value)
        ),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda address: object() if address.value == "1000" else None
        ),
        getMemory=lambda: SimpleNamespace(
            getBlock=lambda address: blocks[address.value]
        ),
    )

    assert _extract_entry_points(program) == ["1000", "2000"]


def _range(start, end):
    return SimpleNamespace(
        getMinAddress=lambda: Address(start), getMaxAddress=lambda: Address(end)
    )


def test_body_ranges_preserves_every_range_of_a_noncontiguous_function():
    body = SimpleNamespace(
        getAddressRanges=lambda forward: [
            _range("00100234", "0010028f"),
            _range("00100400", "0010043f"),
        ]
    )

    assert _body_ranges(body) == [
        {"start": "00100234", "end": "0010028f"},
        {"start": "00100400", "end": "0010043f"},
    ]


def test_body_ranges_is_empty_for_a_function_without_addresses():
    assert _body_ranges(SimpleNamespace(getAddressRanges=lambda forward: [])) == []


def _status_record(address, status, reused=False):
    return {
        "address": address,
        "decompilation": {"status": status, "error": None, "reused": reused},
    }


def test_status_summary_counts_every_decompilation_outcome():
    records = [
        _status_record("1000", STATUS_SUCCESS),
        _status_record("2000", STATUS_SUCCESS, reused=True),
        _status_record("3000", STATUS_FALLBACK),
        _status_record("4000", STATUS_FAILED),
        _status_record("5000", STATUS_EXTERNAL),
    ]

    counts = _summarize_statuses(records)

    assert counts == {
        "discovered": 5,
        "successful": 2,
        "fallback": 1,
        "failed": 1,
        "external": 1,
        "skipped": 1,
    }
    # Outcomes partition the corpus; reuse is a separate dimension that overlaps
    # them, so it is deliberately excluded from this identity.
    assert counts["discovered"] == (
        counts["successful"]
        + counts["fallback"]
        + counts["failed"]
        + counts["external"]
    )
    assert counts["skipped"] <= counts["discovered"]
    assert _addresses_with_status(records, STATUS_FAILED) == ["4000"]
    assert _addresses_with_status(records, STATUS_FALLBACK) == ["3000"]
    assert _addresses_with_status(records, STATUS_EXTERNAL) == ["5000"]


def test_status_summary_counts_reuse_independently_of_outcome():
    records = [
        _status_record("1000", STATUS_SUCCESS, reused=True),
        _status_record("2000", STATUS_FALLBACK, reused=True),
    ]

    counts = _summarize_statuses(records)

    assert counts["skipped"] == 2
    assert counts["successful"] == 1
    assert counts["fallback"] == 1


def test_status_summary_counts_an_unknown_status_as_failed():
    counts = _summarize_statuses([_status_record("1000", "bogus")])

    assert counts["failed"] == 1
    assert counts["discovered"] == 1


def test_status_summary_of_an_empty_corpus_is_all_zero():
    assert _summarize_statuses([]) == {
        "discovered": 0,
        "successful": 0,
        "fallback": 0,
        "failed": 0,
        "external": 0,
        "skipped": 0,
    }


def _thunk(target=None, is_thunk=True):
    return SimpleNamespace(
        isThunk=lambda: is_thunk,
        getThunkedFunction=lambda recursive: target,
    )


def test_only_a_thunk_to_an_imported_symbol_is_external():
    imported = SimpleNamespace(isExternal=lambda: True)
    internal = SimpleNamespace(isExternal=lambda: False)

    assert _is_external_thunk(_thunk(imported))
    assert not _is_external_thunk(_thunk(internal))
    assert not _is_external_thunk(_thunk(None))
    assert not _is_external_thunk(_thunk(imported, is_thunk=False))


def test_a_thunk_records_its_target_name_and_address():
    target = SimpleNamespace(
        getName=lambda: "getenv", getEntryPoint=lambda: Address("EXTERNAL:00000001")
    )

    assert _thunk_target(_thunk(target)) == {
        "name": "getenv",
        "address": "EXTERNAL:00000001",
    }


def test_a_thunk_with_an_unresolvable_target_still_records_the_keys():
    # The shape stays stable so a consumer never has to test for a missing block.
    assert _thunk_target(_thunk(None)) == {"name": None, "address": None}


def test_a_plain_function_records_no_thunk_target():
    assert _thunk_target(_thunk(None, is_thunk=False)) is None


def test_a_thunk_is_followed_to_its_final_target():
    seen = []
    target = SimpleNamespace(
        getName=lambda: "final", getEntryPoint=lambda: Address("2000")
    )
    func = SimpleNamespace(
        isThunk=lambda: True,
        getThunkedFunction=lambda recursive: seen.append(recursive) or target,
    )

    _thunk_target(func)

    assert seen == [True], "a thunk chain must be followed to the end"


def test_decompiler_warnings_are_extracted_from_the_pseudocode():
    c_code = (
        "/* WARNING: Subroutine does not return */\n"
        "void abort_wrapper(void)\n{\n  abort();\n}\n"
    )

    assert _decompiler_notes(c_code) == [
        {"kind": "warning", "text": "Subroutine does not return"}
    ]


def test_every_warning_in_one_function_is_kept():
    c_code = (
        "/* WARNING: Subroutine does not return */\n"
        "/* WARNING: Removing unreachable block (ram,0x00102874) */\n"
        "void f(void) { }\n"
    )

    notes = _decompiler_notes(c_code)

    assert [note["text"] for note in notes] == [
        "Subroutine does not return",
        "Removing unreachable block (ram,0x00102874)",
    ]


def test_a_multiline_warning_block_is_collapsed_into_one_note():
    # The x86-32 fixture emits exactly this shape.
    c_code = (
        "u32 f(void)\n{\n    /* Unresolved local var: u32 total@[???]\n     */\n}\n"
    )

    assert _decompiler_notes(c_code) == [
        {"kind": "unresolved_local", "text": "u32 total@[???]"}
    ]


def test_an_unresolved_local_is_classified_apart_from_a_warning():
    c_code = (
        "/* WARNING: Unknown calling convention */\n"
        "u32 f(void)\n{\n  /* Unresolved local var: u32 mixed@[???] */\n}\n"
    )

    assert [note["kind"] for note in _decompiler_notes(c_code)] == [
        "warning",
        "unresolved_local",
    ]


def test_an_unrecognized_comment_is_kept_verbatim_as_a_note():
    notes = _decompiler_notes("/* Something Ghidra has not said before */\nvoid f(){}")

    assert notes == [{"kind": "note", "text": "Something Ghidra has not said before"}]


def test_the_tools_own_header_is_never_parsed_as_a_warning():
    # The header and failure comments are `//`, so they cannot be picked up.
    header = _func_header_comment(
        SimpleNamespace(
            getEntryPoint=lambda: Address("1000"),
            getName=lambda: "f",
            getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 4),
            getCallingConventionName=lambda: "__cdecl",
            getParameterCount=lambda: 0,
            isThunk=lambda: False,
        )
    )

    assert _decompiler_notes(header) == []
    assert _decompiler_notes(_failure_comment("boom")) == []


def test_pseudocode_without_comments_yields_no_warnings():
    assert _decompiler_notes("int f(void) { return 0; }") == []
    assert _decompiler_notes("") == []


def test_an_empty_comment_block_is_not_recorded():
    assert _decompiler_notes("/*  */\nvoid f(){}") == []


class Storage:
    """A real class, because `str(storage)` must reach a `__str__` on the type."""

    def __init__(self, kind="register", register="EAX", offset=None):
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


def _storage(kind="register", register="EAX", offset=None):
    return Storage(kind, register, offset)


def _high_symbol(name, type_name, storage, is_parameter=False, size=4):
    return SimpleNamespace(
        getName=lambda: name,
        getDataType=lambda: SimpleNamespace(getName=lambda: type_name),
        getSize=lambda: size,
        getStorage=lambda: storage,
        isParameter=lambda: is_parameter,
    )


def _decompile_result(symbols):
    return SimpleNamespace(
        getHighFunction=lambda: SimpleNamespace(
            getLocalSymbolMap=lambda: SimpleNamespace(getSymbols=lambda: symbols)
        )
    )


def test_a_high_local_records_its_register_storage():
    symbol = _high_symbol("uVar1", "u32", _storage("register", "EAX"))

    assert _high_local_record(symbol) == {
        "name": "uVar1",
        "data_type": "u32",
        "size": 4,
        "storage": {
            "kind": "register",
            "register": "EAX",
            "stack_offset": None,
            "description": "EAX:4",
        },
        "source": None,
    }


def test_a_high_local_records_its_stack_offset():
    symbol = _high_symbol("local_10", "int", _storage("stack", None, -16))

    record = _high_local_record(symbol)

    assert record["storage"]["kind"] == "stack"
    assert record["storage"]["stack_offset"] == -16
    assert record["storage"]["register"] is None


def test_storage_records_are_identical_for_both_variable_kinds():
    # A register local and a register parameter must serialize the same way, or
    # a consumer has to special-case where the variable came from.
    storage = _storage("register", "EBX")
    high = _high_local_record(_high_symbol("uVar1", "u32", storage))
    plain = _variable_record(
        SimpleNamespace(
            getName=lambda: "uVar1",
            getDataType=lambda: SimpleNamespace(getName=lambda: "u32"),
            getLength=lambda: 4,
            getVariableStorage=lambda: storage,
            getSource=lambda: "USER_DEFINED",
        )
    )

    assert high["storage"] == plain["storage"]
    assert set(high) == set(plain)


def test_high_function_parameters_are_excluded_from_locals():
    symbols = [
        _high_symbol("values", "int *", _storage("stack", None, 4), is_parameter=True),
        _high_symbol("uVar1", "u32", _storage("register", "EAX")),
    ]

    locals_ = _high_function_locals(_decompile_result(symbols))

    assert [item["name"] for item in locals_] == ["uVar1"]


def test_locals_are_empty_when_the_decompiler_produced_no_high_function():
    assert _high_function_locals(None) == []
    assert _high_function_locals(SimpleNamespace(getHighFunction=lambda: None)) == []
    assert (
        _high_function_locals(
            SimpleNamespace(
                getHighFunction=lambda: SimpleNamespace(getLocalSymbolMap=lambda: None)
            )
        )
        == []
    )


def test_a_high_local_without_a_data_type_is_still_recorded():
    symbol = SimpleNamespace(
        getName=lambda: "unnamed",
        getDataType=lambda: None,
        getSize=lambda: 0,
        getStorage=lambda: None,
        isParameter=lambda: False,
    )

    record = _high_local_record(symbol)

    assert record["data_type"] == "undefined"
    assert record["storage"]["kind"] == "unassigned"


def _install_type_module(monkeypatch):
    """Install a fake `ghidra.program.model.data` carrying the dispatch classes.

    `_extract_types` selects on type rather than on a name, so the fakes must be
    real classes in a real inheritance tree: `Structure` and `Union` have to
    answer to `Composite`, and a built-in structure has to answer to both.
    """
    module = ModuleType("ghidra.program.model.data")

    class BuiltInDataType:
        pass

    class Composite:
        pass

    class Structure(Composite):
        pass

    class Union(Composite):
        pass

    class Enum:
        pass

    class TypeDef:
        pass

    class FunctionDefinition:
        pass

    class Pointer:
        pass

    class Array:
        pass

    class BuiltInStructure(Structure, BuiltInDataType):
        pass

    for cls in (
        BuiltInDataType,
        Composite,
        Structure,
        Union,
        Enum,
        TypeDef,
        FunctionDefinition,
        Pointer,
        Array,
    ):
        setattr(module, cls.__name__, cls)
    module.BuiltInStructure = BuiltInStructure
    monkeypatch.setitem(sys.modules, "ghidra.program.model.data", module)
    return module


def _archive(name="generic_clib", archive_type="FILE"):
    return SimpleNamespace(getName=lambda: name, getArchiveType=lambda: archive_type)


def _data_type(cls, name, *, category="/", alignment=4, archive=None, **methods):
    """Build one fake data type carrying the keys every record reads."""
    dt = cls()
    dt.getName = lambda: name
    dt.getPathName = lambda: f"{'' if category == '/' else category}/{name}"
    dt.getCategoryPath = lambda: SimpleNamespace(getPath=lambda: category)
    dt.getAlignment = lambda: alignment
    dt.getSourceArchive = lambda: archive
    for key, value in methods.items():
        setattr(dt, key, value)
    return dt


def _composite(cls, name, *, packing="DISABLED", explicit_packing=None, **kwargs):
    """Build a fake struct or union, which alone can answer layout questions."""
    minimum = kwargs.pop("minimum_alignment", None)
    alignment_type = kwargs.pop("alignment_type", "DEFAULT")
    dt = _data_type(cls, name, **kwargs)
    dt.getPackingType = lambda: packing
    dt.hasExplicitPackingValue = lambda: explicit_packing is not None
    dt.getExplicitPackingValue = lambda: explicit_packing
    dt.getAlignmentType = lambda: alignment_type
    dt.hasExplicitMinimumAlignment = lambda: minimum is not None
    dt.getExplicitMinimumAlignment = lambda: minimum
    return dt


def _field(name, type_name, offset=0, size=4):
    return SimpleNamespace(
        getFieldName=lambda: name,
        getDataType=lambda: SimpleNamespace(getName=lambda: type_name),
        getOffset=lambda: offset,
        getLength=lambda: size,
        getOrdinal=lambda: offset,
    )


def _struct(module, name, fields=(), **kwargs):
    return _composite(
        module.Structure,
        name,
        getLength=lambda: 8,
        getComponents=lambda: list(fields),
        **kwargs,
    )


def _typedef(module, name, base="uint", **kwargs):
    return _data_type(
        module.TypeDef,
        name,
        getBaseDataType=lambda: SimpleNamespace(getName=lambda: base),
        getDataType=lambda: SimpleNamespace(getName=lambda: base),
        **kwargs,
    )


def _pointer(module, target, name=None):
    """A pointer whose declaration reaches `target` when unwrapped."""
    label = name or f"{target.getName()} *"
    pointer = module.Pointer()
    pointer.getName = lambda: label
    pointer.getPathName = lambda: f"/{label}"
    pointer.getDataType = lambda: target
    return pointer


def _defined_data(data_type, address, label):
    return SimpleNamespace(
        getDataType=lambda: data_type,
        getAddress=lambda: Address(address),
        getLabel=lambda: label,
    )


def _typed_function(address, name, return_type=None, parameters=()):
    return SimpleNamespace(
        getEntryPoint=lambda: Address(address),
        getName=lambda: name,
        getReturnType=lambda: return_type,
        getParameters=lambda: list(parameters),
    )


def _parameter(data_type, ordinal):
    return SimpleNamespace(getDataType=lambda: data_type, getOrdinal=lambda: ordinal)


def _type_program(types, *, data=(), functions=()):
    return SimpleNamespace(
        getDataTypeManager=lambda: SimpleNamespace(getAllDataTypes=lambda: list(types)),
        getListing=lambda: SimpleNamespace(getDefinedData=lambda forward: list(data)),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctions=lambda forward: list(functions)
        ),
    )


def test_builtins_are_skipped_by_type_rather_than_by_name(monkeypatch):
    # The old name list dropped anything called `string`, including a structure
    # this binary actually defines.
    module = _install_type_module(monkeypatch)
    program = _type_program(
        [
            _struct(module, "string"),
            _composite(
                module.BuiltInStructure,
                "undefined8",
                getLength=lambda: 8,
                getComponents=list,
            ),
        ]
    )

    records = _extract_types(program)

    assert [record["name"] for record in records] == ["string"]


def test_every_record_carries_provenance_and_layout_keys(monkeypatch):
    module = _install_type_module(monkeypatch)
    program = _type_program(
        [
            _struct(module, "Point", category="/DWARF/sample.c"),
            _typedef(module, "u32", category="/DWARF/sample.c"),
        ]
    )

    records = {record["name"]: record for record in _extract_types(program)}

    expected = {
        "name",
        "path",
        "kind",
        "category_path",
        "alignment",
        "packing",
        "source_archive",
        "usage_count",
        "usage_truncated",
        "used_by",
    }
    assert expected <= set(records["Point"])
    assert expected <= set(records["u32"])
    assert records["Point"]["category_path"] == "/DWARF/sample.c"
    assert records["Point"]["path"] == "/DWARF/sample.c/Point"
    # A typedef has no members to pack and no packing rule to report, so the
    # keys are present and null rather than absent.
    assert records["u32"]["packing"] is None
    assert records["u32"]["alignment"] == {"value": 4, "type": None, "minimum": None}


def test_explicit_packing_and_minimum_alignment_are_recorded(monkeypatch):
    module = _install_type_module(monkeypatch)
    packed = _struct(
        module,
        "Packed",
        packing="EXPLICIT",
        explicit_packing=1,
        alignment_type="EXPLICIT",
        minimum_alignment=8,
        alignment=8,
    )

    (record,) = _extract_types(_type_program([packed]))

    assert record["packing"] == {"type": "EXPLICIT", "value": 1}
    assert record["alignment"] == {"value": 8, "type": "EXPLICIT", "minimum": 8}


def test_default_packing_reports_no_explicit_value(monkeypatch):
    module = _install_type_module(monkeypatch)

    (record,) = _extract_types(_type_program([_struct(module, "Plain")]))

    assert record["packing"] == {"type": "DISABLED", "value": None}
    assert record["alignment"]["minimum"] is None


def test_source_archive_records_the_provenance_ghidra_reports(monkeypatch):
    module = _install_type_module(monkeypatch)
    program = _type_program(
        [
            _struct(module, "Imported", archive=_archive("generic_clib_64", "FILE")),
            _struct(module, "Guessed"),
        ]
    )

    records = {record["name"]: record for record in _extract_types(program)}

    assert records["Imported"]["source_archive"] == {
        "name": "generic_clib_64",
        "archive_type": "FILE",
    }
    assert records["Guessed"]["source_archive"] is None


def test_a_pointer_typed_global_is_attributed_to_the_pointed_to_type(monkeypatch):
    module = _install_type_module(monkeypatch)
    point = _struct(module, "Point")
    program = _type_program(
        [point], data=[_defined_data(_pointer(module, point), "00104010", "g_origin")]
    )

    (record,) = _extract_types(program)

    assert record["usage_count"] == 1
    # `via` keeps the declaration, so a pointer use stays distinguishable from
    # a direct one.
    assert record["used_by"] == [
        {
            "kind": "data",
            "address": "00104010",
            "name": "g_origin",
            "ordinal": None,
            "via": "Point *",
        }
    ]


def test_function_returns_and_parameters_are_recorded_as_uses(monkeypatch):
    module = _install_type_module(monkeypatch)
    point = _struct(module, "Point")
    program = _type_program(
        [point],
        functions=[
            _typed_function("00101150", "make_point", return_type=point),
            _typed_function(
                "00101190",
                "translate",
                parameters=[_parameter(_pointer(module, point), 0)],
            ),
        ],
    )

    (record,) = _extract_types(program)

    assert record["used_by"] == [
        {
            "kind": "function_parameter",
            "address": "00101190",
            "name": "translate",
            "ordinal": 0,
            "via": "Point *",
        },
        {
            "kind": "function_return",
            "address": "00101150",
            "name": "make_point",
            "ordinal": None,
            "via": "Point",
        },
    ]


def test_usage_is_bounded_but_the_true_total_is_still_reported(monkeypatch):
    module = _install_type_module(monkeypatch)
    point = _struct(module, "Point")
    uses = TYPE_USAGE_LIMIT + 5
    program = _type_program(
        [point],
        data=[
            _defined_data(point, f"{0x100000 + index:08x}", f"g_{index}")
            for index in range(uses)
        ],
    )

    (record,) = _extract_types(program)

    # A truncated list must never read as a small one.
    assert record["usage_count"] == uses
    assert record["usage_truncated"] is True
    assert len(record["used_by"]) == TYPE_USAGE_LIMIT


def test_records_and_their_uses_come_back_sorted(monkeypatch):
    module = _install_type_module(monkeypatch)
    point = _struct(module, "Point")
    program = _type_program(
        [_struct(module, "Zebra"), point, _typedef(module, "Alpha")],
        data=[
            _defined_data(point, "00104020", "later"),
            _defined_data(point, "00104010", "earlier"),
        ],
    )

    records = _extract_types(program)

    # `getAllDataTypes()` has no documented ordering, and the types.json hash in
    # the manifest has to be reproducible across runs.
    assert [record["path"] for record in records] == ["/Alpha", "/Point", "/Zebra"]
    point_record = next(record for record in records if record["name"] == "Point")
    assert [use["address"] for use in point_record["used_by"]] == [
        "00104010",
        "00104020",
    ]


# --- _run_analysis verbose/quiet tests ---


def test_run_analysis_verbose_creates_monitored_flat_api(monkeypatch):
    calls = []
    program = SimpleNamespace(
        startTransaction=lambda label: 1,
        endTransaction=lambda tid, success: None,
    )

    class FakeMonitor:
        pass

    class FakeFlatProgramAPI:
        def __init__(self, prog, monitor=None):
            self.prog = prog
            self.monitor = monitor

        def analyzeAll(self, prog):
            calls.append(("monitored", prog, self.monitor is not None))

    flatapi_mod = ModuleType("ghidra.program.flatapi")
    flatapi_mod.FlatProgramAPI = FakeFlatProgramAPI
    task_mod = ModuleType("ghidra.util.task")
    task_mod.ConsoleTaskMonitor = FakeMonitor

    monkeypatch.setitem(sys.modules, "ghidra.program.flatapi", flatapi_mod)
    monkeypatch.setitem(sys.modules, "ghidra.util.task", task_mod)

    _run_analysis(program, verbose=True)

    assert len(calls) == 1
    assert calls[0][0] == "monitored"
    assert calls[0][2] is True


def test_run_analysis_quiet_uses_default_flat_api(monkeypatch):
    calls = []
    program = SimpleNamespace(
        startTransaction=lambda label: 1,
        endTransaction=lambda tid, success: None,
    )

    class FakeFlatProgramAPI:
        def __init__(self, prog, monitor=None):
            pass

        def analyzeAll(self, prog):
            calls.append(("default", prog))

    flatapi_mod = ModuleType("ghidra.program.flatapi")
    flatapi_mod.FlatProgramAPI = FakeFlatProgramAPI
    monkeypatch.setitem(sys.modules, "ghidra.program.flatapi", flatapi_mod)

    _run_analysis(program, verbose=False)

    assert len(calls) == 1
    assert calls[0][0] == "default"


# --- _build_vm_args / _start_pyghidra tests ---


def test_build_vm_args_default():
    assert _build_vm_args(50.0, False) == ["-XX:MaxRAMPercentage=50.0"]


def test_build_vm_args_with_print_flags():
    result = _build_vm_args(75.0, True)
    assert result == ["-XX:MaxRAMPercentage=75.0", "-XX:+PrintFlagsFinal"]


def test_start_pyghidra_passes_vm_args(monkeypatch):
    added_args = []

    class FakeLauncher:
        def __init__(self, install_dir=None):
            self.install_dir = install_dir

        def add_vmargs(self, arg):
            added_args.append(arg)

        def start(self):
            pass

    fake_pyghidra = SimpleNamespace(
        started=lambda: False,
        HeadlessPyGhidraLauncher=FakeLauncher,
    )
    monkeypatch.setitem(sys.modules, "pyghidra", fake_pyghidra)

    _start_pyghidra(None, vm_args=["-XX:MaxRAMPercentage=75.0"])

    assert added_args == ["-XX:MaxRAMPercentage=75.0"]


def test_start_pyghidra_already_started_warns(monkeypatch, caplog):
    import logging

    fake_pyghidra = SimpleNamespace(
        started=lambda: True,
        start=lambda **kw: None,
    )
    monkeypatch.setitem(sys.modules, "pyghidra", fake_pyghidra)

    with caplog.at_level(logging.WARNING):
        _start_pyghidra(None, vm_args=["-XX:MaxRAMPercentage=75.0"])

    assert "JVM already started" in caplog.text


# --- _export_cpp tests ---


def test_export_cpp_calls_exporter(tmp_path, monkeypatch):
    calls = []

    class FakeCppExporter:
        def export(self, java_file, program, memory, monitor):
            calls.append((java_file, program, memory, monitor))

    class FakeJavaFile:
        def __init__(self, path):
            self.path = path

    class FakeMonitor:
        pass

    exporter_mod = ModuleType("ghidra.app.util.exporter")
    exporter_mod.CppExporter = FakeCppExporter
    task_mod = ModuleType("ghidra.util.task")
    task_mod.ConsoleTaskMonitor = FakeMonitor
    java_io_mod = ModuleType("java.io")
    java_io_mod.File = FakeJavaFile

    monkeypatch.setitem(sys.modules, "ghidra.app.util.exporter", exporter_mod)
    monkeypatch.setitem(sys.modules, "ghidra.util.task", task_mod)
    monkeypatch.setitem(sys.modules, "java.io", java_io_mod)

    fake_memory = object()
    program = SimpleNamespace(getMemory=lambda: fake_memory)

    _export_cpp(program, tmp_path / "program.c")

    assert len(calls) == 1
    assert calls[0][1] is program
    assert calls[0][2] is fake_memory


def test_export_cpp_propagates_failure(tmp_path, monkeypatch):
    class FakeCppExporter:
        def export(self, *args):
            raise RuntimeError("export failed")

    exporter_mod = ModuleType("ghidra.app.util.exporter")
    exporter_mod.CppExporter = FakeCppExporter
    task_mod = ModuleType("ghidra.util.task")
    task_mod.ConsoleTaskMonitor = lambda: None
    java_io_mod = ModuleType("java.io")
    java_io_mod.File = lambda path: path

    monkeypatch.setitem(sys.modules, "ghidra.app.util.exporter", exporter_mod)
    monkeypatch.setitem(sys.modules, "ghidra.util.task", task_mod)
    monkeypatch.setitem(sys.modules, "java.io", java_io_mod)

    program = SimpleNamespace(getMemory=lambda: None)

    with pytest.raises(RuntimeError, match="export failed"):
        _export_cpp(program, tmp_path / "program.c")


# --- _resolve_address_taken tests ---


from ghidra_decomp.decompiler.extract.functions import _resolve_address_taken


class _RefType:
    def __init__(self, name):
        self._name = name

    def __str__(self):
        return self._name

    def isCall(self):
        return self._name in ("UNCONDITIONAL_CALL", "COMPUTED_CALL")


def _fake_ref(from_addr, to_addr, ref_type_str):
    return SimpleNamespace(
        getFromAddress=lambda: Address(from_addr),
        getToAddress=lambda: Address(to_addr),
        getReferenceType=lambda: _RefType(ref_type_str),
    )


def _address_taken_program(refs_to, *, functions=None, executable_addrs=None):
    """Build a fake program for _resolve_address_taken tests.

    refs_to: dict mapping target address string to list of fake refs
    functions: dict mapping address string to fake function
    executable_addrs: set of address strings in executable blocks
    """
    functions = functions or {}
    executable_addrs = executable_addrs or set()

    def get_refs_to(addr):
        return list(refs_to.get(addr.toString(), []))

    def get_function_containing(addr):
        return functions.get(addr.toString())

    block_cache = {}

    def get_block(addr):
        a = addr.toString()
        if a not in block_cache:
            block_cache[a] = SimpleNamespace(isExecute=lambda: a in executable_addrs)
        return block_cache[a]

    return SimpleNamespace(
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=get_refs_to),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda addr: functions.get(addr.toString()),
            getFunctionContaining=get_function_containing,
        ),
        getMemory=lambda: SimpleNamespace(getBlock=get_block),
        getAddressFactory=lambda: SimpleNamespace(
            getAddress=lambda v: Address(v),
            getDefaultAddressSpace=lambda: SimpleNamespace(getSize=lambda: 64),
        ),
        getDefaultPointerSize=lambda: 8,
        getListing=lambda: SimpleNamespace(getDataContaining=lambda addr: None),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda addr: None),
    )


def test_address_taken_set_for_data_ref():
    refs = {"00102000": [_fake_ref("001c5000", "00102000", "DATA")]}
    program = _address_taken_program(refs)
    record = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    records = [record]
    record_by_address = {"00102000": record}

    _resolve_address_taken(program, records, record_by_address)

    assert record["address_taken"] is True


def test_address_taken_false_when_no_data_refs():
    refs = {"00102000": [_fake_ref("00101000", "00102000", "UNCONDITIONAL_CALL")]}
    program = _address_taken_program(refs)
    record = {"address": "00102000", "name": "helper", "calls": [], "called_by": []}
    records = [record]
    record_by_address = {"00102000": record}

    _resolve_address_taken(program, records, record_by_address)

    assert record["address_taken"] is False


def test_address_taken_false_when_no_refs():
    program = _address_taken_program({})
    record = {"address": "00102000", "name": "isolated", "calls": [], "called_by": []}
    records = [record]
    record_by_address = {"00102000": record}

    _resolve_address_taken(program, records, record_by_address)

    assert record["address_taken"] is False


def test_address_taken_adds_caller_from_function_body():
    caller_func = SimpleNamespace(
        getName=lambda: "register_blits",
        getEntryPoint=lambda: Address("00101000"),
    )
    refs = {"00102000": [_fake_ref("00101050", "00102000", "DATA")]}
    program = _address_taken_program(refs, functions={"00101050": caller_func})
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    caller = {
        "address": "00101000",
        "name": "register_blits",
        "calls": [],
        "called_by": [],
    }
    records = [target, caller]
    record_by_address = {"00102000": target, "00101000": caller}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "register_blits"
    assert target["called_by"][0]["reference_type"] == "DATA_INDIRECT"
    assert target["called_by"][0]["indirect"] is True
    assert len(caller["calls"]) == 1
    assert caller["calls"][0]["name"] == "blit_gray"


def test_address_taken_hops_through_data_section():
    table_reader = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5000", "00102000", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
    }
    program = _address_taken_program(
        refs,
        functions={"00103020": table_reader},
        executable_addrs=set(),
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch = {"address": "00103000", "name": "dispatch", "calls": [], "called_by": []}
    records = [target, dispatch]
    record_by_address = {"00102000": target, "00103000": dispatch}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"


def test_address_taken_deduplicates_existing_callers():
    caller_func = SimpleNamespace(
        getName=lambda: "register_blits",
        getEntryPoint=lambda: Address("00101000"),
    )
    refs = {"00102000": [_fake_ref("00101050", "00102000", "DATA")]}
    program = _address_taken_program(refs, functions={"00101050": caller_func})
    target = {
        "address": "00102000",
        "name": "blit_gray",
        "calls": [],
        "called_by": [
            {
                "call_site": "00101050",
                "address": "00101000",
                "name": "register_blits",
                "reference_type": "UNCONDITIONAL_CALL",
            }
        ],
    }
    records = [target]
    record_by_address = {"00102000": target}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1


# ---------------------------------------------------------------------------
# Three-layer base detection tests for _resolve_address_taken
# ---------------------------------------------------------------------------


def _three_layer_program(
    refs_to,
    *,
    functions=None,
    block_ranges=None,
    data_containing=None,
    primary_symbols=None,
    pointer_size=8,
):
    """Fake program with Listing, SymbolTable, and Memory for three-layer tests.

    data_containing: dict mapping hex addr string to (base_hex, length) for
        getDataContaining — returns a Data object spanning base..base+length.
    primary_symbols: dict mapping hex addr string to symbol name string.
    """
    functions = functions or {}
    block_ranges = block_ranges or []
    data_containing = data_containing or {}
    primary_symbols = primary_symbols or {}

    def get_refs_to(addr):
        return list(refs_to.get(addr.toString(), []))

    def get_function_containing(addr):
        return functions.get(addr.toString())

    def get_function_at(addr):
        return functions.get(addr.toString())

    def get_block(addr):
        addr_int = addr.getOffset()
        for start, end, executable in block_ranges:
            if start <= addr_int <= end:
                return SimpleNamespace(
                    isExecute=lambda e=executable: e,
                    getStart=lambda s=start: Address(f"{s:08x}"),
                    getEnd=lambda e=end: Address(f"{e:08x}"),
                )
        return SimpleNamespace(
            isExecute=lambda: False,
            getStart=lambda: Address("00000000"),
            getEnd=lambda: Address("ffffffff"),
        )

    def get_data_containing(addr):
        for base_hex, length in data_containing.values():
            base_int = int(base_hex, 16)
            addr_int = addr.getOffset()
            if base_int <= addr_int < base_int + length:
                return SimpleNamespace(
                    getAddress=lambda b=base_hex: Address(b),
                    getLength=lambda l=length: l,
                )
        return None

    def get_primary_symbol(addr):
        a = addr.toString()
        name = primary_symbols.get(a)
        if name is not None:
            return SimpleNamespace(getName=lambda n=name: n, getAddress=lambda: addr)
        return None

    def get_address(value):
        return Address(value)

    return SimpleNamespace(
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=get_refs_to),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=get_function_at,
            getFunctionContaining=get_function_containing,
        ),
        getMemory=lambda: SimpleNamespace(getBlock=get_block),
        getAddressFactory=lambda: SimpleNamespace(
            getAddress=get_address,
            getDefaultAddressSpace=lambda: SimpleNamespace(
                getSize=lambda: pointer_size * 8,
            ),
        ),
        getDefaultPointerSize=lambda: pointer_size,
        getListing=lambda: SimpleNamespace(getDataContaining=get_data_containing),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=get_primary_symbol),
    )


# --- Positive cases ---


def test_layer1_data_containment():
    """Layer 1: slot inside composite Data object resolves base via Listing."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5008", "00102000", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
        "1c5000": [_fake_ref("00103020", "1c5000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
        data_containing={"001c5008": ("001c5000", 0x100)},
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"
    assert target["called_by"][0]["indirect"] is True


def test_layer2_symbol_containment():
    """Layer 2: no composite type, but symbol before slot resolves base."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5010", "00102000", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
        "1c5000": [_fake_ref("00103020", "1c5000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
        primary_symbols={"001c5000": "MyPrimitives"},
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"


def test_layer3_reference_containment():
    """Layer 3: no types or symbols, but backward address has code xrefs."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5010", "00102000", "DATA")],
        "001c5008": [_fake_ref("00103020", "001c5008", "DATA")],
        "1c5008": [_fake_ref("00103020", "1c5008", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"


def test_cache_hit_reuses_base():
    """Second slot in same struct resolves instantly via cache."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5008", "00102000", "DATA")],
        "00102100": [_fake_ref("001c5010", "00102100", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
        "1c5000": [_fake_ref("00103020", "1c5000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
        data_containing={
            "001c5008": ("001c5000", 0x100),
            "001c5010": ("001c5000", 0x100),
        },
    )
    target1 = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    target2 = {"address": "00102100", "name": "blit_rgb", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target1, target2, dispatch_rec]
    record_by_address = {
        "00102000": target1,
        "00102100": target2,
        "00103000": dispatch_rec,
    }

    _resolve_address_taken(program, records, record_by_address)

    assert len(target1["called_by"]) == 1
    assert len(target2["called_by"]) == 1
    assert target1["called_by"][0]["name"] == "dispatch"
    assert target2["called_by"][0]["name"] == "dispatch"


# --- Negative cases ---


def test_no_base_found_all_layers_fail():
    """All three layers fail — no composite type, no symbols, no refs backward."""
    refs = {
        "00102000": [_fake_ref("001c5008", "00102000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        block_ranges=[
            (0x001C5008, 0x001C5008, False),
        ],
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    records = [target]
    record_by_address = {"00102000": target}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 0


def test_base_has_no_code_xrefs():
    """Base found via Layer 1 but no code references to it."""
    refs = {
        "00102000": [_fake_ref("001c5008", "00102000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        block_ranges=[
            (0x001C0000, 0x001D0000, False),
        ],
        data_containing={"001c5008": ("001c5000", 0x100)},
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    records = [target]
    record_by_address = {"00102000": target}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 0


def test_slot_is_base_itself():
    """When slot is at the struct base, hop-2 finds xrefs directly (no fallback needed).

    The ref FROM 001c5000 triggers hop-2 which queries getReferencesTo(001c5000).
    That returns the code xref from dispatch, so hop-2 resolves it — the
    three-layer fallback is never reached.
    """
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5000", "00102000", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
        data_containing={"001c5000": ("001c5000", 0x100)},
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"


# --- Edge cases ---


def test_heterogeneous_struct():
    """AWT pattern: data pointers interleaved with function pointers.
    Layer 1 finds base despite non-function entries in the struct."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5028", "00102000", "DATA")],
        "001c5000": [_fake_ref("00103020", "001c5000", "DATA")],
        "1c5000": [_fake_ref("00103020", "1c5000", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
        data_containing={"001c5028": ("001c5000", 0x200)},
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"


def test_stripped_binary_no_symbols():
    """Layers 1 and 2 fail. Layer 3 finds base via backward code xref scan."""
    dispatch = SimpleNamespace(
        getName=lambda: "dispatch",
        getEntryPoint=lambda: Address("00103000"),
    )
    refs = {
        "00102000": [_fake_ref("001c5020", "00102000", "DATA")],
        "001c5010": [_fake_ref("00103020", "001c5010", "DATA")],
        "1c5010": [_fake_ref("00103020", "1c5010", "DATA")],
    }
    program = _three_layer_program(
        refs,
        functions={"00103020": dispatch},
        block_ranges=[
            (0x00100000, 0x00104000, True),
            (0x001C0000, 0x001D0000, False),
        ],
    )
    target = {"address": "00102000", "name": "blit_gray", "calls": [], "called_by": []}
    dispatch_rec = {
        "address": "00103000",
        "name": "dispatch",
        "calls": [],
        "called_by": [],
    }
    records = [target, dispatch_rec]
    record_by_address = {"00102000": target, "00103000": dispatch_rec}

    _resolve_address_taken(program, records, record_by_address)

    assert target["address_taken"] is True
    assert len(target["called_by"]) == 1
    assert target["called_by"][0]["name"] == "dispatch"
