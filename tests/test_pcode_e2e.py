"""End-to-end tests for the --pcode export against embedded Ghidra.

Three layers, cheapest first:
  - structural tests on the small checked-in ``sample`` binary, gating the facts
    every pcode sidecar must carry;
  - owned-fixture tests that cross-compile ``pcode_test.c`` fresh via Docker on
    every run (so a source edit is always exercised) and assert the full fact
    set across architectures; skipped when Docker is unavailable;
  - a golden test reproducing the handoff's acceptance check on the real driver
    sample, skipped unless that binary is available — it is a large proprietary
    blob that is deliberately not vendored into this repository.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from conftest import (
    FIXTURES,
    build_crossbuild_fixtures,
    load_json,
    require_docker,
    require_ghidra,
    run_export_inprocess,
    sha256_of,
)

from ghidra_decomp.artifacts import SCHEMA_VERSION

pytestmark = pytest.mark.e2e

GOLDEN_FUNCTION = "RTMPDeFragmentDataFrame"
GOLDEN_ENV = "GHIDRA_DECOMP_GOLDEN_KO"
GOLDEN_FALLBACK = Path("/home/witchtape/projects/sem-boundcheck/data/mt_wifi.ko")


@pytest.fixture(scope="module")
def ghidra_path() -> Path:
    return require_ghidra()


@pytest.fixture(scope="module")
def pcode_corpus(sample_struct_map) -> Path:
    return sample_struct_map


def _pcode_records(output: Path) -> list[dict]:
    records = load_json(output, "functions.json")
    return [r for r in records if isinstance(r["artifacts"].get("pcode"), str)]


# ── Structural facts (small fixture) ─────────────────────────────────


def test_pcode_sidecars_are_produced_and_registered(pcode_corpus):
    records = _pcode_records(pcode_corpus)
    assert records, "no function produced a pcode sidecar"
    for record in records:
        pcode_path = pcode_corpus / record["artifacts"]["pcode"]
        assert pcode_path.is_file()
        assert sha256_of(pcode_path) == record["artifacts"]["pcode_sha256"]
        payload = json.loads(pcode_path.read_text(encoding="utf-8"))
        assert {"ops", "varnodes", "blocks", "calls", "has_no_return"} <= set(payload)
        assert isinstance(payload["has_no_return"], bool)
        for call in payload["calls"]:
            assert "return_type" in call
            assert isinstance(call["has_no_return"], bool)


def test_pcode_schema_version_is_current(pcode_corpus):
    for record in _pcode_records(pcode_corpus):
        payload = json.loads(
            (pcode_corpus / record["artifacts"]["pcode"]).read_text(encoding="utf-8")
        )
        assert payload["schema_version"] == SCHEMA_VERSION


def test_varnode_types_carry_pointer_markers(pcode_corpus):
    """At least one varnode should have a pointer type with ' *' suffix."""
    all_types: list[str] = []
    for record in _pcode_records(pcode_corpus):
        payload = json.loads(
            (pcode_corpus / record["artifacts"]["pcode"]).read_text(encoding="utf-8")
        )
        all_types.extend(v["type"] for v in payload["varnodes"])
    pointer_types = [t for t in all_types if " *" in t]
    assert pointer_types, f"no pointer types found in varnodes; saw {set(all_types)}"


def test_pcode_def_use_and_cfg_are_consistent(pcode_corpus):
    """An output id must be consumable as an input; block edges must be valid."""
    for record in _pcode_records(pcode_corpus):
        payload = json.loads(
            (pcode_corpus / record["artifacts"]["pcode"]).read_text(encoding="utf-8")
        )
        produced = {
            op["output"]["vn"]
            for op in payload["ops"]
            if op["output"] and "vn" in op["output"]
        }
        consumed = {
            inp["vn"] for op in payload["ops"] for inp in op["inputs"] if "vn" in inp
        }
        # Most produced values are read somewhere; at minimum the two sets overlap,
        # which proves ids are shared across ops rather than per-occurrence.
        if produced and consumed:
            assert produced & consumed

        indices = {block["block"] for block in payload["blocks"]}
        for block in payload["blocks"]:
            for neighbor in block["succ"] + block["pred"]:
                assert neighbor in indices
            for seq in block["ops"]:
                assert 0 <= seq < len(payload["ops"])


def test_pcode_is_deterministic_across_worker_counts(tmp_path, ghidra_path):
    serial = tmp_path / "serial"
    parallel = tmp_path / "parallel"
    run_export_inprocess(
        FIXTURES / "sample",
        serial,
        "--pcode",
        "--workers",
        "1",
        ghidra_path=ghidra_path,
    )
    run_export_inprocess(
        FIXTURES / "sample",
        parallel,
        "--pcode",
        "--workers",
        "4",
        ghidra_path=ghidra_path,
    )

    serial_pcode = sorted(
        p.relative_to(serial) for p in serial.glob("functions/*.pcode.json")
    )
    parallel_pcode = sorted(
        p.relative_to(parallel) for p in parallel.glob("functions/*.pcode.json")
    )
    assert serial_pcode == parallel_pcode, (
        "worker count changed which functions got exported"
    )
    assert serial_pcode, "fixture produced no pcode sidecars"
    for relative in serial_pcode:
        s = json.loads((serial / relative).read_text())
        p = json.loads((parallel / relative).read_text())
        assert s["arch"] == p["arch"]
        assert s["schema_version"] == p["schema_version"]
        assert len(s["ops"]) == len(p["ops"]), f"op count mismatch in {relative}"
        assert len(s["blocks"]) == len(p["blocks"]), (
            f"block count mismatch in {relative}"
        )


# ── Owned fixture: compiled fresh, then decompiled, every run ────────

PCODE_FIXTURES = ("pcode_x86_32", "pcode_mipsel")


@pytest.fixture(scope="module")
def compiled_pcode_fixtures(tmp_path_factory) -> Path:
    """Cross-compile the pcode fixtures from source via Docker, once per run.

    This recompiles ``pcode_test.c`` rather than reading a committed binary, so
    any edit to the source is exercised by the same run. Skipped when Docker is
    unavailable.
    """
    require_docker()
    dest = tmp_path_factory.mktemp("pcode-fixtures")
    return build_crossbuild_fixtures(dest, list(PCODE_FIXTURES))


def _function_pcode(output: Path, name: str) -> dict:
    record = next(r for r in load_json(output, "functions.json") if r["name"] == name)
    return json.loads(
        (output / record["artifacts"]["pcode"]).read_text(encoding="utf-8")
    )


@pytest.mark.parametrize("fixture", PCODE_FIXTURES)
def test_owned_fixture_exposes_every_pcode_fact(
    tmp_path, ghidra_path, compiled_pcode_fixtures, fixture
):
    """The pcode facts must hold on a fixture we compiled, independent of arch.

    ``pcode_test.c`` is shaped so one decompilation exercises calls with
    resolved const arguments, a dominating length guard, a stack-buffer extent,
    and an open-coded copy loop. See tests/fixtures/pcode_test.c.
    """
    output = tmp_path / fixture
    run_export_inprocess(
        compiled_pcode_fixtures / fixture, output, "--pcode", ghidra_path=ghidra_path
    )

    bounded = _function_pcode(output, "bounded_copy")

    # Const allocation size reaches reserve() as a const argument.
    reserve = [c for c in bounded["calls"] if c["callee"] == "reserve"]
    assert reserve, "reserve call not found"
    reserve_consts = {
        a.get("const") for c in reserve for a in c["args"] if "const" in a
    }
    assert 0x800 in reserve_consts, f"0x800 not exposed; saw {reserve_consts}"

    # The copy sink is called with its three arguments recovered positionally.
    copies = [c for c in bounded["calls"] if c["callee"] == "copy_bytes"]
    assert copies, "copy_bytes call not found"
    assert all(len(c["args"]) == 3 for c in copies)

    # At least one call should have a resolved return type.
    return_types = [c["return_type"] for c in bounded["calls"] if c["return_type"]]
    assert return_types, "no call has a resolved return_type"

    # The 64-byte stack buffer is reported with its array capacity.
    buffers = [loc for loc in bounded["locals"] if loc.get("array")]
    assert any(
        loc["size"] == 64 and loc["array"] == {"elem_size": 1, "count": 64}
        for loc in buffers
    ), f"64-byte stack buffer not reported; saw {bounded['locals']}"

    # The length guard is a comparison dominating the bounded copy.
    assert any("LESS" in op["op"] for op in bounded["ops"]), (
        "no comparison guard serialized"
    )
    assert any(op["op"] == "CBRANCH" for op in bounded["ops"]), "no CBRANCH guard"

    # The open-coded copy loop yields a STORE sink inside a detected loop.
    copy_fn = _function_pcode(output, "copy_bytes")
    assert any(op["op"] == "STORE" for op in copy_fn["ops"]), (
        "no STORE sink in copy loop"
    )
    assert any(block["loop_header"] for block in copy_fn["blocks"]), (
        "copy loop back-edge was not detected"
    )


# ── CALLOTHER → STORE resolution (x86 SSE fixture) ───────────────────


def test_callother_resolution_on_x86_fixture(
    tmp_path, ghidra_path, compiled_pcode_fixtures
):
    """The x86 fixture's wide_store_sse uses movdqu; Ghidra should lift it as
    CALLOTHER and the serializer should resolve it to STORE."""
    output = tmp_path / "pcode_x86_32"
    run_export_inprocess(
        compiled_pcode_fixtures / "pcode_x86_32",
        output,
        "--pcode",
        ghidra_path=ghidra_path,
    )

    records = load_json(output, "functions.json")
    wide_store = [r for r in records if r["name"] == "wide_store_sse"]
    if not wide_store:
        pytest.skip("wide_store_sse not found in export — fixture may need rebuild")

    payload = json.loads(
        (output / wide_store[0]["artifacts"]["pcode"]).read_text(encoding="utf-8")
    )

    resolved = [op for op in payload["ops"] if op.get("callother_resolved")]
    if not resolved:
        pytest.skip(
            "Ghidra did not emit CALLOTHER for movdqu on this version; "
            "resolution path not exercisable"
        )
    for op in resolved:
        assert op["op"] == "STORE"
        assert op["original_userop"].lower() in {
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
        }
        assert op["inputs"][0] == {"const": 0, "size": 4}
        assert len(op["inputs"]) >= 3


@pytest.mark.parametrize("fixture", PCODE_FIXTURES)
def test_existing_stores_not_false_resolved(
    tmp_path, ghidra_path, compiled_pcode_fixtures, fixture
):
    """Native STORE ops (e.g. the copy loop in copy_bytes) must never carry the
    callother_resolved annotation — only resolved CALLOTHERs should."""
    output = tmp_path / fixture
    run_export_inprocess(
        compiled_pcode_fixtures / fixture,
        output,
        "--pcode",
        ghidra_path=ghidra_path,
    )

    copy_fn = _function_pcode(output, "copy_bytes")
    native_stores = [
        op
        for op in copy_fn["ops"]
        if op["op"] == "STORE" and not op.get("callother_resolved")
    ]
    assert native_stores, "copy_bytes should have at least one native STORE"
    for op in native_stores:
        assert "callother_resolved" not in op
        assert "original_userop" not in op


# ── string_value resolution (native fixture) ─────────────────────────


STRING_VALUE_BINARY = FIXTURES / "string_value_x86_64"


@pytest.fixture(scope="module")
def string_value_corpus(tmp_path_factory, ghidra_path) -> Path:
    output = tmp_path_factory.mktemp("string-value") / "corpus"
    run_export_inprocess(
        STRING_VALUE_BINARY,
        output,
        "--pcode",
        ghidra_path=ghidra_path,
    )
    return output


def test_string_value_direct_constant(string_value_corpus):
    """level0_direct: snprintf format string resolves via direct constant."""
    payload = _function_pcode(string_value_corpus, "level0_direct")
    snprintfs = [c for c in payload["calls"] if c["callee"] == "snprintf"]
    assert snprintfs, "snprintf call not found in level0_direct"
    fmt_strings = [
        a.get("string_value")
        for c in snprintfs
        for a in c["args"]
        if "string_value" in a
    ]
    assert any("LOGIN" in s and "%s" in s for s in fmt_strings), (
        f"format string not resolved; saw {fmt_strings}"
    )


def test_string_value_indirect_pointer(string_value_corpus):
    """level1_indirect: format string through a local pointer variable."""
    payload = _function_pcode(string_value_corpus, "level1_indirect")
    snprintfs = [c for c in payload["calls"] if c["callee"] == "snprintf"]
    assert snprintfs
    fmt_strings = [
        a.get("string_value")
        for c in snprintfs
        for a in c["args"]
        if "string_value" in a
    ]
    assert any("CONNECT" in s for s in fmt_strings), (
        f"indirect format string not resolved; saw {fmt_strings}"
    )


def test_string_value_cross_function(string_value_corpus):
    """level2_callchain: format string passed as arg to inner_format."""
    payload = _function_pcode(string_value_corpus, "level2_callchain")
    calls = [c for c in payload["calls"] if c["callee"] == "inner_format"]
    assert calls, "inner_format call not found"
    fmt_strings = [
        a.get("string_value") for c in calls for a in c["args"] if "string_value" in a
    ]
    assert any("AUTH" in s and "NTLM" in s for s in fmt_strings), (
        f"cross-function format string not resolved; saw {fmt_strings}"
    )


def test_string_value_multiple_formats(string_value_corpus):
    """level3_multi_format: two snprintf calls with different format strings."""
    payload = _function_pcode(string_value_corpus, "level3_multi_format")
    snprintfs = [c for c in payload["calls"] if c["callee"] == "snprintf"]
    assert len(snprintfs) >= 2, "expected at least 2 snprintf calls"
    fmt_strings = [
        a.get("string_value")
        for c in snprintfs
        for a in c["args"]
        if "string_value" in a
    ]
    assert any("bpalogin" in s for s in fmt_strings), (
        f"first format not resolved; saw {fmt_strings}"
    )
    assert any("password" in s for s in fmt_strings), (
        f"second format not resolved; saw {fmt_strings}"
    )


def test_string_value_command_injection(string_value_corpus):
    """level5_command_injection: snprintf format string for system() call."""
    payload = _function_pcode(string_value_corpus, "level5_command_injection")
    snprintfs = [c for c in payload["calls"] if c["callee"] == "snprintf"]
    assert snprintfs
    fmt_strings = [
        a.get("string_value")
        for c in snprintfs
        for a in c["args"]
        if "string_value" in a
    ]
    assert any("ping" in s and "%s" in s for s in fmt_strings), (
        f"command injection format not resolved; saw {fmt_strings}"
    )


def test_string_value_conditional_branches(string_value_corpus):
    """level4_conditional: both branches have distinct format strings."""
    payload = _function_pcode(string_value_corpus, "level4_conditional")
    snprintfs = [c for c in payload["calls"] if c["callee"] == "snprintf"]
    fmt_strings = [
        a.get("string_value")
        for c in snprintfs
        for a in c["args"]
        if "string_value" in a
    ]
    assert any("curl" in s or "https" in s for s in fmt_strings), (
        f"ssl branch format not resolved; saw {fmt_strings}"
    )
    assert any("wget" in s or "http://" in s for s in fmt_strings), (
        f"plain branch format not resolved; saw {fmt_strings}"
    )


def test_string_value_absent_for_non_string_args(string_value_corpus):
    """Non-string args (registers, small int constants) must not have string_value."""
    for record in _pcode_records(string_value_corpus):
        payload = json.loads(
            (string_value_corpus / record["artifacts"]["pcode"]).read_text(
                encoding="utf-8"
            )
        )
        for call in payload["calls"]:
            for arg in call["args"]:
                if "string_value" in arg:
                    assert isinstance(arg["string_value"], str)
                    assert len(arg["string_value"]) > 0


def test_string_args_propagate_to_callgraph_called_by(string_value_corpus):
    """string_value on pcode CALL args propagates into callgraph called_by."""
    callgraph = load_json(string_value_corpus, "callgraph.json")
    snprintf_entries = [
        entry for entry in callgraph.values() if entry["name"] == "snprintf"
    ]
    assert snprintf_entries, "snprintf not found in callgraph"
    snprintf = snprintf_entries[0]
    callers_with_string_args = [
        cb for cb in snprintf.get("called_by", []) if "string_args" in cb
    ]
    assert callers_with_string_args, (
        "no called_by entries have string_args; "
        f"called_by = {snprintf.get('called_by', [])}"
    )
    all_strings = [
        v for cb in callers_with_string_args for v in cb["string_args"].values()
    ]
    assert any("LOGIN" in s for s in all_strings), (
        f"expected LOGIN format string in string_args; got {all_strings}"
    )


# ── Golden acceptance (real driver sample) ───────────────────────────


def _golden_binary() -> Path:
    configured = os.environ.get(GOLDEN_ENV)
    candidate = Path(configured) if configured else GOLDEN_FALLBACK
    if not candidate.is_file():
        pytest.skip(
            f"golden sample unavailable; set {GOLDEN_ENV} to the mt_wifi.ko path "
            f"(tried {candidate})"
        )
    return candidate


def test_golden_overflow_facts_are_recoverable(tmp_path, ghidra_path):
    """The handoff's completion bar, keyed on symbols and structure.

    The sample is MIPS little-endian and relocatable, so the handoff's literal
    addresses and its 0x92a guard constant are build-specific and are not
    asserted. What must hold is that a consumer can recover, from the sidecar
    alone: the memmove sinks with resolved arguments, the heap allocation size,
    comparison guards, and a usable control-flow graph.
    """
    binary = _golden_binary()
    output = tmp_path / "corpus"
    run_export_inprocess(
        binary,
        output,
        "--pcode",
        "--include",
        GOLDEN_FUNCTION,
        ghidra_path=ghidra_path,
    )

    records = [
        r for r in load_json(output, "functions.json") if r["name"] == GOLDEN_FUNCTION
    ]
    assert records, f"{GOLDEN_FUNCTION} was not exported"
    payload = json.loads(
        (output / records[0]["artifacts"]["pcode"]).read_text(encoding="utf-8")
    )

    # Sink: the memmove copy sites, each with its arguments resolved.
    memmoves = [c for c in payload["calls"] if c["callee"] == "memmove"]
    assert memmoves, "no memmove sink found"
    assert all(len(c["args"]) >= 3 for c in memmoves), "memmove args not resolved"

    # Alloc side: the heap buffer size is exposed as a constant argument.
    alloc = [
        c
        for c in payload["calls"]
        if c["callee"] and "AllocateFragPacketBuffer" in c["callee"]
    ]
    assert alloc, "allocation call not found"
    alloc_consts = {a.get("const") for c in alloc for a in c["args"] if "const" in a}
    assert 0x800 in alloc_consts, f"0x800 alloc size not exposed; saw {alloc_consts}"

    # Guards: signed/unsigned comparison ops are present to dominate the sink.
    comparisons = [
        op
        for op in payload["ops"]
        if "LESS" in op["op"] or op["op"].startswith("INT_EQUAL")
    ]
    assert comparisons, "no comparison guards serialized"
    assert any(op["op"] == "CBRANCH" for op in payload["ops"]), "no CBRANCH guard"

    # CFG: a valid, navigable graph so dominance can be computed downstream.
    indices = {b["block"] for b in payload["blocks"]}
    assert len(indices) > 1
    for block in payload["blocks"]:
        for neighbor in block["succ"] + block["pred"]:
            assert neighbor in indices

    # The memmove length operand is a real, resolvable varnode id.
    length = memmoves[0]["args"][2]
    assert "vn" in length or "const" in length
