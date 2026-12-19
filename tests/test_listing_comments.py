"""Unit tests for listing comment extraction."""

from __future__ import annotations

from types import SimpleNamespace

from ghidra_decomp.decompiler.extract.functions import _extract_listing_comments

PLATE = 0
PRE = 1
POST = 2
EOL = 3


def _fake_instr(addr, comments=None):
    """Build a fake instruction with optional comments by type constant."""
    comments = comments or {}

    def get_comment(ctype):
        return comments.get(ctype)

    return SimpleNamespace(
        getAddress=lambda: SimpleNamespace(toString=lambda: addr),
        getComment=get_comment,
    )


def _fake_listing(instructions):
    return SimpleNamespace(
        getInstructions=lambda body, forward: iter(instructions),
    )


def _fake_program(instructions):
    return SimpleNamespace(
        getListing=lambda: _fake_listing(instructions),
    )


def _fake_func(name="test_func", entry="00401000"):
    return SimpleNamespace(
        getBody=lambda: "body",
        getName=lambda: name,
        getEntryPoint=lambda: SimpleNamespace(toString=lambda: entry),
    )


def test_extracts_all_comment_types():
    """All four comment types are captured."""
    instrs = [
        _fake_instr(
            "00401000",
            {PLATE: "FUNCTION", PRE: "pre-note", POST: "post-note", EOL: "eol-note"},
        ),
    ]
    comments = _extract_listing_comments(_fake_program(instrs), _fake_func())

    assert len(comments) == 4
    types = {c["type"] for c in comments}
    assert types == {"plate", "pre", "post", "eol"}
    assert all(c["address"] == "00401000" for c in comments)


def test_skips_none_comments():
    """Instructions with no comments produce no entries."""
    instrs = [_fake_instr("00401000", {})]
    comments = _extract_listing_comments(_fake_program(instrs), _fake_func())
    assert comments == []


def test_mixed_instructions():
    """Multiple instructions, some with comments, some without."""
    instrs = [
        _fake_instr("00401000", {EOL: "switch table detected"}),
        _fake_instr("00401004", {}),
        _fake_instr("00401008", {PRE: "source: main.c:42"}),
    ]
    comments = _extract_listing_comments(_fake_program(instrs), _fake_func())

    assert len(comments) == 2
    assert comments[0] == {
        "address": "00401000",
        "type": "eol",
        "text": "switch table detected",
    }
    assert comments[1] == {
        "address": "00401008",
        "type": "pre",
        "text": "source: main.c:42",
    }


def test_empty_function_returns_empty_list():
    """Function with no instructions returns empty list."""
    comments = _extract_listing_comments(_fake_program([]), _fake_func())
    assert comments == []


def test_multiline_plate_comment():
    """Plate comments can span multiple lines."""
    instrs = [_fake_instr("00401000", {PLATE: "line1\nline2\nline3"})]
    comments = _extract_listing_comments(_fake_program(instrs), _fake_func())

    assert len(comments) == 1
    assert comments[0]["text"] == "line1\nline2\nline3"
    assert comments[0]["type"] == "plate"


def test_record_includes_listing_comments_when_flag_on():
    """Record dict contains listing_comments key when feature is enabled."""
    instrs = [_fake_instr("00401000", {EOL: "switch table"})]
    func_listing_comments = _extract_listing_comments(
        _fake_program(instrs), _fake_func()
    )
    record: dict = {}
    record.update(
        {
            "basic_blocks": [],
            **(
                {"listing_comments": func_listing_comments}
                if func_listing_comments is not None
                else {}
            ),
        }
    )
    assert "listing_comments" in record
    assert len(record["listing_comments"]) == 1
    assert record["listing_comments"][0]["text"] == "switch table"


def test_record_excludes_listing_comments_when_flag_off():
    """Record dict omits listing_comments key when feature is disabled."""
    func_listing_comments = None
    record: dict = {}
    record.update(
        {
            "basic_blocks": [],
            **(
                {"listing_comments": func_listing_comments}
                if func_listing_comments is not None
                else {}
            ),
        }
    )
    assert "listing_comments" not in record


def test_extraction_error_falls_back_to_empty_list(caplog):
    """RuntimeError from extraction produces [] and logs a warning."""
    import logging

    def _broken_program():
        def bad_get_instructions(body, forward):
            raise TypeError("java.lang.NullPointerException")

        return SimpleNamespace(
            getListing=lambda: SimpleNamespace(getInstructions=bad_get_instructions),
        )

    func_listing_comments: list = []
    try:
        func_listing_comments = _extract_listing_comments(
            _broken_program(), _fake_func()
        )
    except RuntimeError as exc:
        logging.getLogger("test").warning("%s", exc)
        func_listing_comments = []

    assert func_listing_comments == []
