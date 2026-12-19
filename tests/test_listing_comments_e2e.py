"""E2e test: listing comment extraction from a debug-info binary."""

from __future__ import annotations

import pytest
from conftest import FIXTURES, load_json, require_ghidra, run_export_inprocess

BINARY = FIXTURES / "cfg_reachability_x86_32"

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def comments_corpus(tmp_path_factory):
    ghidra = require_ghidra()
    output = tmp_path_factory.mktemp("listing-comments") / "corpus"
    run_export_inprocess(BINARY, output, "--listing-comments", ghidra_path=ghidra)
    return output


def test_listing_comments_key_present(comments_corpus):
    """Every successfully decompiled function has a listing_comments list."""
    for func in load_json(comments_corpus, "functions.json"):
        if func["decompilation"]["status"] != "success":
            continue
        assert "listing_comments" in func, f"{func['name']} missing listing_comments"
        assert isinstance(func["listing_comments"], list)


def test_at_least_one_function_has_comments(comments_corpus):
    """Debug-info binary should produce at least one listing comment."""
    funcs = load_json(comments_corpus, "functions.json")
    with_comments = [
        f
        for f in funcs
        if f["decompilation"]["status"] == "success"
        and len(f.get("listing_comments", [])) > 0
    ]
    assert with_comments, (
        "expected at least one function with listing comments in a -g binary"
    )


def test_comment_entry_shape(comments_corpus):
    """Each comment entry has address, type, and text fields."""
    for func in load_json(comments_corpus, "functions.json"):
        for comment in func.get("listing_comments", []):
            assert "address" in comment
            assert comment["type"] in ("plate", "pre", "post", "eol")
            assert isinstance(comment["text"], str)
            assert len(comment["text"]) > 0


def test_no_listing_comments_without_flag(tmp_path_factory):
    """Without --listing-comments, the key is absent from function records."""
    ghidra = require_ghidra()
    output = tmp_path_factory.mktemp("no-comments") / "corpus"
    run_export_inprocess(BINARY, output, ghidra_path=ghidra)
    for func in load_json(output, "functions.json"):
        assert "listing_comments" not in func, (
            f"{func['name']} has listing_comments without --listing-comments flag"
        )
