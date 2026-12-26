"""Shared tree-sitter parsing utilities for the polish pipeline."""

from __future__ import annotations

import re
import threading

import tree_sitter as ts
import tree_sitter_c as tsc

_language: ts.Language | None = None
_local = threading.local()


def _get_language() -> ts.Language:
    global _language
    if _language is None:
        _language = ts.Language(tsc.language())
    return _language


def get_parser() -> ts.Parser:
    parser: ts.Parser | None = getattr(_local, "parser", None)
    if parser is None:
        parser = ts.Parser(_get_language())
        _local.parser = parser
    return parser


def parse(source: str) -> ts.Tree:
    return get_parser().parse(source.encode())


def query(pattern: str) -> ts.Query:
    return ts.Query(_get_language(), pattern)


def run_query(
    pattern: str, node: ts.Node
) -> list[tuple[int, dict[str, list[ts.Node]]]]:
    q = query(pattern)
    cursor = ts.QueryCursor(q)
    return list(cursor.matches(node))


def has_error(node: ts.Node) -> bool:
    return bool(node.has_error)


def braces_balanced(source: str) -> bool:
    """Check that brace depth never goes negative and ends at zero.

    Skips braces inside string/char literals and C comments so that
    ``"{"`` or ``'}'`` do not throw off the count.  Returns *False* for
    input where Ghidra emitted an extra ``}`` (depth goes negative) or
    left one open (depth > 0 at EOF).
    """
    depth = 0
    i = 0
    n = len(source)
    while i < n:
        c = source[i]
        # Line comment — skip to end of line.
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            i = source.find("\n", i)
            if i == -1:
                break
            i += 1
            continue
        # Block comment — skip to closing */.
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            i = source.find("*/", i + 2)
            if i == -1:
                break
            i += 2
            continue
        # String literal.
        if c == '"':
            i += 1
            while i < n and source[i] != '"':
                if source[i] == "\\":
                    i += 1  # skip escaped char
                i += 1
            i += 1  # past closing quote
            continue
        # Character literal.
        if c == "'":
            i += 1
            while i < n and source[i] != "'":
                if source[i] == "\\":
                    i += 1
                i += 1
            i += 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0


def is_parseable(source: str) -> bool:
    tree = parse(source)
    return not tree.root_node.has_error


_LABEL_BEFORE_BRACE = re.compile(r"(?m)^([ \t]*[A-Za-z_]\w*:)[ \t]*\n([ \t]*\})")


def normalize_labels(source: str) -> str:
    """Insert an empty statement after a label that precedes a closing brace.

    Ghidra emits ``LAB_x:`` immediately before ``}`` (an empty labeled
    statement), which the tree-sitter C grammar rejects as a syntax error,
    causing every polish transform to revert.  Turning ``LAB_x:\\n}`` into
    ``LAB_x: ;\\n}`` makes the function parse without changing behavior.  A
    label followed by a real statement is left untouched, and ``//`` comment
    lines cannot match (they start with ``/``).
    """
    return _LABEL_BEFORE_BRACE.sub(r"\1 ;\n\2", source)


def apply_edits(source: str, edits: list[tuple[int, int, str]]) -> str:
    sorted_edits = sorted(edits, key=lambda e: (e[0], -(e[1] - e[0])))
    filtered: list[tuple[int, int, str]] = []
    for start, end, replacement in sorted_edits:
        if any(
            s <= start and end <= e and (s, e) != (start, end) for s, e, _ in filtered
        ):
            continue
        filtered.append((start, end, replacement))
    source_bytes = source.encode("utf-8")
    for start, end, replacement in reversed(filtered):
        source_bytes = (
            source_bytes[:start] + replacement.encode("utf-8") + source_bytes[end:]
        )
    return source_bytes.decode("utf-8")


def node_text(node: ts.Node) -> str:
    return node.text.decode() if node.text else ""
