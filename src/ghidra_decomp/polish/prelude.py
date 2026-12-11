"""Typedef prelude that makes Ghidra's nonstandard types parseable by tree-sitter.

Also provides shared helpers used by multiple polish transforms.
"""

from __future__ import annotations

from ._parser import node_text

_SENTINEL_BEGIN = "/* __GHIDRA_PRELUDE_BEGIN__ */"
_SENTINEL_END = "/* __GHIDRA_PRELUDE_END__ */"

_TYPEDEFS = """\
typedef unsigned char byte;
typedef unsigned char undefined;
typedef unsigned char undefined1;
typedef unsigned short undefined2;
typedef unsigned int undefined3;
typedef unsigned int undefined4;
typedef unsigned long undefined5;
typedef unsigned long undefined6;
typedef unsigned long long undefined7;
typedef unsigned long long undefined8;
typedef unsigned int uint;
typedef unsigned short ushort;
typedef unsigned long ulong;
typedef unsigned long long ulonglong;
typedef long long longlong;
typedef int bool;
typedef int BOOL;
typedef void code;
typedef unsigned char uchar;
typedef unsigned int dword;
typedef unsigned short word;
typedef unsigned long long qword;
"""

GHIDRA_PRELUDE = f"{_SENTINEL_BEGIN}\n{_TYPEDEFS}{_SENTINEL_END}\n"

ZERO_LITERALS = frozenset(
    {"0", "0U", "0u", "0L", "0l", "0UL", "0ul", "0LL", "0ll", "0ULL", "0ull"}
)

NEGATE_OP = {"==": "!=", "!=": "==", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}


def inject_prelude(c_code: str) -> str:
    return GHIDRA_PRELUDE + c_code


def strip_prelude(c_code: str) -> str:
    begin = c_code.find(_SENTINEL_BEGIN)
    if begin == -1:
        return c_code
    end = c_code.find(_SENTINEL_END)
    if end == -1:
        return c_code
    end += len(_SENTINEL_END)
    if end < len(c_code) and c_code[end] == "\n":
        end += 1
    return c_code[:begin] + c_code[end:]


def negate_condition(text: str, node) -> str:
    """Negate a condition intelligently, avoiding double negation."""
    if node.type == "unary_expression":
        op = node.child(0)
        if op is not None and node_text(op) == "!":
            arg = node.child(1)
            if arg is not None:
                return node_text(arg)

    if node.type == "binary_expression":
        for child in node.children:
            if child.type in NEGATE_OP:
                lhs = node.child_by_field_name("left")
                rhs = node.child_by_field_name("right")
                if lhs is not None and rhs is not None:
                    return f"{node_text(lhs)} {NEGATE_OP[child.type]} {node_text(rhs)}"

    return f"!({text})"


def has_call_expression(node) -> bool:
    """Check recursively whether a node contains a call_expression."""
    if node.type == "call_expression":
        return True
    for child in node.children:
        if has_call_expression(child):
            return True
    return False


def get_indent(node, source: str) -> str:
    """Return the whitespace between start-of-line and the node."""
    line_start = node.start_byte
    while line_start > 0 and source[line_start - 1] in (" ", "\t"):
        line_start -= 1
    return source[line_start : node.start_byte]


def is_zero(node) -> bool:
    """Check if a node is a zero literal, including parenthesized forms."""
    if node is None:
        return False
    if node.type == "number_literal":
        return node_text(node) in ZERO_LITERALS
    if node.type == "parenthesized_expression" and node.named_child_count == 1:
        return is_zero(node.named_children[0])
    return False


def line_byte_range(node, source: str) -> tuple[int, int]:
    """Get byte range for the full line(s) containing a statement."""
    start = node.start_byte
    end = node.end_byte
    while start > 0 and source[start - 1] in (" ", "\t"):
        start -= 1
    while end < len(source) and source[end] in (" ", "\t"):
        end += 1
    if end < len(source) and source[end] == "\n":
        end += 1
    return start, end
