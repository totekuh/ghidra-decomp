"""Unit tests for the decompilation polish pipeline."""

from __future__ import annotations

import re

from ghidra_decomp.polish import polish
from ghidra_decomp.polish._parser import is_parseable, normalize_labels
from ghidra_decomp.polish.bool_simplify import simplify_booleans
from ghidra_decomp.polish.compound_assign import simplify_compound_assignments
from ghidra_decomp.polish.dead_vars import eliminate_dead_variables
from ghidra_decomp.polish.goto_reduce import reduce_gotos
from ghidra_decomp.polish.loop_normalize import normalize_loops
from ghidra_decomp.polish.nested_if_flatten import flatten_nested_ifs
from ghidra_decomp.polish.prelude import (
    GHIDRA_PRELUDE,
    inject_prelude,
    strip_prelude,
)
from ghidra_decomp.polish.return_simplify import simplify_returns
from ghidra_decomp.polish.struct_fields import synthesize_struct_fields
from ghidra_decomp.polish.ternary_synthesis import synthesize_ternaries
from ghidra_decomp.polish.vtable_synthesis import synthesize_vtables

P = GHIDRA_PRELUDE


# ── Prelude ──────────────────────────────────────────────────────────


def test_inject_then_strip_is_identity():
    code = "int foo(void) { return 0; }\n"
    assert strip_prelude(inject_prelude(code)) == code


def test_injected_prelude_makes_ghidra_types_parseable():
    code = P + "undefined8 FUN_001(undefined4 p) { return p; }\n"
    assert is_parseable(code)


def test_strip_removes_only_prelude_lines():
    extra = "/* user comment */\n"
    code = extra + P + "int f(void) { return 0; }\n"
    stripped = strip_prelude(code)
    assert "user comment" in stripped
    assert "__GHIDRA_PRELUDE" not in stripped


# ── Dead variable elimination ────────────────────────────────────────


def _dv(body: str) -> str:
    code = P + body
    result = eliminate_dead_variables(code)
    return strip_prelude(result)


def test_removes_write_only_local():
    code = """\
uint f(uint p) {
    uint dead;
    uint live;
    dead = p * 3;
    live = p + 1;
    return live;
}
"""
    result = _dv(code)
    assert "dead" not in result
    assert "live" in result


def test_keeps_read_variable():
    code = """\
uint f(uint p) {
    uint x;
    x = p + 1;
    return x;
}
"""
    result = _dv(code)
    assert "x = p + 1" in result
    assert "return x" in result


def test_keeps_volatile_variable():
    code = """\
uint f(uint p) {
    volatile uint v;
    v = p;
    return 0;
}
"""
    result = _dv(code)
    assert "v = p" in result


def test_keeps_address_taken_variable():
    code = """\
uint f(uint p) {
    uint x;
    x = 5;
    other(&x);
    return 0;
}
"""
    result = _dv(code)
    assert "x = 5" in result


def test_dead_var_with_call_preserves_call():
    code = """\
uint f(uint p) {
    uint dead;
    dead = some_func(p);
    return 0;
}
"""
    result = _dv(code)
    assert "dead" not in result
    assert "some_func(p);" in result


def test_removes_multiple_dead_assignments():
    code = """\
uint f(uint p) {
    uint dead;
    dead = p * 1;
    dead = p * 2;
    dead = p * 3;
    return 0;
}
"""
    result = _dv(code)
    assert "dead" not in result


def test_dead_var_with_initializer():
    code = """\
uint f(uint p) {
    uint dead = p * 3;
    return 0;
}
"""
    result = _dv(code)
    assert "dead" not in result


# ── Boolean simplification ───────────────────────────────────────────


def _bs(body: str) -> str:
    code = P + body
    result = simplify_booleans(code)
    return strip_prelude(result)


def test_x_neq_zero_becomes_x():
    code = "uint f(uint x) { if (x != 0) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "if (x)" in result
    assert "!= 0" not in result


def test_x_eq_zero_becomes_not_x():
    code = "uint f(uint x) { if (x == 0) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "if (!x)" in result
    assert "== 0" not in result


def test_zero_neq_x_becomes_x():
    code = "uint f(uint x) { if (0 != x) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "if (x)" in result


def test_double_negation_removed():
    code = "uint f(uint x) { if (!!x) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "if (x)" in result
    assert "!!" not in result


def test_negated_equality_simplified():
    code = "uint f(uint a, uint b) { if (!(a == b)) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "!=" in result
    assert "!(a == b)" not in result


def test_negated_inequality_simplified():
    code = "uint f(uint a, uint b) { if (!(a != b)) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "==" in result
    assert "!(a != b)" not in result


def test_preserves_non_boolean_context():
    code = "uint f(uint x) { uint r = (x != 0); return r; }\n"
    result = _bs(code)
    assert "x != 0" in result


def test_simplifies_while_condition():
    code = "void f(uint x) { while (x != 0) { x = x - 1; } }\n"
    result = _bs(code)
    assert "while (x)" in result


def test_simplifies_for_condition():
    code = "void f(uint x) { for (; x != 0; ) { x = x - 1; } }\n"
    result = _bs(code)
    assert "!= 0" not in result


def test_simplifies_logical_operands():
    code = "uint f(uint a, uint b) { if (a != 0 && b != 0) { return 1; } return 0; }\n"
    result = _bs(code)
    assert "if (a && b)" in result


# ── Full pipeline ────────────────────────────────────────────────────


def test_polish_chains_all_transforms():
    code = """\
uint f(uint p1, uint p2) {
    uint dead;
    uint result;
    dead = p1 * 3;
    result = 0;
    if (p1 != 0) {
        result = p1;
    }
    return result;
}
"""
    result, flag = polish(code)
    assert flag is True
    assert "dead" not in result
    assert "if (p1)" in result


def test_polish_skip_returns_original():
    code = "uint f(uint x) { if (x != 0) { return 1; } return 0; }\n"
    result, flag = polish(code, skip=True)
    assert flag is False
    assert result == code


def test_polish_returns_false_when_no_changes():
    code = "int f(int x) { return x; }\n"
    result, flag = polish(code)
    assert flag is False
    assert result == code


def test_polish_fallback_on_empty():
    _result, flag = polish("")
    assert flag is False


def test_polish_handles_unparseable_gracefully():
    code = "this is not valid C at all {{{{ ;;;;"
    result, flag = polish(code)
    assert flag is False
    assert result == code


# ── Loop normalization ───────────────────────────────────────────────


def _ln(body: str) -> str:
    code = P + body
    result = normalize_loops(code)
    return strip_prelude(result)


def test_while_to_for_basic():
    code = """\
uint f(uint len) {
    uint i;
    uint sum;
    sum = 0;
    i = 0;
    while (i < len) {
        sum = sum + i;
        i = i + 1;
    }
    return sum;
}
"""
    result = _ln(code)
    assert "for (i = 0; i < len; i = i + 1)" in result
    assert "while" not in result
    assert "sum = sum + i;" in result


def test_while_to_for_preserves_body():
    code = """\
uint f(uint n) {
    uint i;
    uint a;
    uint b;
    i = 0;
    while (i < n) {
        a = i * 2;
        b = a + 1;
        do_stuff(b);
        i = i + 1;
    }
    return 0;
}
"""
    result = _ln(code)
    assert "for (i = 0;" in result
    assert "a = i * 2;" in result
    assert "b = a + 1;" in result
    assert "do_stuff(b);" in result


def test_while_to_for_skips_when_var_modified_in_body():
    code = """\
uint f(uint n) {
    uint i;
    i = 0;
    while (i < n) {
        i = i * 2;
        i = i + 1;
    }
    return i;
}
"""
    result = _ln(code)
    assert "while" in result
    assert "for" not in result


def test_while_to_for_skips_when_no_init():
    code = """\
uint f(uint i, uint n) {
    while (i < n) {
        i = i + 1;
    }
    return i;
}
"""
    result = _ln(code)
    assert "while" in result


def test_while_to_for_skips_when_no_increment():
    code = """\
uint f(uint n) {
    uint i;
    i = 0;
    while (i < n) {
        do_stuff(i);
    }
    return i;
}
"""
    result = _ln(code)
    assert "while" in result


def test_fill_empty_for_init():
    code = """\
uint f(uint n) {
    uint i;
    i = 0;
    for (; i < n; i = i + 1) {
        do_stuff(i);
    }
    return i;
}
"""
    result = _ln(code)
    assert "for (i = 0; i < n;" in result
    lines = [l.strip() for l in result.split("\n")]
    assert "i = 0;" not in lines


def test_fill_empty_for_skips_unrelated_init():
    code = """\
uint f(uint n) {
    uint j;
    j = 99;
    for (; n > 0; n = n - 1) {
        do_stuff(n);
    }
    return j;
}
"""
    result = _ln(code)
    assert "j = 99;" in result
    assert "for (;" in result


def test_while_true_break_to_while():
    code = """\
uint f(uint x) {
    while (1) {
        if (x > 10) break;
        x = x + 1;
    }
    return x;
}
"""
    result = _ln(code)
    assert "while (x <= 10)" in result
    assert "break" not in result
    assert "x = x + 1;" in result


def test_while_true_break_negates_equality():
    code = """\
uint f(uint x, uint y) {
    while (1) {
        if (x == y) break;
        x = x + 1;
    }
    return x;
}
"""
    result = _ln(code)
    assert "while (x != y)" in result
    assert "break" not in result


def test_pipeline_includes_loop_normalize():
    code = """\
uint f(uint len) {
    uint i;
    uint dead;
    uint sum;
    dead = 42;
    sum = 0;
    i = 0;
    while (i < len) {
        if (i != 0) {
            sum = sum + i;
        }
        i = i + 1;
    }
    return sum;
}
"""
    result, flag = polish(code)
    assert flag is True
    assert "dead" not in result
    assert "for (i = 0;" in result
    assert "if (i)" in result


# ── Struct field synthesis ───────────────────────────────────────────


def _sf(body: str) -> str:
    code = P + body
    result = synthesize_struct_fields(code)
    return strip_prelude(result)


def test_struct_field_basic():
    code = """\
u32 f(void *obj) {
    u32 a = *(u32 *)((int)obj + 8);
    u32 b = *(int *)((int)obj + 4);
    u32 c = *(int *)obj;
    return a + b + c;
}
"""
    result = _sf(code)
    assert "_struct_obj" in result
    assert "->field_0x8" in result
    assert "->field_0x4" in result
    assert "->field_0x0" in result


def test_struct_field_preserves_single_access():
    code = """\
u32 f(void *obj) {
    return *(int *)((int)obj + 4);
}
"""
    result = _sf(code)
    assert "_struct_" not in result
    assert "->field_" not in result


def test_struct_field_write():
    code = """\
void f(void *obj) {
    *(int *)((int)obj + 4) = 42;
    *(int *)((int)obj + 8) = 99;
}
"""
    result = _sf(code)
    assert "->field_0x4 = 42" in result
    assert "->field_0x8 = 99" in result


def test_struct_field_skips_non_pattern():
    code = """\
u32 f(int *arr) {
    return arr[2];
}
"""
    result = _sf(code)
    assert "_struct_" not in result


def test_struct_field_multiple_bases():
    code = """\
u32 f(void *a, void *b) {
    u32 x = *(int *)((int)a + 0) + *(int *)((int)a + 4);
    u32 y = *(int *)((int)b + 0) + *(int *)((int)b + 8);
    return x + y;
}
"""
    result = _sf(code)
    assert "_struct_a" in result
    assert "_struct_b" in result
    assert "((_struct_a *)a)->field_0x0" in result
    assert "((_struct_b *)b)->field_0x8" in result


def test_struct_field_hex_offsets():
    code = """\
u32 f(void *obj) {
    u32 a = *(int *)((int)obj + 0x10);
    u32 b = *(int *)((int)obj + 0x1c);
    return a + b;
}
"""
    result = _sf(code)
    assert "->field_0x10" in result
    assert "->field_0x1c" in result


def test_struct_field_typedef_emitted():
    code = """\
u32 f(void *obj) {
    u32 a = *(int *)((int)obj + 4);
    u32 b = *(u32 *)((int)obj + 8);
    return a + b;
}
"""
    result = _sf(code)
    assert "typedef struct {" in result
    assert "int field_0x4;" in result
    assert "u32 field_0x8;" in result
    assert "} _struct_obj;" in result


def test_pipeline_includes_struct_fields():
    code = """\
u32 f(void *obj) {
    u32 dead;
    dead = 42;
    u32 a = *(int *)((int)obj + 4);
    u32 b = *(u32 *)((int)obj + 8);
    if (a != 0) {
        return a + b;
    }
    return 0;
}
"""
    result, flag = polish(code)
    assert flag is True
    assert "dead" not in result
    assert "->field_0x4" in result
    assert "->field_0x8" in result
    assert "if (a)" in result


def test_struct_field_collision_combined_mode():
    code = (
        P
        + """\
void FUN_001(void *param_1) {
    int a = *(int *)((int)param_1 + 4);
    int b = *(int *)((int)param_1 + 8);
}
void FUN_002(void *param_1) {
    int x = *(int *)((int)param_1 + 12);
    int y = *(int *)((int)param_1 + 16);
}
"""
    )
    result = synthesize_struct_fields(code)
    assert "_struct_FUN_001_param_1" in result
    assert "_struct_FUN_002_param_1" in result
    assert "} _struct_param_1;" not in result


def test_struct_field_single_function_no_scope():
    result = _sf("""\
u32 f(void *param_1) {
    u32 a = *(int *)((int)param_1 + 4);
    u32 b = *(int *)((int)param_1 + 8);
    return a + b;
}
""")
    assert "_struct_param_1" in result
    assert "_struct_f_param_1" not in result


# ── Compound assignment ─────────────────────────────────────────────


def _ca(body: str) -> str:
    code = P + body
    result = simplify_compound_assignments(code)
    return strip_prelude(result)


def test_compound_add():
    code = """\
uint f(uint x) {
    x = x + 1;
    return x;
}
"""
    result = _ca(code)
    assert "x += 1" in result
    assert "x = x + 1" not in result


def test_compound_sub():
    code = """\
uint f(uint x) {
    x = x - 1;
    return x;
}
"""
    result = _ca(code)
    assert "x -= 1" in result


def test_compound_mul():
    code = """\
uint f(uint x) {
    x = x * 2;
    return x;
}
"""
    result = _ca(code)
    assert "x *= 2" in result


def test_compound_bitwise():
    code = """\
uint f(uint x) {
    x = x & 0xff;
    return x;
}
"""
    result = _ca(code)
    assert "x &= 0xff" in result


def test_compound_shift():
    code = """\
uint f(uint x) {
    x = x << 2;
    return x;
}
"""
    result = _ca(code)
    assert "x <<= 2" in result


def test_compound_preserves_rhs_first():
    code = """\
uint f(uint x, uint y) {
    x = y + x;
    return x;
}
"""
    result = _ca(code)
    assert "x = y + x" in result


def test_compound_preserves_different_var():
    code = """\
uint f(uint x, uint y) {
    x = y + 1;
    return x;
}
"""
    result = _ca(code)
    assert "x = y + 1" in result


def test_compound_nested_rhs():
    code = """\
uint f(uint x, uint a, uint b) {
    x = x + a * b;
    return x;
}
"""
    result = _ca(code)
    assert "x += a * b" in result


def test_compound_pointer_deref():
    code = """\
void f(uint *p, uint x) {
    *p = *p + x;
    *p = *p - 1;
}
"""
    result = _ca(code)
    assert "*p += x" in result
    assert "*p -= 1" in result


def test_compound_subscript():
    code = """\
void f(uint *arr, uint i) {
    arr[i] = arr[i] + 1;
}
"""
    result = _ca(code)
    assert "arr[i] += 1" in result


def test_compound_field_access():
    code = """\
typedef struct { uint x; } S;
void f(S *s) {
    s->x = s->x + 1;
}
"""
    result = _ca(code)
    assert "s->x += 1" in result


# ── Return simplification ──────────────────────────────────────────


def _rs(body: str) -> str:
    code = P + body
    result = simplify_returns(code)
    return strip_prelude(result)


def test_return_cond_true_false():
    code = """\
uint f(uint c) {
    if (c) {
        return 1;
    }
    return 0;
}
"""
    result = _rs(code)
    assert "return (c) != 0;" in result
    assert "if" not in result


def test_return_cond_false_true():
    code = """\
uint f(uint c) {
    if (c) {
        return 0;
    }
    return 1;
}
"""
    result = _rs(code)
    assert "return !(c);" in result
    assert "if" not in result


def test_return_negated_comparison():
    code = """\
uint f(uint x, uint y) {
    if (x > y) {
        return 0;
    }
    return 1;
}
"""
    result = _rs(code)
    assert "x <= y" in result
    assert "if" not in result


def test_return_preserves_non_boolean():
    code = """\
uint f(uint c) {
    if (c) {
        return 42;
    }
    return 0;
}
"""
    result = _rs(code)
    assert "if" in result
    assert "return 42" in result


def test_return_preserves_with_else():
    code = """\
uint f(uint c, uint x) {
    if (c) {
        return 1;
    } else {
        x = 2;
    }
    return 0;
}
"""
    result = _rs(code)
    assert "if" in result
    assert "else" in result


def test_return_preserves_complex_returns():
    code = """\
uint f(uint c, uint x, uint y) {
    if (c) {
        return x + 1;
    }
    return y + 2;
}
"""
    result = _rs(code)
    assert "if" in result
    assert "return x + 1" in result


# ── Ternary synthesis ──────────────────────────────────────────────


def _ts(body: str) -> str:
    code = P + body
    result = synthesize_ternaries(code)
    return strip_prelude(result)


def test_ternary_basic():
    code = """\
uint f(uint c, uint a, uint b) {
    uint x;
    if (c) {
        x = a;
    } else {
        x = b;
    }
    return x;
}
"""
    result = _ts(code)
    assert "x = c ? a : b;" in result
    assert "if" not in result or "if" not in result.split("?")[0]


def test_ternary_preserves_different_vars():
    code = """\
uint f(uint c, uint a, uint b) {
    uint x;
    uint y;
    if (c) {
        x = a;
    } else {
        y = b;
    }
    return x + y;
}
"""
    result = _ts(code)
    assert "?" not in result
    assert "if" in result


def test_ternary_preserves_multi_stmt():
    code = """\
uint f(uint c, uint a, uint b) {
    uint x;
    if (c) {
        x = a;
        x = x + 1;
    } else {
        x = b;
    }
    return x;
}
"""
    result = _ts(code)
    assert "?" not in result


def test_ternary_complex_condition():
    code = """\
uint f(uint a, uint b, uint x, uint y) {
    uint r;
    if (a > b) {
        r = x;
    } else {
        r = y;
    }
    return r;
}
"""
    result = _ts(code)
    assert "r = a > b ? x : y;" in result


def test_ternary_preserves_side_effects():
    code = """\
uint f(uint c) {
    uint x;
    if (c) {
        x = some_func();
    } else {
        x = 0;
    }
    return x;
}
"""
    result = _ts(code)
    assert "?" not in result


def test_ternary_bare_stmts():
    code = """\
uint f(uint c, uint a, uint b) {
    uint x;
    if (c)
        x = a;
    else
        x = b;
    return x;
}
"""
    result = _ts(code)
    assert "?" in result
    assert "x = c ? a : b;" in result


# ── Nested if flattening ──────────────────────────────────────────


def _nf(body: str) -> str:
    code = P + body
    result = flatten_nested_ifs(code)
    return strip_prelude(result)


def test_nested_if_basic():
    code = """\
uint f(uint a, uint b) {
    uint r = 0;
    if (a) {
        if (b) {
            r = a + b;
        }
    }
    return r;
}
"""
    result = _nf(code)
    assert "if (a && b)" in result
    # should not have nested if anymore
    assert result.count("if (") == 1


def test_nested_if_triple():
    code = """\
uint f(uint a, uint b, uint c) {
    uint r = 0;
    if (a) {
        if (b) {
            if (c) {
                r = 1;
            }
        }
    }
    return r;
}
"""
    result = _nf(code)
    assert "if (a && b && c)" in result
    assert result.count("if (") == 1


def test_nested_if_preserves_else():
    code = """\
uint f(uint a, uint b) {
    uint r = 0;
    if (a) {
        if (b) {
            r = 1;
        }
    } else {
        r = 2;
    }
    return r;
}
"""
    result = _nf(code)
    assert "else" in result
    assert "&&" not in result


def test_nested_if_preserves_inner_else():
    code = """\
uint f(uint a, uint b) {
    uint r = 0;
    if (a) {
        if (b) {
            r = 1;
        } else {
            r = 2;
        }
    }
    return r;
}
"""
    result = _nf(code)
    assert "else" in result
    assert "&&" not in result


def test_nested_if_parens_or_condition():
    code = """\
uint f(uint a, uint b, uint c) {
    uint r = 0;
    if (a || b) {
        if (c) {
            r = 1;
        }
    }
    return r;
}
"""
    result = _nf(code)
    assert "(a || b) && c" in result


# ── Pipeline with all transforms ───────────────────────────────────


def test_pipeline_includes_new_transforms():
    code = """\
uint f(uint c, uint a, uint b) {
    uint sum = 0;
    sum = sum + a;
    uint r;
    if (c) {
        r = a;
    } else {
        r = b;
    }
    if (c != 0) {
        if (a != 0) {
            sum = sum + r;
        }
    }
    return sum;
}
"""
    result, flag = polish(code)
    assert flag is True
    assert "sum += a" in result
    assert "?" in result
    assert "c && a" in result or "(c) && (a)" in result


# ---------------------------------------------------------------------------
# vtable synthesis
# ---------------------------------------------------------------------------


def test_vtable_two_slots_same_base():
    code = """\
int f(long *param_1, int x) {
  int a;
  int b;
  a = (**(code **)*param_1)(param_1, x);
  b = (**(code **)(*param_1 + 8))(param_1, x, x);
  return a + b;
}
"""
    result = synthesize_vtables(code)
    assert result != code
    assert "_vtable_f_param_1" in result
    assert "_vobj_f_param_1" in result
    assert "->_vtable->vfunc_0x0" in result
    assert "->_vtable->vfunc_0x8" in result
    assert is_parseable(result)


def test_vtable_single_slot_no_change():
    code = """\
void f(long *param_1, int x) {
  (**(code **)*param_1)(param_1, x);
  return;
}
"""
    result = synthesize_vtables(code)
    assert result == code


def test_vtable_two_bases():
    code = """\
int f(long *p1, long *p2, int x) {
  int a;
  int b;
  int c;
  int d;
  a = (**(code **)*p1)(p1, x);
  b = (**(code **)(*p1 + 8))(p1, x, x);
  c = (**(code **)*p2)(p2, x);
  d = (**(code **)(*p2 + 16))(p2, x);
  return a + b + c + d;
}
"""
    result = synthesize_vtables(code)
    assert result != code
    assert "_vtable_f_p1" in result
    assert "_vtable_f_p2" in result
    assert "vfunc_0x0" in result
    assert "vfunc_0x8" in result
    assert "vfunc_0x10" in result
    assert is_parseable(result)


def test_vtable_preserves_non_vtable_call():
    code = """\
int f(long *param_1, int x) {
  int a;
  a = some_function(param_1, x);
  return a;
}
"""
    result = synthesize_vtables(code)
    assert result == code


def test_vtable_preserves_direct_call():
    code = """\
int f(int x) {
  return foo(x);
}
"""
    result = synthesize_vtables(code)
    assert result == code


def test_vtable_three_slots():
    code = """\
int f(long *obj, int x) {
  int a;
  int b;
  int c;
  a = (**(code **)*obj)(obj, x);
  b = (**(code **)(*obj + 8))(obj, x);
  c = (**(code **)(*obj + 16))(obj, x);
  return a + b + c;
}
"""
    result = synthesize_vtables(code)
    assert result != code
    assert "vfunc_0x0" in result
    assert "vfunc_0x8" in result
    assert "vfunc_0x10" in result
    assert is_parseable(result)


def test_vtable_output_parseable():
    code = """\
int FUN_00401d22(long *param_1,undefined8 *param_2,undefined4 param_3)
{
  int iVar1;
  int iVar2;
  int iVar3;

  iVar1 = (**(code **)*param_1)(param_1,param_3);
  iVar2 = (**(code **)*param_2)(param_2,param_3);
  iVar3 = (**(code **)(*param_1 + 8))(param_1,param_3,param_3);
  return iVar3 + iVar1 + iVar2;
}
"""
    result = synthesize_vtables(code)
    assert result != code
    assert "((_vobj_FUN_00401d22_param_1 *)param_1)->_vtable->vfunc_0x0" in result
    assert "((_vobj_FUN_00401d22_param_1 *)param_1)->_vtable->vfunc_0x8" in result
    # param_2 only has 1 slot, should be untouched
    assert "(**(code **)*param_2)" in result
    assert is_parseable(result)


# ---------------------------------------------------------------------------
# goto reduction (same-block forward if-goto inversion)
# ---------------------------------------------------------------------------


def test_goto_invert_block():
    code = """\
void f(int x, int *p) {
  if (x != 0) goto DONE;
  *p = 1;
  *p = *p + 2;
DONE:
  return;
}
"""
    result = reduce_gotos(code)
    assert result != code
    assert "goto DONE" not in result
    assert "if (x == 0) {" in result
    assert "*p = 1;" in result
    assert "DONE:" in result  # label kept
    assert is_parseable(result)


def test_goto_noop_removed():
    code = """\
void h(int x) {
  if (x != 0) goto DONE;
DONE:
  return;
}
"""
    result = reduce_gotos(code)
    assert result != code
    assert "goto DONE" not in result
    assert "if (" not in result  # dead if-goto removed entirely
    assert is_parseable(result)


def test_goto_goto_chain():
    code = """\
int g(int c) {
  int r;
  if (c != 0) goto A;
  goto B;
A:
  r = 1;
  return r;
B:
  r = 2;
  return r;
}
"""
    result = reduce_gotos(code)
    assert result != code
    assert "if (c == 0) {" in result
    assert "goto B;" in result
    assert is_parseable(result)


def test_goto_preserves_backward():
    code = """\
void f(int x) {
LOOP:
  x = x - 1;
  if (x != 0) goto LOOP;
  return;
}
"""
    result = reduce_gotos(code)
    assert result == code  # backward goto untouched


def test_goto_preserves_with_else():
    code = """\
void f(int x, int *p) {
  if (x != 0) {
    goto DONE;
  } else {
    *p = 5;
  }
  *p = 1;
DONE:
  return;
}
"""
    result = reduce_gotos(code)
    assert result == code  # if has else, not inverted


def test_goto_preserves_nested_goto():
    # goto and label in DIFFERENT blocks (goto nested deeper than label)
    code = """\
void f(int x, int y, int *p) {
  if (x != 0) {
    if (y != 0) goto DONE;
  }
  *p = 1;
DONE:
  return;
}
"""
    result = reduce_gotos(code)
    assert result == code  # not same-block siblings


def test_goto_preserves_multi_statement_consequence():
    code = """\
void f(int x, int *p) {
  if (x != 0) {
    *p = 9;
    goto DONE;
  }
  *p = 1;
DONE:
  return;
}
"""
    result = reduce_gotos(code)
    assert result == code  # consequence is not a sole goto


def test_normalize_labels_inserts_empty_statement_before_brace():
    assert normalize_labels("LAB_x:\n}") == "LAB_x: ;\n}"


def test_normalize_labels_indented_label_and_brace():
    src = "  do {\n    foo();\n  LAB_1:\n  } while (x);\n"
    assert normalize_labels(src) == "  do {\n    foo();\n  LAB_1: ;\n  } while (x);\n"


def test_normalize_labels_leaves_label_with_statement_untouched():
    src = "LAB_x:\n  return 0;\n}"
    assert normalize_labels(src) == src


def test_normalize_labels_ignores_line_comment():
    src = "// note:\n}"
    assert normalize_labels(src) == src


def test_label_before_brace_unparseable_until_normalized():
    code = """\
void f(int *p) {
  do {
    *p = 1;
LAB_0:
  } while (*p != 0);
}
"""
    assert not is_parseable(code)
    assert is_parseable(normalize_labels(code))


def test_polish_handles_label_before_brace():
    code = """\
void f(int *p) {
  do {
    *p = 1;
LAB_0:
  } while (*p != 0);
}
"""
    result, flag = polish(code)
    assert flag is True
    assert is_parseable(result)


def test_struct_field_skips_negative_offset():
    code = """\
void f(void *p) {
    int a = *(int *)((int)p + -2);
    int b = *(int *)((int)p + -1);
    int c = *(int *)((int)p + 0x10);
    int d = *(int *)((int)p + 0x14);
    use(a, b, c, d);
}
"""
    result = _sf(code)
    assert is_parseable(result)
    assert "field_0x-" not in result
    # negative-offset accesses are not fields; left as raw derefs
    assert "+ -2" in result
    assert "+ -1" in result
    # positive offsets are still synthesized
    assert "->field_0x10" in result
    assert "->field_0x14" in result


def test_struct_field_negative_offsets_never_emit_invalid_identifier():
    for neg in (-8, -2, -1):
        code = f"""\
void f(void *p) {{
    int a = *(int *)((int)p + {neg});
    int b = *(int *)((int)p + 0x10);
    int c = *(int *)((int)p + 0x14);
    use(a, b, c);
}}
"""
        result = _sf(code)
        assert "field_0x-" not in result
        assert is_parseable(result)


def test_struct_field_omits_conflicting_offset_from_rewrite():
    # offset 8 is read with conflicting pointed-to types (int vs char) -> dropped
    # from the typedef; it must not be rewritten to a member that does not exist.
    code = """\
void f(void *p) {
    int a = *(int *)((int)p + 8);
    char b = *(char *)((int)p + 8);
    int c = *(int *)((int)p + 0x10);
    int d = *(int *)((int)p + 0x14);
    use(a, b, c, d);
}
"""
    result = _sf(code)
    assert is_parseable(result)
    assert "->field_0x8" not in result
    assert "field_0x8;" not in result
    assert "(int)p + 8" in result  # conflicting access stays a raw deref
    assert "->field_0x10" in result
    assert "->field_0x14" in result
    declared = set(re.findall(r"field_0x([0-9a-f]+);", result))
    used = set(re.findall(r"->field_0x([0-9a-f]+)", result))
    assert used <= declared  # no rewrite references an undeclared member


def test_polish_handles_negative_struct_offset():
    code = """\
void f(void *p) {
    int a = *(int *)((int)p + -2);
    int b = *(int *)((int)p + 0x10);
    int c = *(int *)((int)p + 0x14);
    use(a, b, c);
}
"""
    result, flag = polish(code)
    assert flag is True
    assert is_parseable(result)
    assert "field_0x-" not in result
