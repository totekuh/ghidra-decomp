/* Indirect call test fixture: function pointer tables.
   Exercises CALLIND resolution — dispatch calls through a constant
   pointer table that the decompiler can trace to concrete targets. */

typedef unsigned int u32;
typedef u32 (*op_func)(u32, u32);

__attribute__((noinline, used)) u32 op_add(u32 a, u32 b) { return a + b; }
__attribute__((noinline, used)) u32 op_sub(u32 a, u32 b) { return a - b; }
__attribute__((noinline, used)) u32 op_mul(u32 a, u32 b) { return a * b; }

static const op_func ops[] = { op_add, op_sub, op_mul };

__attribute__((noinline, used)) u32 dispatch(u32 opcode, u32 a, u32 b) {
    if (opcode >= 3) return 0;
    return ops[opcode](a, b);
}

__attribute__((noinline, used)) u32 direct_caller(u32 x) {
    return op_add(x, 1);
}

u32 entry(void) {
    return dispatch(1, 10, 3) + direct_caller(5);
}