/* Similarity hash fixture A: shares rotate_mix and sum_positive with fixture B. */

typedef unsigned int u32;

volatile u32 global_a = 0xdeadbeefU;

/* Shared: identical to similarity_b.c */
__attribute__((noinline, used)) u32 rotate_mix(u32 value, u32 key) {
    u32 mixed = value ^ key;
    return (mixed << 7) | (mixed >> 25);
}

/* Shared: identical to similarity_b.c */
__attribute__((noinline, used)) u32 sum_positive(const int *values, u32 count) {
    u32 total = 0;
    u32 index;
    for (index = 0; index < count; index++) {
        if (values[index] > 0) {
            total += (u32)values[index];
        }
    }
    return total;
}

/* Unique to A */
__attribute__((noinline, used)) u32 xor_fold(u32 value) {
    return (value >> 16) ^ (value & 0xffffU);
}

/* Unique to A */
__attribute__((noinline, used)) u32 triple_add(u32 a, u32 b, u32 c) {
    return a + b + c;
}

/* Noreturn function for has_no_return flag testing */
__attribute__((noreturn, noinline, used)) void abort_handler(void) {
    while(1) {}
}

__attribute__((used)) u32 entry_a(void) {
    static const int values[] = {1, -2, 3, 4};
    u32 result = sum_positive(values, 4);
    result = rotate_mix(result, 0xa5a5a5a5U);
    result = xor_fold(result);
    global_a = triple_add(result, 1, 2);
    if (global_a == 0xffffffffU) abort_handler();
    return global_a;
}
