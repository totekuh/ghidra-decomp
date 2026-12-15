/* Similarity hash fixture B: shares rotate_mix and sum_positive with fixture A. */

typedef unsigned int u32;

volatile u32 global_b = 0xcafef00dU;

/* Shared: identical to similarity_a.c */
__attribute__((noinline, used)) u32 rotate_mix(u32 value, u32 key) {
    u32 mixed = value ^ key;
    return (mixed << 7) | (mixed >> 25);
}

/* Shared: identical to similarity_a.c */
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

/* Unique to B */
__attribute__((noinline, used)) u32 bit_count(u32 value) {
    u32 count = 0;
    while (value) {
        count += value & 1;
        value >>= 1;
    }
    return count;
}

/* Unique to B */
__attribute__((noinline, used)) u32 multiply_accumulate(u32 base, u32 factor, u32 offset) {
    return base * factor + offset;
}

__attribute__((used)) u32 entry_b(void) {
    static const int values[] = {10, -3, 7, -1};
    u32 result = sum_positive(values, 4);
    result = rotate_mix(result, 0x5a5a5a5aU);
    result = bit_count(result);
    global_b = multiply_accumulate(result, 3, 100);
    return global_b;
}
