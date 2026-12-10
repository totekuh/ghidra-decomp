/*
 * Fixture for --alloc-map stack-local allocation tests.
 *
 * Tests that fixed-size stack buffers appear in alloc_map.json under
 * the separate stack_entries list.  Freestanding: never executed, only
 * decompiled.
 */

typedef unsigned long size_t;

static volatile unsigned g_sink;

/* ── fake libc stubs (noinline so Ghidra sees named CALLs) ──────── */

__attribute__((noinline)) void *memcpy(void *dst, const void *src, size_t n) {
    volatile size_t s = n;
    (void)s;
    return dst;
}

__attribute__((noinline)) size_t strlen(const char *s) {
    volatile const char *p = s;
    (void)p;
    return 0;
}

__attribute__((noinline)) void *malloc(size_t size) {
    volatile size_t s = size;
    (void)s;
    return (void *)0;
}

/* ── test functions ─────────────────────────────────────────────── */

/* Classic stack buffer overflow pattern: char buf[64] with unchecked memcpy */
__attribute__((noinline)) void stack_overflow_basic(char *input, int len) {
    char buf[64];
    if (len <= 128)
        memcpy(buf, input, len);
    g_sink = (unsigned)(size_t)buf;
}

/* Multiple stack buffers in one function */
__attribute__((noinline)) void stack_multi_buf(char *src) {
    char name[32];
    char path[256];
    int counts[16];
    memcpy(name, src, 32);
    memcpy(path, src, 256);
    counts[0] = 1;
    g_sink = (unsigned)(size_t)name + (unsigned)(size_t)path + (unsigned)counts[0];
}

/* Stack buffer alongside a heap allocation */
__attribute__((noinline)) void stack_and_heap(char *input, size_t len) {
    char local_buf[128];
    void *heap_buf = malloc(256);
    memcpy(local_buf, input, len);
    g_sink = (unsigned)(size_t)local_buf + (unsigned)(size_t)heap_buf;
}

/* Only scalar locals, no arrays — still produces stack entries */
__attribute__((noinline)) int stack_scalars_only(int a, int b) {
    int x = a + b;
    int y = a * b;
    g_sink = (unsigned)(x + y);
    return x + y;
}

void entry(void) {
    char data[256];
    data[0] = 'A';
    stack_overflow_basic(data, 64);
    stack_multi_buf(data);
    stack_and_heap(data, 128);
    g_sink += (unsigned)stack_scalars_only(1, 2);
}
