/*
 * Fixture for --alloc-map-config custom allocator tests.
 *
 * Defines vendor-style allocators with non-standard signatures where
 * the size argument is NOT at index 0. Tests that --alloc-map-config
 * correctly maps these through Ghidra's decompilation.
 *
 * Freestanding; never executed.
 */

typedef unsigned long size_t;
typedef int INT;
typedef unsigned char UCHAR;
typedef void VOID;

static char g_pool[4096];
static volatile unsigned g_sink;

/* ── fake vendor allocators ──────────────────────────────────────────── */

/* os_alloc_mem(pAd, &ptr, size) — size at index 2, MediaTek pattern */
__attribute__((noinline)) INT vendor_alloc_3arg(VOID *ctx, UCHAR **mem,
                                                size_t size) {
    volatile size_t s = size;
    (void)s;
    (void)ctx;
    *mem = (UCHAR *)g_pool;
    return 0;
}

/* osl_malloc(osh, size) — size at index 1, Broadcom pattern */
__attribute__((noinline)) void *vendor_alloc_2arg(void *handle, size_t size) {
    volatile size_t s = size;
    (void)s;
    (void)handle;
    return g_pool;
}

/* pvPortMalloc(size) — size at index 0, FreeRTOS pattern */
__attribute__((noinline)) void *vendor_alloc_1arg(size_t size) {
    volatile size_t s = size;
    (void)s;
    return g_pool;
}

/* ── test functions ──────────────────────────────────────────────────── */

__attribute__((noinline)) void custom_3arg_const(void) {
    UCHAR *buf;
    vendor_alloc_3arg((VOID *)0, &buf, 0x100);
    g_sink = (unsigned)(size_t)buf;
}

/* Out-param allocator whose result is stored into a caller struct field.
 * Exercises out_param tracing: the pointer written to &buf (a stack local) is
 * followed forward to the `saved` field store (offset 16 on 32-bit targets). */
struct outp_ctx {
    unsigned tag;
    char gap[12];
    UCHAR *saved; /* offset 16 */
};

__attribute__((noinline)) void custom_3arg_field(struct outp_ctx *c) {
    UCHAR *buf;
    vendor_alloc_3arg((VOID *)0, &buf, 0x120);
    c->saved = buf;
}

__attribute__((noinline)) void custom_2arg_const(void) {
    void *p = vendor_alloc_2arg((void *)0, 0x200);
    g_sink = (unsigned)(size_t)p;
}

__attribute__((noinline)) void custom_1arg_const(void) {
    void *p = vendor_alloc_1arg(0x400);
    g_sink = (unsigned)(size_t)p;
}

static struct outp_ctx g_outp_ctx;

void entry(void) {
    custom_3arg_const();
    custom_3arg_field(&g_outp_ctx);
    custom_2arg_const();
    custom_1arg_const();
}
