/* CFG reachability fixture: deep call chain, branching, dead code, loop. */

typedef unsigned int u32;

volatile u32 cfg_global = 0;

__attribute__((noinline, used)) void sink_dangerous(char *buf) {
    cfg_global = (u32)(unsigned long)buf;
}

__attribute__((noinline, used)) void wrapper_b(char *buf) {
    sink_dangerous(buf);
}

__attribute__((noinline, used)) void wrapper_a(char *buf) {
    if (buf) wrapper_b(buf);
}

__attribute__((noinline, used)) void entry_deep(char *input) {
    char local[64];
    local[0] = input[0];
    wrapper_a(local);
}

__attribute__((noinline, used)) void guarded_dead(void) {
    if (0) sink_dangerous((char *)0);
}

__attribute__((noinline, used)) void branching(int x) {
    if (x > 10)
        sink_dangerous((char *)(unsigned long)x);
    else
        wrapper_a((char *)(unsigned long)x);
}

__attribute__((noinline, used)) u32 loop_sum(const int *values, u32 count) {
    u32 total = 0;
    u32 i;
    for (i = 0; i < count; i++) {
        if (values[i] > 0) {
            total += (u32)values[i];
        }
    }
    return total;
}

__attribute__((used)) void cfg_entry(void) {
    static const int values[] = {1, -2, 3};
    entry_deep((char *)values);
    branching(5);
    guarded_dead();
    cfg_global = loop_sum(values, 3);
}
