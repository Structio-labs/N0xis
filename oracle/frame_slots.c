/* Copyright (c) 2026 Tymofii Kosovskyi
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
 *
 * Calls every function of frame_slots.S and prints what the processor returned.
 * The callees are here: what they do to the object they are given is what the
 * callers' stores and reloads are about.
 */
#include <stdio.h>

struct V { long a, b, c; };
#define KEEP __attribute__((noinline))

KEEP long fs_sum(const struct V *v) { return v->a + v->b * 10 + v->c * 100; }
KEEP long fs_bump(struct V *v) { v->b += 100; v->c = v->a + v->b; return v->a; }
KEEP long fs_backward(const long *end) { return end[-1] + end[-2] * 10 + end[-3] * 100; }
KEEP long *fs_same(long *p) { __asm__ volatile("" : "+r"(p)); return p; }

#define FUNCTIONS(X) \
    X(fs_dropped) X(fs_stale) X(fs_ended) X(fs_after_a_folded_call) X(fs_given_back) \
    X(fs_one_slot) X(fs_rewritten) X(fs_handed) X(fs_pushed) \
    X(fs_merged) X(fs_allocated) X(fs_aligned) X(fs_aligned_read) \
    X(fs_index_read) X(fs_index_write) X(fs_walk_write) X(fs_walk_read)
#define DECLARE(f) extern long f(long, long, long);
FUNCTIONS(DECLARE)

int main(void) {
    /* The first argument is an index, a condition and an alloca's size as well as a
       value: 0 and 16 take both ways through each of those, 1 the second element. */
    static const long args[][3] = {{1, 2, 3}, {0, 5, 7}, {16, 5, 7}};
#define CALL(f) \
    for (unsigned i = 0; i < sizeof args / sizeof *args; i++) \
        if (args[i][0] != 16 || (void *)f == (void *)fs_allocated || (void *)f == (void *)fs_merged) \
            if (args[i][0] % 16 == 0 || (void *)f != (void *)fs_allocated) \
                printf("{\"fn\":\"%s\",\"args\":[%ld,%ld,%ld],\"ret\":%ld}\n", #f, args[i][0], args[i][1], args[i][2], \
                       f(args[i][0], args[i][1], args[i][2]));
    FUNCTIONS(CALL)
    return 0;
}
