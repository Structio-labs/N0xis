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

/* Two pointers that are one when the first argument is 0. The compiler was told nothing
 * of it, so each of these reads the place again after the second store or the call. */
#define ALONE __attribute__((noipa))
struct L { struct L *next; long v; };
long fs_kept;
static long *fs_where;
ALONE long fs_stores(long *a, long *b, long x) { *a = x; *b = 2; return *a; }
ALONE long fs_stores_a_byte(long *a, char *b, long x) { *a = x; *b = 2; return *a; }
ALONE long fs_stores_on_one_way(long *a, long *b, long x) { *a = x; if (x & 1) *b = 2; return *a; }
ALONE long fs_stores_in_a_list(struct L *p, long x) { struct L *q = p->next; p->v = x; q->v = 2; return p->v; }
ALONE long fs_stores_beside_a_global(long *b, long x) { fs_kept = x; *b = 2; return fs_kept; }
ALONE void fs_touch(void) { *fs_where = 9; }
ALONE long fs_stores_and_calls(long *a, long x) { *a = x; fs_touch(); return *a; }
ALONE long fs_two(long i, long x, long y) { long v[2] = {y, y}; return fs_stores(&v[0], &v[i & 1], x) + v[1] * 100; }
ALONE long fs_two_widths(long i, long x, long y) { long v[2] = {y, y}; return fs_stores_a_byte(&v[0], (char *)&v[i & 1], x << 8) + v[1]; }
ALONE long fs_two_joined(long i, long x, long y) { long v[2] = {y, y}; return fs_stores_on_one_way(&v[0], &v[i & 1], x | 1) + v[1] * 100; }
ALONE long fs_two_in_a_list(long i, long x, long y) { struct L v[2] = {{&v[i & 1], y}, {v, y}}; return fs_stores_in_a_list(v, x) + v[1].v * 100; }
ALONE long fs_two_and_a_global(long i, long x, long y) { long v = y; return fs_stores_beside_a_global(i ? &v : &fs_kept, x) + v * 100; }
ALONE long fs_two_and_a_call(long i, long x, long y) { long v[2] = {y, y}; fs_where = &v[i & 1]; return fs_stores_and_calls(v, x) + v[1] * 100; }

#define FUNCTIONS(X) \
    X(fs_dropped) X(fs_stale) X(fs_ended) X(fs_after_a_folded_call) X(fs_given_back) \
    X(fs_one_slot) X(fs_rewritten) X(fs_handed) X(fs_pushed) \
    X(fs_merged) X(fs_allocated) X(fs_aligned) X(fs_aligned_read) \
    X(fs_index_read) X(fs_index_write) X(fs_walk_write) X(fs_walk_read) \
    X(fs_two) X(fs_two_widths) X(fs_two_joined) X(fs_two_in_a_list) X(fs_two_and_a_global) X(fs_two_and_a_call)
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
