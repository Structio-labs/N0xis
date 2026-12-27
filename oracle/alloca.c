// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Functions that take a block of their own stack by a size known only while they run:
// `alloca` and arrays of variable length. A block that is printed as arithmetic on another
// variable's address lies over the function's other variables, so most of these keep one
// beside it and give back both. The sets differ in how a compiler takes the block: at once,
// or a page at a time with a touch of each (`-fstack-clash-protection`).
// `decomp-behaviour/behave.py --only alloca` compiles this, asks the engine for each body,
// and runs body and source on the same inputs.
#include <stdint.h>

#define alloca __builtin_alloca
#define E __attribute__((visibility("default"), noinline))
typedef uint64_t W;

E W al_mix(const uint32_t *p, W n) {
    W h = n;
    for (W i = 0; i < n; i++) h = h * 31 + p[i];
    return h;
}
E void al_fill(uint32_t *p, W n, W from) {
    for (W i = 0; i < n; i++) p[i] = (uint32_t)(from + i * 3);
}
// Not asked about by itself: its last two arguments are on the stack, where the harness
// puts none.
static __attribute__((noinline)) W al_eight(W a, W b, W c, W d, W e, W f, const uint32_t *p, W n) { return a ^ (b * 3) ^ (c * 5) ^ (d * 7) ^ (e * 11) ^ (f * 13) ^ al_mix(p, n); }

E W al_one(W n) {
    uint32_t *p = alloca((n + 1) * 4);
    for (W i = 0; i <= n; i++) p[i] = (uint32_t)(i * 3);
    return p[n / 2] + p[n];
}
E W al_array(W n) {
    uint32_t a[n + 1];
    for (W i = 0; i <= n; i++) a[i] = (uint32_t)(i * i);
    return a[n / 3] + a[n];
}
E W al_many_pages(W n) {
    uint32_t *p = alloca((n + 1) * 1000);
    al_fill(p, (n + 1) * 250, n);
    return al_mix(p, (n + 1) * 250);
}
E W al_beside(W n, W v) {
    uint32_t own[8];
    al_fill(own, 8, v);
    uint32_t *p = alloca((n + 1) * 4);
    al_fill(p, n + 1, v + 100);
    return al_mix(own, 8) ^ al_mix(p, n + 1);
}
E W al_two(W n, W m) {
    uint32_t *p = alloca((n + 1) * 4), *q = alloca((m + 1) * 4);
    al_fill(p, n + 1, 5);
    al_fill(q, m + 1, 9);
    return al_mix(p, n + 1) ^ al_mix(q, m + 1);
}
E W al_one_way(W n, W v) {
    uint32_t own[4];
    al_fill(own, 4, v);
    W r = 1;
    if (n > 7) {
        uint32_t *p = alloca(n * 4);
        al_fill(p, n, v);
        r = al_mix(p, n);
    }
    return r ^ al_mix(own, 4);
}
E W al_in_a_loop(W n, W v) {
    W r = 0;
    for (W i = 1; i <= n; i++) {
        uint32_t a[i];
        al_fill(a, i, v);
        r = r * 7 + al_mix(a, i);
    }
    return r;
}
E W al_passed_on_the_stack(W n, W v) {
    uint32_t *p = alloca((n + 1) * 4);
    al_fill(p, n + 1, v);
    return al_eight(v, n, 3, 4, 5, 6, p, n + 1);
}
E W al_reversed(uint8_t *b, W n) {
    uint8_t t[n + 1];
    for (W i = 0; i < n; i++) t[i] = b[n - 1 - i];
    for (W i = 0; i < n; i++) b[i] = t[i];
    return n ? t[0] : 0;
}
// A size known while it is compiled, of some pages: no block of this kind, and the same
// loop of touches.
E W al_of_known_size(W n, W v) {
    uint32_t own[5000];
    al_fill(own, 5000, v);
    return al_mix(own + n, 4000);
}
