// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Memory filled and copied by the string instructions, `rep stos`, `rep movs` and the same
// without a prefix, in each of their four widths: what a compiler writes for `memset` and
// `memcpy` of a size it will not unroll, and what code that asks for them by name gets back
// in the registers. `decomp-behaviour/behave.py --only copies` compiles this, asks the
// engine for each body, and runs body and source on the same inputs.
#include <stdint.h>
#include <string.h>

#define E __attribute__((visibility("default"), noinline))
typedef uint64_t W;
struct block { uint32_t w[25]; };
struct wide { W w[14]; };

E W cp_sum(const uint8_t *p, W n) {
    W h = n;
    for (W i = 0; i < n; i++) h = h * 31 + p[i];
    return h;
}

// By a size known only as it runs.
E void cp_fill(uint8_t *p, W n, int v) { memset(p, v, n); }
E void cp_copy(uint8_t *restrict to, const uint8_t *restrict from, W n) { memcpy(to, from, n); }
E W cp_copy_then(uint8_t *restrict to, const uint8_t *restrict from, W n) {
    memcpy(to, from, n * 4);
    return to[n] + n;
}
// By a size the compiler knows, through pointers and on the frame.
E void cp_zero_block(struct block *p) { memset(p, 0, sizeof *p); }
E void cp_copy_block(struct block *restrict to, const struct block *restrict from) { *to = *from; }
E W cp_on_the_frame(const uint8_t *p, W n) {
    uint8_t own[200];
    memset(own, 0, sizeof own);
    for (W i = 0; i < n; i++) own[i * 5] = p[i];
    return cp_sum(own, sizeof own);
}
E W cp_onto_the_frame(const struct wide *p, W k) {
    struct wide own = *p;
    own.w[k & 7] ^= k;
    return cp_sum((const uint8_t *)&own, sizeof own) + own.w[13];
}
E W cp_beside(const struct wide *p, W k) {
    W kept = k * 3;
    struct wide own = *p;
    W h = cp_sum((const uint8_t *)&own, sizeof own);
    return h ^ kept ^ own.w[0];
}

// Asked for by name, with what the registers hold afterwards.
#define REP(insn, d, s, c) __asm__ volatile("rep " insn : "+D"(d), "+S"(s), "+c"(c) : : "memory")
#define FILL(insn, d, v, c) __asm__ volatile("rep " insn : "+D"(d), "+c"(c) : "a"(v) : "memory")
#define ONE(insn, d, s) __asm__ volatile(insn : "+D"(d), "+S"(s) : : "memory")
E W cp_ends_1(uint8_t *to, const uint8_t *from, W n) {
    W d = (W)to, s = (W)from, c = n;
    REP("movsb", d, s, c);
    return (d - (W)to) * 7 + (s - (W)from) * 5 + c;
}
E W cp_ends_2(uint8_t *to, const uint8_t *from, W n) {
    W d = (W)to, s = (W)from, c = n;
    REP("movsw", d, s, c);
    return (d - (W)to) * 7 + (s - (W)from) * 5 + c;
}
E W cp_ends_4(uint8_t *to, const uint8_t *from, W n) {
    W d = (W)to, s = (W)from, c = n;
    REP("movsl", d, s, c);
    return (d - (W)to) * 7 + (s - (W)from) * 5 + c;
}
E W cp_ends_8(uint8_t *to, const uint8_t *from, W n) {
    W d = (W)to, s = (W)from, c = n & 15;
    REP("movsq", d, s, c);
    return (d - (W)to) * 7 + (s - (W)from) * 5 + c;
}
E W cp_fill_2(uint8_t *to, W v, W n) {
    W d = (W)to, c = n;
    FILL("stosw", d, v, c);
    return (d - (W)to) * 7 + c;
}
E W cp_fill_4(uint8_t *to, W v, W n) {
    W d = (W)to, c = n;
    FILL("stosl", d, v, c);
    return (d - (W)to) * 7 + c;
}
E W cp_fill_8(uint8_t *to, W v, W n) {
    W d = (W)to, c = n & 15;
    FILL("stosq", d, v, c);
    return (d - (W)to) * 7 + c;
}
// A destination a little above its source: each element copied is one just written.
E void cp_over_itself(uint8_t *p, W n) {
    W d = (W)p + 3, s = (W)p, c = n * 4;
    REP("movsb", d, s, c);
}
E void cp_over_itself_8(uint8_t *p, W n) {
    W d = (W)p + 8, s = (W)p, c = n & 15;
    REP("movsq", d, s, c);
}
// Over variables of the frame that are also read and written one by one.
E W cp_over_slots(const uint8_t *from, W k) {
    W own[6] = {1, 2, 3, 4, 5, k};
    W d = (W)own, s = (W)from, c = 3;
    REP("movsq", d, s, c);
    return own[0] + own[2] * 3 + own[3] * 5 + own[5];
}
E W cp_from_slots(uint8_t *to, W k) {
    W own[5] = {k, k ^ 5, 7, k + 3, 11};
    W d = (W)to, s = (W)(own + 1), c = 4;
    REP("movsq", d, s, c);
    return own[0] + own[4] + (d - (W)to);
}
E W cp_filled_slots(W k, W n) {
    uint32_t own[8] = {1, 2, 3, 4, 5, 6, 7, (uint32_t)k};
    W d = (W)(own + 1), c = n & 3;
    FILL("stosl", d, k, c);
    return own[0] + own[1] * 3 + own[2] * 5 + own[3] * 7 + own[4] * 11 + own[7];
}
// One element at a time.
E W cp_one_of_each(uint8_t *to, const uint8_t *from) {
    W d = (W)to, s = (W)from;
    ONE("movsb", d, s);
    ONE("movsw", d, s);
    ONE("movsl", d, s);
    ONE("movsq", d, s);
    return (d - (W)to) * 7 + (s - (W)from);
}
E W cp_put_each(uint8_t *to, W v) {
    W d = (W)to;
    __asm__ volatile("stosb; stosw; stosl; stosq" : "+D"(d) : "a"(v) : "memory");
    return d - (W)to;
}
E W cp_taken(const uint8_t *from, W n) {
    W s = (W)from, h = 7;
    for (W i = 0; i <= n; i++) {
        W a = i << 8;
        __asm__ volatile("lodsb" : "+S"(s), "+a"(a) : : "memory");
        h = h * 33 + a;
    }
    return h + (s - (W)from);
}
E W cp_taken_wide(const uint8_t *from) {
    W s = (W)from, a = ~(W)0, h;
    __asm__ volatile("lodsw; mov %%rax, %2; lodsl; add %%rax, %2; lodsq; add %%rax, %2" : "+S"(s), "+a"(a), "=&r"(h) : : "memory");
    return h * 3 + (s - (W)from);
}
// Hints, which change nothing: the value read before one is the value after it.
E W cp_hinted(uint32_t *p, W n) {
    W h = 0;
    uint32_t own[4] = {1, 2, 3, 4};
    __builtin_prefetch(own);
    for (W i = 0; i < n; i++) {
        __builtin_prefetch(p + i + 16);
        h = h * 5 + p[i] + own[i & 3];
        __builtin_ia32_pause();
    }
    __builtin_prefetch(p, 1);
    return h;
}
