// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Functions a part of whose code the compiler places apart from them, gcc's `.cold`: a
// branch rarely taken, entered with the function's frame or before there is one, that
// comes back or returns itself, entered in more than one place, or from a `switch`. In a
// library without names nothing calls it a part. And branches that are a call in the tail.
// `decomp-behaviour/behave.py --only apart` compiles this, asks the engine for each body,
// and runs body and source on the same inputs.
#include <stdint.h>

#define E __attribute__((visibility("default"), noinline))
#define RARE(x) __builtin_expect_with_probability(!!(x), 0, 1.0)
typedef uint64_t W;

E __attribute__((cold)) W ap_note(W, W);
E W ap_note(W a, W b) { return a * 31 + (b ^ 0x55); }
E W ap_step(W a, W b) { return (a << 3) - b; }
E W ap_other(W a, W b) { return a / (b | 1) + 9; }

// With the frame, and back into the loop.
E W ap_loop(const uint32_t *v, W n, W k) {
    W s = 0;
    for (W i = 0; i < (n & 15); i++) {
        if (RARE(v[i] % 5 == 2)) {
            s ^= ap_note(v[i], k + i);
            continue;
        }
        s += ap_step(s, v[i]) * k;
    }
    return s;
}
// With the frame, and out of the function from there.
E W ap_leaves(const uint32_t *v, W n, W k) {
    W s = k;
    for (W i = 0; i < (n & 15); i++) {
        s += ap_step(s, v[i]);
        if (RARE(s % 7 == 3)) return ap_note(s, i) - n;
    }
    return s ^ n;
}
// Before there is a frame.
E W ap_early(W a, W b, W c) {
    if (RARE(a % 3 == 1)) {
        W r = ap_note(b, c);
        r += ap_note(r, a);
        return r - b;
    }
    return a + b * c;
}
// Before there is one, and back.
E W ap_early_back(W a, W b) {
    W r = a * 5;
    if (RARE(b % 3 == 1)) r = ap_note(r, b);
    return r * 7;
}
// Two ways in, at two places of the part.
E W ap_two_ways(const uint32_t *v, W n, W k) {
    W s = 0, last = 0;
    for (W i = 0; i < (n & 7); i++) {
        last = v[i];
        s += ap_step(last, s);
        if (RARE(s % 5 == 1)) goto worse;
        if (RARE(last % 5 == 4)) goto bad;
    }
    return s + last;
worse:
    s = ap_note(s, k) + 3;
bad:
    return ap_note(last, s) ^ n;
}
// Some cases of a `switch`, and what none of them is.
E W ap_cases(W a, W b) {
    W r = b;
    switch (a % 9) {
    case 0: r += 11; break;
    case 1: r *= 3; break;
    case 2: r ^= 0x1234; break;
    case 3: r = ap_step(r, a); break;
    case 4: r -= a; break;
    case 5: r = r >> 2 | a << 7; break;
    case 6: r = ~r; break;
    default:
        if (RARE(1)) r = ap_note(r, a) * ap_note(a, 3);
    }
    return r * 17 + a;
}
// What the part leaves in a register and in the frame is read after it.
E W ap_keeps(W a, W b, W c) {
    uint32_t t[4] = {(uint32_t)a, (uint32_t)b, (uint32_t)c, 7};
    W r = ap_step(a, t[b & 3]);
    if (RARE(r % 4 == 2)) {
        t[c & 3] = (uint32_t)ap_note(r, c);
        b = ap_note(b, r);
    }
    r += ap_step(b, t[a & 3]);
    return r ^ t[(a + 1) & 3] ^ b;
}
// Branches that call in the tail, `je other`, which clang writes and gcc has not until late.
static __attribute__((naked, noinline, used)) W ap_here(W, W);
static W ap_here(W a, W b) { __asm__("leaq (%rsi,%rsi,2),%rax\n subq %rdi,%rax\n ret"); }
E __attribute__((naked)) W ap_calls(W, W);
E W ap_calls(W a, W b) {
    __asm__("testq %rdi,%rdi\n je ap_here\n cmpq $9,%rsi\n ja ap_here\n leaq 1(%rdi,%rsi),%rax\n ret");
}
