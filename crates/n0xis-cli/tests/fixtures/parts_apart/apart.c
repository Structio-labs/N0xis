// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Functions whose rare branches gcc places apart from them, as `<name>.cold`: inside a
// loop, once, from two places of the function, and before it has made a frame (build.sh).
#define E __attribute__((visibility("default"), noipa))
#define RARE(x) __builtin_expect_with_probability(!!(x), 0, 1.0)
typedef unsigned long W;

E __attribute__((cold)) W note(W a, W b) { return a * 31 + b; }
E W step(W a, W b) { return a * 8 - b; }
E W in_a_loop(const unsigned *v, W n) {
    W s = 0;
    for (W i = 0; i < n; i++) {
        s += step(s, v[i]);
        if (RARE(s % 7 == 3)) s ^= note(s, i);
    }
    return s;
}
E W once(W a, W b) {
    W r = a * 5;
    if (RARE(b % 3 == 1)) r = note(r, b);
    for (W i = 0; i < (b & 7); i++) r = r * 7 + i;
    return r;
}
// Entered before there is a frame, and it returns by itself: without its name nothing in
// the image tells the part from a function.
E W before_a_frame(W a, W b) {
    if (RARE(b % 3 == 1)) return note(a, b) + 1;
    return a * 7;
}
E W from_two_places(const unsigned *v, W n) {
    W s = 0;
    for (W i = 0; i < n; i++) {
        s = step(v[i], s);
        if (RARE(s % 5 == 1)) goto worse;
        if (RARE(v[i] == 4)) goto bad;
    }
    return s;
worse:
    s = note(s, n) + 3;
bad:
    return note(n, s);
}
