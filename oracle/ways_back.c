// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Functions that come back in more than one place, or with more than one value at the one
// place: which register the result is in, and which value of it, is asked of every way at
// once. A `double` is left in `xmm0` on each, and `rax` holds what it was last used for: an
// answer worked out for one `ret` at a time returned that on some of them. And a value the
// function was given is a result like one it made.

#include <stdint.h>
#define E __attribute__((visibility("default")))
typedef uint64_t W;
typedef int64_t I;

// One of what the function was given.
E W wb_either(W a, W b, W c) { return c & 1 ? a : b; }
E W wb_of_three(W a, W b, W c) { if (c == 0) return a; if (c < 9) return b; return c; }
E W wb_either_kept(W a, W b, W *q) { if (a > b) { *q = a; return b; } *q = b; return a; }
E I wb_nearer(I a, I b, I c) { I x = a; if (c < b) x = c; if (x > 1000) x = b; return x; }
E double wb_either_number(double x, double y, W c) { return c & 1 ? x : y; }
E float wb_either_single(W c, float x, float y) { return c & 1 ? x : y; }
E double wb_of_three_numbers(double x, double y, double z, W c) { if (c == 0) return x; if (c < 9) return y; return z; }

// A number read on its way back, or on one of the ways.
E double wb_loaded(W c, const double *p, I *q) { double x; if (c & 1) { x = p[0]; *q = x < 1e9 && x > -1e9 ? (I)x : 7; } else x = p[1]; return x; }
E float wb_loaded_single(W c, const float *p, I *q) { float x; if (c & 1) { x = p[0]; *q = x < 1e9f && x > -1e9f ? (I)x : 7; } else x = p[1]; return x; }
E double wb_capped(double x, W *q) { if (x > 1) { *q = 1; return 1.0; } *q = 2; return x; }
E double wb_kept(double x, double *q, W c) { if (c & 1) { *q = x; return x; } return x + 1; }
E double wb_kept_twice(const double *p, double *q, W c) { double x = p[0] * 3; if (c & 1) { *q = x; return x; } if (c & 2) { q[0] = p[1]; return p[1]; } return x - 1; }
E double wb_as_it_came(double x, W c) { if (c & 1) return x; return x * 2 + 1; }
E double wb_by_case(double x, W c, double *q) {
    switch (c) {
    case 1: q[0] = x; return x;
    case 2: return x * 2;
    case 3: q[1] = x * 3; return x * 3;
    case 9: return 0;
    }
    return -1;
}
E double wb_grown(double x, W n) { n &= 15; while (n--) x *= 1.5; return x; }
E double wb_summed(const double *p, W n) { double s = 0; for (W i = 0; i < (n & 3); i++) s += p[i]; return s; }
E double wb_largest(const double *p, W n) { double m = p[0]; for (W i = 1; i < 4; i++) if (p[i] > m) m = p[i]; if (n == 3) return 0.25; return m; }
E double wb_early(const double *p, W c, W *q) { if (c == 0) return 0; *q = c; if (c == 1) return p[0]; *q = c + 1; return p[1] / 2; }
E double wb_whole(I a, W c) { if (c & 1) return (double)a; return (double)(a >> 3) + 0.5; }
E double wb_from_bits(W a, W *q) { union { W w; double d; } u = {a >> 2}; if (a & 1) { *q = a >> 2; return u.d; } return -u.d; }

// Whole numbers and nothing, with a number left in the other register.
E I wb_cut(const double *p, W c) { double x = p[0]; if (!(x < 1e9 && x > -1e9)) return -1; if (c & 1) return (I)x; return (I)(x * 2); }
E W wb_counted(double *p, W c) { if (c & 1) { p[0] = p[1] + 1; return c + 1; } p[1] = p[0] * 2; return c; }
E W wb_told(double x, double y) { if (x < y) return 1; if (x > y) return 2; return x == y ? 3 : 4; }
E void wb_nothing(double *p, W c) { if (c & 1) p[1] = p[0] * 2; else p[2] = p[0] + 1; }
E void wb_nothing_early(double *p, W c) { if (c == 0) return; p[0] = p[1]; if (c == 1) return; p[1] = p[2] + p[0]; }
E W wb_later(const double *p, W c, W *q) { if (p[0] > p[1]) { *q = c; return c >> 1; } if (c & 4) return *q; return 5; }
