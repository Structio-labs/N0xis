// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// A write to one lane of a vector register, whose other lanes stay what they were: a
// conversion, a root, a rounding and a move, each stored back whole. A body that shows
// the lane alone stores zeroes, or another register's, where the rest belongs.
// `decomp-behaviour/behave.py --only lanes` compiles this at gcc and clang -O1 and -O2 and
// runs each printed body beside the source: what is returned, and the buffer afterwards.
//
// The moves are written as the instruction: a compiler makes `movlpd` of the intrinsic.
#include <immintrin.h>
#include <stdint.h>

#define E __attribute__((visibility("default"), noinline))
typedef uint64_t W;
#define D(at) _mm_loadu_pd((double *)p + (at))
#define F(at) _mm_loadu_ps((float *)p + (at))
#define INTO(insn, a, b) __asm__(insn " %1, %0" : "+x"(a) : "x"(b))

E void ln_int_d(void *p, W v) { _mm_storeu_pd(p, _mm_cvtsi32_sd(D(0), (int)v)); }
E void ln_long_d(void *p, W v) { _mm_storeu_pd(p, _mm_cvtsi64_sd(D(0), (long long)v)); }
E void ln_int_f(void *p, W v) { _mm_storeu_ps(p, _mm_cvtsi32_ss(F(0), (int)v)); }
E void ln_widen(void *p) { _mm_storeu_pd(p, _mm_cvtss_sd(D(0), F(4))); }
E void ln_narrow(void *p) { _mm_storeu_ps(p, _mm_cvtsd_ss(F(0), D(2))); }
E void ln_root_d(void *p) { _mm_storeu_pd(p, _mm_sqrt_sd(D(0), D(2))); }
E void ln_root_f(void *p) { _mm_storeu_ps(p, _mm_sqrt_ss(F(0))); }
E void ln_sum_d(void *p) { _mm_storeu_pd(p, _mm_add_sd(D(0), D(2))); }
E void ln_sum_f(void *p) { _mm_storeu_ps(p, _mm_mul_ss(F(0), F(4))); }
E void ln_move_d(void *p) { __m128d a = D(0), b = D(2); INTO("movsd", a, b); _mm_storeu_pd(p, a); }
E void ln_move_f(void *p) { __m128 a = F(0), b = F(4); INTO("movss", a, b); _mm_storeu_ps(p, a); }
E void ln_move_q(void *p) { __m128d a = D(0), b = D(2); INTO("movq", a, b); _mm_storeu_pd(p, a); }
// The VEX spelling keeps what a third register holds, not what the destination held.
#define VEX(insn, d, kept, v) __asm__(insn " %k2, %1, %0" : "=&x"(d) : "x"(kept), "r"(v))
E void ln_vex_int_d(void *p, W v) { __m128d d; VEX("vcvtsi2sd", d, D(0), v); _mm_storeu_pd(p, d); }
E void ln_vex_int_f(void *p, W v) { __m128 d; VEX("vcvtsi2ss", d, F(0), v); _mm_storeu_ps(p, d); }
E W ln_upper(void *p, W v) { return (W)_mm_cvtsi128_si64(_mm_castpd_si128(_mm_unpackhi_pd(_mm_cvtsi64_sd(D(0), (long long)v), D(2)))); }

// Nothing reads the rest, or it is known to be nothing.
E W ln_low(void *p, W v) { return (W)_mm_cvtsi128_si64(_mm_castpd_si128(_mm_cvtsi64_sd(D(0), (long long)v))); }
E void ln_alone(void *p, W v) { _mm_storeu_pd(p, _mm_cvtsi64_sd(_mm_setzero_pd(), (long long)v)); }
E void ln_loaded(void *p, W v) { _mm_storeu_pd(p, _mm_cvtsi64_sd(_mm_load_sd((double *)p + 1), (long long)v)); }

// The register goes round: what stays above the lane is what came in.
E void ln_loop(void *p, W v) {
    __m128d a = D(0);
    for (int i = 0; i < (int)(v & 7); i++) a = _mm_shuffle_pd(_mm_cvtsi32_sd(a, i), a, 1);
    _mm_storeu_pd(p, a);
}
E void ln_choice(void *p, W v) {
    __m128d a = D(0);
    if (v & 1) a = _mm_cvtsi64_sd(a, (long long)v);
    _mm_storeu_pd(p, a);
}
