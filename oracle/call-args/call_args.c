// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// What a call passes and what it returns. The answer is this source, read by measure.py:
//
//   c_CLASS_N   a callee: its parameters and its result are its prototype
//   k_CLASS_N   a caller: what it passes is written in its call, each constant used once
//   r_CLASS_N   the same callees called with arguments made of the caller's own, four
//               64-bit integers in and one out, for oracle/decomp-behaviour (--only callargs)
//
// One function a line, so that a reader needs no C parser. Where the call in the source is
// not the whole answer, `//=` at the end of the line states it: `$N` is the caller's own
// parameter N, `@f` the result of f, `&` an address, `_` a value this file does not state.

#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <signal.h>
#include <unistd.h>
#define EX __attribute__((visibility("default")))
#else
#define EX __declspec(dllexport)
#endif

typedef int8_t i8;
typedef int16_t i16;
typedef int32_t i32;
typedef int64_t i64;
typedef uint64_t u64;
typedef float f32;
typedef double f64;
typedef void *ptr;
typedef struct { i32 a, b; } ii;
typedef struct { i64 a, b; } ll;
typedef struct { f32 a, b; } ff;
typedef struct { f64 a, b; } dd;
typedef struct { i64 a; f64 b; } ld;
typedef struct { i64 a, b, c; } lll;

// Neither inlined nor changed in what it takes, by either compiler; hidden, so that a
// call goes to it and not through the PLT.
#if defined(__clang__)
#define FN __attribute__((noinline)) HID
#else
#define FN __attribute__((noinline, noclone, noipa)) HID
#endif
#ifdef _WIN32
#define HID
#else
#define HID __attribute__((visibility("hidden")))
#endif

volatile i64 g_int;
volatile f64 g_fp;
i64 g_data[64];
static inline u64 bits(f64 x) { u64 u; memcpy(&u, &x, 8); return u; }
static inline u64 bitsf(f32 x) { uint32_t u; memcpy(&u, &x, 4); return u; }
// A finite number of either width from any bits, small enough for every sum here.
static inline f64 num(u64 x) { return (f64)(i32)x; }
static inline f32 numf(u64 x) { return (f32)(i16)x; }

// --- integers in registers
FN i32 c_int_1(i32 a) { return a * 3; }
FN i64 c_int_2(i64 a, i32 b) { return a * 3 + b; }
FN i64 c_int_3(ptr a, i64 b, i32 c) { return *(i64 *)a + b * 5 + c; }
FN i64 c_int_4(i64 a, i64 b, i64 c, i64 d) { return a + b * 3 + c * 5 + d * 7; }
FN i64 c_int_0(void) { return g_int + 1; }
EX i64 k_int_1(void) { return c_int_1(0x1101) + 1; }
EX i64 k_int_2(void) { return c_int_2(0x1102, 0x1103) + 1; }
EX i64 k_int_3(void) { return c_int_3(g_data, 0x1104, 0x1105) + 1; }
EX i64 k_int_4(void) { return c_int_4(0x1106, 0x1107, 0x1108, 0x1109) + 1; }
EX i64 k_int_5(void) { return c_int_2(0x110a, 0x110b); }
EX i64 k_int_6(void) { return c_int_0() + 1; }
EX u64 r_int_1(u64 a, u64 b, u64 c, u64 d) { return c_int_4(b, a, d + 1, c) ^ d; }
EX u64 r_int_2(u64 a, u64 b, u64 c, u64 d) { return c_int_2(c_int_1((i32)b), (i32)a) + c * d; }

// --- parameters passed straight on
EX i64 k_pass_1(i64 a, i32 b) { return c_int_2(a, b); }
EX i64 k_pass_2(ptr a, i64 b, i32 c) { return c_int_3(a, b, c) + 1; }
EX i64 k_pass_3(i64 a, i64 b, i64 c, i64 d) { return c_int_4(d, c, b, a) + 1; }

// --- integers past the registers
FN i64 c_stkint_1(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h) { return a + b * 3 + c * 5 + d * 7 + e * 9 + f * 11 + g * 13 + h * 17; }
FN i64 c_stkint_2(i32 a, i32 b, i32 c, i32 d, i32 e, i32 f, i8 g, i16 h, i32 i) { return a + b * 3 + c * 5 + d * 7 + e * 9 + f * 11 + g * 13 + h * 17 + i * 19; }
EX i64 k_stkint_1(void) { return c_stkint_1(0x1201, 0x1202, 0x1203, 0x1204, 0x1205, 0x1206, 0x1207, 0x1208) + 1; }
EX i64 k_stkint_2(void) { return c_stkint_2(0x1211, 0x1212, 0x1213, 0x1214, 0x1215, 0x1216, 0x17, 0x1218, 0x1219) + 1; }
EX u64 r_stkint_1(u64 a, u64 b, u64 c, u64 d) { return c_stkint_1(d, c, b, a, a + 1, b + 2, c + 3, d + 4); }
EX u64 r_stkint_2(u64 a, u64 b, u64 c, u64 d) { return c_stkint_2((i32)a, (i32)b, (i32)c, (i32)d, 5, 6, (i8)a, (i16)b, (i32)c); }

// --- floating point in registers
FN f32 c_f32_1(f32 a) { return a * 3.0f; }
FN f32 c_f32_2(f32 a, f32 b) { return a * 3.0f + b; }
FN f64 c_f64_1(f64 a) { return a * 3.0; }
FN f64 c_f64_2(f64 a, f64 b) { return a * 3.0 + b; }
FN f64 c_f64_4(f64 a, f64 b, f64 c, f64 d) { return a * 3.0 + b * 5.0 + c * 7.0 + d; }
EX f32 k_f32_1(void) { return c_f32_1(2.5f) + 1.0f; }
EX f32 k_f32_2(void) { return c_f32_2(3.5f, 4.5f) + 1.0f; }
EX f64 k_f64_1(void) { return c_f64_1(5.5) + 1.0; }
EX f64 k_f64_2(void) { return c_f64_2(6.5, 7.5) + 1.0; }
EX f64 k_f64_4(void) { return c_f64_4(8.5, 9.5, 10.5, 11.5) + 1.0; }
EX f64 k_f64_5(void) { return c_f64_2(12.5, 13.5); }
EX f64 k_f64_6(f64 a, f64 b) { return c_f64_2(b, a); }
EX u64 r_f32_1(u64 a, u64 b, u64 c, u64 d) { return bitsf(c_f32_2(numf(b), numf(a)) + c_f32_1(numf(c))) + d; }
EX u64 r_f64_1(u64 a, u64 b, u64 c, u64 d) { return bits(c_f64_4(num(d), num(c), num(b), num(a))); }
EX u64 r_f64_2(u64 a, u64 b, u64 c, u64 d) { return bits(c_f64_2(num(b), c_f64_1(num(a)))) + c * d; }

// --- floating point past the registers
FN f64 c_stkf64_1(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f, f64 g, f64 h, f64 i, f64 j) { return a + b * 3 + c * 5 + d * 7 + e * 9 + f * 11 + g * 13 + h * 17 + i * 19 + j * 23; }
EX f64 k_stkf64_1(void) { return c_stkf64_1(20.5, 21.5, 22.5, 23.5, 24.5, 25.5, 26.5, 27.5, 28.5, 29.5) + 1.0; }
EX u64 r_stkf64_1(u64 a, u64 b, u64 c, u64 d) { return bits(c_stkf64_1(num(d), num(c), num(b), num(a), 1.5, 2.5, 3.5, 4.5, num(a) + 1, num(b) + 2)); }

// --- both classes
FN f64 c_mix_1(i32 a, f64 b, i32 c, f32 d) { return a + b * 3 + c * 5 + d * 7; }
FN f64 c_mix_2(f64 a, i64 b) { return a * 3 + (f64)b; }
FN i64 c_mix_3(ptr a, f32 b) { return *(i64 *)a + (i64)b; }
FN f64 c_mixstk_1(f32 a, i64 b, f64 c, i64 d, i32 e, i32 f, i32 g, i32 h, i64 i, f64 j) { return a + b + c * 3 + d * 5 + e * 7 + f * 9 + g * 11 + h * 13 + i * 17 + j; }
EX f64 k_mix_1(void) { return c_mix_1(0x1301, 30.5, 0x1302, 31.5f) + 1.0; }
EX f64 k_mix_2(void) { return c_mix_2(32.5, 0x1303) + 1.0; }
EX i64 k_mix_3(void) { return c_mix_3(g_data, 33.5f) + 1; }
EX f64 k_mixstk_1(void) { return c_mixstk_1(34.5f, 0x1304, 35.5, 0x1305, 0x1306, 0x1307, 0x1308, 0x1309, 0x130a, 36.5) + 1.0; }
EX u64 r_mix_1(u64 a, u64 b, u64 c, u64 d) { return bits(c_mix_1((i32)a, num(b), (i32)c, numf(d))); }
EX u64 r_mix_2(u64 a, u64 b, u64 c, u64 d) { return bits(c_mix_2(num(b), (i32)a)) + c * d; }
EX u64 r_mixstk_1(u64 a, u64 b, u64 c, u64 d) { return bits(c_mixstk_1(numf(a), (i32)b, num(c), (i32)d, 5, 6, 7, 8, (i32)a, num(b))); }

// --- a parameter that is only compared
FN i32 c_cmp_1(f32 a, f32 b) { return a < b; }
FN i32 c_cmp_2(f32 a) { return a == 0.0f; }
FN i32 c_cmp_3(f64 a, f64 b) { return a < b; }
FN i32 c_cmp_4(f32 a, f32 b) { return isunordered(a, b); }
EX i32 k_cmp_1(void) { return c_cmp_1(40.5f, 41.5f) + 1; }
EX i32 k_cmp_2(void) { return c_cmp_2(42.5f) + 1; }
EX i32 k_cmp_3(void) { return c_cmp_3(43.5, 44.5) + 1; }
EX u64 r_cmp_1(u64 a, u64 b, u64 c, u64 d) { return c_cmp_1(numf(a), numf(b)) + 2 * c_cmp_2(numf(c)) + 4 * c_cmp_3(num(d), num(a)); }

// --- nothing returned
FN void c_void_1(i32 a) { g_int = a; }
FN void c_void_2(f64 a) { g_fp = a; }
FN void c_void_3(ptr a, i64 b) { *(i64 *)a = b; }
FN void c_void_4(void) { g_int++; }
FN void c_void_5(i64 a) { if (a > 5) g_int = a; }
FN i32 c_void_6(i32 a) { g_int = a; return a * 3; }
EX void k_void_1(void) { c_void_1(0x1401); }
EX void k_void_2(void) { c_void_2(50.5); g_int = 1; }
EX void k_void_3(void) { c_void_3(g_data, 0x1402); g_int = 2; }
EX void k_void_4(void) { c_void_6(0x1403); g_int = 3; }
EX void k_void_5(void) { c_void_4(); c_void_5(0x1404); }

// --- a floating result, used
FN f32 c_retf_1(i32 a) { return (f32)a * 1.5f; }
FN f64 c_retf_2(i32 a) { return (f64)a * 1.5; }
FN f64 c_retf_3(void) { return g_fp + 1.0; }
EX f64 k_retf_1(void) { return c_f64_1(c_retf_2(0x1501)); } //= c_retf_2(0x1501) c_f64_1(@c_retf_2)
EX f32 k_retf_2(void) { return c_f32_2(c_retf_1(0x1502), 51.5f); } //= c_retf_1(0x1502) c_f32_2(@c_retf_1, 51.5f)
EX void k_retf_3(void) { g_fp = c_retf_3(); }
EX i32 k_retf_4(void) { return c_int_1((i32)c_retf_2(0x1503)); } //= c_retf_2(0x1503) c_int_1(_)
EX u64 r_retf_1(u64 a, u64 b, u64 c, u64 d) { return bits(c_f64_1(c_retf_2((i32)a)) + c_retf_1((i16)b)) + c * d; }

// --- a structure by value and as a result
FN i64 c_sv_1(ii s) { return s.a * 3 + s.b; }
FN i64 c_sv_2(ll s) { return s.a * 3 + s.b; }
FN f32 c_sv_3(ff s) { return s.a * 3 + s.b; }
FN f64 c_sv_4(dd s) { return s.a * 3 + s.b; }
FN f64 c_sv_5(ld s, i32 t) { return s.a * 3 + s.b + t; }
FN i64 c_sv_6(lll s) { return s.a * 3 + s.b * 5 + s.c; }
FN ll c_sr_1(i64 a) { ll r = {a + 1, a * 3}; return r; }
FN dd c_sr_2(f64 a) { dd r = {a + 1, a * 3}; return r; }
FN lll c_sr_3(i64 a) { lll r = {a + 1, a * 3, a * 5}; return r; }
EX i64 k_sv_1(void) { return c_sv_1((ii){0x1601, 0x1602}) + 1; }
EX i64 k_sv_2(void) { return c_sv_2((ll){0x1603, 0x1604}) + 1; }
EX f32 k_sv_3(void) { return c_sv_3((ff){52.5f, 53.5f}) + 1; }
EX f64 k_sv_4(void) { return c_sv_4((dd){54.5, 55.5}) + 1; }
EX f64 k_sv_5(void) { return c_sv_5((ld){0x1605, 56.5}, 0x1606) + 1; }
EX i64 k_sv_6(void) { return c_sv_6((lll){0x1607, 0x1608, 0x1609}) + 1; }
EX i64 k_sr_1(void) { ll r = c_sr_1(0x160a); return r.a * r.b; }
EX f64 k_sr_2(void) { dd r = c_sr_2(57.5); return r.a * r.b; }
EX i64 k_sr_3(void) { lll r = c_sr_3(0x160b); return r.a * r.b + r.c; }
EX u64 r_sv_1(u64 a, u64 b, u64 c, u64 d) { return c_sv_2((ll){a, b}) + c_sv_1((ii){(i32)c, (i32)d}); }
EX u64 r_sr_1(u64 a, u64 b, u64 c, u64 d) { ll r = c_sr_1(a); return r.a * b + r.b * c + d; }

// --- variadic
FN i64 c_var_1(i32 n, ...) { va_list v; i64 s = 0; va_start(v, n); while (n-- > 0) s = s * 3 + va_arg(v, i64); va_end(v); return s; }
FN f64 c_var_2(i32 n, ...) { va_list v; f64 s = 0; va_start(v, n); while (n-- > 0) s = s * 3 + va_arg(v, f64); va_end(v); return s; }
EX i64 k_var_1(void) { return c_var_1(3, (i64)0x1701, (i64)0x1702, (i64)0x1703) + 1; }
EX f64 k_var_2(void) { return c_var_2(2, 60.5, 61.5) + 1.0; }
EX i32 k_var_3(char *p) { return snprintf(p, 0x1704, "%d %.2f %d %.3f", 0x1705, 62.5, 0x1706, 63.5) + 1; } //= snprintf($0, 0x1704, &, 0x1705, 62.5, 0x1706, 63.5)

// --- a parameter that is stored and never read again: at -O0 at every level, since that
// is where a compiler leaves one, and since its store is all there is to see of it
#if defined(__clang__)
#pragma clang optimize off
#else
#pragma GCC push_options
#pragma GCC optimize("O0")
#endif
FN void c_stored_1(i32 a) { g_int = 8; }
FN i64 c_stored_2(i64 *a, i32 b) { return a[0]; }
FN void c_stored_3(i64 a, i32 b, i16 c, ptr d) { g_int = 9; }
FN i64 c_stored_4(i64 a, i64 b, i64 c, i64 d) { return a + b + c + d; }
#if defined(__clang__)
#pragma clang optimize on
#else
#pragma GCC pop_options
#endif
EX i64 k_stored_1(void) { c_stored_1(0x1d01); return g_int; } //= c_stored_1(0x1d01)
EX i64 k_stored_2(i64 *p) { return c_stored_2(p, 0x1d02) + 1; }
EX i64 k_stored_3(ptr p) { c_stored_3(0x1d03, 0x1d04, 0x1d05, p); return g_int; } //= c_stored_3(0x1d03, 0x1d04, 0x1d05, $0)
EX i64 k_stored_4(void) { return c_stored_4(0x1d06, 0x1d07, 0x1d08, 0x1d09) + 1; }

// --- a function of the C library, by its name
EX u64 k_lib_1(ptr p, FILE *f) { return fwrite(p, 0x1801, 0x1802, f) + 1; } //= fwrite($0, 0x1801, 0x1802, $1)
EX u64 k_lib_2(ptr p, FILE *f) { return fread(p, 0x1803, 0x1804, f) + 1; } //= fread($0, 0x1803, 0x1804, $1)
EX i32 k_lib_3(ptr a, ptr b, u64 n) { return memcmp(a, b, n); } //= memcmp($0, $1, $2)
EX f64 k_lib_4(f64 a) { return pow(a, 64.5) + 1.0; } //= pow($0, 64.5)
EX f64 k_lib_5(f64 a) { return ldexp(a, 0x1805) + 1.0; } //= ldexp($0, 0x1805)
EX f64 k_lib_6(f64 a) { return fmod(atan(a), 65.5) + 1.0; } //= atan($0) fmod(@atan, 65.5)
EX char *k_lib_7(char *a) { return strrchr(a, 0x2f) + 1; } //= strrchr($0, 0x2f)
#ifndef _WIN32
EX i32 k_lib_8(void) { return fork() + 1; } //= fork()
EX i32 k_lib_9(void) { return alarm(0x1806) + 1; } //= alarm(0x1806)
EX void k_lib_10(void) { signal(0x0a, SIG_IGN); g_int = 4; } //= signal(0x0a, 1)
EX void k_lib_11(void) { usleep(0x1807); g_int = 5; } //= usleep(0x1807)
#endif

// --- a call through a pointer: no body, so the prototype is only in the source
typedef i64 (*fn_ii)(i64, i32);
typedef f64 (*fn_di)(f64, i64);
fn_ii g_table[4];
EX i64 k_ind_1(fn_ii f) { return f(0x1901, 0x1902) + 1; } //= *(0x1901, 0x1902)
EX f64 k_ind_2(fn_di f) { return f(66.5, 0x1903) + 1.0; } //= *(66.5, 0x1903)
EX i64 k_ind_3(u64 i) { return g_table[i & 3](0x1904, 0x1905) + 1; } //= *(0x1904, 0x1905)
EX i64 k_ind_4(fn_ii f) { return f(0x1906, 0x1907); } //= *(0x1906, 0x1907)
EX u64 r_ind_1(u64 a, u64 b, u64 c, u64 d) { fn_ii t[2] = {c_int_2, c_int_2}; g_table[0] = c_int_2; return t[a & 1](b, (i32)c) + g_table[0](d, 7); }

// --- a method found through its object, as C++ calls a virtual one: the first word of the
// object is the address of a table, and the object is passed
typedef struct Obj Obj;
typedef struct { i64 (*get)(Obj *); i64 (*add)(Obj *, i64); } Ops;
struct Obj { const Ops *ops; i64 v; Obj *next; };
static i64 o_get(Obj *o) { return o->v * 3; }
static i64 o_neg(Obj *o) { return ~o->v; }
static i64 o_add(Obj *o, i64 x) { return o->v * 5 + x; }
EX Ops g_ops[2] = {{o_get, o_add}, {o_neg, o_add}};
// In the image and not on the stack, where a body run beside this one declares each word apart.
EX Obj g_objs[2] = {{&g_ops[0], 1, &g_objs[1]}, {&g_ops[1], 2, &g_objs[0]}};
// The object is the last argument and is read beside the call.
EX u64 r_virt_1(u64 a, u64 b, u64 c) { Obj *p = g_objs[c & 1].next; p->v = a; return p->ops->get(p) * 3 + b; }
EX u64 r_virt_2(u64 a, u64 b, u64 c, u64 d) { Obj *p = g_objs[c & 1].next; if (d & 1) p = p->next; p->v = a; return p->ops->get(p) ^ b; }
EX u64 r_virt_3(u64 a, u64 b, u64 c, u64 d) { Obj *p = g_objs[c & 1].next; p->v = b; return p->ops->add(p, a) * 5 + d; }

// --- a value kept in a register over a call known not to change it
#if !defined(__clang__)
static __attribute__((noinline)) i64 s_leaf(i64 a) { return a * 7 + g_data[1]; }
EX i64 k_kept_1(i64 a) { return c_int_4(0x1a01, 0x1a02, s_leaf(a), 0x1a03) + 1; } //= c_int_4(0x1a01, 0x1a02, @s_leaf, 0x1a03)
EX i64 k_kept_2(ptr p, i64 a) { i64 r = s_leaf(a); return c_int_3(p, r, 0x1a04) + a; } //= c_int_3($0, @s_leaf, 0x1a04)
#endif

// --- the result stands in its register over a check that leaves it there
i64 k_cookie_1(i64 a);
f64 k_cookie_2(f64 a);
#ifdef _WIN32
#define TY(f) ".globl " f "\n"
#else
#define TY(f) ".globl " f "\n.hidden " f "\n.type " f ",@function\n"
#endif
__asm__(".text\n"
        TY("s_check") "s_check: cmpq $0x55,%rcx\n jne 1f\n rolq $16,%rcx\n testw $0xffff,%cx\n jne 1f\n ret\n"
        "1: subq $0x28,%rsp\n call "
#ifdef _WIN32
        "abort"
#else
        "abort@PLT"
#endif
        "\n int3\n"
        TY("k_cookie_1") "k_cookie_1: subq $0x28,%rsp\n"
#ifdef _WIN32
        "leaq (%rcx,%rcx,2),%rax\n"
#else
        "leaq (%rdi,%rdi,2),%rax\n"
#endif
        "movl $0x55,%ecx\n call s_check\n addq $0x28,%rsp\n ret\n"
        TY("k_cookie_2") "k_cookie_2: subq $0x28,%rsp\n addsd %xmm0,%xmm0\n movl $0x55,%ecx\n call s_check\n addq $0x28,%rsp\n ret\n");
EX i64 k_cookie_3(void) { return k_cookie_1(0x1b01) + 1; }
EX f64 k_cookie_4(void) { return k_cookie_2(67.5) + 1.0; }
