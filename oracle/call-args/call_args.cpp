// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// What a call passes where the callee's name states a parameter list: the names are
// mangled, and the count of parameters in one is not a count of registers. Read as
// call_args.c is; a method's `this` is the first of its parameters.

#include <initializer_list>
#include <string_view>
#include <cstdint>
#ifndef _WIN32
#define EX extern "C" __attribute__((visibility("default")))
#define HID __attribute__((visibility("hidden")))
#define SYSV 1
#else
#define EX extern "C" __declspec(dllexport)
#define HID
#endif
#if defined(__clang__)
#define FN HID __attribute__((noinline))
#else
#define FN HID __attribute__((noinline, noclone, noipa))
#endif
typedef int32_t i32;
typedef int64_t i64;
typedef float f32;
typedef double f64;
typedef std::string_view sv;
typedef std::initializer_list<i64> il;
struct lll { i64 a, b, c; };
struct Pos { i32 x, y; };
volatile i64 g_int;

struct Cls {
    i64 a, b;
    Cls(i64 x);
    ~Cls();
    i64 add(i32 x) const;
    i32 kind() const;
    f64 scale(f64 x, f32 y);
    static i64 twice(i64 x);
    lll big(i64 x) const;
};
FN Cls::Cls(i64 x) { a = x; b = 7; }
FN Cls::~Cls() { g_int = a; }
FN i64 Cls::add(i32 x) const { return a * 3 + x; }
FN i32 Cls::kind() const { return 5; } //! unread
FN f64 Cls::scale(f64 x, f32 y) { return a * x + y; }
FN i64 Cls::twice(i64 x) { return x * 2; } //! static
FN lll Cls::big(i64 x) const { return {a, x, b}; }
FN i64 c_view_1(sv s) { return s.size() * 3 + s[0]; }
FN i64 c_view_2(sv s, sv t, i32 u) { return s.size() * 3 + s[0] + t.size() * 5 + t[0] + u; }
FN i64 c_view_3(sv s, il t) { return s.size() * 3 + s[0] + t.size() + *t.begin(); }
FN i64 c_ref_1(Pos const &p, i32 z) { return p.x * 3 + p.y + z; }
FN i64 c_free_1(i64 a) { return a * 3; }
FN f64 c_free_2(i64 a, f64 b) { return a * b; }

EX i64 k_meth_1(Cls *o) { return o->add(0x2101) + 1; } //= Cls::add($0, 0x2101)
EX f64 k_meth_2(Cls *o) { return o->scale(70.5, 71.5f) + 1.0; } //= Cls::scale($0, 70.5, 71.5f)
EX i64 k_meth_3(void) { return Cls::twice(0x2102) + 1; } //= Cls::twice(0x2102)
EX i64 k_meth_4(Cls *o) { lll r = o->big(0x2103); return r.a * r.b + r.c; } //= Cls::big(&, $0, 0x2103)
EX i64 k_ctor_1(void) { Cls o(0x2104); return o.a * o.b; } //= Cls::Cls(&, 0x2104) Cls::~Cls(&)
EX i64 k_view_1(char const *p) { return c_view_1(sv(p, 0x2105)) + 1; } //= c_view_1(0x2105, $0)
EX i64 k_view_2(char const *p, char const *q) { return c_view_2(sv(p, 0x2106), sv(q, 0x2107), 0x2108) + 1; } //= c_view_2(0x2106, $0, 0x2107, $1, 0x2108)
EX i64 k_view_3(char const *p) { return c_view_3(sv(p, 0x2109), {0x210a, 0x210b}) + 1; } //= c_view_3(0x2109, $0, &, 2)
EX i64 k_ref_1(Pos const *p) { return c_ref_1(*p, 0x210c) + 1; } //= c_ref_1($0, 0x210c)
EX i64 k_free_1(i64 a, i64 b, i64 c) { return c_free_1(b) * a + c; } //= c_free_1($1)
EX f64 k_free_2(void) { return c_free_2(0x210d, 72.5) + 1.0; } //= c_free_2(0x210d, 72.5)

// What link-time optimization leaves: a body that takes something else than its name
// says. Written in assembly, since no option makes a compiler do it on demand.
i64 c_lto_1(Pos const &p, i32 z); //! i32 a, i32 b, i32 c : the pair by value in two registers
i64 c_lto_2(i64 a, i64 b, i64 c); //! i64 a : the last two are gone
#ifdef SYSV
#define TY(f) ".globl " f "\n.hidden " f "\n.type " f ",@function\n"
__asm__(".text\n"
        TY("_Z7c_lto_1RK3Posi") "_Z7c_lto_1RK3Posi: leal (%rdi,%rdi,2),%eax\n addl %esi,%eax\n addl %edx,%eax\n cltq\n ret\n"
        TY("_Z7c_lto_2lll") "_Z7c_lto_2lll: leaq (%rdi,%rdi,2),%rax\n ret\n"
        TY("k_lto_1") "k_lto_1: subq $8,%rsp\n movl $0x2201,%edi\n movl $0x2202,%esi\n movl $0x2203,%edx\n call _Z7c_lto_1RK3Posi\n addq $1,%rax\n addq $8,%rsp\n ret\n"
        TY("k_lto_2") "k_lto_2: subq $8,%rsp\n movl $0x2204,%edi\n call _Z7c_lto_2lll\n addq $1,%rax\n addq $8,%rsp\n ret\n");
#endif
i64 k_lto_1(void); //= c_lto_1(0x2201, 0x2202, 0x2203)
i64 k_lto_2(void); //= c_lto_2(0x2204)
