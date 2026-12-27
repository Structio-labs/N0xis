// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Shapes of machine code that some compilers write and none can be asked for, in assembly:
// flags that two or three ways set and one instruction reads after they meet, how `a && b`
// and an inlined `strcmp` end (`mf_`), and a frame of a page or more, taken by a size in a
// register after a call that probes it, how Windows compilers take one (`pf_`). And a
// `switch` in a loop, some of whose cases leave the loop (`sl_`), which compilers do write,
// and bytes of the frame written at one place and read at another (`po_`).
// `decomp-behaviour/behave.py --only shapes` compiles this, asks the engine for
// each body, and runs body and source on the same inputs.
#include <stdint.h>

#define E __attribute__((visibility("default"), noinline))
typedef uint64_t W;
#define ASM(text, ...) __asm__ volatile(text : __VA_ARGS__ : "cc", "memory")

E W mf_branch(W a, W b) {
    W r;
    ASM("cmpb $1,%b1\n jne 1f\n cmpb $2,%b2\n 1: jne 2f\n movl $7,%k0\n jmp 3f\n 2: movl $5,%k0\n 3:", "=&r"(r) : "q"(a), "q"(b));
    return r;
}
E W mf_signed(W a, W b, W c) {
    W r;
    ASM("xorl %k0,%k0\n cmpq %2,%1\n jg 1f\n cmpq %3,%2\n 1: setl %b0", "=&q"(r) : "r"(a), "r"(b), "r"(c));
    return r;
}
E W mf_three(W a, W b, W c) {
    W r;
    ASM("xorl %k0,%k0\n testb $1,%b1\n je 1f\n cmpq %3,%2\n ja 1f\n testb $6,%b3\n 1: sete %b0", "=&q"(r) : "q"(a), "r"(b), "q"(c));
    return r;
}
E W mf_select(W a, W b, W c) {
    W r;
    ASM("cmpb %b2,%b1\n je 1f\n testb $3,%b3\n 1: movq %1,%0\n cmovneq %3,%0", "=&r"(r) : "q"(a), "q"(b), "q"(c));
    return r;
}
// One merge, two questions of it.
E W mf_twice(W a, W b, W c) {
    W r, s;
    ASM("xorl %k0,%k0\n xorl %k1,%k1\n cmpb %b3,%b2\n ja 1f\n cmpb %b4,%b3\n 1: sete %b0\n setb %b1", "=&q"(r), "=&q"(s) : "q"(a), "q"(b), "q"(c));
    return r + 2 * s;
}
// The flags a loop is entered with and those of its own end.
E W mf_loop(W a, W b) {
    W r;
    ASM("xorl %k0,%k0\n andl $15,%k1\n 1: je 2f\n addq %2,%0\n rolq $3,%2\n subl $1,%k1\n jmp 1b\n 2:", "=&r"(r), "+r"(a), "+r"(b) :);
    return r;
}
// What was compared is written over before the flags are read.
E W mf_overwritten(void *p, W v) {
    W r;
    ASM("xorl %k0,%k0\n cmpb $0x40,(%1)\n jb 1f\n cmpb $0x80,1(%1)\n 1: movb %b2,(%1)\n movb %b2,1(%1)\n setb %b0", "=&q"(r) : "r"(p), "q"(v));
    return r;
}
// Two bytes a turn, and the carry of whichever differed first.
E W mf_strcmp(const char *a, const char *b) {
    W r;
    ASM("1: movzbl (%1),%k0\n cmpb (%2),%b0\n jne 3f\n testb %b0,%b0\n je 2f\n movzbl 1(%1),%k0\n cmpb 1(%2),%b0\n jne 3f\n"
        " addq $2,%1\n addq $2,%2\n testb %b0,%b0\n jne 1b\n 2: xorl %k0,%k0\n jmp 4f\n 3: sbbl %k0,%k0\n orl $1,%k0\n 4:",
        "=&q"(r), "+r"(a), "+r"(b) :);
    return (uint32_t)r;
}
E W mf_borrow(W a, W b, W c) {
    W r;
    ASM("movq %1,%0\n cmpq %2,%1\n jb 1f\n addb %b3,%b2\n 1: adcq $0,%0", "=&r"(r) : "r"(a), "q"(b), "q"(c));
    return r;
}

// The probe: it touches the pages, which for these depths needs nothing, and leaves every
// register as it was.
__attribute__((naked, noinline, used)) static void pf_probe(void) { __asm__("ret"); }
#define ENTER "pushq %%rbp\n leaq -0x1000(%%rsp),%%rbp\n movl $0x2000,%%eax\n call pf_probe\n subq %%rax,%%rsp\n"
#define LEAVE "addq $0x2000,%%rsp\n popq %%rbp\n"
#define FRAME(text, ...) __asm__ volatile(ENTER text LEAVE : __VA_ARGS__ : "rax", "cc", "memory")

// Written from the stack pointer, read from the frame pointer.
E W pf_two_names(W a, W b) {
    W r;
    FRAME("movq %1,0x40(%%rsp)\n movq %2,0x48(%%rsp)\n movq -0xfb8(%%rbp),%0\n subq -0xfc0(%%rbp),%0\n", "=&r"(r) : "r"(a), "r"(b));
    return r;
}
// A byte in the middle of what the other name wrote.
E W pf_part(W a) {
    W r;
    FRAME("movq %1,0x40(%%rsp)\n movb $0x5a,-0xfbe(%%rbp)\n movq 0x40(%%rsp),%0\n", "=&r"(r) : "r"(a));
    return r;
}
// An array of eight at a number that is not known, between two slots that are.
E W pf_indexed(W a, W b) {
    W r;
    FRAME("movq %1,0x38(%%rsp)\n movq %1,0x80(%%rsp)\n movq %2,%%rax\n andl $7,%%eax\n movq $1,0x40(%%rsp)\n movq $2,0x48(%%rsp)\n"
          " movq $3,0x50(%%rsp)\n movq $4,0x58(%%rsp)\n movq $5,0x60(%%rsp)\n movq $6,0x68(%%rsp)\n movq $7,0x70(%%rsp)\n movq $8,0x78(%%rsp)\n"
          " movq %2,-0xfc0(%%rbp,%%rax,8)\n movq 0x50(%%rsp),%0\n addq -0xf80(%%rbp),%0\n subq -0xfc8(%%rbp),%0\n", "=&r"(r) : "r"(a), "r"(b));
    return r;
}

// What is refused leaves the loop from inside the `switch`, where C's `break` does not.
E W sl_refused(const char *s) {
    W r = 1;
    for (;; s++) {
        switch (*s) {
        case 0: return r;
        case ' ': break;
        case '%': r += 3; break;
        case '&': r *= 5; break;
        case '*': r ^= 0x77; break;
        case '+': r -= 9; break;
        case '-': r <<= 1; break;
        case '/': r = ~r; break;
        case '0': case '1': case '2': case '3': r += r >> 3; break;
        case 'a': case 'b': case 'c': case 'd': case 'e': case 'f': r |= 6; break;
        case '~': r ^= r << 7; break;
        default: goto refused;
        }
    }
refused:
    return r ^ 0x5a5a;
}
// The same way out from two loops deep, and the inner one tests at its end.
E W sl_nested(const char *s, W n) {
    W r = n;
    for (int i = 0; i < 3; i++) {
        const char *p = s;
        do {
            switch (*p & 7) {
            case 0: r += i; break;
            case 1: r *= 3; break;
            case 2: r ^= 0x21; break;
            case 3: r -= 5; break;
            case 4: r = ~r; break;
            case 5: r += r >> 2; break;
            default: goto next;
            }
        } while (*p++);
        r += 1000;
    next:
        r ^= i;
    }
    return r;
}
// Sixteen bytes stored at once, and four of them read from the middle.
E W po_wide(const void *p) {
    uint32_t v[4], r;
    __asm__ volatile("movups (%1),%%xmm0\n movups %%xmm0,%0" : "=m"(v) : "r"(p) : "xmm0", "memory");
    ASM("movl %1,%0", "=r"(r) : "m"(v[2]));
    return r;
}
// Two halves stored, and the whole read.
E W po_halves(W a, W b) {
    uint32_t v[2];
    W r;
    ASM("movl %k2,%0\n movl %k3,%1", "=m"(v[0]), "=m"(v[1]) : "r"(a), "r"(b));
    ASM("movq %1,%0", "=r"(r) : "m"(*(uint64_t (*)[1])v));
    return r;
}
// Eight bytes stored, eight more from the middle of them on, and the first eight read.
E W po_astride(W a, W b) {
    unsigned char v[12];
    W r;
    ASM("movq %2,%0\n movq %3,%1", "=m"(*(uint64_t (*)[1])v), "=m"(*(uint64_t (*)[1])(v + 4)) : "r"(a), "r"(b));
    ASM("movq %1,%0", "=r"(r) : "m"(*(uint64_t (*)[1])v));
    return r;
}
// What a callee is given the address of, it fills; no store here says so.
struct po_four { uint32_t w[4]; };
__attribute__((noinline)) static void po_fill(struct po_four *p, W a, W b) {
    ASM("movl %k0,(%2)\n movl %k1,4(%2)\n addl $1,%k0\n movl %k0,8(%2)\n notl %k1\n movl %k1,12(%2)", "+r"(a), "+r"(b) : "r"(p));
}
E W po_filled(W a, W b) {
    struct po_four s;
    po_fill(&s, a, b);
    return ((W)s.w[1] << 32 | s.w[3]) + s.w[2];
}
// The callee fills the first object, and the one right behind it is stored here.
struct po_beside { uint32_t first[4]; W second; };
__attribute__((noinline)) static void po_fill_first(uint32_t *p, W a) {
    ASM("movl %k0,(%1)\n movl $0x1234567,4(%1)\n notl %k0\n movl %k0,8(%1)\n movl $0x89abcdef,12(%1)", "+r"(a) : "r"(p));
}
E W po_first_filled(W a, W b) {
    struct po_beside s;
    s.second = b;
    po_fill_first(s.first, a);
    return s.second * 3 + ((W)s.first[3] << 32 ^ (W)s.first[1] << 8 ^ s.first[2]);
}
// The rest of an object is known by nothing but the address of its first bytes: fields
// stored here that only the callee reads,
struct po_fields { uint32_t a, b; W c; };
__attribute__((noinline)) static W po_read_fields(const struct po_fields *p) {
    W r, t;
    ASM("movl (%2),%k0\n movl 4(%2),%k1\n leaq (%0,%1,4),%0\n xorq 8(%2),%0", "=&r"(r), "=&r"(t) : "r"(p));
    return r;
}
E W po_by_fields(W a, W b) {
    struct po_fields s;
    s.a = a;
    s.b = b;
    s.c = a * 3 + b;
    return po_read_fields(&s) + b;
}
// bytes the callee writes behind the one stored here,
__attribute__((noinline)) static void po_write_all(unsigned char *p, W a) {
    ASM("addq %0,(%1)\n movq %0,8(%1)\n notq %0\n movq %0,16(%1)", "+r"(a) : "r"(p));
}
E W po_first_byte(W a, W b) {
    unsigned char v[24];
    v[0] = b;
    po_write_all(v, a << 8);
    return v[0] * 5 + b;
}
// elements only an index leads to,
E W po_by_index(W a, W b) {
    volatile uint32_t v[16];
    for (unsigned i = 0; i < 16; i++) v[i] = a + i * b;
    return (W)v[a & 15] << 32 ^ v[b & 15];
}
// and an address worked out from the middle of an array.
__attribute__((noinline)) static void po_fill_five(W *p, W a) {
    ASM("movq %0,(%1)\n addq $3,%0\n movq %0,8(%1)\n addq $5,%0\n movq %0,16(%1)\n movq %0,24(%1)\n movq %0,32(%1)", "+r"(a) : "r"(p));
}
E W po_by_address(W a, W b) {
    W v[5];
    po_fill_five(v, b);
    po_write_all((unsigned char *)(v + (a & 1) + 1), a);
    return v[0] + v[1] * 3 + v[2] * 5 + v[3] * 7 + v[4] * 9;
}
