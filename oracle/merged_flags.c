// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Flags that two or three ways set and one instruction reads after they meet: how a
// compiler ends `a && b` and an inlined `strcmp`. Written in assembly, since which
// compiler does it and when is its own choice.
// `decomp-behaviour/behave.py --only merged_flags` compiles this, asks the engine for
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
