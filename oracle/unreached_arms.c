// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Arms of a computed `goto` the engine reads no jump to: each calls `sink` with
// arguments of its own (a constant, a field of `s`, the address of a local, a
// value another arm also passes). In `run` the arms jump on to each other; in
// `pick` they meet at a join the entry also reaches. Every printed call must have
// the arguments `objdump` shows its arm passing, not another arm's
// (crates/n0xis-cli/tests/an_unreached_arm_calls_with_its_own_arguments.rs).
#include <stdio.h>
#include <stdlib.h>

struct box { long tag; long a; long b; long c; };

__attribute__((noinline)) long sink(long x, long y, long *p)
{
    __asm__ volatile("" ::: "memory");
    return x * 3 + y + (p ? *p : 0);
}

__attribute__((noinline)) long run(const unsigned char *code, struct box *s, long acc)
{
    static void *const ops[] = { &&op_a, &&op_b, &&op_c, &&op_d, &&op_e, &&op_end };
    long l1 = s->tag, l2 = s->tag + 1;
#define NEXT goto *ops[*code++]
    NEXT;
op_a: acc += sink(s->a, 0xf7, &l1); NEXT;
op_b: acc += sink(s->b, 0xf6, &l2); NEXT;
op_c: acc += sink((long)s, acc, &l1); NEXT;
op_d: acc += sink(acc, 0x11, 0); NEXT;
op_e: acc += sink(s->c, (long)code, &l2); NEXT;
op_end: return acc + l1 + l2;
}

__attribute__((noinline)) long pick(unsigned op, struct box *s, long x)
{
    static void *const arms[] = { &&arm_a, &&arm_b, &&arm_c };
    long r;
    if (x > 100) {
        r = x * 2;
        goto join;
    }
    goto *arms[op % 3];
arm_a: r = sink(s->a, 0x21, &s->tag) + 1; goto join;
arm_b: r = 0x77; goto join;
arm_c: r = sink(x, 0x23, 0); goto join;
join:
    return r + 3;
}

int main(int argc, char **argv)
{
    unsigned char prog[] = { 0, 1, 2, 3, 4, 5 };
    struct box b = { argc, 10, 20, 30 };
    long x = argc > 1 ? atol(argv[1]) : 1;
    printf("%ld %ld\n", run(prog, &b, x), pick((unsigned)argc, &b, x));
    return 0;
}
