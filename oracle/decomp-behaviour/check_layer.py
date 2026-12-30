#!/usr/bin/env python3
"""The layer's rules and the prelude's operations, each against an answer worked out by hand or by the processor. A rule that
misreads a body is a wrong count for every body it touches, and these were found wrong by a set of functions nobody had read."""
import os, subprocess, sys, tempfile

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import behave

rules = set()
for raw, want in [
    # Nested in another's left operand, and in its right one.
    ("if ((((a > b) ? c : d) > e)) {", "if (((int64_t)((((int64_t)(a) > (int64_t)(b)) ? c : d)) > (int64_t)(e))) {"),
    ("x = (a > ((b < c) + 1));", "x = ((int64_t)(a) > (int64_t)((((int64_t)(b) < (int64_t)(c)) + 1)));"),
    ("x = ((uint8_t)a < /*u*/ b);", "x = ((uint8_t)((uint8_t)a) < (uint8_t)(b));"),
    ("x = ((int32_t)a >= 0);", "x = ((int32_t)((int32_t)a) >= (int32_t)(0));"),
    # 32 bits compared at 32 bits: the literal does not widen past them.
    ("if (((uint32_t)x != (-(long long)0x1))) {", "if (((uint32_t)((uint32_t)x) != (uint32_t)((-(long long)0x1)))) {"),
    ("if ((y == 0x1)) {", "if ((y == 0x1)) {"),
    # A string's text is not an expression.
    ('p = "a > (b";', 'p = "a > (b";'),
    ("x = (a->b >> 3);", "x = (a->b >> 3);"),
]:
    got = behave.signed_rel(raw, rules)
    assert got == want, (raw, got, want)

# A relational between floating numbers compares them, not the bits they are held in; between two that nothing says are, the integers.
head, body = "double f(float xmm1, uint64_t rdi)", "{ v1 = __addsd(a, b); v2 = __cvttsd2si(a); xmm3 = *(uint32_t*)rdi; }"
named = behave.numbers_named(head, body)
assert named == {"xmm1": 32, "v1": 64, "xmm3": 32}, named
for raw, want in [
    ("if ((xmm0_1 > bh_d2b(1.0))) {", "if ((__fcmp_ogt_sd(xmm0_1, bh_d2b(1.0)))) {"),
    ("if (!(v1 <= rdi)) {", "if (!(__fcmp_ole_sd(v1, rdi))) {"),
    ("x = ((*(uint64_t*)rdi != xmm1) ? a : b);", "x = ((__fcmp_une_ss(*(uint64_t*)rdi, xmm1)) ? a : b);"),
    ("if ((xmm0_1 == *(uint32_t*)rdi)) {", "if ((__fcmp_oeq_ss(xmm0_1, *(uint32_t*)rdi))) {"),
    ("if ((v2 > rdi)) {", "if (((int64_t)(v2) > (int64_t)(rdi))) {"),
    ("if ((__cvttsd2si(v1) > rdi)) {", "if (((int64_t)(__cvttsd2si(v1)) > (int64_t)(rdi))) {"),
]:
    got = behave.signed_rel(raw, rules, named)
    assert got == want, (raw, got, want)

for raw, want in [
    ("x = __mulsd(xmm0_1, 1024.0);", "x = __mulsd(xmm0_1, bh_d2b(1024.0));"),
    ("x = __mulss(-1.0e-5f, y);", "x = __mulss(bh_f2b(-1.0e-5f), y);"),
    ('p = "pi is 3.14";', 'p = "pi is 3.14";'),
    ("x = xmm1_2 + 0x10;", "x = xmm1_2 + 0x10;"),
]:
    got = behave.float_bits(raw, rules)
    assert got == want, (raw, got, want)

for raw, want in [
    ("(*r12_1)(a);", "((bh_fn)r12_1)(a);"),
    ("(**r12_1)(a);", "((bh_fn)*(uint64_t*)r12_1)(a);"),
    ("(*(*(bh_star_t*)(r12_1 + 0x8)))(a);", "((bh_fn)*(uint64_t*)(r12_1 + 0x8))(a);"),
    ("r12_1(a);", "((bh_fn)r12_1)(a);"),
]:
    got = behave.call_fix(raw)
    assert got == want, (raw, got, want)

assert behave.declare("rdi_0") == "uint64_t rdi_0 = G_RDI;"
assert behave.declare("r9_0") == "uint64_t r9_0 = G_R9;"
assert "BH_UNDEF" in behave.declare("rax_0")
assert "BH_UNDEF" in behave.declare("rdi_2")

with tempfile.TemporaryDirectory() as d:
    subprocess.run([sys.executable, str(behave.HERE) + "/gen_prelude.py", d + "/prelude.h"], check=True)
    src = d + "/t.c"
    # Each line: the prelude's operation, what the instruction leaves, from the Intel manual's definition.
    checks = [
        ("__cdq(0xfffffffbull)", "0xffffffffull"),
        ("__cdq(5)", "0ull"),
        ("(uint32_t)__idiv(0xffffffffull, 0xfffffffbull, 2, 32)", "0xfffffffeull"),
        ("(uint32_t)__irem(0xffffffffull, 0xfffffffbull, 2, 32)", "0xffffffffull"),
        ("(uint32_t)__idiv(0, 7, 0xfffffffeull, 32)", "0xfffffffdull"),
        ("(uint32_t)__udiv(1, 0, 2, 32)", "0x80000000ull"),
        ("__idiv(0xffffffffffffffffull, 0xfffffffffffffffbull, 2, 64)", "0xfffffffffffffffeull"),
        # 8 and 16 bits: `div bl` divides `ax` (`ah:al`), `div bx` divides `dx:ax`; `mul`/`imul` leave the high half.
        ("__udiv(0x01, 0x00, 2, 8)", "0x80ull"),
        ("__urem(0x01, 0x01, 2, 8)", "1ull"),
        ("(uint8_t)__idiv(0xff, 0xf9, 2, 8)", "0xfdull"),
        ("(uint8_t)__irem(0xff, 0xf9, 2, 8)", "0xffull"),
        ("(uint16_t)__idiv(0xffff, 0x8000, 0xff00, 16)", "0x0080ull"),
        ("__udiv(0x0001, 0x0000, 0x0010, 16)", "0x1000ull"),
        ("__umulh(0xff, 0xff, 8)", "0xfeull"),
        ("__mulh(0x80, 0x7f, 8)", "0xc0ull"),
        ("__umulh(0xffff, 0x0002, 16)", "0x1ull"),
        ("__mulh(0xffff, 0x0002, 16)", "0xffffull"),
        ("__rol((uint8_t)0x81, 1)", "0x03ull"),
        ("__ror((uint16_t)0x0001, 1)", "0x8000ull"),
        ("__rol((uint32_t)0x80000000u, 33)", "0x1ull"),
        ("__ror((uint64_t)1, 1)", "0x8000000000000000ull"),
        ("__bswap((uint32_t)0x11223344u)", "0x44332211ull"),
        ("__bswap((uint64_t)0x1122334455667788ull)", "0x8877665544332211ull"),
        ("__bsr((uint32_t)0x10u)", "4ull"),
        ("__bsf((uint32_t)0x10u)", "4ull"),
        ("__tzcnt((uint32_t)0)", "32ull"),
        ("__lzcnt((uint32_t)1)", "31ull"),
        ("__popcnt((uint32_t)0xf0f0u)", "8ull"),
        # `lock xadd [m], r`, `xchg [m], r` and `lock cmpxchg [m], r`: what memory holds afterwards.
        ("(uint32_t)__atomic_xadd(0xffffffffu, 2)", "1ull"),
        ("__atomic_xchg(5, 9)", "9ull"),
        ("__atomic_cmpxchg(5, 5, 9)", "9ull"),
        ("__atomic_cmpxchg(5, 6, 9)", "5ull"),
        ("(uint8_t)__atomic_dec((uint8_t)0)", "0xffull"),
        # Packed: what does not fit saturates, the products are of the lanes the manual names, a selector is read two bits at a time.
        ("__pmuludq(0xdeadbeefffffffffull, 0x1234567800000003ull)", "0x2fffffffdull"),
        ("__pmuldq(0xdeadbeefffffffffull, 0x1234567800000003ull)", "0xfffffffffffffffdull"),
        ("__pmulhuw(0xffff8000ull, 0x00020002ull)", "0x00010001ull"),
        ("__pmulhw(0xffff8000ull, 0x00020002ull)", "0xffffffffull"),
        ("__pmaddwd(0x00020003ull, 0xffff0005ull)", "13ull"),
        ("__paddusb(0xf080ull, 0x2001ull)", "0xff81ull"),
        ("__paddsb(0x7f80ull, 0x01ffull)", "0x7f80ull"),
        ("__psubusw(0x00010005ull, 0x00020003ull)", "0x00000002ull"),
        ("__packuswb(0x0080ffff01000012ull, 0)", "0x8000ff12ull"),
        ("__packsswb(0x0080ffff01000012ull, 0)", "0x7fff7f12ull"),
        ("__packssdw(0x0000800000012345ull, 0)", "0x7fff7fffull"),
        ("__psadbw(0x0001020300000000ull, 0x0300000100000000ull)", "8ull"),
        ("__psrld(0x80000000ull, 0x100000001ull)", "0ull"),
        ("__psraw(0x8000ull, 99)", "0xffffull"),
        ("__pshufd(0x2222222211111111ull, 0xe1)", "0x1111111122222222ull"),
        ("__pshuflw(0x4444333322221111ull, 0x1b)", "0x1111222233334444ull"),
        ("__pshufhw(0x4444333322221111ull, 0x1b)", "0x4444333322221111ull"),
        ("__shufps(0x2222222211111111ull, 7, 0x01)", "0x1111111122222222ull"),
        ("__palignr(0x00ffull, (R128)0xabull << 120, 15)", "0xffabull"),
        ("__pinsrw(0, 0x12345678, 1)", "0x56780000ull"),
        ("__pmovsxbd(0x80ull)", "0xffffff80ull"),
        ("__pmovzxbd(0x8180ull)", "0x8100000080ull"),
        ("__pblendw(0x2222111122221111ull, 0x4444333344443333ull, 5)", "0x2222333322223333ull"),
        ("__sqrtpd(bh_d2b(9.0))", "0x4008000000000000ull"),
        ("__movsd((R128)7 << 64 | 5, (R128)3 << 64 | 2) >> 64", "7ull"),
        ("__movsd((R128)7 << 64 | 5, (R128)3 << 64 | 2)", "2ull"),
        ("__movss(0x1111111122222222ull, 0x3333333344444444ull)", "0x1111111144444444ull"),
        ("__movq((R128)7 << 64 | 5) >> 64", "0ull"),
        ("__movhps(5, 7) >> 64", "7ull"),
        ("__movhps((R128)7 << 64 | 5)", "7ull"),
        ("__movhlps(5, (R128)7 << 64)", "7ull"),
        ("__cvtsi2ss(-1)", "0xbf800000ull"),
        # IEEE 754: 1024 is 2^10, and a NaN is neither less nor greater.
        ("bh_d2b(1024.0)", "0x4090000000000000ull"),
        ("bh_f2b(0.5f)", "0x3f000000ull"),
        ("__fcmp_one_sd(bh_d2b(1.0), bh_d2b(2.0))", "1ull"),
        ("__fcmp_one_sd(__double_bits(0x7ff8000000000000), bh_d2b(2.0))", "0ull"),
        ("__fcmp_one_ss(bh_f2b(2.0f), bh_f2b(2.0f))", "0ull"),
        # `cmpsd`: all ones where the relation holds, in the low lane alone; the unordered ones hold for a NaN.
        ("__fcmpmask_oeq_sd(bh_d2b(2.0), bh_d2b(2.0))", "0xffffffffffffffffull"),
        ("__fcmpmask_ogt_sd((R128)7 << 64 | bh_d2b(1.0), bh_d2b(2.0)) >> 64", "7ull"),
        ("__fcmpmask_olt_ss(0x1111111100000000ull, bh_f2b(2.0f))", "0x11111111ffffffffull"),
        ("__fcmpmask_uge_sd(__double_bits(0x7ff8000000000000), bh_d2b(2.0))", "0xffffffffffffffffull"),
        ("__fcmpmask_ord_sd(__double_bits(0x7ff8000000000000), bh_d2b(2.0))", "0ull"),
    ]
    body = "\n".join(f'    if ((uint64_t)({a}) != {b}) {{ puts("{a.replace(chr(34), "")}"); bad++; }}' for a, b in checks)
    open(src, "w").write('#include <stdio.h>\n#include "prelude.h"\nuint64_t G_BASE, G_RDI, G_RSI, G_RDX, G_RCX, G_R8, G_R9;\nint main(void) {\n    int bad = 0;\n' + body + "\n    return bad;\n}\n")
    subprocess.run(["gcc", "-std=gnu11", "-w", "-I", d, src, "-o", d + "/t", "-lm"], check=True)
    r = subprocess.run([d + "/t"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
print(f"layer and prelude: {len(checks)} operations, all as the manual says")
