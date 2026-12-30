#!/usr/bin/env python3
"""The layer's rules and the prelude's operations, each against an answer worked out by hand or by the processor. A rule that
misreads a body is a wrong count for every body it touches, and these were found wrong by a set of functions nobody had read."""
import os, subprocess, sys, tempfile

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import behave

rules = set()
for raw, want in [
    # Integers are compared as C compares them, and a body that needs more has to say it.
    ("if ((((a > b) ? c : d) > e)) {", "if ((((a > b) ? c : d) > e)) {"),
    ("x = ((uint8_t)a < /*u*/ b);", "x = ((uint8_t)a < /*u*/ b);"),
    ("if (((uint16_t)x == -0x1)) {", "if (((uint16_t)x == -0x1)) {"),
    # A string's text is not an expression.
    ('p = "a > (b";', 'p = "a > (b";'),
    ("x = (a->b >> 3);", "x = (a->b >> 3);"),
]:
    got = behave.number_rels(raw, rules)
    assert got == want, (raw, got, want)

# What the text says each name is: a parameter and a local by the type of its declaration, any other by what the lines give it.
head = "double f(float xmm1, uint64_t rdi, struct_rsi_0 *rsi)"
body = """{
    double local_8;
    uint64_t local_10;
    v1 = __addsd(a, b);
    v2 = __cvttsd2si(a);
    xmm3 = *(uint32_t*)rdi;
    xmm4 = *(double*)&rsi->field_0x8;
    xmm5 = xmm3;
    v3 = (c ? xmm3 : xmm4);
    v4 = 0x0;
    v4 = ((uint64_t*)rdi)[v1];
    v5 = (rdi + 0x8);
    xmm6 = (xmm4 & *(__m128*)(0x2000));
    v7 = v8;
    v8 = v7;
    v8 = *(uint64_t*)rdi;
    return v1;
}"""
named = behave.names_said(head, body)
A, I = behave.ACCESS, behave.INTEGER
assert named == {"xmm1": 32, "rdi": I, "local_8": 64, "local_10": A, "v1": 64, "v2": behave.BITS, "xmm3": A, "xmm4": 64, "xmm5": A, "v3": 64, "v4": A,
                 "v5": I, "xmm6": behave.BITS, "v7": A, "v8": A}, named

# A relational between floating numbers compares them, not the bits they are held in; between two that nothing says are, the integers. A side that
# says it is an integer is one, and is converted.
for raw, want in [
    ("if ((xmm0_1 > bh_sd(bh_d2b(1.0)))) {", "if ((__fcmp_ogt_sd(xmm0_1, bh_sd(bh_d2b(1.0))))) {"),
    ("if (!(v1 <= rdi)) {", "if (!(__fcmp_ole_sd(v1, bh_sd(bh_d2b((double)(rdi)))))) {"),
    ("x = ((*(uint32_t*)rdi != xmm1) ? a : b);", "x = ((__fcmp_une_ss(bh_ss(bh_f2b((float)(*(uint32_t*)rdi))), xmm1)) ? a : b);"),
    ("if ((xmm0_1 == *(uint32_t*)rdi)) {", "if ((__fcmp_oeq_ss(xmm0_1, bh_ss(bh_f2b((float)(*(uint32_t*)rdi)))))) {"),
    ("if ((bh_sd(*(uint64_t*)rdi) < v1)) {", "if ((__fcmp_olt_sd(bh_sd(*(uint64_t*)rdi), v1))) {"),
    ("if ((xmm0_1 > 0x0)) {", "if ((__fcmp_ogt_sd(xmm0_1, 0x0))) {"),
    ("if ((xmm0_1 > -0x80000000LL)) {", "if ((__fcmp_ogt_sd(xmm0_1, bh_sd(bh_d2b((double)(-0x80000000LL)))))) {"),
    ("if ((xmm3 > xmm5)) {", "if ((xmm3 > xmm5)) {"),
    ("if ((v2 > rdi)) {", "if ((v2 > rdi)) {"),
    ("if ((__cvttsd2si(v1) > rdi)) {", "if ((__cvttsd2si(v1) > rdi)) {"),
    # Bits are a number where the text says that they are one, and an integer to C where it does not.
    ("if ((v1 > __double_bits(rdi))) {", "if ((__fcmp_ogt_sd(v1, __double_bits(rdi)))) {"),
    ("if ((xmm1 == __float_bits(rdi))) {", "if ((__fcmp_oeq_ss(xmm1, __float_bits(rdi)))) {"),
    ("if ((v1 > (v1 & 0xff))) {", "if ((__fcmp_ogt_sd(v1, bh_sd(bh_d2b((double)((v1 & 0xff))))))) {"),
]:
    got = behave.number_rels(raw, rules, named)
    assert got == want, (raw, got, want)

for raw, want in [
    ("x = __mulsd(xmm0_1, 1024.0);", "x = __mulsd(xmm0_1, bh_sd(bh_d2b(1024.0)));"),
    ("x = __mulss(-1.0e-5f, y);", "x = __mulss(bh_ss(bh_f2b(-1.0e-5f)), y);"),
    ('p = "pi is 3.14";', 'p = "pi is 3.14";'),
    ("x = xmm1_2 + 0x10;", "x = xmm1_2 + 0x10;"),
]:
    got = behave.float_bits(raw, rules)
    assert got == want, (raw, got, want)

# An access is what it says: read as `double` a number, read as an integer one, and C converts it where a number is wanted.
IS, IN = "bh_sd(bh_d2b((double)({})))", "bh_ss(bh_f2b((float)({})))"
for raw, want in [
    ("    x = __addsd(xmm1, *(double*)rdi);", "    x = __addsd(xmm1, bh_sd(*(uint64_t*)rdi));"),
    ("    x = __addsd(xmm1, *(uint64_t*)rdi);", f"    x = __addsd(xmm1, {IS.format('*(uint64_t*)rdi')});"),
    ("    x = __cvtss2sd(*(uint32_t*)&rsi->field_0x4);", f"    x = __cvtss2sd({IN.format('*(uint32_t*)&rsi->field_0x4')});"),
    ("    x = __cvtss2sd(*(float*)&rsi->field_0x4);", "    x = __cvtss2sd(bh_ss(*(uint32_t*)&rsi->field_0x4));"),
    ("    x = __addsd(((double*)rdi)[v1], *(double*)((rdi + 0x8)));", "    x = __addsd(bh_sd(((uint64_t*)rdi)[v1]), bh_sd(*(uint64_t*)((rdi + 0x8))));"),
    ("    x = __addsd(local_8, local_10);", f"    x = __addsd(local_8, {IS.format('local_10')});"),
    # An integer converted is read as one, and a register as its bits.
    ("    x = __cvtsi2sd(*(uint64_t*)rdi);", "    x = __cvtsi2sd(*(uint64_t*)rdi);"),
    ("    x = __addsd(rdi, xmm5);", f"    x = __addsd(rdi, {IS.format('xmm5')});"),
    ("    x = __paddq(xmm5, *(uint64_t*)rdi);", "    x = __paddq(xmm5, *(uint64_t*)rdi);"),
    # Stored: a number through a pointer to an integer is cut, an integer through one to a number converted.
    ("    *(uint64_t*)rsi = v1;", "    *(uint64_t*)rsi = bh_cut_sd(v1);"),
    ("    *(double*)rsi = v1;", "    *(uint64_t*)rsi = v1;"),
    ("    *(double*)rsi = xmm3;", f"    *(uint64_t*)rsi = {IS.format('xmm3')};"),
    ("    *(uint64_t*)rsi = xmm3;", "    *(uint64_t*)rsi = xmm3;"),
    ("    *(uint64_t*)rsi = xmm6;", "    *(uint64_t*)rsi = xmm6;"),
    ("    *(__m128*)rsi = xmm4;", "    *(__m128*)rsi = xmm4;"),
    ("    ((float*)rsi)[v5] = xmm1;", "    ((uint32_t*)rsi)[v5] = xmm1;"),
    ("    local_10 = v1;", "    local_10 = bh_cut_sd(v1);"),
    ("    local_8 = v1;", "    local_8 = v1;"),
    ("    local_8 = (c ? *(uint64_t*)rdi : v1);", f"    local_8 = (c ? {IS.format(' *(uint64_t*)rdi ')} :  v1);"),
    # Returned by a function whose line says `double`.
    ("    return *(uint64_t*)rdi;", f"    return {IS.format('*(uint64_t*)rdi')};"),
    ("    return *(double*)rdi;", "    return bh_sd(*(uint64_t*)rdi);"),
    ("    return v2;", "    return v2;"),
    ("    return (v1 & 0xff);", f"    return {IS.format('(v1 & 0xff)')};"),
    ("    return __double_bits((v1 & 0xff));", "    return __double_bits((v1 & 0xff));"),
    # The sign of a number is an operation on it; of an integer it is C's own.
    ("    x = __addsd(fabs(v1), local_8);", "    x = __addsd(__fabssd(v1), local_8);"),
    ("    x = __addss(fabsf(xmm1), xmm1);", "    x = __addss(__fabsss(xmm1), xmm1);"),
    ("    *(double*)rsi = -v1;", "    *(uint64_t*)rsi = __negsd(v1);"),
    ("    *(double*)rsi = -*(double*)rdi;", "    *(uint64_t*)rsi = __negsd(bh_sd(*(uint64_t*)rdi));"),
    ("    return (v1 > -v3);", "    return (v1 > __negsd(v3));"),
    ("    v5 = -rdi;", "    v5 = -rdi;"),
    ("    v5 = (rdi - v2);", "    v5 = (rdi - v2);"),
    # Passed: which of the two it is goes with it, for the prototype of the callee to read.
    ("    f(rdi, *(double*)rsi, *(uint64_t*)rsi, v1);", "    f(rdi, bh_sd(*(uint64_t*)rsi), bh_int(*(uint64_t*)rsi), bh_sd(v1));"),
    ('    x = f("a, (b) ? *(double*)c : d", *(double*)rsi);', '    x = f("a, (b) ? *(double*)c : d", bh_sd(*(uint64_t*)rsi));'),
    ("    if ((v1 > *(double*)rsi)) {", "    if ((v1 > bh_sd(*(uint64_t*)rsi))) {"),
]:
    got = behave.as_said(raw, "double", named, rules)
    assert got == want, (raw, got, want)
assert behave.as_said("    return *(uint64_t*)rdi;", "uint64_t", named, rules) == "    return *(uint64_t*)rdi;"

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
for body, wide in [("v1 = __paddq(v1, v2);", True), ("v1 = __pshufd(a, 0x0);", True), ("v1 = *(__m128*)rdi;", True), ("v1 = __pmovmskb(a);", False), ("v1 = __popcnt(a);", False), ("v11 = __paddq(a, b); v1 = 0x0;", False),
                   # Bits put together of vector registers are as wide, by way of another name too, and a number of one register is not.
                   ("v1 = (~xmm4_3 & xmm0_2);", True), ("v2 = (xmm0_1 ^ xmm1_1); v1 = (v2 | 0x0);", True), ("v1 = v2; v2 = v1;", False),
                   ("v1 = (rdi_0 & 0xff);", False), ("v1 = (xmm0_1 > xmm1_1);", False), ("v1 = __double_bits(xmm0_1);", False), ("v1 = (uint64_t)xmm0_1;", False)]:
    assert behave.declare("v1", body).startswith("bh_u128" if wide else "uint64_t"), body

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
        ("__movmskps((R128)0x80000000ull << 96 | 0x7fffffff80000000ull)", "9ull"),
        ("__movmskpd((R128)0x8000000000000000ull << 64 | 0x7fffffffffffffffull)", "2ull"),
        ("__unpcklps(0x2222222211111111ull, 0x4444444433333333ull)", "0x3333333311111111ull"),
        ("__unpckhps((R128)0x2222222211111111ull << 64, (R128)0x4444444433333333ull << 64)", "0x3333333311111111ull"),
        ("__cvtdq2ps(0xffffffff00000002ull)", "0xbf80000040000000ull"),
        ("__cvtdq2pd(0xffffffffull)", "0xbff0000000000000ull"),
        ("__cvttps2dq(0xbfc0000040200000ull)", "0xffffffff00000002ull"),
        ("__cvttpd2dq(bh_d2b(-1.5))", "0xffffffffull"),
        ("__cvtps2pd(0x3fc00000ull)", "0x3ff8000000000000ull"),
        ("__cvtpd2ps(bh_d2b(1.5))", "0x3fc00000ull"),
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
        ("__fabssd(bh_d2b(-2.0))", "0x4000000000000000ull"),
        ("__fabsss(bh_f2b(-0.0f))", "0ull"),
        ("__negsd(0)", "0x8000000000000000ull"),
        ("__negss(bh_f2b(-1.0f))", "0x3f800000ull"),
        # `cmpsd`: all ones where the relation holds, in the low lane alone; the unordered ones hold for a NaN.
        ("__fcmpmask_oeq_sd(bh_d2b(2.0), bh_d2b(2.0))", "0xffffffffffffffffull"),
        ("__fcmpmask_ogt_sd((R128)7 << 64 | bh_d2b(1.0), bh_d2b(2.0)) >> 64", "7ull"),
        ("__fcmpmask_olt_ss(0x1111111100000000ull, bh_f2b(2.0f))", "0x11111111ffffffffull"),
        ("__fcmpmask_uge_sd(__double_bits(0x7ff8000000000000), bh_d2b(2.0))", "0xffffffffffffffffull"),
        ("__fcmpmask_ord_sd(__double_bits(0x7ff8000000000000), bh_d2b(2.0))", "0ull"),
        # An argument that says it is an integer is converted for a parameter that is a number; any other is the register it is in.
        ("bh_given_sd(bh_int(3))", "0x4008000000000000ull"),
        ("bh_given_sd(bh_sd(0x4008000000000000ull))", "0x4008000000000000ull"),
        ("bh_given_sd((uint64_t)3)", "3ull"),
        ("bh_given_ss(bh_int(3))", "0x40400000ull"),
        ("bh_cut_sd(bh_d2b(-2.5))", "0xfffffffffffffffeull"),
        ("bh_cut_ss(bh_f2b(2.5f))", "2ull"),
        ("sizeof(bh_dots(bh_sd(0))) + (bh_dots(bh_sd(bh_d2b(2.5))) == 2.5)", "9ull"),
        ("strlen(TEXT(5, bh_sd(bh_d2b(2.5)), \"ab\"))", "8ull"),
    ]
    body = "\n".join(f'    if ((uint64_t)({a}) != {b}) {{ puts("{a.replace(chr(34), "")}"); bad++; }}' for a, b in checks)
    open(src, "w").write('#include <stdarg.h>\n#include <stdio.h>\n#include "prelude.h"\nuint64_t G_BASE, G_RDI, G_RSI, G_RDX, G_RCX, G_R8, G_R9;\nstatic char *text(const char *f, ...) { static char b[64]; va_list a; va_start(a, f); vsnprintf(b, sizeof b, f, a); va_end(a); return b; }\n#define TEXT(...) text(BH_EACH(bh_dots, "%d %.1f %s", __VA_ARGS__))\nint main(void) {\n    int bad = 0;\n' + body + "\n    return bad;\n}\n")
    subprocess.run(["gcc", "-std=gnu11", "-w", "-I", d, src, "-o", d + "/t", "-lm"], check=True)
    r = subprocess.run([d + "/t"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
print(f"layer and prelude: {len(checks)} operations, all as the manual says")
