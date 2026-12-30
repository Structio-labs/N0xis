// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Division by a constant, from the multiply and shift a compiler puts in its
//! place: `x / 10` compiles to `(x * 0xcccccccd) >> 35`, and the text said the
//! second.
//!
//! The shape alone proves nothing: a multiply by a constant and a shift is also
//! fixed-point arithmetic, a hash, a scale. A rewrite is made only where the
//! **error bound** holds for every value the operand can hold, so that the two
//! expressions agree on all of them, not on the ones a test tried. With
//! `m * d = 2^n + e`, `0 <= e < m`, and `x` below `2^w`:
//!
//! - unsigned, `floor(x * m / 2^n) == floor(x / d)` when `e * (2^w - 1) < 2^n`:
//!   for `x = q*d + r` the error term `x * e / 2^n` stays below 1, so it cannot
//!   carry `r / d` past the next integer;
//! - signed, `floor(x * m / 2^n) + (x < 0) == x / d` (C's, toward zero) for `x`
//!   in `[-2^(w-1), 2^(w-1))` when `e > 0` and `e * 2^(w-1) <= 2^n`: a negative
//!   `x` then lands strictly inside `(q - 1, q]` below its quotient, never on it,
//!   and the `+ 1` brings it to the quotient; a non-negative one as above.
//!
//! The compilers choose `m` to meet exactly these bounds, so what they emit
//! passes; anything that does not pass stays the multiply and shift it is, which
//! is correct and longer. The forms below are the ones gcc and clang emit at
//! `-O2` for 32- and 64-bit operands on a 64-bit target. For a multiplier of 33
//! bits (`x / 7` unsigned) gcc adds the operand back, and clang multiplies by it
//! at 64 bits; the one of 65 bits a 64-bit operand would need is left alone.
//!
//! What is left of `x` when the quotient's multiple is taken from it is the
//! remainder, however the multiple is put together (`x - ((q + q*2) << 2)` for
//! `x % 12`): both are sums of multiples of the same values, and are compared as such.

use std::collections::HashMap;

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt};

use crate::ssa::SsaBlock;

/// The divisor `d` the multiply by `m` and shift by `n` divide by, for every
/// operand of `xbits` bits, or `None` where the bound does not hold. See the
/// module's comment for the two bounds.
pub(crate) fn divisor(m: u128, n: u32, xbits: u32, signed: bool) -> Option<u128> {
    if n > 126 || m < 2 || xbits == 0 || xbits > 64 {
        return None;
    }
    let p = 1u128 << n;
    let d = p.div_ceil(m);
    if d < 2 {
        return None;
    }
    let e = m.checked_mul(d)? - p;
    let holds = if signed {
        e > 0 && e.checked_mul(1u128 << (xbits - 1)).is_some_and(|b| b <= p)
    } else {
        e.checked_mul((1u128 << xbits) - 1).is_some_and(|b| b < p)
    };
    holds.then_some(d)
}

/// What a variable holds, where that is a value of the registers it reads and
/// nothing else: an SSA name is defined once, so its definition can be read where
/// it is used. A load or a call is not such a value, and is not looked through.
pub(crate) fn pure_defs(blocks: &[SsaBlock]) -> HashMap<String, MicroExpr> {
    let mut defs = HashMap::new();
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && is_pure(value)
            {
                defs.insert(dst.clone(), value.clone());
            }
        }
    }
    defs
}

fn is_pure(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Const { .. } | MicroExpr::Var(_) => true,
        MicroExpr::Unary(_, v) | MicroExpr::Cast { expr: v, .. } | MicroExpr::AddrOf(v) => is_pure(v),
        MicroExpr::Binary(_, l, r) => is_pure(l) && is_pure(r),
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if matches!(name.as_str(), "__mulh" | "__umulh" | "__cqo" | "__cdq") => {
            args.iter().all(is_pure)
        }
        _ => false,
    }
}

fn resolve<'a>(e: &'a MicroExpr, defs: &'a HashMap<String, MicroExpr>) -> &'a MicroExpr {
    match e {
        MicroExpr::Var(v) => defs.get(v).unwrap_or(e),
        _ => e,
    }
}

fn constant(e: &MicroExpr) -> Option<u128> {
    match e {
        MicroExpr::Const { value, .. } if *value >= 0 => Some(*value as u128),
        _ => None,
    }
}

/// How many bits an operand can hold, read from what made it: a zero extension, a shift to the
/// right, a mask.
fn unsigned_bits(e: &MicroExpr) -> Option<Bits> {
    match e {
        MicroExpr::Cast { signed: false, bits, expr } => Some(unsigned_bits(expr).map_or(*bits, |b| b.min(*bits))),
        MicroExpr::Load { signed: false, bits, .. } => Some(*bits),
        MicroExpr::Binary(BinOp::Shr, x, by) => {
            let by = Bits::try_from(constant(by)?).ok().filter(|by| *by < 64)?;
            Some(unsigned_bits(x).map_or(64, |b| b.min(64)).saturating_sub(by).max(1))
        }
        MicroExpr::Binary(BinOp::And, x, mask) => {
            let mask = (128 - constant(mask)?.leading_zeros()).max(1);
            Some(unsigned_bits(x).map_or(mask, |b| b.min(mask)))
        }
        _ => None,
    }
}

/// An operand kept in a variable, `movsxd rax,edi`, as the extension that made it.
fn extended<'a>(e: &'a MicroExpr, defs: &'a HashMap<String, MicroExpr>) -> &'a MicroExpr {
    match resolve(e, defs) {
        of @ MicroExpr::Cast { .. } => of,
        _ => e,
    }
}

/// `x` and `m` of `x * m`, either order, the constant positive.
fn times_constant<'a>(l: &'a MicroExpr, r: &'a MicroExpr) -> Option<(&'a MicroExpr, u128)> {
    match (constant(l), constant(r)) {
        (Some(m), None) => Some((r, m)),
        (None, Some(m)) => Some((l, m)),
        _ => None,
    }
}

/// A product's floor at a shift: the operand, the multiplier, the total shift and
/// the operand's bits. `Sar(x * m, n)` with `x` sign-extended from `w` bits, or
/// `Sar(__mulh(x, m), s)` at 64 bits (`n = 64 + s`), or the high half unshifted.
struct Floor<'a> {
    x: &'a MicroExpr,
    m: u128,
    n: u32,
    w: Bits,
    /// The product or high half itself: its sign is `x`'s, so a sign taken from
    /// it is `x`'s too.
    product: &'a MicroExpr,
}

///
/// `cut`: only the low 32 bits of the floor are read, and there a logical shift by
/// no more than 32 is the same as the arithmetic one (gcc's `x / 3` takes it so).
fn signed_floor<'a>(e: &'a MicroExpr, defs: &'a HashMap<String, MicroExpr>, cut: bool) -> Option<Floor<'a>> {
    let (inner, s) = match e {
        MicroExpr::Binary(BinOp::Sar, t, k) => (t.as_ref(), u32::try_from(constant(k)?).ok()?),
        MicroExpr::Binary(BinOp::Shr, t, k) if cut && constant(k).is_some_and(|k| k <= 32) => (t.as_ref(), u32::try_from(constant(k)?).ok()?),
        other => (other, 0),
    };
    match resolve(inner, defs) {
        // A 64-bit product of a sign-extended narrower operand: exact while it
        // cannot overflow, `|x| * m < 2^63`.
        MicroExpr::Binary(BinOp::Mul, l, r) if s > 0 && s < 64 => {
            let (x, m) = times_constant(l, r).map(|(x, m)| (extended(x, defs), m))?;
            let MicroExpr::Cast { signed: true, bits: w, .. } = x else { return None };
            (*w <= 32 && m.checked_shl(*w - 1).is_some_and(|b| b < 1 << 63)).then_some(Floor { x, m, n: s, w: *w, product: inner })
        }
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if name == "__mulh" && s < 64 => {
            let [a, b, width] = args.as_slice() else { return None };
            if constant(width)? != 64 {
                return None;
            }
            let (x, m) = times_constant(a, b).map(|(x, m)| (extended(x, defs), m))?;
            let w = match x {
                MicroExpr::Cast { signed: true, bits, .. } => *bits,
                _ => 64,
            };
            (m < 1 << 63).then_some(Floor { x, m, n: 64 + s, w, product: inner })
        }
        _ => None,
    }
}

/// `e` with each cast that only narrows a value already cut at least as far
/// dropped: `(int32_t)(uint32_t)rdi` is `(int32_t)rdi`. The lift writes one
/// operand each way (`movslq %edi` and `sar $31,%edi` read the same `edi`).
fn canonical(e: &MicroExpr) -> MicroExpr {
    match e {
        MicroExpr::Cast { signed, bits, expr } => match expr.as_ref() {
            MicroExpr::Cast { bits: inner, expr: under, .. } if inner >= bits => {
                canonical(&MicroExpr::Cast { signed: *signed, bits: *bits, expr: under.clone() })
            }
            _ => MicroExpr::Cast { signed: *signed, bits: *bits, expr: Box::new(canonical(expr)) },
        },
        other => other.clone(),
    }
}

/// Is `e` `x`'s sign as `0` or `-1` (`Sar(x, k)`, every bit of it the sign bit)?
fn sign_mask(e: &MicroExpr, x: &MicroExpr, w: Bits) -> bool {
    let MicroExpr::Binary(BinOp::Sar, v, k) = e else { return false };
    canonical(v) == canonical(x) && constant(k).is_some_and(|k| k >= u128::from(w - 1) && k < 64)
}

/// Is `e` `x`'s sign as `0` or `1` (`Shr` of the product, or of `x` at 64 bits, by 63)?
fn sign_bit(e: &MicroExpr, f: &Floor, defs: &HashMap<String, MicroExpr>) -> bool {
    let MicroExpr::Binary(BinOp::Shr, v, k) = e else { return false };
    constant(k) == Some(63) && (resolve(v, defs) == resolve(f.product, defs) || (f.w == 64 && v.as_ref() == f.x))
}

/// `e` under any number of cuts to its low 32 bits, and whether there was one.
fn without_cast32(e: &MicroExpr) -> (bool, &MicroExpr) {
    match e {
        MicroExpr::Cast { signed: false, bits: 32, expr } => (true, without_cast32(expr).1),
        other => (false, other),
    }
}

fn divide(op: BinOp, x: &MicroExpr, d: u128) -> MicroExpr {
    MicroExpr::binary(op, canonical(x), MicroExpr::constant(d as i128, 64))
}

/// `e` as a division, where it is one for every operand. `defs` is [`pure_defs`]
/// of the function `e` is in. Only on a 64-bit word: the forms are read as the IR
/// computes them there.
pub(crate) fn as_division(e: &MicroExpr, defs: &HashMap<String, MicroExpr>) -> Option<MicroExpr> {
    match e {
        // Unsigned: `(x * m) >> n` with `x` zero-extended from `w` bits and the
        // product inside the word, or `__umulh(x, m) >> s`.
        MicroExpr::Binary(BinOp::Shr, t, k) => {
            let s = u32::try_from(constant(k)?).ok()?;
            if let Some((x, m)) = added_back(t, defs) {
                return Some(divide(BinOp::UDiv, x, divisor((1 << 32) + m, 33 + s, 32, false)?));
            }
            match resolve(t, defs) {
                MicroExpr::Binary(BinOp::Mul, l, r) if s < 64 => {
                    let (x, m) = times_constant(l, r).map(|(x, m)| (extended(x, defs), m))?;
                    let w = unsigned_bits(x)?;
                    let fits = m.checked_mul((1u128 << w) - 1).is_some_and(|p| p < 1 << 64);
                    (w < 64 && fits).then_some(())?;
                    Some(divide(BinOp::UDiv, x, divisor(m, s, w, false)?))
                }
                MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if name == "__umulh" && s < 64 => {
                    let [a, b, width] = args.as_slice() else { return None };
                    if constant(width)? != 64 {
                        return None;
                    }
                    let (x, m) = times_constant(a, b).map(|(x, m)| (extended(x, defs), m))?;
                    let w = unsigned_bits(x).map_or(64, |w| w.min(64));
                    Some(divide(BinOp::UDiv, x, divisor(m, 64 + s, w, false)?))
                }
                _ => None,
            }
        }
        // The whole upper half, `__umulh(x, m)`.
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if name == "__umulh" => {
            let [a, b, width] = args.as_slice() else { return None };
            let (x, m) = times_constant(a, b).map(|(x, m)| (extended(x, defs), m))?;
            (constant(width)? == 64).then_some(())?;
            Some(divide(BinOp::UDiv, x, divisor(m, 64, unsigned_bits(x).map_or(64, |w| w.min(64)), false)?))
        }
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } => of_one_word(name, args, defs),
        // Signed, gcc: `floor - sign` with the sign as `0`/`-1`, both sides at 64
        // bits or both cut to 32. Either way the difference is the quotient at 64
        // bits: cut, a negative floor is `2^32 + q` and its sign `2^32 - 1`.
        MicroExpr::Binary(BinOp::Sub, a, b) => {
            let ((ca, a), (cb, b)) = (without_cast32(a), without_cast32(b));
            let f = signed_floor(a, defs, ca)?;
            (ca == cb && (!ca || f.w <= 32) && sign_mask(b, f.x, f.w)).then_some(())?;
            Some(divide(BinOp::SDiv, f.x, divisor(f.m, f.n, f.w, true)?))
        }
        // Signed, clang: `floor + sign` with the sign as `0`/`1`, at 64 bits.
        MicroExpr::Binary(BinOp::Add, a, b) => {
            let (f, sign) = signed_floor(a, defs, false).map(|f| (f, b)).or_else(|| signed_floor(b, defs, false).map(|f| (f, a)))?;
            sign_bit(sign, &f, defs).then_some(())?;
            Some(divide(BinOp::SDiv, f.x, divisor(f.m, f.n, f.w, true)?))
        }
        // The same cut to 32 bits on each side and after: only the low half is the
        // quotient's, so it is replaced with the cut around it.
        MicroExpr::Cast { signed: false, bits: 32, expr } => {
            let MicroExpr::Binary(BinOp::Add, a, b) = expr.as_ref() else { return None };
            let ((true, a), (true, b)) = (without_cast32(a), without_cast32(b)) else { return None };
            let (f, sign) = signed_floor(a, defs, true).map(|f| (f, b)).or_else(|| signed_floor(b, defs, true).map(|f| (f, a)))?;
            (f.w <= 32 && sign_bit(sign, &f, defs)).then_some(())?;
            Some(MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(divide(BinOp::SDiv, f.x, divisor(f.m, f.n, f.w, true)?)) })
        }
        _ => None,
    }
}

/// The processor's own division of two words, where the upper one says no more than the lower:
/// zeros before `div`, copies of the sign before `idiv`.
fn of_one_word(name: &str, args: &[MicroExpr], defs: &HashMap<String, MicroExpr>) -> Option<MicroExpr> {
    let (op, signed) = match name {
        "__udiv" => (BinOp::UDiv, false),
        "__urem" => (BinOp::UMod, false),
        "__idiv" => (BinOp::SDiv, true),
        "__irem" => (BinOp::SMod, true),
        _ => return None,
    };
    let [high, low, by, width] = args else { return None };
    let w = Bits::try_from(constant(width)?).ok().filter(|w| matches!(w, 32 | 64))?;
    let says_no_more = match (signed, without_cast32(resolve(without_cast32(high).1, defs)).1) {
        (false, MicroExpr::Const { value: 0, .. }) => true,
        (true, MicroExpr::Call { target: CallTarget::Intrinsic(extends), args }) => {
            extends == if w == 64 { "__cqo" } else { "__cdq" } && args.first().is_some_and(|x| same_word(x, low, w, defs))
        }
        _ => false,
    };
    let whole = |e: &MicroExpr| match w {
        64 => e.clone(),
        _ => canonical(&MicroExpr::Cast { signed, bits: w, expr: Box::new(e.clone()) }),
    };
    says_no_more.then(|| MicroExpr::binary(op, whole(low), whole(by)))
}

/// Are the low `w` bits of these two one value?
fn same_word(a: &MicroExpr, b: &MicroExpr, w: Bits, defs: &HashMap<String, MicroExpr>) -> bool {
    low_word(a, w, defs) == low_word(b, w, defs)
}

/// What the low `w` bits of `e` are of: `e` without the casts that keep them, and without the
/// names of its copies.
fn low_word<'a>(mut e: &'a MicroExpr, w: Bits, defs: &'a HashMap<String, MicroExpr>) -> &'a MicroExpr {
    loop {
        e = match e {
            MicroExpr::Cast { bits, expr, .. } if *bits >= w => expr,
            MicroExpr::Var(v) => match defs.get(v) {
                Some(of @ (MicroExpr::Var(_) | MicroExpr::Cast { .. })) if !matches!(of, MicroExpr::Cast { bits, .. } if *bits < w) => of,
                _ => return e,
            },
            _ => return e,
        }
    }
}

/// `x` and `m` of `h + ((x - h) >> 1)` with `h = (x * m) >> 32`: half of `x * (2^32 + m) >> 32`,
/// put so that it fits 32 bits, as gcc does where a multiplier does not.
fn added_back<'a>(e: &'a MicroExpr, defs: &'a HashMap<String, MicroExpr>) -> Option<(&'a MicroExpr, u128)> {
    let word = |e: &'a MicroExpr| without_cast32(resolve(without_cast32(e).1, defs));
    let half_of_the_rest = |e: &'a MicroExpr| match word(e).1 {
        MicroExpr::Binary(BinOp::Shr, rest, one) if constant(one) == Some(1) && (without_cast32(rest).0 || word(rest).0) => match word(rest).1 {
            MicroExpr::Binary(BinOp::Sub, x, h) => Some((x.as_ref(), h.as_ref())),
            _ => None,
        },
        _ => None,
    };
    let MicroExpr::Binary(BinOp::Add, a, b) = word(e).1 else { return None };
    let ((x, h), high) = half_of_the_rest(a).map(|r| (r, b)).or_else(|| half_of_the_rest(b).map(|r| (r, a)))?;
    let MicroExpr::Binary(BinOp::Shr, product, by) = word(high).1 else { return None };
    let MicroExpr::Binary(BinOp::Mul, l, r) = resolve(product, defs) else { return None };
    let (of, m) = times_constant(l, r).map(|(x, m)| (extended(x, defs), m))?;
    let fits = constant(by) == Some(32) && m < 1 << 32 && unsigned_bits(of).is_some_and(|w| w <= 32);
    (fits && same_word(x, of, 32, defs) && same_word(h, high, 32, defs)).then_some((of, m))
}

/// `e` as a remainder: a sum in which some `x` stands once and its quotient by `d` minus `d`
/// times, and nothing else.
pub(crate) fn as_remainder(e: &MicroExpr, defs: &HashMap<String, MicroExpr>) -> Option<MicroExpr> {
    let (w, sum) = match e {
        MicroExpr::Cast { signed: false, bits: 32, expr } => (32, expr.as_ref()),
        _ => (64, e),
    };
    // `lea` adds as `add` does.
    let sum = if let MicroExpr::AddrOf(sum) = sum { sum } else { sum };
    if !matches!(sum, MicroExpr::Binary(BinOp::Add | BinOp::Sub, ..)) {
        return None;
    }
    let mut all = Multiples { w, defs, of: Vec::new(), left: 48 };
    all.add(sum, 1, 0)?;
    let quotients: Vec<(MicroExpr, u64)> = all.of.iter().filter(|(e, _)| matches!(e, MicroExpr::Binary(BinOp::UDiv | BinOp::SDiv, ..))).cloned().collect();
    quotients.into_iter().find_map(|(quotient, times)| {
        let MicroExpr::Binary(op, x, d) = &quotient else { return None };
        let by = u64::try_from(constant(d)?).ok()?;
        (times == by.wrapping_neg() & all.mask() && by > 1 && by <= 1 << 32).then_some(())?;
        let mut rest = Multiples { w, defs, of: all.of.clone(), left: 48 };
        rest.put(quotient.clone(), by);
        rest.add(x, u64::MAX, 0)?;
        rest.of.is_empty().then_some(())?;
        let signed = *op == BinOp::SDiv;
        let left = MicroExpr::binary(if signed { BinOp::SMod } else { BinOp::UMod }, x.as_ref().clone(), d.as_ref().clone());
        Some(if signed && w == 32 { MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(left) } } else { left })
    })
}

/// A sum of multiples of other values, as far as its low `w` bits go.
struct Multiples<'a> {
    w: Bits,
    defs: &'a HashMap<String, MicroExpr>,
    of: Vec<(MicroExpr, u64)>,
    /// How many expressions more are read: a sum of sums of sums doubles with each.
    left: u32,
}

impl Multiples<'_> {
    fn mask(&self) -> u64 {
        if self.w == 32 { 0xffff_ffff } else { u64::MAX }
    }

    fn put(&mut self, e: MicroExpr, times: u64) {
        let mask = self.mask();
        match self.of.iter_mut().find(|(of, _)| *of == e) {
            Some((_, n)) => *n = n.wrapping_add(times) & mask,
            None => self.of.push((e, times & mask)),
        }
        self.of.retain(|(_, n)| *n != 0);
    }

    fn add(&mut self, e: &MicroExpr, times: u64, depth: u32) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        match e {
            MicroExpr::Cast { bits, expr, .. } if *bits >= self.w => self.add(expr, times, depth),
            MicroExpr::AddrOf(e) => self.add(e, times, depth),
            MicroExpr::Binary(BinOp::Add, l, r) => {
                self.add(l, times, depth)?;
                self.add(r, times, depth)
            }
            MicroExpr::Binary(BinOp::Sub, l, r) => {
                self.add(l, times, depth)?;
                self.add(r, times.wrapping_neg(), depth)
            }
            MicroExpr::Binary(BinOp::Mul, l, r) if times_constant(l, r).is_some() => {
                let (e, by) = times_constant(l, r)?;
                self.add(e, times.wrapping_mul(by as u64), depth)
            }
            MicroExpr::Binary(BinOp::Shl, l, k) if constant(k).is_some_and(|k| k < 64) => self.add(l, times.wrapping_mul(1 << constant(k)?), depth),
            // `(x / 5) & ~1` is twice `x / 10`.
            MicroExpr::Binary(BinOp::And, l, m) => {
                let by = match m.as_ref() {
                    MicroExpr::Const { value: value @ -0x80..=-2, .. } if value.unsigned_abs().is_power_of_two() => value.unsigned_abs() as i128,
                    _ => 1,
                };
                let quotient = match l.as_ref() {
                    _ if by == 1 => None,
                    MicroExpr::Binary(BinOp::UDiv, x, d) => constant(d).map(|d| MicroExpr::binary(BinOp::UDiv, x.as_ref().clone(), MicroExpr::constant(d as i128 * by, 64))),
                    MicroExpr::Binary(BinOp::Shr, h, k) => {
                        let k = constant(k)? as i128 + i128::from(by.trailing_zeros());
                        as_division(&MicroExpr::Binary(BinOp::Shr, h.clone(), Box::new(MicroExpr::constant(k, 8))), self.defs)
                    }
                    _ => None,
                };
                match quotient {
                    Some(q) => self.put(q, times.wrapping_mul(by as u64)),
                    None => self.put(e.clone(), times),
                }
                Some(())
            }
            MicroExpr::Var(v) if depth < 8 => match self.defs.get(v) {
                Some(of) if self.goes_on(of) => self.add(of, times, depth + 1),
                _ => {
                    self.put(e.clone(), times);
                    Some(())
                }
            },
            _ => {
                self.put(e.clone(), times);
                Some(())
            }
        }
    }

    fn goes_on(&self, e: &MicroExpr) -> bool {
        match e {
            MicroExpr::Cast { bits, expr, .. } => *bits >= self.w && self.goes_on(expr),
            MicroExpr::AddrOf(e) => self.goes_on(e),
            MicroExpr::Var(_) | MicroExpr::Binary(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::UDiv | BinOp::SDiv, ..) => true,
            MicroExpr::Binary(BinOp::And, l, r) => {
                matches!((l.as_ref(), r.as_ref()), (MicroExpr::Binary(BinOp::Shr | BinOp::UDiv, ..), MicroExpr::Const { value: ..0, .. }))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, OptimizePass, Pass, SsaPass};
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    // gcc -O2 and clang -O2, x86-64, from `x / 10` and friends (`unsigned`,
    // `int`, `unsigned long`, `long`), the bytes of the whole function.
    const GCC_U32_10: &[u8] = &[0x89, 0xf8, 0xba, 0xcd, 0xcc, 0xcc, 0xcc, 0x48, 0x0f, 0xaf, 0xc2, 0x48, 0xc1, 0xe8, 0x23, 0xc3];
    const GCC_I32_10: &[u8] = &[0x48, 0x63, 0xc7, 0xc1, 0xff, 0x1f, 0x48, 0x69, 0xc0, 0x67, 0x66, 0x66, 0x66, 0x48, 0xc1, 0xf8, 0x22, 0x29, 0xf8, 0xc3];
    const GCC_U64_10: &[u8] = &[
        0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48, 0xf7, 0xe7, 0x48, 0x89, 0xd0, 0x48, 0xc1, 0xe8, 0x03, 0xc3,
    ];
    const GCC_I64_10: &[u8] = &[
        0x48, 0xb8, 0x67, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x48, 0xf7, 0xef, 0x48, 0xc1, 0xff, 0x3f, 0x48, 0xc1, 0xfa, 0x02,
        0x48, 0x89, 0xd0, 0x48, 0x29, 0xf8, 0xc3,
    ];
    const CLANG_I32_10: &[u8] = &[
        0x48, 0x63, 0xc7, 0x48, 0x69, 0xc0, 0x67, 0x66, 0x66, 0x66, 0x48, 0x89, 0xc1, 0x48, 0xc1, 0xe9, 0x3f, 0x48, 0xc1, 0xf8, 0x22,
        0x01, 0xc8, 0xc3,
    ];
    const CLANG_I64_10: &[u8] = &[
        0x48, 0x89, 0xf8, 0x48, 0xb9, 0x67, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x48, 0xf7, 0xe9, 0x48, 0x89, 0xd0, 0x48, 0xc1,
        0xe8, 0x3f, 0x48, 0xc1, 0xfa, 0x02, 0x48, 0x01, 0xd0, 0xc3,
    ];
    /// `int x / 3`: the floor taken with a logical shift by 32, the same low half.
    const GCC_I32_3: &[u8] = &[0x48, 0x63, 0xc7, 0xc1, 0xff, 0x1f, 0x48, 0x69, 0xc0, 0x56, 0x55, 0x55, 0x55, 0x48, 0xc1, 0xe8, 0x20, 0x29, 0xf8, 0xc3];
    /// `(x >> 3) / 11`, clang -O2: a multiplier that is right for 29 bits, `shr edi,3; imul
    /// rax,rdi,0x1745d175; shr rax,32`.
    const CLANG_U29_11: &[u8] = &[0xc1, 0xef, 0x03, 0x48, 0x69, 0xc7, 0x75, 0xd1, 0x45, 0x17, 0x48, 0xc1, 0xe8, 0x20, 0xc3];
    /// `unsigned x / 7`: the multiplier needs 33 bits. gcc adds the operand back, and clang
    /// multiplies at 64 bits.
    const CLANG_U32_7: &[u8] = &[0x89, 0xf8, 0x48, 0xb9, 0x00, 0x00, 0x00, 0xa0, 0x24, 0x49, 0x92, 0x24, 0x48, 0xf7, 0xe1, 0x48, 0x89, 0xd0, 0xc3];
    const GCC_U32_7: &[u8] =
        &[0x89, 0xf8, 0x48, 0x69, 0xc0, 0x25, 0x49, 0x92, 0x24, 0x48, 0xc1, 0xe8, 0x20, 0x29, 0xc7, 0xd1, 0xef, 0x01, 0xf8, 0xc1, 0xe8, 0x02, 0xc3];

    fn on_bytes<T>(code: &[u8], f: impl FnOnce(&Ctx, crate::CfgArtifact) -> T) -> T {
        let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), code.len())).unwrap();
        f(&ctx, cfg)
    }

    fn text(code: &[u8]) -> String {
        on_bytes(code, |ctx, cfg| {
            let input = DecompInput {
                cfg,
                style: DecompStyle::Ssa,
                explain: false,
                strip_block_labels: true,
                var_names: Default::default(),
                var_types: Default::default(),
                struct_defs: Default::default(),
            };
            DecompPass.run(ctx, input).unwrap().pseudo.join("\n")
        })
    }

    /// The optimized IR, which the emulator runs.
    fn optimized(code: &[u8]) -> Vec<crate::ssa::SsaBlock> {
        on_bytes(code, |ctx, cfg| OptimizePass.run(ctx, SsaPass.run(ctx, cfg).unwrap()).unwrap().blocks)
    }

    /// The function's answer for `x` in `rdi`.
    fn run(blocks: &[crate::ssa::SsaBlock], x: u64) -> u64 {
        crate::Emulator::new(blocks, None).set_var("rdi.0", x).run().unwrap().ret.unwrap()
    }

    /// Operands at the edges of each range and between, for the 32- and 64-bit forms.
    fn operands() -> Vec<u64> {
        let mut xs = vec![0, 1, 9, 10, 11, 99, 100, 0x7fff_ffff, 0x8000_0000, 0xffff_fff6, 0xffff_ffff, 1 << 32, u64::MAX, u64::MAX - 9];
        xs.extend([i64::MIN as u64, i64::MAX as u64, (i64::MIN + 9) as u64, -1i64 as u64, -9i64 as u64, -10i64 as u64, -11i64 as u64]);
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            xs.push(s);
            xs.push(s & 0xffff_ffff);
        }
        xs
    }

    /// A function's bytes, the division its text should say, and C's own answer.
    type Case = (&'static [u8], &'static str, fn(u64) -> u64);

    #[test]
    fn a_multiply_and_shift_that_divides_for_every_operand_is_a_division() {
        let cases: [Case; 10] = [
            (GCC_U32_7, "(uint32_t)rdi.0 / 0x7", |x| u64::from(x as u32 / 7)),
            (CLANG_U32_7, "(uint32_t)rdi.0 / 0x7", |x| u64::from(x as u32 / 7)),
            (CLANG_U29_11, " / 0xb)", |x| u64::from((x as u32 >> 3) / 11)),
            (GCC_U32_10, "((uint32_t)rdi.0 / 0xa)", |x| u64::from(x as u32 / 10)),
            (GCC_I32_10, "((int32_t)rdi.0 / 0xa)", |x| (x as i32 / 10) as u64),
            (GCC_U64_10, "((uint64_t)rdi.0 / 0xa)", |x| x / 10),
            (GCC_I64_10, "((int64_t)rdi.0 / 0xa)", |x| (x as i64 / 10) as u64),
            (CLANG_I32_10, "((int32_t)rdi.0 / 0xa)", |x| (x as i32 / 10) as u64),
            (CLANG_I64_10, "((int64_t)rdi.0 / 0xa)", |x| (x as i64 / 10) as u64),
            (GCC_I32_3, "((int32_t)rdi.0 / 0x3)", |x| (x as i32 / 3) as u64),
        ];
        for (code, said, source) in cases {
            let text = text(code);
            assert!(text.contains(said), "{said}: {text}");
            // What the source computes, the function computes as the text says it:
            // for a 32-bit answer its low half, which is all a caller reads.
            let low = said.contains("32_t");
            let blocks = optimized(code);
            for x in operands() {
                let (got, want) = (run(&blocks, x), source(x));
                let (got, want) = if low { (got as u32 as u64, want as u32 as u64) } else { (got, want) };
                assert_eq!(got, want, "{said} at x={x:#x}");
            }
        }
    }

    /// Cut to 32 bits, a logical shift of the product is its floor only while
    /// the shift leaves no zero inside the low half: by 32 (gcc's `x / 3`), not by
    /// 34, where a negative product gets two zero bits for its two sign bits.
    #[test]
    fn a_logical_floor_is_read_only_where_the_low_half_is_the_same() {
        let cut = |e: MicroExpr| MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(e) };
        let x = MicroExpr::Cast { signed: true, bits: 32, expr: Box::new(MicroExpr::var("rdi.0")) };
        let form = |m: i128, n: i128| {
            let floor = MicroExpr::binary(BinOp::Shr, MicroExpr::binary(BinOp::Mul, x.clone(), MicroExpr::constant(m, 64)), MicroExpr::constant(n, 64));
            let sign = MicroExpr::binary(BinOp::Sar, x.clone(), MicroExpr::constant(31, 64));
            MicroExpr::binary(BinOp::Sub, cut(floor), cut(sign))
        };
        let defs = HashMap::new();
        assert!(as_division(&form(0x5555_5556, 32), &defs).is_some());
        assert_eq!(as_division(&form(0x6666_6667, 34), &defs), None);
        // And the emulator says why: at -1 the logical floor's low half is 0x3fffffff,
        // and the answer 0x40000000 where `-1 / 10` is 0.
        let emulate = |e: MicroExpr| {
            let blocks = vec![crate::ssa::SsaBlock {
                id: 0,
                start: Va(0x1000),
                end: Va(0x1001),
                terminator: "ret".to_string(),
                successors: Vec::new(),
                phis: Vec::new(),
                stmts: vec![crate::ssa::SsaStmt { va: Va(0x1000), stmt: MicroStmt::Return(Some(e)) }],
                condition: None,
            }];
            crate::Emulator::new(&blocks, None).set_var("rdi.0", u64::MAX).run().unwrap().ret.unwrap() as u32
        };
        assert_eq!(emulate(form(0x6666_6667, 34)), 0x4000_0000);
        assert_eq!(emulate(form(0x5555_5556, 32)), 0);
    }

    #[test]
    fn a_multiply_and_shift_that_does_not_divide_stays_as_it_is() {
        // The unsigned `/ 10` with the multiplier one off: the bound fails, and
        // for `x = 0xfffffffa` the bytes give 0x19999999, not 0x19999998.
        let mut near = GCC_U32_10.to_vec();
        near[3] = 0xce;
        let text_near = text(&near);
        assert!(!text_near.contains(" / "), "{text_near}");
        assert!(text_near.contains("0xccccccce"), "{text_near}");
        // The multiplier for 29 bits, and all 32 of the operand, `mov eax,edi; imul
        // rax,rax,0x1745d175; shr rax,32`: for 0xfffffffb it gives one more than `/ 11`.
        let text_near = text(&[0x89, 0xf8, 0x48, 0x69, 0xc0, 0x75, 0xd1, 0x45, 0x17, 0x48, 0xc1, 0xe8, 0x20, 0xc3]);
        assert!(!text_near.contains(" / "), "{text_near}");
        // `mov eax,edi; shr eax,3; imul rax,rax,0x5d1745e; shr rax,30`: the multiplier for 26 bits
        // of the 29 that are left, and for 0x666666d it gives one more than `/ 11`.
        let shifted = text(&[0x89, 0xf8, 0xc1, 0xe8, 0x03, 0x48, 0x69, 0xc0, 0x5e, 0x74, 0xd1, 0x05, 0x48, 0xc1, 0xe8, 0x1e, 0xc3]);
        assert!(!shifted.contains(" / "), "{shifted}");
        // `/ 7` with its multiplier two off.
        let mut near = GCC_U32_7.to_vec();
        near[5] = 0x27;
        let text_near = text(&near);
        assert!(!text_near.contains(" / "), "{text_near}");
    }

    /// gcc -O2 and clang -O2 of `x % d`, the text it should say and C's own answer.
    #[test]
    fn what_a_multiple_of_the_quotient_leaves_is_the_remainder() {
        fn unsigned<const D: u64>(x: u64) -> u64 {
            (x as u32 as u64) % D
        }
        fn signed(x: u64) -> u64 {
            (x as i32 % 10) as u32 as u64
        }
        type Case = (&'static str, &'static str, fn(u64) -> u64);
        let cases: [Case; 14] = [
            ("89f8baabaaaaaa480fafc248c1e8238d144089f8c1e20229d0c3", "(uint32_t)rdi.0 % 0xc", unsigned::<12>),
            ("89fa89f84869d22549922448c1ea2029d0d1e801d0c1e8028d14c50000000029c289f829d0c3", "(uint32_t)rdi.0 % 0x7", unsigned::<7>),
            ("4863c789fa4869c067666666c1fa1f48c1f82229d08d148089f801d229d0c3", "(int32_t)rdi.0 % 0xa", signed),
            ("48b8cdcccccccccccccc48f7e74889d048c1e803488d14804889f84801d24829d0c3", "(uint64_t)rdi.0 % 0xa", |x| x % 10),
            ("48b8676666666666666648f7ef4889d04889fa48c1fa3f48c1f8024829d0488d14804889f84801d24829d0c3", "(int64_t)rdi.0 % 0xa", |x| (x as i64 % 10) as u64),
            ("89f84869c01f85eb5148c1e8256bd06489f829d0c3", "(uint32_t)rdi.0 % 0x64", unsigned::<100>),
            ("89f889f9baabaaaaaa480fafd148c1ea23c1e2028d0c5229c8c3", "(uint32_t)rdi.0 % 0xc", unsigned::<12>),
            ("89f848b9000000a02449922448f7e18d04d50000000029c28d043ac3", "(uint32_t)rdi.0 % 0x7", unsigned::<7>),
            ("4863c74869c8676666664889ca48c1ea3f48c1f92201d101c98d0c8929c8c3", "(int32_t)rdi.0 % 0xa", signed),
            ("48b9cdcccccccccccccc4889f848f7e148c1ea024883e2fe488d04924829c74889f8c3", "(uint64_t)rdi.0 % 0xa", |x| x % 10),
            ("48b967666666666666664889f848f7e94889d048c1e83f48c1fa024801c24801d2488d04924829c74889f8c3", "(int64_t)rdi.0 % 0xa", |x| (x as i64 % 10) as u64),
            ("89f889f94869c91f85eb5148c1e9256bc96429c8c3", "(uint32_t)rdi.0 % 0x64", unsigned::<100>),
            // `mov eax,edi; xor edx,edx; mov ecx,10; div ecx; mov eax,edx`, and with `cdq; idiv`.
            ("89f831d2b90a000000f7f189d0c3", "(uint32_t)rdi.0 % 0xa", unsigned::<10>),
            ("89f899b90a000000f7f989d0c3", "(int32_t)(uint32_t)rdi.0 % 0xa", signed),
        ];
        for (code, says, answer) in cases {
            let code: Vec<u8> = (0..code.len() / 2).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16).unwrap()).collect();
            let printed = text(&code);
            assert!(printed.contains(says), "`{says}` is not in\n{printed}");
            assert!(!printed.contains(" / ") && !printed.contains("__"), "{printed}");
            let blocks = optimized(&code);
            for x in operands() {
                assert_eq!(run(&blocks, x), answer(x), "{says} of {x:#x}");
            }
        }
    }

    /// `x - 11 * (x / 10)` and `y - 10 * (x / 10)` are no remainders.
    #[test]
    fn a_sum_that_is_no_remainder_stays_a_sum() {
        for code in ["89f8b9cdcccccc480fafc148c1e8236bc00b29c789f8c3", "89f8b9cdcccccc480fafc148c1e8236bc00a29c689f0c3"] {
            let code: Vec<u8> = (0..code.len() / 2).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16).unwrap()).collect();
            let printed = text(&code);
            assert!(printed.contains("(uint32_t)rdi.0 / 0xa") && !printed.contains(" % "), "{printed}");
        }
    }

    /// The bound against every operand, at a width small enough to try them all.
    #[test]
    fn the_bound_is_exactly_what_every_operand_agrees_with() {
        for signed in [false, true] {
            let w = 12u32;
            let mut accepted = 0;
            for d in 2u128..300 {
                for n in w..w + 14 {
                    let m = (1u128 << n).div_ceil(d);
                    for m in [m, m + 1] {
                        let Some(got) = divisor(m, n, w, signed) else { continue };
                        accepted += 1;
                        let xs: Box<dyn Iterator<Item = i128>> =
                            if signed { Box::new(-(1i128 << (w - 1))..(1i128 << (w - 1))) } else { Box::new(0..(1i128 << w)) };
                        for x in xs {
                            let floor = (x * m as i128).div_euclid(1i128 << n);
                            let by_multiply = if signed { floor + i128::from(x < 0) } else { floor };
                            assert_eq!(by_multiply, x / got as i128, "x={x} m={m:#x} n={n} d={got} signed={signed}");
                        }
                    }
                }
            }
            assert!(accepted > 500, "the bound accepts what compilers emit: {accepted}");
        }
    }

    /// What the compilers emit for `/ 10`, `/ 3` and `/ 1000` passes; a multiplier
    /// one off, or an operand wider than the bound was proved for, does not.
    #[test]
    fn a_compilers_multiplier_passes_and_a_near_one_does_not() {
        assert_eq!(divisor(0xcccc_cccd, 35, 32, false), Some(10));
        assert_eq!(divisor(0x6666_6667, 34, 32, true), Some(10));
        assert_eq!(divisor(0x5555_5556, 32, 32, true), Some(3));
        assert_eq!(divisor(0xcccc_cccc_cccc_cccd, 67, 64, false), Some(10));
        assert_eq!(divisor(0x6666_6666_6666_6667, 66, 64, true), Some(10));
        assert_eq!(divisor(0x1062_4dd3, 38, 32, false), Some(1000));
        // `* 0xcccccccd >> 35` is `/ 10` for 32-bit operands, and not for 64-bit ones.
        assert_eq!(divisor(0xcccc_cccd, 35, 64, false), None);
        assert_eq!(divisor(0xcccc_ccce, 35, 32, false), None);
        assert_eq!(divisor(0x6666_6666, 34, 32, true), None);
    }
}
