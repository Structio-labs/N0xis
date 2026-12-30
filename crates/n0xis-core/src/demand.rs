// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Which bits of each value anything looks at.
//!
//! x86 writes a byte of a register and keeps the rest, and the lift says so:
//! `setae r8b` is `r8 = (r8 & ~0xff) | cond`. That reads `r8`, and when every use
//! after it takes the low byte alone it is a read of nothing: the program is the
//! same whatever the register held. Taken for a read, it gave a function a
//! parameter nobody passes, and every function that calls it the same one, since
//! a register passed on to a callee that reads it is a parameter too. `or eax, -1`
//! is the same thing with nothing kept at all.
//!
//! So the bits are asked backward from what a function does with its values: a
//! store, a branch, an address, a call and a return look at all of what they are
//! given, a narrowing cast at what it keeps. What a merge keeps and nobody looks at
//! is dropped. Every answer errs on the side of a bit being looked at.
//!
//! The same is so of a vector register's lanes: `cvtsi2sd xmm0, esi` writes the low one
//! and keeps the rest, `xmm0 = __movsd(xmm0, __cvtsi2sd(esi))` ([`settle_lanes`]).

use std::collections::{HashMap, HashSet};

use n0xis_arch::{BinOp, Bits, CallTarget, JUMP_TARGET_VAR, MicroExpr, MicroStmt, UnOp, joins_two, lane_merge, low_half, scalar_result, vector_reads};

use crate::ssa::SsaBlock;

/// A set of bits, by position. The top one stands for itself and everything above:
/// a vector register is wider than this, and only its low half is told apart.
type Bitset = u128;

const EVERY: Bitset = Bitset::MAX;
const TOP: Bitset = 1 << 127;

fn low(bits: Bits) -> Bitset {
    if bits >= Bitset::BITS { EVERY } else { (1 << bits) - 1 }
}

/// Everything from the lowest bit up to the highest in `d`: what a carry into `d`
/// can come from.
fn up_to_highest(d: Bitset) -> Bitset {
    EVERY.checked_shr(d.leading_zeros()).unwrap_or(0)
}

/// What a constant holds, at the width it states: how the emulator reads it.
fn constant(e: &MicroExpr) -> Option<Bitset> {
    match e {
        MicroExpr::Const { value, bits } => Some(*value as Bitset & low(*bits)),
        _ => None,
    }
}

/// The bits of a constant that may be ones: a negative one is written sign-extended
/// past the width it states, and is taken at its word.
fn maybe_ones(e: &MicroExpr) -> Option<Bitset> {
    match e {
        MicroExpr::Const { value, .. } if *value < 0 => Some(*value as Bitset),
        _ => constant(e),
    }
}

/// The count of a shift by a constant this can follow.
fn shift_count(e: &MicroExpr) -> Option<u32> {
    constant(e).and_then(|n| u32::try_from(n).ok()).filter(|n| *n < Bitset::BITS)
}

/// The bits of each operand of `l op r` that decide the bits `d` of its value.
fn operand_bits(op: BinOp, l: &MicroExpr, r: &MicroExpr, d: Bitset) -> (Bitset, Bitset) {
    if d == 0 {
        return (0, 0);
    }
    match op {
        // A bit `and`-ed with a constant zero, or `or`-ed with a constant one, is known.
        BinOp::And => (maybe_ones(r).map_or(d, |c| d & c), maybe_ones(l).map_or(d, |c| d & c)),
        BinOp::Or => (constant(r).map_or(d, |c| d & !c), constant(l).map_or(d, |c| d & !c)),
        BinOp::Xor => (d, d),
        BinOp::Add | BinOp::Sub | BinOp::Mul => (up_to_highest(d), up_to_highest(d)),
        BinOp::Shl => match shift_count(r) {
            Some(n) if d & TOP == 0 => (d >> n, EVERY),
            Some(n) => ((d >> n) | !(EVERY >> (n + 1)), EVERY),
            None => (EVERY, EVERY),
        },
        BinOp::Shr => match shift_count(r) {
            Some(n) if n <= d.leading_zeros() => (d << n, EVERY),
            Some(n) => ((d << n) | TOP, EVERY),
            None => (EVERY, EVERY),
        },
        // Where the sign bit is, the IR does not say: any bit from the count up.
        BinOp::Sar => (shift_count(r).map_or(EVERY, |n| EVERY << n), EVERY),
        _ => (EVERY, EVERY),
    }
}

/// The bits of `x` in a cast of it to `bits` that decide the bits `d` of the cast.
fn cast_bits(signed: bool, bits: Bits, d: Bitset) -> Bitset {
    let within = d & low(bits);
    // Every bit above the width is a copy of the sign.
    let sign = if signed && d & !low(bits) != 0 { low(bits) ^ (low(bits) >> 1) } else { 0 };
    within | sign
}

/// Whether a call's arguments count as looked at. The lift hands every call the
/// convention's registers, passed or not.
#[derive(Clone, Copy, PartialEq)]
enum Arguments {
    Whole,
    Unasked,
}

/// What the caller looks at of what a function returns.
#[derive(Clone, Copy)]
pub(crate) enum Returned {
    /// This much of the integer return register.
    Bits(Bits),
    /// The vector one, of which [`returned_lanes`] says how much. Told by the return and
    /// not by the name in it: `movq rax, xmm0; ret` returns an integer, and once the copy
    /// is gone the text names `xmm0` as well.
    Vector,
}

impl Returned {
    pub(crate) fn of(float_return: bool, bits: Bits) -> Self {
        if float_return { Returned::Vector } else { Returned::Bits(bits) }
    }
}

/// Tell `f` every variable `e` reads and the bits of it that decide the bits `d` of `e`.
fn read_bits<'e>(e: &'e MicroExpr, d: Bitset, arguments: Arguments, f: &mut impl FnMut(&'e str, Bitset)) {
    match e {
        MicroExpr::Var(v) => f(v, d),
        MicroExpr::Unary(UnOp::Not, x) => read_bits(x, d, arguments, f),
        MicroExpr::Unary(UnOp::Neg, x) => read_bits(x, up_to_highest(d), arguments, f),
        MicroExpr::Binary(op, l, r) => {
            let (dl, dr) = operand_bits(*op, l, r, d);
            read_bits(l, dl, arguments, f);
            read_bits(r, dr, arguments, f);
        }
        MicroExpr::Cast { signed, bits, expr } => read_bits(expr, cast_bits(*signed, *bits, d), arguments, f),
        MicroExpr::Select { cond, a, b } => {
            read_bits(cond, EVERY, arguments, f);
            read_bits(a, d, arguments, f);
            read_bits(b, d, arguments, f);
        }
        MicroExpr::Call { target, .. } if arguments == Arguments::Unasked && !matches!(target, CallTarget::Intrinsic(_)) => {
            if let CallTarget::Indirect(t) = target {
                read_bits(t, EVERY, arguments, f);
            }
        }
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } => {
            for (i, x) in args.iter().enumerate() {
                read_bits(x, vector_reads(name, args, i, d), arguments, f);
            }
        }
        // An address, a comparison and a call look at all of it.
        _ => {
            for x in crate::typeinfer::expr_children(e) {
                read_bits(x, EVERY, arguments, f);
            }
        }
    }
}

fn holds_a_call(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Call { .. }) || crate::typeinfer::expr_children(e).any(holds_a_call)
}

/// `e` without what cannot reach the bits `d` of it. `None` where nothing goes.
fn without_unseen(e: &MicroExpr, d: Bitset) -> Option<MicroExpr> {
    match e {
        MicroExpr::Binary(op @ (BinOp::And | BinOp::Or), l, r) => {
            let (dl, dr) = operand_bits(*op, l, r, d);
            for (x, dx, other) in [(l, dl, r), (r, dr, l)] {
                let MicroExpr::Const { bits, .. } = other.as_ref() else { continue };
                // All that is looked at comes from the constant: zeroes, or its ones.
                if dx == 0 && d != 0 && !holds_a_call(x) && !matches!(x.as_ref(), MicroExpr::Const { .. }) {
                    return Some(if *op == BinOp::And { MicroExpr::Const { value: 0, bits: *bits } } else { other.as_ref().clone() });
                }
            }
            let (nl, nr) = (without_unseen(l, dl), without_unseen(r, dr));
            // `0 | x`: a merge that keeps nothing is the value it writes.
            if *op == BinOp::Or {
                let zero = |new: &Option<MicroExpr>| new.as_ref().is_some_and(|x| constant(x) == Some(0));
                if zero(&nl) {
                    return Some(nr.unwrap_or_else(|| r.as_ref().clone()));
                }
                if zero(&nr) {
                    return Some(nl.unwrap_or_else(|| l.as_ref().clone()));
                }
            }
            rebuilt(l, nl, r, nr, |l, r| MicroExpr::Binary(*op, l, r))
        }
        MicroExpr::Binary(op, l, r) => {
            let (dl, dr) = operand_bits(*op, l, r, d);
            rebuilt(l, without_unseen(l, dl), r, without_unseen(r, dr), |l, r| MicroExpr::Binary(*op, l, r))
        }
        MicroExpr::Cast { signed, bits, expr } => without_unseen(expr, cast_bits(*signed, *bits, d))
            .map(|x| MicroExpr::Cast { signed: *signed, bits: *bits, expr: Box::new(x) }),
        MicroExpr::Unary(op, x) => {
            let dx = if *op == UnOp::Not { d } else { up_to_highest(d) };
            without_unseen(x, dx).map(|x| MicroExpr::Unary(*op, Box::new(x)))
        }
        // `p == q ? a : b`, where `a` is `p` and `b` is `q` in every bit looked at: the
        // two are one value where `a` is taken, so it is `b` either way. A 32-bit
        // `cmpxchg` leaves `rax` alone where it finds what it expected, and says so for
        // the upper half, which its reader never takes.
        MicroExpr::Select { cond, a, b } => match cond.as_ref() {
            MicroExpr::Binary(BinOp::Eq, p, q) if same_in(p, a, d) && same_in(q, b, d) => Some(b.as_ref().clone()),
            _ => None,
        },
        _ => lane_seen(e, d),
    }
}

/// A write of one lane ([`lane_merge`]) as what it writes, where the bits `d` of it are
/// all in that lane; a value cut to its lower half ([`low_half`]) as the value; lanes of
/// two registers, where `d` is of one of them alone, as that one's.
fn lane_seen(e: &MicroExpr, d: Bitset) -> Option<MicroExpr> {
    if let Some(of_one) = from_one_register(e, d) {
        return Some(of_one);
    }
    let (kept, written, bits) = lane_merge(e).map(|(k, v, bits)| (Some(k), v, bits)).or_else(|| Some((None, low_half(e)?, 64)))?;
    (d & !low(bits) == 0 && !kept.is_some_and(runs_code)).then(|| without_unseen(written, d).unwrap_or_else(|| written.clone()))
}

/// `movhlps xmm1, xmm0; movq rax, xmm1` is how gcc takes the upper half of `xmm0`: through
/// a register it does not care about, whose own upper half stays. Read for that, `xmm1`
/// was a parameter nobody passes. It is `__movhlps(xmm0, xmm0)`, the same in the bits `d`.
fn from_one_register(e: &MicroExpr, d: Bitset) -> Option<MicroExpr> {
    let MicroExpr::Call { target: target @ CallTarget::Intrinsic(name), args } = e else { return None };
    let [first, second, ..] = args.as_slice() else { return None };
    if d == 0 || !joins_two(name) || first == second {
        return None;
    }
    let unread = |at: usize| vector_reads(name, args, at, d) == 0;
    let (at, read) = if unread(0) { (0, second) } else { unread(1).then_some((1, first))? };
    let mut args = args.clone();
    args[at] = read.clone();
    (!runs_code(e)).then(|| MicroExpr::Call { target: target.clone(), args })
}

/// Whether evaluating `e` runs a function of the program.
fn runs_code(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_))) || crate::typeinfer::expr_children(e).any(runs_code)
}

/// Whether `x` and `y` are one expression in the bits `d`: the same one, or either a
/// narrowing of the other that keeps them. No call in it, which could answer twice.
fn same_in(x: &MicroExpr, y: &MicroExpr, d: Bitset) -> bool {
    fn seen(e: &MicroExpr, d: Bitset) -> &MicroExpr {
        match e {
            MicroExpr::Cast { bits, expr, .. } if d & !low(*bits) == 0 => seen(expr, d),
            _ => e,
        }
    }
    !holds_a_call(x) && seen(x, d) == seen(y, d)
}

fn rebuilt(
    l: &MicroExpr,
    nl: Option<MicroExpr>,
    r: &MicroExpr,
    nr: Option<MicroExpr>,
    make: impl FnOnce(Box<MicroExpr>, Box<MicroExpr>) -> MicroExpr,
) -> Option<MicroExpr> {
    if nl.is_none() && nr.is_none() {
        return None;
    }
    Some(make(Box::new(nl.unwrap_or_else(|| l.clone())), Box::new(nr.unwrap_or_else(|| r.clone()))))
}

/// The bits of each SSA value anything in `blocks` looks at; a value with no entry
/// is looked at by nothing. `sp` and the jump target are kept whole, as dead-code
/// removal keeps them.
fn looked_at<'b>(blocks: &'b [SsaBlock], sp: Option<&str>, arguments: Arguments, returned: Returned) -> HashMap<&'b str, Bitset> {
    let defs = defs_of(blocks);
    let mut seen: HashMap<&str, Bitset> = HashMap::new();
    let mut again: Vec<&str> = Vec::new();
    let mut by_an_instruction: Vec<&str> = Vec::new();
    {
        let mut look = |v: &'b str, d: Bitset| note(&mut seen, &mut again, v, d);
        for b in blocks {
            for s in &b.stmts {
                match &s.stmt {
                    MicroStmt::Assign { dst, .. } => {
                        let reg = dst.split('.').next().unwrap_or(dst);
                        if Some(reg) == sp || reg == JUMP_TARGET_VAR {
                            look(dst, EVERY);
                        }
                    }
                    MicroStmt::Store { addr, value, bits } => {
                        read_bits(addr, EVERY, arguments, &mut look);
                        read_bits(value, low(*bits), arguments, &mut look);
                    }
                    MicroStmt::Call { target, args, .. } => {
                        if let CallTarget::Indirect(t) = target {
                            read_bits(t, EVERY, arguments, &mut look);
                        }
                        if arguments == Arguments::Whole || matches!(target, CallTarget::Intrinsic(_)) {
                            args.iter().for_each(|a| read_bits(a, EVERY, arguments, &mut look));
                        }
                    }
                    MicroStmt::Return(Some(e)) => {
                        let d = match returned {
                            Returned::Bits(bits) => low(bits),
                            Returned::Vector => returned_lanes(e, &defs),
                        };
                        read_bits(e, d, arguments, &mut look);
                    }
                    MicroStmt::Unlifted { reads, .. } => by_an_instruction.extend(reads.regs().iter().map(String::as_str)),
                    MicroStmt::Return(None) | MicroStmt::Nop => {}
                }
            }
            if let Some(c) = &b.condition {
                read_bits(c, EVERY, arguments, &mut look);
            }
        }
    }
    // An instruction with no form here says which registers it reads and not how much of
    // each. `mov cl,1; lock cmpxchg [rdi],cl` wrote a byte for it: asked what a caller
    // gives, the rest of `rcx` is not read for that.
    for r in by_an_instruction {
        let written = match defs.get(r) {
            Some(Def::Value(e)) if arguments == Arguments::Unasked => partial_write(e, root(r)).map(|(_, kept, _)| !kept),
            _ => None,
        };
        note(&mut seen, &mut again, r, written.unwrap_or(EVERY));
    }
    while let Some(v) = again.pop() {
        let d = seen[v];
        let mut look = |v: &'b str, d: Bitset| note(&mut seen, &mut again, v, d);
        match defs.get(v) {
            // `movq rax, xmm0` takes what `rax` can hold.
            Some(Def::Value(MicroExpr::Var(x))) if is_vector(root(x)) => look(x, d & held(root(v))),
            Some(Def::Value(e)) => read_bits(e, d, arguments, &mut look),
            Some(Def::Phi(p)) => p.inputs.iter().for_each(|i| look(&i.value, d)),
            None => {}
        }
    }
    seen
}

/// What gives a value.
enum Def<'b> {
    Value(&'b MicroExpr),
    Phi(&'b crate::ssa::Phi),
}

fn defs_of(blocks: &[SsaBlock]) -> HashMap<&str, Def<'_>> {
    let mut defs = HashMap::new();
    for b in blocks {
        defs.extend(b.phis.iter().map(|p| (p.dst.as_str(), Def::Phi(p))));
        defs.extend(b.stmts.iter().filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, value } => Some((dst.as_str(), Def::Value(value))),
            _ => None,
        }));
    }
    defs
}

pub(crate) fn is_vector(register: &str) -> bool {
    ["xmm", "ymm", "zmm"].iter().any(|file| register.starts_with(file))
}

/// The bits a register can hold.
fn held(register: &str) -> Bitset {
    if register.starts_with('r') { low(64) } else { EVERY }
}

/// What a caller looks at of `e`, returned in a vector register. `double` and `__m128d`
/// come back in the same one, so what writes it says which: a path that computes one
/// number (`sqrtsd`, a load of eight bytes) returns a number, and the rest of the register
/// is nobody's. A path that writes all of it returns all of it, and so does one that
/// moves a lane between registers: a compiler copies a `double` with `movaps`, and writes
/// `movsd xmm0, xmm1` for the merge it is.
fn returned_lanes(e: &MicroExpr, defs: &HashMap<&str, Def>) -> Bitset {
    #[derive(Default)]
    struct Written<'b> {
        names: Vec<&'b str>,
        whole: bool,
        lane: Bitset,
    }
    fn write<'b>(e: &'b MicroExpr, out: &mut Written<'b>) {
        let wide = |e: &MicroExpr| matches!(e, MicroExpr::Load { bits, .. } if *bits > 64);
        if let Some((_, value, bits)) = lane_merge(e) {
            match value {
                MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } if scalar_result(name, true).is_some() => out.lane |= low(bits),
                _ => out.whole = true,
            }
            return;
        }
        match e {
            MicroExpr::Var(v) => out.names.push(v),
            MicroExpr::Load { bits, .. } | MicroExpr::Cast { bits, .. } if *bits <= 64 => out.lane |= low(*bits),
            // The sign turned over or cleared: the mask is as wide as the register whatever it is for.
            MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, l, r) if !(wide(l) && wide(r)) => {
                [l, r].into_iter().filter(|x| !wide(x)).for_each(|x| write(x, out));
            }
            MicroExpr::Unary(_, x) => write(x, out),
            MicroExpr::Select { a, b, .. } => [a, b].into_iter().for_each(|x| write(x, out)),
            MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => match scalar_result(name, false) {
                Some(bits) => out.lane |= low(bits),
                None => out.whole = true,
            },
            // Not said here: what a call gave back, a constant that is one either way.
            MicroExpr::Call { .. } | MicroExpr::Const { .. } | MicroExpr::Unknown(_) => {}
            _ => out.whole = true,
        }
    }
    if !matches!(e, MicroExpr::Var(v) if is_vector(root(v))) {
        return EVERY;
    }
    let mut out = Written::default();
    let mut met = HashSet::new();
    write(e, &mut out);
    while let Some(v) = out.names.pop() {
        if !met.insert(v) {
            continue;
        }
        match defs.get(v) {
            _ if !is_vector(root(v)) => out.lane |= held(root(v)),
            Some(Def::Value(e)) => write(e, &mut out),
            Some(Def::Phi(p)) => out.names.extend(p.inputs.iter().map(|i| i.value.as_str())),
            None => {}
        }
    }
    if out.whole || out.lane == 0 { EVERY } else { out.lane }
}

/// `blocks` with every write of one lane whose rest nothing reads as the value it writes,
/// and one over a register that held nothing above the lane as well: `pxor xmm0,xmm0;
/// cvtsi2sd xmm0,esi` is the number in every bit. Done on the blocks as they are built, so
/// a merge past here is one the function's answer depends on.
pub(crate) fn settle_lanes(blocks: &mut [SsaBlock], sp: Option<&str>, returned: Returned) {
    let joins = |e: &MicroExpr| matches!(e, MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } if joins_two(name));
    let narrows = |s: &crate::ssa::SsaStmt| matches!(&s.stmt, MicroStmt::Assign { value, .. } if lane_merge(value).is_some() || low_half(value).is_some() || joins(value));
    if !blocks.iter().any(|b| b.stmts.iter().any(narrows)) {
        return;
    }
    let seen = looked_at(blocks, sp, Arguments::Whole, returned);
    let defs = defs_of(blocks);
    let mut settled = Vec::new();
    for (bi, b) in blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
            let d = seen.get(dst.as_str()).copied().unwrap_or(0);
            let new = lane_seen(value, d).or_else(|| match lane_merge(value) {
                Some((kept, written, bits)) => (nothing_above(kept, bits, &defs, 8) && nothing_above(written, bits, &defs, 8)).then(|| written.clone()),
                None => low_half(value).filter(|x| nothing_above(x, 64, &defs, 8)).cloned(),
            });
            settled.extend(new.map(|new| (bi, si, dst.clone(), new)));
        }
    }
    for (bi, si, dst, value) in settled {
        blocks[bi].stmts[si].stmt = MicroStmt::Assign { dst, value };
    }
}

/// Whether every bit of `e` above the lowest `bits` is zero, looking back through at most
/// `depth` definitions.
fn nothing_above(e: &MicroExpr, bits: Bits, defs: &HashMap<&str, Def>, depth: u8) -> bool {
    if let Some((kept, value, lane)) = lane_merge(e) {
        return nothing_above(kept, bits, defs, depth) && (lane <= bits || nothing_above(value, bits, defs, depth));
    }
    if let Some(x) = low_half(e) {
        return bits >= 64 || nothing_above(x, bits, defs, depth);
    }
    match e {
        MicroExpr::Const { .. } => constant(e).is_some_and(|c| c & !low(bits) == 0),
        MicroExpr::Load { bits: read, signed: false, .. } | MicroExpr::Cast { bits: read, signed: false, .. } => *read <= bits,
        MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => scalar_result(name, true).is_some_and(|n| n <= bits),
        MicroExpr::Var(v) if held(root(v)) & !low(bits) == 0 => true,
        MicroExpr::Var(v) if depth > 0 => match defs.get(v.as_str()) {
            Some(Def::Value(e)) => nothing_above(e, bits, defs, depth - 1),
            _ => false,
        },
        _ => false,
    }
}

/// Add `d` to what is looked at of `v`, and put `v` up to be followed when it grew.
fn note<'b>(seen: &mut HashMap<&'b str, Bitset>, again: &mut Vec<&'b str>, v: &'b str, d: Bitset) {
    if d == 0 {
        return;
    }
    let have = seen.entry(v).or_insert(0);
    if *have | d != *have {
        *have |= d;
        again.push(v);
    }
}

/// Every definition whose value holds something none of its readers looks at, and
/// its value without that: the block, the statement, the value. `returned` is how
/// much of what it returns the function defines.
pub(crate) fn unseen_parts(blocks: &[SsaBlock], sp: Option<&str>, returned: Returned) -> Vec<(usize, usize, MicroExpr)> {
    let seen = looked_at(blocks, sp, Arguments::Whole, returned);
    let mut out = Vec::new();
    for (bi, b) in blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
            // Nothing reads it: dead-code removal's to say.
            let Some(d) = seen.get(dst.as_str()) else { continue };
            if let Some(new) = without_unseen(value, *d) {
                out.push((bi, si, new));
            }
        }
    }
    out
}

/// A write of part of a register, `(x & kept) | written`, over the value `x` of the
/// same register: `x`, the bits kept of it, and what is written.
fn partial_write<'e>(e: &'e MicroExpr, register: &str) -> Option<(&'e str, Bitset, &'e MicroExpr)> {
    let MicroExpr::Binary(BinOp::Or, old, written) = e else { return None };
    let MicroExpr::Binary(BinOp::And, x, keep) = old.as_ref() else { return None };
    let MicroExpr::Var(x) = x.as_ref() else { return None };
    (root(x) == register).then_some((x.as_str(), maybe_ones(keep)?, written.as_ref()))
}

/// Where `e` writes over part of a version and keeps the rest of it: the version, and
/// what is written.
pub(crate) fn written_over(e: &MicroExpr) -> Option<(&str, &MicroExpr)> {
    if let Some((MicroExpr::Var(kept), written, _)) = lane_merge(e) {
        return Some((kept, written));
    }
    let MicroExpr::Binary(BinOp::Or, old, written) = e else { return None };
    let MicroExpr::Binary(BinOp::And, x, keep) = old.as_ref() else { return None };
    let (MicroExpr::Var(x), MicroExpr::Const { .. }) = (x.as_ref(), keep.as_ref()) else { return None };
    Some((x, written))
}

fn root(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

/// What a partial write kept of a value the function received, on its way into a
/// call: which argument it stands in, and which bits of it.
pub(crate) struct KeptForCall<'b> {
    pub(crate) entry: &'b str,
    pub(crate) target: &'b CallTarget,
    pub(crate) argument: usize,
    pub(crate) bits: Bitset,
}

/// `blocks` with every write to part of an argument register keeping nothing where
/// nothing here looks at what it keeps, and the calls that what it keeps of a value
/// the function received goes into. `None` where there is no such write.
///
/// `setae r8b; call g` passes `g` a byte in a register whose other bytes nobody set.
/// Whether that reads `r8` is for `g` to say.
pub(crate) fn kept_only_for_calls<'b>(blocks: &'b [SsaBlock], sp: Option<&str>, arg_regs: &[&str]) -> Option<(Vec<SsaBlock>, Vec<KeptForCall<'b>>)> {
    let mut writes = Vec::new();
    for (bi, b) in blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && arg_regs.contains(&root(dst))
                && let Some((x, bits, written)) = partial_write(value, root(dst))
            {
                writes.push((bi, si, dst, x, bits, written));
            }
        }
    }
    // The same write folded into the argument itself.
    let mut folded = Vec::new();
    crate::callee::for_each_call(blocks, &mut |target, args| {
        for (argument, (a, r)) in args.iter().zip(arg_regs).enumerate() {
            folded.extend(partial_write(a, r).map(|(x, bits, _)| (target, argument, x, bits)));
        }
    });
    if writes.is_empty() && folded.is_empty() {
        return None;
    }
    let from = came_from(blocks);
    let mut goes = Vec::new();
    for (target, argument, x, bits) in folded {
        goes.extend(entries_behind(&from, x).into_iter().map(|entry| KeptForCall { entry, target, argument, bits }));
    }
    let seen = looked_at(blocks, sp, Arguments::Unasked, Returned::Bits(Bits::MAX));
    let mut without = blocks.to_vec();
    let mut readers = None;
    for (bi, si, dst, x, bits, written) in writes {
        if seen.get(dst.as_str()).is_some_and(|d| d & bits != 0) {
            continue;
        }
        let entries = entries_behind(&from, x);
        if !entries.is_empty() {
            for (target, argument, bits) in into_calls(readers.get_or_insert_with(|| Readers::of(blocks)), dst, bits) {
                goes.extend(entries.iter().map(|entry| KeptForCall { entry, target, argument, bits }));
            }
        }
        without[bi].stmts[si].stmt = MicroStmt::Assign { dst: dst.clone(), value: written.clone() };
    }
    let keep_nothing = |args: &mut [MicroExpr]| {
        for (a, r) in args.iter_mut().zip(arg_regs) {
            if let Some((_, _, written)) = partial_write(a, r) {
                *a = written.clone();
            }
        }
    };
    for s in without.iter_mut().flat_map(|b| &mut b.stmts) {
        s.stmt = crate::optimize::map_stmt_exprs(&s.stmt, &mut |e| match e {
            MicroExpr::Call { target, mut args } if !matches!(target, CallTarget::Intrinsic(_)) => {
                keep_nothing(&mut args);
                MicroExpr::Call { target, args }
            }
            other => other,
        });
        if let MicroStmt::Call { target, args, .. } = &mut s.stmt
            && !matches!(target, CallTarget::Intrinsic(_))
        {
            keep_nothing(args);
        }
    }
    Some((without, goes))
}

/// What each value is a copy of, a merge of, or a write over part of.
fn came_from(blocks: &[SsaBlock]) -> HashMap<&str, Vec<&str>> {
    let mut from: HashMap<&str, Vec<&str>> = HashMap::new();
    for b in blocks {
        for p in &b.phis {
            from.entry(&p.dst).or_default().extend(p.inputs.iter().map(|i| i.value.as_str()));
        }
        for s in &b.stmts {
            let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
            match value {
                MicroExpr::Var(v) => from.entry(dst).or_default().push(v),
                _ => from.entry(dst).or_default().extend(partial_write(value, root(dst)).map(|(x, ..)| x)),
            }
        }
    }
    from
}

/// The values the function received that `v` may hold a part of ([`came_from`]).
fn entries_behind<'b>(from: &HashMap<&'b str, Vec<&'b str>>, v: &'b str) -> Vec<&'b str> {
    let mut seen = vec![v];
    let mut next = 0;
    while let Some(v) = seen.get(next).copied() {
        next += 1;
        for x in from.get(v).into_iter().flatten() {
            if !seen.contains(x) {
                seen.push(x);
            }
        }
    }
    seen.retain(|v| v.ends_with(".0"));
    seen
}

/// Where each value of a function is read, in the order of its code. [`into_calls`] is asked of
/// each write to part of an argument register, and going through all of the code for every
/// value on the way took 87 G instructions for one function of 62 kB.
struct Readers<'b> {
    /// What is made of it: the value made, and by what, or by a merge.
    made: HashMap<&'b str, Vec<(&'b str, Option<&'b MicroExpr>)>>,
    /// The arguments it is in.
    given: HashMap<&'b str, Vec<(&'b CallTarget, usize, &'b MicroExpr)>>,
}

impl<'b> Readers<'b> {
    fn of(blocks: &'b [SsaBlock]) -> Readers<'b> {
        let each = |e: &'b MicroExpr| {
            let mut names: Vec<&'b str> = Vec::new();
            crate::optimize::walk_expr_vars(e, &mut |v| names.extend((!names.contains(&v)).then_some(v)));
            names
        };
        let lines = blocks.iter().map(|b| b.stmts.len()).sum();
        let mut out = Readers { made: HashMap::with_capacity(lines), given: HashMap::with_capacity(lines) };
        for b in blocks {
            for p in &b.phis {
                p.inputs.iter().for_each(|i| out.made.entry(&i.value).or_default().push((&p.dst, None)));
            }
            for s in &b.stmts {
                if let MicroStmt::Assign { dst, value } = &s.stmt {
                    each(value).into_iter().for_each(|v| out.made.entry(v).or_default().push((dst, Some(value))));
                }
            }
        }
        crate::callee::for_each_call(blocks, &mut |target, args| {
            for (i, a) in args.iter().enumerate() {
                each(a).into_iter().for_each(|v| out.given.entry(v).or_default().push((target, i, a)));
            }
        });
        out
    }
}

/// The calls the bits `bits` of `from` go into, by copies, merges and what is
/// computed from them, and where in the argument they are.
fn into_calls<'b>(readers: &Readers<'b>, from: &'b str, bits: Bitset) -> Vec<(&'b CallTarget, usize, Bitset)> {
    let mut at: HashMap<&str, Bitset> = HashMap::new();
    let mut again = Vec::new();
    note(&mut at, &mut again, from, bits);
    let part = |e: &'b MicroExpr, v: &str, bits: Bitset| -> Bitset {
        let mut read = 0;
        read_bits(e, EVERY, Arguments::Unasked, &mut |x, d| read |= if x == v { d } else { 0 });
        match e {
            _ if read & bits == 0 => 0,
            MicroExpr::Var(_) => bits,
            MicroExpr::Binary(BinOp::Or, l, _) if matches!(l.as_ref(), MicroExpr::Binary(BinOp::And, x, _) if matches!(x.as_ref(), MicroExpr::Var(_))) => read & bits,
            _ => EVERY,
        }
    };
    let mut out = Vec::new();
    while let Some(v) = again.pop() {
        let bits = at[v];
        for &(dst, by) in readers.made.get(v).into_iter().flatten() {
            note(&mut at, &mut again, dst, by.map_or(bits, |e| part(e, v, bits)));
        }
        out.extend(readers.given.get(v).into_iter().flatten().map(|&(target, i, a)| (target, i, part(a, v, bits))).filter(|(.., d)| *d != 0));
    }
    out
}

/// The values that decide one of `of`, whole: what is masked away before it gets there
/// does not. A mask made in a register of its own is known here, since this is asked of
/// the form before constants are propagated: `mov rax,0xffffffff00000000; and rax,rdx`
/// is how an unoptimized `struct { float a, b; }` is put together, and it cuts away what
/// it took of `rdx` two instructions later.
pub(crate) fn decide<'b>(blocks: &'b [SsaBlock], of: impl Iterator<Item = &'b str>) -> std::collections::HashSet<String> {
    let (mut values, mut phis) = (HashMap::new(), HashMap::new());
    for b in blocks {
        phis.extend(b.phis.iter().map(|p| (p.dst.as_str(), p)));
        values.extend(b.stmts.iter().filter_map(|s| if let MicroStmt::Assign { dst, value } = &s.stmt { Some((dst.as_str(), value)) } else { None }));
    }
    let mut seen: HashMap<String, Bitset> = HashMap::new();
    let mut again: Vec<String> = Vec::new();
    let look = |v: &str, d: Bitset, seen: &mut HashMap<String, Bitset>, again: &mut Vec<String>| {
        let have = seen.entry(v.to_string()).or_insert(0);
        if *have | d != *have {
            *have |= d;
            again.push(v.to_string());
        }
    };
    of.for_each(|v| look(v, EVERY, &mut seen, &mut again));
    while let Some(v) = again.pop() {
        let d = seen[&v];
        if let Some(value) = values.get(v.as_str()) {
            let known = crate::optimize::map_expr(value, &mut |e| match &e {
                MicroExpr::Var(v) => match values.get(v.as_str()) {
                    Some(c @ MicroExpr::Const { .. }) => (*c).clone(),
                    _ => e,
                },
                _ => e,
            });
            read_bits(&known, d, Arguments::Unasked, &mut |x, d| look(x, d, &mut seen, &mut again));
        } else if let Some(p) = phis.get(v.as_str()) {
            p.inputs.iter().for_each(|i| look(&i.value, d, &mut seen, &mut again));
        }
    }
    seen.into_iter().filter(|(_, d)| *d != 0).map(|(v, _)| v).collect()
}

/// The bits `blocks` look at of a value, what they pass to calls left out.
pub(crate) fn looked_at_unasked<'b>(blocks: &'b [SsaBlock], sp: Option<&str>) -> impl Fn(&str) -> Bitset + 'b {
    let seen = looked_at(blocks, sp, Arguments::Unasked, Returned::Bits(Bits::MAX));
    move |v| seen.get(v).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulate::Emulator;
    use crate::ssa::SsaStmt;
    use n0xis_contracts::Va;

    /// `out = e; return out & mask`: the mask is what is looked at of `out`.
    fn body(e: MicroExpr, mask: u64) -> Vec<SsaBlock> {
        let masked = MicroExpr::binary(BinOp::And, MicroExpr::var("out.1"), MicroExpr::constant(i128::from(mask), 64));
        let stmts = [MicroStmt::Assign { dst: "out.1".into(), value: e }, MicroStmt::Return(Some(masked))];
        vec![SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1010),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: stmts.into_iter().map(|stmt| SsaStmt { va: Va(0x1000), stmt }).collect(),
            condition: None,
        }]
    }

    fn run(blocks: &[SsaBlock], vars: &[u64]) -> u64 {
        let mut emu = Emulator::new(blocks, None);
        for (i, v) in vars.iter().enumerate() {
            emu.set_var(&format!("v{i}.0"), *v);
        }
        emu.run().expect("arithmetic runs").ret.expect("a value is returned")
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// A run of ones somewhere, or its complement: what masks look like.
        fn mask(&mut self) -> u64 {
            let ones = (u64::MAX >> (self.next() % 64)) << (self.next() % 64);
            if self.next().is_multiple_of(2) { ones } else { !ones }
        }
        fn expr(&mut self, depth: u32) -> MicroExpr {
            if depth == 0 || self.next().is_multiple_of(8) {
                return MicroExpr::var(format!("v{}.0", self.next() % 3));
            }
            let l = self.expr(depth - 1);
            let bits = [8, 16, 32, 64][(self.next() % 4) as usize];
            match self.next() % 12 {
                0 | 1 => MicroExpr::Cast { signed: self.next().is_multiple_of(2), bits, expr: Box::new(l) },
                2 => MicroExpr::unary(if self.next().is_multiple_of(2) { UnOp::Not } else { UnOp::Neg }, l),
                3 => {
                    let op = [BinOp::Shl, BinOp::Shr, BinOp::Sar][(self.next() % 3) as usize];
                    MicroExpr::binary(op, l, MicroExpr::constant((self.next() % 64) as i128, 8))
                }
                4 => MicroExpr::binary([BinOp::Shl, BinOp::Shr, BinOp::Ult][(self.next() % 3) as usize], l, self.expr(depth - 1)),
                5 | 6 => {
                    let op = [BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::Xor][(self.next() % 4) as usize];
                    MicroExpr::binary(op, l, self.expr(depth - 1))
                }
                7 => MicroExpr::binary(if self.next().is_multiple_of(2) { BinOp::And } else { BinOp::Or }, l, self.expr(depth - 1)),
                _ => {
                    let op = if self.next().is_multiple_of(2) { BinOp::And } else { BinOp::Or };
                    // Written as the lift writes immediates: some of them negative.
                    let value = if self.next().is_multiple_of(4) { i128::from(self.mask() as i64) } else { i128::from(self.mask()) };
                    MicroExpr::binary(op, l, MicroExpr::constant(value, bits))
                }
            }
        }
    }

    #[test]
    fn what_is_dropped_never_changes_what_is_looked_at() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let (mut dropped, mut unseen) = (0, 0);
        for _ in 0..4_000 {
            let before = body(rng.expr(4), rng.mask());
            let vars = [rng.next(), rng.next(), rng.next()];
            let want = run(&before, &vars);
            let mut after = before.clone();
            for (b, i, new) in unseen_parts(&before, None, Returned::Bits(Bits::MAX)) {
                if let MicroStmt::Assign { value, .. } = &mut after[b].stmts[i].stmt {
                    *value = new;
                }
                dropped += 1;
            }
            assert_eq!(run(&after, &vars), want, "dropping it changed what is looked at: {before:#?}\n{after:#?}");
            // And a bit said to be looked at by nothing can be anything.
            let seen = looked_at(&before, None, Arguments::Whole, Returned::Bits(Bits::MAX));
            let other: Vec<u64> = (0..3)
                .map(|i| {
                    let kept = seen.get(format!("v{i}.0").as_str()).copied().unwrap_or(0) as u64;
                    unseen += u32::from(kept != u64::MAX);
                    (vars[i] & kept) | (rng.next() & !kept)
                })
                .collect();
            assert_eq!(run(&before, &other), want, "a bit said to be unseen was looked at: {seen:x?}\n{before:#?}");
        }
        assert!(dropped > 200 && unseen > 2_000, "the cases reach the rule: {dropped} dropped, {unseen} variables in part unseen");
    }

    /// Every reader of a lane [`vector_reads`] knows, over registers whose other bits are
    /// changed: what is demanded of the answer stays. The operations are the ones a test
    /// of their own holds to the processor.
    #[test]
    fn a_lane_said_to_be_unread_can_hold_anything() {
        let readers: [(&str, &[i128]); 34] = [
            ("addsd", &[]), ("mulss", &[]), ("sqrtsd", &[]), ("sqrtss", &[]), ("cvtss2sd", &[]), ("cvtsd2ss", &[]), ("cvttsd2si", &[]), ("cvtss2si32", &[]),
            ("roundsd", &[1]), ("movsd", &[]), ("movss", &[]), ("movq", &[]), ("cvtps2pd", &[]), ("cvtdq2pd", &[]), ("unpcklps", &[]), ("unpckhpd", &[]),
            ("punpcklbw", &[]), ("punpckhwd", &[]), ("shufps", &[0x1b]), ("pshufd", &[0x72]), ("fcmp_olt_sd", &[]), ("fcmpmask_ult_ss", &[]), ("movddup", &[]),
            ("addps", &[]), ("mulpd", &[]), ("maxps", &[]), ("sqrtpd", &[]), ("paddb", &[]), ("psubd", &[]), ("paddq", &[]),
            ("movhlps", &[]), ("movlhps", &[]), ("movhps", &[]), ("movlpd", &[]),
        ];
        let one = |name: &str| scalar_result(name, true).is_some() || ["cvt", "movq", "pshufd", "movddup", "sqrt"].iter().any(|p| name[2..].starts_with(p));
        let answer = |name: &str, args: &[MicroExpr], [a, b]: [u128; 2]| {
            [false, true].iter().rev().fold(0u128, |acc, high| {
                let e = MicroExpr::intrinsic(name, args.to_vec());
                let e = if *high { MicroExpr::intrinsic("__psrldq", vec![e, MicroExpr::constant(8, 8)]) } else { e };
                let blocks = body(e, u64::MAX);
                let mut emu = Emulator::new(&blocks, None);
                emu.set_var_wide("v0.0", a).set_var_wide("v1.0", b);
                acc << 64 | u128::from(emu.run().expect("the operation is modelled").ret.expect("a value"))
            })
        };
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for (name, selectors) in readers {
            let name = format!("__{name}");
            let mut args = vec![MicroExpr::var("v0.0")];
            args.extend((!one(&name)).then(|| MicroExpr::var("v1.0")));
            args.extend(selectors.iter().map(|&c| MicroExpr::constant(c, 8)));
            let mut free = 0;
            for _ in 0..200 {
                let mut wide = || u128::from(rng.next()) << 64 | u128::from(rng.next());
                let (held, other, d) = ([wide(), wide()], [wide(), wide()], wide() & [low(32), low(64), !low(64), EVERY][(wide() % 4) as usize]);
                let mut changed = held;
                for at in 0..args.len() - selectors.len() {
                    let read = vector_reads(&name, &args, at, d);
                    free += read.count_zeros();
                    changed[at] = held[at] & read | other[at] & !read;
                }
                assert_eq!(answer(&name, &args, held) & d, answer(&name, &args, changed) & d, "{name} reads more of {held:x?} than it is said to, for {d:x}");
            }
            assert!(free > 0, "{name}: nothing is said to be unread");
        }
    }
}
