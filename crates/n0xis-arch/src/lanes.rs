// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Which lanes of its operands a named vector operation reads.
//!
//! A scalar instruction writes the lowest lane of a vector register and keeps the rest:
//! `cvtsi2sd xmm0, esi` leaves the upper eight bytes as they were. The lift says so,
//! `xmm0 = __movsd(xmm0, __cvtsi2sd(esi))`, for a body may store all sixteen after it.
//! Most never look, and there the old value is a read of nothing. Who looks is decided
//! here, by the row of the instruction table the reader is in
//! ([`crate::x64_lift::form_named`]); a reader not known here reads everything.

use crate::microir::{Bits, CallTarget, MicroExpr};
use crate::x64_lift::{VectorForm, form_named};

const EVERY: u128 = u128::MAX;

/// The top bit stands for itself and everything above it: the rest of a `ymm`.
const TOP: u128 = 1 << 127;

const fn low(bits: Bits) -> u128 {
    if bits >= 128 { EVERY } else { (1 << bits) - 1 }
}

/// The name of an intrinsic without what the VEX spelling adds, and whether it had it.
fn bare(name: &str) -> (&str, bool) {
    let m = name.strip_prefix("__").unwrap_or(name);
    m.strip_prefix('v').map_or((m, false), |m| (m, true))
}

/// The lane the last two letters of a scalar operation's name say.
fn lane(name: &str) -> Option<Bits> {
    match name.get(name.len().checked_sub(2)?..)? {
        "sd" => Some(64),
        "ss" => Some(32),
        _ => None,
    }
}

/// A fused multiply-add, whose three operands stand as the instruction has them: the
/// first is the destination, and what a scalar one keeps is its. The form of four operands
/// (`vfmaddsd`, no order in the name) keeps nothing, and is said to read more than it does.
fn is_fused(name: &str) -> bool {
    ["fmadd", "fmsub", "fnmadd", "fnmsub"].iter().any(|p| name.starts_with(p))
}

/// `__movsd(kept, value)` and `__movss`: the low lane of `value` under the rest of
/// `kept`. Its two operands and the width of the lane.
pub fn lane_merge(e: &MicroExpr) -> Option<(&MicroExpr, &MicroExpr, Bits)> {
    let MicroExpr::Call { target: CallTarget::Intrinsic(name), args } = e else { return None };
    match (bare(name).0, args.as_slice()) {
        ("movsd", [kept, value]) => Some((kept, value, 64)),
        ("movss", [kept, value]) => Some((kept, value, 32)),
        _ => None,
    }
}

/// `__movq(value)`: the low half of `value`, and zeroes above it.
pub fn low_half(e: &MicroExpr) -> Option<&MicroExpr> {
    match e {
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if bare(name).0 == "movq" => args.first(),
        _ => None,
    }
}

/// The width of the one number the intrinsic `name` computes, where it computes one and
/// not a lane for each lane of its operands. With `alone`, only one that is no more than
/// that number: `__sqrtsd(x)` has nothing above it, `__addsd(x, y)` the rest of `x`.
pub fn scalar_result(name: &str, alone: bool) -> Option<Bits> {
    let (m, _) = bare(name);
    match form_named(name) {
        Some(VectorForm::Scalar) if !alone => lane(m),
        Some(VectorForm::ScalarOf) => lane(m),
        _ if m.starts_with("cvtsi2s") => lane(m),
        _ if !alone && (m.starts_with("fcmpmask_") || is_fused(m)) => lane(m),
        _ => None,
    }
}

/// The bits of the operand `at` of the intrinsic `name` that decide the bits `demanded`
/// of its value.
pub fn vector_reads(name: &str, args: &[MicroExpr], at: usize, demanded: u128) -> u128 {
    let (m, vex) = bare(name);
    let selector = |at: usize| match args.get(at) {
        Some(MicroExpr::Const { value, .. }) => Some(*value as u128),
        _ => None,
    };
    // What is above a `xmm` in the VEX spelling comes from above it.
    let above = if vex { demanded & TOP } else { 0 };
    // One lane over the rest of the first operand.
    let over_first = |bits: Bits| if at == 0 { low(bits) | demanded } else { low(bits) };
    match form_named(name) {
        Some(VectorForm::Scalar) => return lane(m).map_or(EVERY, over_first),
        // The two widths of a conversion: `cvtss2sd` reads a `float`.
        Some(VectorForm::ScalarOf) => {
            let read = m.strip_prefix("cvt").and_then(|c| c.split_once('2')).map_or(m, |(from, _)| from);
            return lane(read).map_or(EVERY, low);
        }
        _ => {}
    }
    match m {
        "movsd" | "movss" if args.len() == 2 => {
            let written = lane(m).map_or(EVERY, low);
            if at == 0 { demanded & !written } else { demanded & written }
        }
        "movq" => demanded & low(64),
        // A half of each register, or of one and what is in memory.
        "movlps" | "movlpd" if args.len() == 2 => demanded & if at == 0 { !low(64) } else { low(64) },
        "movhps" | "movhpd" | "movlhps" if args.len() == 2 => if at == 0 { demanded & low(64) | above } else { demanded >> 64 & low(64) },
        "movhlps" if at == 0 => demanded & !low(64),
        "movhlps" => (demanded & low(64)) << 64,
        "ucomisd" | "comisd" | "cvtsd2si" | "cvttsd2si" | "cvtsd2si32" | "cvttsd2si32" => low(64),
        "ucomiss" | "comiss" | "cvtss2si" | "cvttss2si" | "cvtss2si32" | "cvttss2si32" => low(32),
        // Each half as wide as what it becomes.
        "cvtps2pd" | "cvtdq2pd" => (0..2).filter(|i| demanded >> (64 * i) & low(64) != 0).fold(above, |d, i| d | low(32) << (32 * i)),
        "shufps" if at < 2 => match selector(2) {
            Some(of) => (0..4).filter(|i| i / 2 == at as u32 && demanded >> (32 * i) & low(32) != 0).fold(above, |d, i| d | low(32) << (32 * (of >> (2 * i) & 3))),
            None => EVERY,
        },
        "pshufd" if at == 0 => match selector(1) {
            Some(of) => (0..4).filter(|i| demanded >> (32 * i) & low(32) != 0).fold(above, |d, i| d | low(32) << (32 * (of >> (2 * i) & 3))),
            None => EVERY,
        },
        "movddup" => above | low(64),
        _ if is_fused(m) => lane(m).map_or(EVERY, over_first),
        _ if m.starts_with("fcmp_") => lane(m).map_or(EVERY, low),
        _ if m.starts_with("fcmpmask_") => lane(m).map_or(EVERY, over_first),
        _ => match interleaved(m) {
            // Lane by lane, one of each operand in turn.
            Some((bits, high)) if at < 2 => {
                let first = if high { 64 / bits } else { 0 };
                (0..128 / bits)
                    .filter(|i| i % 2 == at as u32)
                    .fold(above, |d, i| d | (demanded >> (bits * i) & low(bits)) << (bits * (first + i / 2)))
            }
            _ => match lane_by_lane(m) {
                Some(bits) if args.len() <= 2 => (0..128 / bits).filter(|i| demanded >> (bits * i) & low(bits) != 0).fold(above, |d, i| d | low(bits) << (bits * i)),
                _ => EVERY,
            },
        },
    }
}

/// `mulps`, `paddd`: each lane of the answer is of the same lane of each operand, and this
/// is its width. `cvtsi2ss xmm3,eax; unpcklps xmm3,xmm1; mulps xmm3,k; cvtps2pd xmm1,xmm3`
/// looks at two lanes, and one that looked at all four read `xmm3` as it was at entry: a
/// parameter nobody passes.
fn lane_by_lane(name: &str) -> Option<Bits> {
    if let Some(lanes) = name.strip_prefix("padd").or_else(|| name.strip_prefix("psub")) {
        return [("b", 8), ("w", 16), ("d", 32), ("q", 64)].iter().find(|(l, _)| *l == lanes).map(|(_, bits)| *bits);
    }
    let (op, bits) = name.strip_suffix("ps").map(|op| (op, 32)).or_else(|| Some((name.strip_suffix("pd")?, 64)))?;
    ["add", "sub", "mul", "div", "min", "max", "sqrt"].contains(&op).then_some(bits)
}

/// Whether the intrinsic `name` only puts lanes of two registers together, its first two
/// operands: what one of them holds where no lane of it is looked at is of no matter.
pub fn joins_two(name: &str) -> bool {
    let (m, _) = bare(name);
    matches!(m, "movhlps" | "movlhps" | "shufps") || interleaved(m).is_some()
}

/// `punpckldq`, `unpckhps`: the width of a lane, and whether the upper halves are read.
fn interleaved(name: &str) -> Option<(Bits, bool)> {
    let (rest, integer) = name.strip_prefix("punpck").map(|r| (r, true)).or_else(|| Some((name.strip_prefix("unpck")?, false)))?;
    let (half, lanes) = rest.split_at_checked(1)?;
    let bits = match (integer, lanes) {
        (true, "bw") => 8,
        (true, "wd") => 16,
        (true, "dq") | (false, "ps") => 32,
        (true, "qdq") | (false, "pd") => 64,
        _ => return None,
    };
    Some((bits, half == "h"))
}
