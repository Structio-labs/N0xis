// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Constants read as floating point.
//!
//! `movsd xmm0, [rip+0x...]` copies 64 bits, and the body said so: an address a reader
//! had to open to see `0.5`. The value is printed where two things hold. Its bytes can
//! only ever be these ([`n0xis_sources::StatedImage::constant_bytes`]). And something in
//! the body reads it as a number of that width: an operand of `mulsd` is a `double`.
//! The copy alone does not say it, for compilers move two `float`s, or eight bytes of a
//! structure, with the same `movsd`.

use std::collections::HashMap;

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;
use n0xis_sources::StatedImage;

use crate::ssa::SsaBlock;

/// The SSE operations that compute in one floating-point type and take operands of it.
/// The type is the mnemonic's last two letters: `sd` and `pd` are `double`, `ss` and
/// `ps` are `float`.
pub(crate) const ARITHMETIC: &[&str] = &["add", "sub", "mul", "div", "min", "max", "sqrt", "round"];

/// The width of the floating-point numbers the intrinsic `name` reads its operands as;
/// `None` for one that moves bits, computes on integers, or is not known here.
///
/// Read from the front of the name and not from its last letters: `pabsd` ends in `sd`
/// and works on integers, `cvtss2sd` ends in `sd` and reads a `float`.
pub(crate) fn operand_bits(name: &str) -> Option<Bits> {
    let of = |suffix: &str| match suffix {
        "sd" | "pd" => Some(64),
        "ss" | "ps" => Some(32),
        _ => None,
    };
    if let Some(relation) = name.strip_prefix("__fcmp_").or_else(|| name.strip_prefix("__fcmpmask_")) {
        return of(relation.rsplit_once('_')?.1);
    }
    if let Some(width) = name.strip_prefix(PASSED) {
        return of(width.split('_').next()?);
    }
    if let Some((from, _)) = conversion(name) {
        return of(from);
    }
    let m = name.strip_prefix("__")?;
    let m = m.strip_prefix('v').unwrap_or(m);
    let (stem, suffix) = m.split_at_checked(m.len().checked_sub(2)?)?;
    let fused = ["fmadd", "fmsub", "fnmadd", "fnmsub"].iter().any(|f| stem.strip_prefix(f).is_some_and(|order| matches!(order.len(), 0 | 3)));
    if ARITHMETIC.contains(&stem) || fused { of(suffix) } else { None }
}

/// The front of the name of what stands around an argument its callee takes as floating
/// point, the width behind it. It computes nothing and is not printed: it is what tells
/// every reader of the blocks that `xmm0 = [0x40c0]` before a call loads 5.5.
const PASSED: &str = "__passed_";

/// `e`, passed to a parameter that is a floating-point number of `bits`, where known.
pub(crate) fn passed_as(e: MicroExpr, bits: Option<Bits>) -> MicroExpr {
    let width = match (&e, bits) {
        (MicroExpr::Unknown(_), _) => return e,
        (_, Some(32)) => "ss",
        (_, Some(64)) => "sd",
        _ => return e,
    };
    MicroExpr::Call { target: CallTarget::Intrinsic(format!("{PASSED}{width}")), args: vec![e] }
}

/// The same where the callee does not say what it takes: `reg` is where it is passed, for
/// a reader who has no other line to see it in.
pub(crate) fn passed_in(e: MicroExpr, bits: Option<Bits>, reg: &str) -> MicroExpr {
    match passed_as(e, bits) {
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } if name.starts_with(PASSED) => MicroExpr::Call { target: CallTarget::Intrinsic(format!("{name}_{reg}")), args },
        other => other,
    }
}

/// The register [`passed_in`] says.
pub(crate) fn passed_where(name: &str) -> Option<&str> {
    name.strip_prefix(PASSED)?.split_once('_').map(|(_, reg)| reg)
}

/// Whether `target` is the wrapping of [`passed_as`].
pub(crate) fn passed(target: &CallTarget) -> bool {
    matches!(target, CallTarget::Intrinsic(name) if name.starts_with(PASSED))
}

/// The two types the name of a conversion states: `sd` and `ss` of `cvtsd2ss`.
fn conversion(name: &str) -> Option<(&str, &str)> {
    let m = name.strip_prefix("__")?;
    let m = m.strip_prefix('v').unwrap_or(m);
    m.strip_prefix("cvtt").or_else(|| m.strip_prefix("cvt"))?.split_once('2')
}

/// The width of the floating-point number the intrinsic `name` gives.
pub(crate) fn result_bits(name: &str) -> Option<Bits> {
    match conversion(name) {
        Some((_, "sd" | "pd")) => Some(64),
        Some((_, "ss" | "ps")) => Some(32),
        Some(_) => None,
        None if name.starts_with("__fcmp_") => None,
        None => operand_bits(name),
    }
}

/// Whether the intrinsic `name` gives a floating-point number.
fn gives_a_number(name: &str) -> bool {
    match conversion(name) {
        Some((_, to)) => matches!(to, "sd" | "ss" | "pd" | "ps"),
        None => !name.starts_with("__fcmp_") && operand_bits(name).is_some(),
    }
}

/// What the body reads a value as, one mark per kind of reader.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ReadAs {
    float: bool,
    double: bool,
    /// A number of another kind: summed, compared or gone through as an integer.
    integer: bool,
}

impl ReadAs {
    fn or(self, other: Self) -> Self {
        ReadAs { float: self.float || other.float, double: self.double || other.double, integer: self.integer || other.integer }
    }

    /// The one floating-point width every reader that says a kind agrees on.
    fn width(self) -> Option<Bits> {
        match self {
            ReadAs { float: true, double: false, integer: false } => Some(32),
            ReadAs { float: false, double: true, integer: false } => Some(64),
            _ => None,
        }
    }

    fn floating(bits: Bits) -> Self {
        ReadAs { float: bits == 32, double: bits == 64, integer: false }
    }

    const INTEGER: Self = ReadAs { float: false, double: false, integer: true };
}

/// The floating constants of a body, as the renderer asks for them.
#[derive(Default)]
pub struct FloatConstants {
    /// The variables read as floating point and as nothing else, with the width.
    vars: HashMap<String, Bits>,
    /// The text of each constant, by its address and width.
    text: HashMap<(u64, Bits), String>,
}

impl FloatConstants {
    /// The floating constants of `blocks`, in an image that states its bytes.
    pub(crate) fn of(block_sets: &[&[SsaBlock]], image: &dyn StatedImage) -> Self {
        let mut walk = Walk::default();
        for b in block_sets.iter().flat_map(|blocks| blocks.iter()) {
            walk.block(b);
        }
        let text = walk.constants.iter().filter_map(|&(at, bits)| Some(((at, bits), literal(&image.constant_bytes(Va(at), bits as usize / 8)?)?))).collect();
        FloatConstants { vars: walk.settle(), text }
    }

    /// The width `var` is read at, where all of the body reads it as floating point.
    pub(crate) fn width_of(&self, var: &str) -> Option<Bits> {
        self.vars.get(var).copied()
    }

    /// Whether `e`, read as a floating-point number of `bits`, prints as something a
    /// reader takes for one: a vector register, the result of a floating operation, a
    /// number with a point. `rdi > rsi` orders two integers, whatever was asked of them.
    pub(crate) fn shows(&self, e: &MicroExpr, bits: Bits) -> bool {
        match e {
            MicroExpr::Var(v) => ["xmm", "ymm", "zmm"].iter().any(|file| v.starts_with(file)),
            MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => gives_a_number(name),
            MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, l, r) => self.shows(l, bits) || self.shows(r, bits),
            MicroExpr::Select { a, b, .. } => self.shows(a, bits) || self.shows(b, bits),
            _ => self.number(e, bits).is_some(),
        }
    }

    /// `e` as a number of `bits`, where it is a constant read as one.
    pub(crate) fn number(&self, e: &MicroExpr, bits: Bits) -> Option<String> {
        match e {
            MicroExpr::Load { addr, bits: read, .. } if *read == bits => self.text.get(&(stated(addr)?, bits)).cloned(),
            // A constant built in a general register and moved over. Zero reads the same
            // either way.
            MicroExpr::Const { value, bits: wide } if *wide == bits && *value != 0 => literal(&value.to_le_bytes()[..bits as usize / 8]),
            // Made wider, or cut to what is read of it: the same number.
            MicroExpr::Cast { expr, bits: kept, .. } if *kept >= bits => self.number(expr, bits),
            _ => None,
        }
    }
}

/// The address an operand states outright.
fn stated(addr: &MicroExpr) -> Option<u64> {
    match addr {
        MicroExpr::Const { value, .. } => u64::try_from(*value).ok(),
        MicroExpr::AddrOf(inner) => stated(inner),
        _ => None,
    }
}

/// The bytes of a `float` or a `double` as C reads them back: the shortest digits that
/// give the same bits. A NaN carries bits no digits do, and C has no digits for an
/// infinity, so each of those shows its bits.
fn literal(bytes: &[u8]) -> Option<String> {
    let (digits, finite, suffix) = match bytes.len() {
        4 => {
            let v = f32::from_le_bytes(bytes.try_into().ok()?);
            (if v.is_finite() { format!("{v:?}") } else { format!("__float_bits(0x{:08x})", v.to_bits()) }, v.is_finite(), "f")
        }
        8 => {
            let v = f64::from_le_bytes(bytes.try_into().ok()?);
            (if v.is_finite() { format!("{v:?}") } else { format!("__double_bits(0x{:016x})", v.to_bits()) }, v.is_finite(), "")
        }
        _ => return None,
    };
    if !finite {
        return Some(digits);
    }
    // Every one shows a point: `1e30` beside so much hexadecimal reads as an integer.
    let digits = match digits.split_once('e') {
        Some((mantissa, exponent)) if !mantissa.contains('.') => format!("{mantissa}.0e{exponent}"),
        _ => digits,
    };
    Some(digits + suffix)
}

/// Every reader of every value of a body.
#[derive(Default)]
struct Walk<'a> {
    read: HashMap<&'a str, ReadAs>,
    /// `(from, to)`: the value of `from` is the value of `to`.
    copies: Vec<(&'a str, &'a str)>,
    constants: Vec<(u64, Bits)>,
}

impl<'a> Walk<'a> {
    fn block(&mut self, b: &'a SsaBlock) {
        for phi in &b.phis {
            self.copies.extend(phi.inputs.iter().map(|i| (i.value.as_str(), phi.dst.as_str())));
        }
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { dst, value } => self.copied(value, dst),
                MicroStmt::Store { addr, value, .. } => {
                    self.expr(addr, ReadAs::INTEGER);
                    self.expr(value, ReadAs::default());
                }
                MicroStmt::Call { target, args, .. } => self.call(target, args),
                MicroStmt::Return(Some(e)) => self.expr(e, ReadAs::default()),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            self.expr(c, ReadAs::default());
        }
    }

    /// `dst = value`: what reads `dst` reads whatever `value` picks unchanged.
    fn copied(&mut self, value: &'a MicroExpr, dst: &'a str) {
        match value {
            MicroExpr::Var(v) => self.copies.push((v, dst)),
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, ReadAs::default());
                self.copied(a, dst);
                self.copied(b, dst);
            }
            _ => self.expr(value, ReadAs::default()),
        }
    }

    /// `e`, whose value the operation around it reads as `how`.
    fn expr(&mut self, e: &'a MicroExpr, how: ReadAs) {
        match e {
            MicroExpr::Var(v) => {
                let read = self.read.entry(v).or_default();
                *read = read.or(how);
            }
            MicroExpr::Load { addr, bits, .. } => {
                if let (Some(at), 32 | 64) = (stated(addr), *bits) {
                    self.constants.push((at, *bits));
                }
                self.expr(addr, ReadAs::INTEGER);
            }
            MicroExpr::AddrOf(inner) => self.expr(inner, ReadAs::INTEGER),
            // Bits taken apart and put together: the sign of a `double` is cleared with
            // an `and`, so this says nothing of what the operands are.
            MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, l, r) => {
                self.expr(l, ReadAs::default());
                self.expr(r, ReadAs::default());
            }
            MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => {
                self.expr(l, ReadAs::INTEGER);
                self.expr(r, ReadAs::INTEGER);
            }
            // `movd xmm0, eax`: all that the operation reads is in it.
            MicroExpr::Cast { expr: inner, bits, .. } if how.width().is_some_and(|read| read <= *bits) => self.expr(inner, how),
            MicroExpr::Unary(_, inner) | MicroExpr::Cast { expr: inner, .. } => self.expr(inner, ReadAs::default()),
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, ReadAs::default());
                self.expr(a, how);
                self.expr(b, how);
            }
            MicroExpr::Call { target, args } => self.call(target, args),
            MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }

    fn call(&mut self, target: &'a CallTarget, args: &'a [MicroExpr]) {
        let how = match target {
            CallTarget::Intrinsic(name) => match operand_bits(name) {
                Some(bits) => ReadAs::floating(bits),
                // A packed integer operation: `paddd`, `vpcmpeqq`.
                None if name.trim_start_matches('_').trim_start_matches('v').starts_with('p') => ReadAs::INTEGER,
                None => ReadAs::default(),
            },
            CallTarget::Indirect(e) => {
                self.expr(e, ReadAs::INTEGER);
                ReadAs::default()
            }
            CallTarget::Direct { .. } => ReadAs::default(),
        };
        for a in args {
            self.expr(a, how);
        }
    }

    /// Each variable's one floating-point width, with what reads its copies.
    fn settle(mut self) -> HashMap<String, Bits> {
        // Marks are only ever added, three to a variable, so this ends.
        loop {
            let mut changed = false;
            for &(from, to) in &self.copies {
                let read = self.read.get(to).copied().unwrap_or_default();
                let had = self.read.get(from).copied().unwrap_or_default();
                if had.or(read) != had {
                    self.read.insert(from, had.or(read));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        self.read.into_iter().filter_map(|(v, how)| Some((v.to_string(), how.width()?))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bits are IEEE 754's, the text what C reads back to them. The expected texts are
    /// Python's shortest digits for the same bytes, each with a point.
    #[test]
    fn a_constant_prints_as_digits_that_read_back_to_its_bits() {
        for (bits, text) in [
            (0x3fe0_0000_0000_0000u64, "0.5"),
            (0x3fb9_9999_9999_999a, "0.1"),
            (0x406f_e000_0000_0000, "255.0"),
            (0x8000_0000_0000_0000, "-0.0"),
            (0x0000_0000_0000_0001, "5.0e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e308"),
            (0x7ff0_0000_0000_0000, "__double_bits(0x7ff0000000000000)"),
            (0x7ff8_0000_0000_0001, "__double_bits(0x7ff8000000000001)"),
        ] {
            assert_eq!(literal(&bits.to_le_bytes()).as_deref(), Some(text), "{bits:#x}");
        }
        for (bits, text) in [
            (0x3dcc_cccdu32, "0.1f"),
            (0x437f_0000, "255.0f"),
            (0x7149_f2ca, "1.0e30f"),
            (0x0000_0001, "1.0e-45f"),
            (0xff80_0000, "__float_bits(0xff800000)"),
            (0x7fc0_0123, "__float_bits(0x7fc00123)"),
        ] {
            assert_eq!(literal(&bits.to_le_bytes()).as_deref(), Some(text), "{bits:#x}");
        }
        // The digits of every width of exponent read back whole.
        for i in 0..200_000u64 {
            let bits = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let text = literal(&bits.to_le_bytes()).expect("eight bytes");
            assert!(text.starts_with("__") || (text.contains('.') && text.parse::<f64>().expect("a number").to_bits() == bits), "{bits:#x}: {text}");
            let text = literal(&(bits as u32).to_le_bytes()).expect("four bytes");
            assert!(text.starts_with("__") || text.trim_end_matches('f').parse::<f32>().expect("a number").to_bits() == bits as u32, "{:#x}: {text}", bits as u32);
        }
    }

    /// What an operation reads is its operand type, which the end of its name is not:
    /// `cvtss2sd` reads a `float`, `pabsd` an integer, `movsd` nothing but bits.
    #[test]
    fn an_operand_is_as_wide_as_the_operation_reads_it() {
        for (name, bits) in [
            ("__mulsd", Some(64)),
            ("__vaddps", Some(32)),
            ("__vfmadd213sd", Some(64)),
            ("__vfnmsubss", Some(32)),
            ("__fcmp_ule_ss", Some(32)),
            ("__cvtss2sd", Some(32)),
            ("__cvttsd2si32", Some(64)),
            ("__vcvtps2pd", Some(32)),
            ("__cvtsi2sd", None),
            ("__cvtdq2pd", None),
            ("__pabsd", None),
            ("__vpmaxsd", None),
            ("__movsd", None),
            ("__unpcklps", None),
            ("__sd", None),
            ("strlen", None),
        ] {
            assert_eq!(operand_bits(name), bits, "{name}");
        }
    }
}
