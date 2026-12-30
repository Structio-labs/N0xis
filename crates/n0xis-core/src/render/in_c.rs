//! What C computes the printed text in, where the machine computes in a whole register.
//!
//! C computes in the type of the operands, and in no less than an `int`. A register is 64 bits
//! whatever was put into it, so the text says that width wherever C would take another. The
//! printer asks here which operand to cast, and [`TypeInC::of`] answers for the text as it is
//! printed then, casts and all.
use n0xis_arch::{BinOp, Bits, MicroExpr};

use super::{is_condition, min_max_idiom};

/// The type of a text in C.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct TypeInC {
    pub bits: Bits,
    pub signed: bool,
}

/// One operand and its type.
#[derive(Clone, Copy)]
pub(super) struct Side<'e> {
    pub e: &'e MicroExpr,
    pub c: TypeInC,
}

const INT: TypeInC = TypeInC { bits: 32, signed: true };

impl TypeInC {
    /// A constant that fits is an `int`, as is a condition and anything narrower than one.
    pub(super) fn of(e: &MicroExpr, word: Bits) -> Self {
        let whole = |signed| TypeInC { bits: word, signed };
        let side = |e| Side::of(e, word);
        match e {
            MicroExpr::Const { value: -0x7fff_ffff..=0x7fff_ffff, .. } => INT,
            MicroExpr::Const { value: 0..=0xffff_ffff, .. } => TypeInC { bits: 32, signed: false },
            MicroExpr::Const { value, .. } => whole(*value <= i128::from(i64::MAX)),
            MicroExpr::Cast { bits, .. } | MicroExpr::Load { bits, .. } if *bits < 32 => INT,
            MicroExpr::Cast { signed, bits, .. } | MicroExpr::Load { signed, bits, .. } => TypeInC { bits: *bits, signed: *signed },
            MicroExpr::Unary(_, v) => {
                let v = side(v);
                if turned_at_word(&v, word) { v.widened(word) } else { v.c }
            }
            MicroExpr::Binary(op @ (BinOp::Shr | BinOp::Sar), l, r) => {
                let l = side(l);
                if shift_says_its_type(*op, &l, r, word) { whole(*op == BinOp::Sar) } else { l.c }
            }
            MicroExpr::Binary(BinOp::Shl, l, _) if word > 32 && matches!(l.as_ref(), MicroExpr::Const { .. }) => whole(false),
            MicroExpr::Binary(BinOp::Shl, l, r) => {
                let l = side(l);
                if shifted_at_word(&l, r, word) { l.widened(word) } else { l.c }
            }
            MicroExpr::Binary(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul), l, r) => {
                let (l, r) = (side(l), side(r));
                let (wide_l, wide_r) = summed_at_word(*op, &l, &r, word);
                let of = |s: Side, wide| if wide { s.widened(word) } else { s.c };
                of(l, wide_l).with(of(r, wide_r))
            }
            MicroExpr::Binary(BinOp::SDiv | BinOp::SMod, l, r) => {
                let of = |e| if ordered_as_it_is(e) { Self::of(e, word) } else { whole(true) };
                of(l).with(of(r))
            }
            MicroExpr::Binary(BinOp::UDiv | BinOp::UMod, l, r) => {
                let of = |e| if divided_as_it_is(e) { Self::of(e, word) } else { whole(false) };
                of(l).with(of(r))
            }
            MicroExpr::Select { cond, a, b } if min_max_idiom(cond, a, b).is_some() => whole(false),
            MicroExpr::Binary(BinOp::Or | BinOp::Xor, a, b) | MicroExpr::Select { a, b, .. } => {
                let (a, b) = (side(a), side(b));
                if of_two_kinds(&a, &b, word) { whole(true) } else { a.c.with(b.c) }
            }
            // Before a condition: two of them joined are an `int` this way too.
            MicroExpr::Binary(BinOp::And, a, b) => Self::of(a, word).with(Self::of(b, word)),
            MicroExpr::AddrOf(inner) if matches!(inner.as_ref(), MicroExpr::Binary(..) | MicroExpr::Unary(..) | MicroExpr::Cast { .. }) => Self::of(inner, word),
            MicroExpr::Unknown(_) => whole(false),
            _ if is_condition(e) => INT,
            _ => whole(false),
        }
    }

    /// Of an operation on this and another.
    fn with(self, other: Self) -> Self {
        let bits = self.bits.max(other.bits);
        TypeInC { bits, signed: (self.signed || self.bits < bits) && (other.signed || other.bits < bits) }
    }
}

impl<'e> Side<'e> {
    pub(super) fn of(e: &'e MicroExpr, word: Bits) -> Self {
        Side { e, c: TypeInC::of(e, word) }
    }

    /// Its type cast to the word as C reads it: with its sign or without.
    pub(super) fn widened(&self, word: Bits) -> TypeInC {
        TypeInC { bits: word, signed: self.c.signed && at_most(self.e).is_none() }
    }
}

/// Does C give this operand fewer bits than a register has, by the cast or the
/// load it is printed with?
pub(super) fn narrower_than(e: &MicroExpr, word: Bits) -> Option<bool> {
    match e {
        MicroExpr::Cast { signed, bits, .. } | MicroExpr::Load { signed, bits, .. } if *bits < word => Some(*signed),
        _ => None,
    }
}

/// The greatest `e` can be, where a mask or a width says so.
fn at_most(e: &MicroExpr) -> Option<i128> {
    match e {
        MicroExpr::Const { value, .. } => Some(*value).filter(|v| *v >= 0),
        MicroExpr::Load { signed: false, bits, .. } if *bits <= 32 => Some((1 << bits) - 1),
        MicroExpr::Cast { signed: false, bits, expr } if *bits <= 32 => Some(at_most(expr).unwrap_or(i128::MAX).min((1 << bits) - 1)),
        MicroExpr::Binary(BinOp::And, l, r) => at_most(l).into_iter().chain(at_most(r)).min(),
        MicroExpr::Binary(BinOp::Add, l, r) => at_most(l)?.checked_add(at_most(r)?).filter(|most| *most < 1 << 63),
        MicroExpr::Binary(BinOp::Shr, l, by) => match by.as_ref() {
            MicroExpr::Const { value: by @ 0..64, .. } => Some(at_most(l)? >> by),
            _ => at_most(l),
        },
        MicroExpr::Unknown(_) => None,
        _ if is_condition(e) => Some(1),
        _ => None,
    }
}

/// `((uint32_t)a & (uint32_t)b) << 8` is computed by C in 32 bits, and by the machine in 64.
/// What fits an `int` whatever the values are is the same in both.
fn loses_bits(op: BinOp, l: &Side, r: &Side, word: Bits) -> bool {
    let result = match (op, at_most(l.e), at_most(r.e)) {
        (BinOp::Add, Some(a), Some(b)) => a.checked_add(b),
        (BinOp::Mul, Some(a), Some(b)) => a.checked_mul(b),
        (BinOp::Sub, Some(a), Some(b)) if l.c.signed && r.c.signed => Some(a.max(b)),
        _ => None,
    };
    l.c.bits.max(r.c.bits) < word && !result.is_some_and(|most| most <= 0x7fff_ffff)
}

/// Which operand of a sum, a difference or a product is cast to the word: C's conversions
/// give the operation the width of its widest operand, so one at the register's width is
/// enough (a variable holds one), and a constant has none to give.
pub(super) fn summed_at_word(op: BinOp, l: &Side, r: &Side, word: Bits) -> (bool, bool) {
    let constant = |s: &Side| matches!(s.e, MicroExpr::Const { .. });
    let by_a_cast = match (narrower_than(l.e, word).is_some(), narrower_than(r.e, word).is_some()) {
        (true, true) => (true, false),
        (true, false) => (constant(r), false),
        (false, true) => (false, constant(l)),
        (false, false) => (false, false),
    };
    if by_a_cast == (false, false) && loses_bits(op, l, r, word) { (!constant(l), constant(l)) } else { by_a_cast }
}

/// Is what `-` or `~` turns cast to the word? `-(x / 3)` of an `uint32_t` is one of 32 bits to
/// C, and has all its high ones to the machine. An `int` keeps its sign when C widens it.
pub(super) fn turned_at_word(v: &Side, word: Bits) -> bool {
    let an_int = v.c.signed && (at_most(v.e).is_some() || matches!(v.e, MicroExpr::Const { .. }));
    narrower_than(v.e, word).is_some() || v.c.bits < word && !an_int
}

/// Is what `<<` shifts cast to the word? `1 << 40` of a register is 2 to the 40th.
pub(super) fn shifted_at_word(l: &Side, by: &MicroExpr, word: Bits) -> bool {
    let result = match (at_most(l.e), at_most(by)) {
        (Some(a), Some(by)) if by < 32 => a.checked_mul(1 << by),
        _ => None,
    };
    narrower_than(l.e, word).is_some() || l.c.bits < word && !result.is_some_and(|most| most <= 0x7fff_ffff)
}

/// `>>` is arithmetic or logical by the type of what it shifts. Is a cast needed to say which,
/// and of how many bits? `4 >> cl` of a register is 0 where `cl` is 40, and a shift of 32 bits
/// by 40 is one by 8 or whatever the compiler makes of it. And `-1` is as signed as an `int`
/// is, whatever the shift.
///
/// `sar rcx,0x3f; shr rcx,0x3d` is what is added to a negative number divided by eight: the
/// first of the two makes it signed to C, and the second is no arithmetic one.
pub(super) fn shift_says_its_type(op: BinOp, l: &Side, by: &MicroExpr, word: Bits) -> bool {
    let signed_already = match l.e {
        MicroExpr::Cast { signed, .. } | MicroExpr::Load { signed, .. } => *signed,
        _ => l.c.signed && at_most(l.e).is_none(),
    };
    let in_fewer_bits = word > 32 && (matches!(l.e, MicroExpr::Const { value, .. } if *value < 0) || l.c.bits < word && !is_less_than_32(by));
    signed_already != (op == BinOp::Sar) || in_fewer_bits
}

/// Does a number or a mask say so?
pub(super) fn is_less_than_32(e: &MicroExpr) -> bool {
    let small = |e: &MicroExpr| matches!(e, MicroExpr::Const { value: 0..32, .. });
    match e {
        MicroExpr::Binary(BinOp::And, l, r) => small(l) || small(r),
        // A cast to a byte or more keeps such a number, and makes none of a larger one.
        MicroExpr::Cast { bits, expr, .. } => *bits >= 8 && is_less_than_32(expr),
        _ => small(e),
    }
}

/// A value the machine extended by its sign and one it extended by zeros, both in fewer bits to
/// C than to the machine: C would take the first for unsigned.
pub(super) fn of_two_kinds(l: &Side, r: &Side, word: Bits) -> bool {
    let signed = if l.c.signed { l } else { r };
    l.c.signed != r.c.signed && l.c.bits.max(r.c.bits) < word && at_most(signed.e).is_none()
}

/// Which side of `l op r`, an equality or an unsigned order, says the word's width. C compares
/// in the type of the two: a value extended by its sign beside one of 32 bits extended by zeros
/// loses its high half there, and two that are both signed to it are ordered by their signs.
pub(super) fn compared_at_word(op: BinOp, l: &Side, r: &Side, word: Bits) -> (bool, bool) {
    if of_two_kinds(l, r, word) {
        // `cmp edi, -1` holds the literal in 32 bits, and C makes it an `uint32_t` too.
        let in_32_bits = |s: &Side| matches!(s.e, MicroExpr::Const { bits: 32, .. });
        return (l.c.signed && !in_32_bits(l), r.c.signed && !in_32_bits(r));
    }
    let by_the_sign = l.c.with(r.c).signed && !(at_most(l.e).is_some() && at_most(r.e).is_some());
    let unsigned_order = matches!(op, BinOp::Ult | BinOp::Ule | BinOp::Ugt | BinOp::Uge);
    let left = !matches!(l.e, MicroExpr::Const { .. });
    (unsigned_order && by_the_sign && left, unsigned_order && by_the_sign && !left)
}

/// Is `e` a side of a signed comparison or division as it stands: signed already, or what C
/// makes an `int` of (a literal, a byte)? 32 bits extended by zeros are no negative number.
pub(super) fn ordered_as_it_is(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Cast { signed, bits, .. } | MicroExpr::Load { signed, bits, .. } => *signed || *bits < 32,
        MicroExpr::Const { value, .. } => (-0x8000_0000..=0x7fff_ffff).contains(value),
        _ => false,
    }
}

/// [`ordered_as_it_is`]'s twin for an unsigned division.
pub(super) fn divided_as_it_is(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Cast { signed, .. } | MicroExpr::Load { signed, .. } => !signed,
        MicroExpr::Const { value, .. } => (0..=0x7fff_ffff).contains(value),
        _ => false,
    }
}
