// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What of a body is a floating-point number.
//!
//! `movsd xmm0, [rdi]` copies 64 bits, and the body said so: `*(uint64_t*)rdi`, which to C
//! is an integer, and `xmm0 > *(uint64_t*)rdi` a comparison with one. The access says
//! `double` where something in the body does: the value is an operand of `mulsd`, or goes
//! back from a function whose line says `double`, or an operation of this kind made it.
//! The copy alone does not say it, for compilers move two `float`s, or eight bytes of a
//! structure, with the same `movsd`; and such a one stays as it is.
//!
//! It is decided here, once for all of the lines, and not where a load is lifted: what a
//! `movsd` moves is known from what reads it, some lines or a branch away. The printer has
//! one question, whether this value is a number, and [`Numbers`] answers it.
//!
//! A number whose bytes can only ever be these ([`n0xis_sources::StatedImage::constant_bytes`])
//! is printed as its value, where an address was a reader had to open to see `0.5`.

use std::collections::{HashMap, HashSet};

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;
use n0xis_sources::StatedImage;

use crate::render::RenderNames;
use crate::ssa::SsaBlock;
use crate::typeinfer::{LocalVar, TypeArtifact};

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

/// Behind the width, where that is only how much was loaded ([`Reading::said`]).
const AS_LOADED: &str = "loaded";

/// A value read as a floating-point number of `bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reading {
    pub bits: Bits,
    /// What reads it is a reader of such numbers. Without this it is a guess by how much was
    /// loaded, and two `float`s of one structure are as much as a `double`.
    pub said: bool,
}

impl Reading {
    pub(crate) fn said(bits: Bits) -> Self {
        Reading { bits, said: true }
    }

    pub(crate) fn as_loaded(bits: Bits) -> Self {
        Reading { bits, said: false }
    }

    /// How the intrinsic `name` reads its operands, where it reads such numbers.
    pub(crate) fn by(name: &str) -> Option<Self> {
        Some(Reading { bits: operand_bits(name)?, said: name.strip_prefix(PASSED).is_none_or(|how| how.split('_').nth(1) != Some(AS_LOADED)) })
    }
}

/// `e`, passed to a parameter that is read so, where that is known. `reg` is where it is
/// passed, if the callee does not say what it takes: a reader has no other line to see it in.
pub(crate) fn passed_as(e: MicroExpr, reading: Option<Reading>, reg: Option<&str>) -> MicroExpr {
    let (width, said) = match (&e, reading) {
        (MicroExpr::Unknown(_), _) => return e,
        (_, Some(Reading { bits: 32, said })) => ("ss", said),
        (_, Some(Reading { bits: 64, said })) => ("sd", said),
        _ => return e,
    };
    let how = [Some(width), (!said).then_some(AS_LOADED), reg].into_iter().flatten().collect::<Vec<_>>().join("_");
    MicroExpr::Call { target: CallTarget::Intrinsic(format!("{PASSED}{how}")), args: vec![e] }
}

/// The register [`passed_as`] says.
pub(crate) fn passed_where(name: &str) -> Option<&str> {
    name.strip_prefix(PASSED)?.split('_').skip(1).find(|how| *how != AS_LOADED)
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

/// The same where it is one number, and not each lane of a vector one.
fn scalar_result_bits(name: &str) -> Option<Bits> {
    result_bits(name).filter(|_| name.ends_with("sd") || name.ends_with("ss"))
}

/// Whether the intrinsic `name` gives a floating-point number.
fn gives_a_number(name: &str) -> bool {
    match conversion(name) {
        Some((_, to)) => matches!(to, "sd" | "ss" | "pd" | "ps"),
        None => !name.starts_with("__fcmp_") && operand_bits(name).is_some(),
    }
}

/// What a mask does to the sign of a number and to nothing else of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sign {
    /// `andpd xmm0,[0x7fffffffffffffff]`: `fabs(x)`.
    Cleared,
    /// `xorpd xmm0,[0x8000000000000000]`: `-x`.
    Turned,
}

impl Sign {
    /// By the first bytes of the mask, and how wide the number is: the masks of the two widths
    /// differ in them.
    fn of(op: BinOp, mask: [u8; 8]) -> Option<(Sign, Bits)> {
        let whole = u64::from_le_bytes(mask);
        match (op, whole, whole as u32) {
            (BinOp::And, 0x7fff_ffff_ffff_ffff, _) => Some((Sign::Cleared, 64)),
            (BinOp::And, _, 0x7fff_ffff) => Some((Sign::Cleared, 32)),
            (BinOp::Xor, 0x8000_0000_0000_0000, _) => Some((Sign::Turned, 64)),
            (BinOp::Xor, _, 0x8000_0000) => Some((Sign::Turned, 32)),
            _ => None,
        }
    }
}

/// The two sides of `e`, bits of a vector register taken off or turned by a constant of the
/// image: what they are taken of, and where the constant is. `and rax,[mask]` reads eight bytes.
fn masked(e: &MicroExpr) -> Option<(BinOp, &MicroExpr, u64)> {
    let MicroExpr::Binary(op @ (BinOp::And | BinOp::Xor), l, r) = e else { return None };
    let mask = |e: &MicroExpr| if let MicroExpr::Load { addr, bits: 128.., .. } = e { stated(addr) } else { None };
    mask(r).map(|at| (*op, l.as_ref(), at)).or_else(|| mask(l).map(|at| (*op, r.as_ref(), at)))
}

/// How wide a number the parameter `entry` is, by the mask that takes off its sign or turns
/// it: `p[1] = -x;` does nothing else with a `float`.
pub(crate) fn signed_param_bits(blocks: &[SsaBlock], entry: &str, image: &dyn StatedImage) -> Option<Bits> {
    // `copysign` keeps of one of its two numbers the sign alone.
    fn by(op: BinOp, mask: [u8; 8]) -> Option<Bits> {
        Sign::of(op, mask).or_else(|| Sign::of(BinOp::Xor, mask)).map(|(_, bits)| bits)
    }
    fn find(e: &MicroExpr, entry: &str, image: &dyn StatedImage) -> Option<Bits> {
        let of_it = |(op, of, at): (BinOp, &MicroExpr, u64)| match of {
            MicroExpr::Var(v) if v == entry => by(op, image.constant_bytes(Va(at), 8)?.try_into().ok()?),
            _ => None,
        };
        masked(e).and_then(of_it).or_else(|| crate::typeinfer::expr_children(e).find_map(|c| find(c, entry, image)))
    }
    blocks.iter().flat_map(|b| b.stmts.iter().flat_map(|s| crate::optimize::stmt_read_exprs(&s.stmt)).chain(&b.condition)).find_map(|e| find(e, entry, image))
}

/// What the body takes a value for, one mark per kind of reader or of maker.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct TakenFor {
    float: bool,
    double: bool,
    /// A number of another kind: summed, compared or gone through as an integer.
    integer: bool,
    /// One of the marks is no guess ([`Reading::said`]).
    said: bool,
}

impl TakenFor {
    fn or(self, other: Self) -> Self {
        TakenFor { float: self.float || other.float, double: self.double || other.double, integer: self.integer || other.integer, said: self.said || other.said }
    }

    /// The one floating-point width everything that says a kind agrees on.
    fn width(self) -> Option<Bits> {
        match self {
            TakenFor { float: true, double: false, integer: false, .. } => Some(32),
            TakenFor { float: false, double: true, integer: false, .. } => Some(64),
            _ => None,
        }
    }

    fn floating(Reading { bits, said }: Reading) -> Self {
        TakenFor { float: bits == 32, double: bits == 64, integer: false, said }
    }

    /// By what a type says: a floating-point number of so many bits, or none.
    fn typed(bits: Option<Bits>) -> Self {
        bits.map_or(Self::INTEGER, |bits| Self::floating(Reading::said(bits)))
    }

    const INTEGER: Self = TakenFor { float: false, double: false, integer: true, said: true };
}

/// What holds a value from one line to another.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Holder<'a> {
    Var(&'a str),
    /// So many bits of the frame from this offset.
    Slot(i64, Bits),
}

/// What is known of a body beside its lines.
pub(crate) struct Around<'a> {
    /// What its first line and its declarations say.
    pub types: &'a TypeArtifact,
    /// Which slot of the frame an address is of.
    pub names: &'a RenderNames,
    /// How wide the number is that a function it calls returns, where it returns one.
    pub given_by: &'a dyn Fn(&CallTarget) -> Option<Bits>,
    /// The image, where it states its bytes.
    pub image: Option<&'a dyn StatedImage>,
}

/// The floating-point numbers of a body, as the renderer asks for them.
#[derive(Default)]
pub struct Numbers {
    /// The variables that are such a number to all of the body, with the width.
    vars: HashMap<String, Bits>,
    /// The same of the slots of the frame, by offset and width.
    slots: HashSet<(i64, Bits)>,
    /// The variables that are one by a guess ([`Reading::said`]): enough to print a constant.
    guessed: HashMap<String, Bits>,
    /// The variables an operation made, and whether it made an integer.
    made: HashMap<String, bool>,
    /// The functions called that return one.
    given_by: Vec<(CallTarget, Bits)>,
    /// How wide the number is that the function returns, where its line says it is one.
    returned: Option<Bits>,
    /// The text of each constant, by its address and width.
    text: HashMap<(u64, Bits), String>,
    /// The first bytes of each constant that takes bits off something or turns them.
    masks: HashMap<u64, [u8; 8]>,
}

impl Numbers {
    pub(crate) fn of(block_sets: &[&[SsaBlock]], around: &Around) -> Self {
        let signature = &around.types.signature;
        let returned = signature.ret.ctype().and_then(|ty| width_of(ty.name.as_deref()));
        let entries: Vec<(String, Option<Bits>)> = signature.entries().map(|(entry, p)| (entry, width_of(p.ty.name.as_deref()))).collect();
        let mut walk = Walk { taken: HashMap::new(), made: HashMap::new(), copies: Vec::new(), joins: HashMap::new(), read: HashSet::new(), constants: Vec::new(), masks: HashMap::new(), given_by: Vec::new(), returned, around };
        for (entry, bits) in &entries {
            walk.makes(Holder::Var(entry), TakenFor::typed(*bits));
        }
        for l in around.types.locals.iter().filter(|l| l.type_override.is_some()) {
            walk.makes(Holder::Slot(l.offset, l.size_bits), TakenFor::typed(width_of(l.type_override.as_deref())));
        }
        for b in block_sets.iter().flat_map(|blocks| blocks.iter()) {
            walk.block(b);
        }
        let text = |&(at, bits): &(u64, Bits)| Some(((at, bits), literal(&around.image?.constant_bytes(Va(at), bits as usize / 8)?)?));
        let text = walk.constants.iter().filter_map(text).collect();
        let masks = std::mem::take(&mut walk.masks);
        Numbers { text, masks, returned, ..walk.settle() }
    }

    /// `name` holds what `of` does, and is no version of the body.
    pub(crate) fn kept(&mut self, name: &str, of: &str) {
        for map in [&mut self.vars, &mut self.guessed] {
            if let Some(bits) = map.get(of).copied() {
                map.insert(name.to_string(), bits);
            }
        }
        if let Some(made) = self.made.get(of).copied() {
            self.made.insert(name.to_string(), made);
        }
    }

    /// Versions that print as one name are one variable to C. Where an operation made an integer
    /// of one of them that is what the variable is, unless one made it the number.
    pub(crate) fn printed_as(&mut self, shown: &HashMap<String, String>) {
        let integers: HashSet<&String> = self.made.iter().filter(|(_, integer)| **integer).filter_map(|(v, _)| shown.get(v)).collect();
        let is_a_number = |v: &String| self.made.contains_key(v) || !shown.get(v).is_some_and(|name| integers.contains(name));
        self.vars.retain(|v, _| is_a_number(v));
        self.guessed.retain(|v, _| is_a_number(v));
    }

    /// Declare each slot that is a number as one.
    pub(crate) fn declare(&self, locals: &mut [LocalVar]) {
        for l in locals.iter_mut().filter(|l| l.elements.is_none()) {
            l.floating = self.slots.contains(&(l.offset, l.size_bits));
        }
    }

    /// How the value given to `var` is read.
    pub(crate) fn given_to(&self, var: &str) -> Option<Reading> {
        self.vars.get(var).map(|bits| Reading::said(*bits)).or_else(|| self.guessed.get(var).map(|bits| Reading::as_loaded(*bits)))
    }

    /// How the function's caller reads what it returns.
    pub(crate) fn returned(&self) -> Option<Reading> {
        self.returned.map(Reading::said)
    }

    /// How the `bits` stored at `addr` are read, where they are such a number: what made
    /// `value` makes one, or the slot is declared as one.
    pub(crate) fn stored(&self, addr: &MicroExpr, value: &MicroExpr, bits: Bits, names: &RenderNames) -> Option<Reading> {
        let in_a_number = || names.slot_at(addr).is_some_and(|at| self.slots.contains(&(at, bits)));
        (self.made(value, names) == Some(bits) || in_a_number()).then_some(Reading::said(bits))
    }

    /// How wide the number `e` is, by what made it: an operation, a function called, or a
    /// variable that is one.
    fn made(&self, e: &MicroExpr, names: &RenderNames) -> Option<Bits> {
        match e {
            MicroExpr::Var(v) => self.vars.get(v).copied(),
            MicroExpr::Load { addr, bits, .. } => names.slot_at(addr).filter(|at| self.slots.contains(&(*at, *bits))).map(|_| *bits),
            MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => scalar_result_bits(name),
            MicroExpr::Call { target, .. } => self.given_by.iter().find(|(t, _)| t == target).map(|(_, bits)| *bits),
            MicroExpr::Select { a, b, .. } => {
                let ways = [(a, self.made(a, names)), (b, self.made(b, names))];
                let bits = ways.iter().find_map(|(_, made)| *made)?;
                ways.iter().all(|(way, made)| made.map_or_else(|| may_be(way, bits), |made| made == bits)).then_some(bits)
            }
            // All of the number is in it.
            MicroExpr::Cast { expr, bits, .. } => self.made(expr, names).filter(|made| made <= bits),
            MicroExpr::Binary(..) => self.signed(e, names).map(|(_, bits, _)| bits),
            _ => None,
        }
    }

    /// The number `e` is but for its sign, which is all that a mask takes off or turns.
    pub(crate) fn signed<'e>(&self, e: &'e MicroExpr, names: &RenderNames) -> Option<(Sign, Bits, &'e MicroExpr)> {
        let (op, of, at) = masked(e)?;
        let (sign, bits) = Sign::of(op, *self.masks.get(&at)?)?;
        self.shows(of, Reading::said(bits), names).then_some((sign, bits, of))
    }

    /// Whether C takes the text of `e` for a number of so many bits: it shows one, is given as
    /// one, or is zero.
    pub(crate) fn is_one(&self, e: &MicroExpr, reading: Reading, names: &RenderNames) -> bool {
        matches!(e, MicroExpr::Const { value: 0, .. }) || self.shows(e, reading, names) || self.made(e, names) == Some(reading.bits)
    }

    /// The number under a cast that keeps all of it, which C would convert: `movd` is a
    /// move to the machine.
    pub(crate) fn under_a_cast<'e>(&self, e: &'e MicroExpr, reading: Reading, names: &RenderNames) -> Option<&'e MicroExpr> {
        let MicroExpr::Cast { expr, bits: kept, .. } = e else { return None };
        let number = matches!(expr.as_ref(), MicroExpr::Load { bits, .. } if *bits == reading.bits) || self.made(expr, names) == Some(reading.bits);
        (reading.said && *kept >= reading.bits && number).then_some(expr)
    }

    /// Whether `e`, read as a floating-point number, prints as something a reader takes for
    /// one: a vector register, the result of a floating operation, a number with a point, an
    /// access that says so. `rdi > rsi` orders two integers, whatever was asked of them.
    pub(crate) fn shows(&self, e: &MicroExpr, reading: Reading, names: &RenderNames) -> bool {
        let shows = |e| self.shows(e, reading, names);
        match e {
            MicroExpr::Var(v) => in_a_vector_register(v),
            MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => gives_a_number(name),
            // Bits are an integer to C, whatever they were taken of.
            MicroExpr::Binary(..) => self.signed(e, names).is_some_and(|(_, bits, _)| bits == reading.bits),
            MicroExpr::Select { a, b, .. } => (shows(a) || shows(b)) && self.is_one(a, reading, names) && self.is_one(b, reading, names),
            MicroExpr::Load { bits, .. } if reading.said && *bits == reading.bits => true,
            _ => self.constant(e, reading.bits).is_some() || self.under_a_cast(e, reading, names).is_some_and(shows),
        }
    }

    /// `e` as a number of `bits`, where it is a constant read as one.
    pub(crate) fn constant(&self, e: &MicroExpr, bits: Bits) -> Option<String> {
        match e {
            MicroExpr::Load { addr, bits: read, .. } if *read == bits => self.text.get(&(stated(addr)?, bits)).cloned(),
            // A constant built in a general register and moved over. Zero reads the same
            // either way.
            MicroExpr::Const { value, bits: wide } if *wide == bits && *value != 0 => literal(&value.to_le_bytes()[..bits as usize / 8]),
            // Made wider, or cut to what is read of it: the same number.
            MicroExpr::Cast { expr, bits: kept, .. } if *kept >= bits => self.constant(expr, bits),
            _ => None,
        }
    }
}

/// The width of the number a type is, by the name C has for it.
fn width_of(ty: Option<&str>) -> Option<Bits> {
    match ty?.trim() {
        "double" => Some(64),
        "float" => Some(32),
        _ => None,
    }
}

fn in_a_vector_register(var: &str) -> bool {
    ["xmm", "ymm", "zmm"].iter().any(|file| var.starts_with(file))
}

/// Whether `e`, that nothing says is a number of `bits`, reads as one beside one: bits that
/// were loaded or are in a vector register, and a constant that prints as a number. Zero
/// is the same as an integer.
fn may_be(e: &MicroExpr, bits: Bits) -> bool {
    match e {
        MicroExpr::Load { bits: wide, .. } => *wide == bits,
        MicroExpr::Const { value, bits: wide } => *value == 0 || *wide == bits,
        MicroExpr::Var(v) => in_a_vector_register(v),
        _ => false,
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

/// Every reader and every maker of every value of a body.
struct Walk<'a> {
    /// By what reads it.
    taken: HashMap<Holder<'a>, TakenFor>,
    /// By what makes it.
    made: HashMap<Holder<'a>, TakenFor>,
    /// `(from, to)`: the value of `from` is the value of `to`.
    copies: Vec<(Holder<'a>, Holder<'a>)>,
    /// What a version made where ways meet is on each of them. It is a copy of those only
    /// where it is read: a register holds one value after another, and ways meet after both.
    joins: HashMap<&'a str, Vec<&'a str>>,
    read: HashSet<&'a str>,
    constants: Vec<(u64, Bits)>,
    /// See [`Numbers::masks`].
    masks: HashMap<u64, [u8; 8]>,
    given_by: Vec<(&'a CallTarget, Option<Bits>)>,
    returned: Option<Bits>,
    around: &'a Around<'a>,
}

impl<'a> Walk<'a> {
    fn block(&mut self, b: &'a SsaBlock) {
        for phi in &b.phis {
            self.joins.entry(&phi.dst).or_default().extend(phi.inputs.iter().map(|i| i.value.as_str()));
        }
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { dst, value } => self.copied(value, Holder::Var(dst)),
                MicroStmt::Store { addr, value, bits } => {
                    self.expr(addr, TakenFor::INTEGER);
                    match self.around.names.slot_at(addr) {
                        Some(at) => self.copied(value, Holder::Slot(at, *bits)),
                        None => self.expr(value, TakenFor::default()),
                    }
                }
                MicroStmt::Call { target, args, ret } => {
                    self.call(target, args);
                    // One that is left in the integer register is not that number.
                    if let Some(ret) = ret.as_deref().filter(|ret| in_a_vector_register(ret)) {
                        self.made_by(target, Holder::Var(ret));
                    }
                }
                MicroStmt::Return(Some(e)) => self.expr(e, self.returned.map_or(TakenFor::default(), |bits| TakenFor::floating(Reading::said(bits)))),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            self.expr(c, TakenFor::default());
        }
    }

    /// What holds the value `e` reads, where it does nothing but read it.
    fn holder(&self, e: &'a MicroExpr) -> Option<Holder<'a>> {
        match e {
            MicroExpr::Var(v) => Some(Holder::Var(v)),
            MicroExpr::Load { addr, bits, .. } => self.around.names.slot_at(addr).map(|at| Holder::Slot(at, *bits)),
            _ => None,
        }
    }

    /// `dst = value`: what reads `dst` reads whatever `value` picks unchanged.
    fn copied(&mut self, value: &'a MicroExpr, dst: Holder<'a>) {
        if let Some(from) = self.holder(value) {
            self.copies.push((from, dst));
            self.reads(from);
        }
        match value {
            MicroExpr::Var(_) => {}
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, TakenFor::default());
                self.copied(a, dst);
                self.copied(b, dst);
            }
            _ => {
                self.expr(value, TakenFor::default());
                match value {
                    MicroExpr::Call { target, .. } => self.made_by(target, dst),
                    MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, ..) => {
                        if let Some((_, bits, _)) = self.signed(value) {
                            self.makes(dst, TakenFor::floating(Reading::said(bits)));
                        }
                    }
                    MicroExpr::Binary(..) | MicroExpr::Unary(..) | MicroExpr::AddrOf(_) => self.makes(dst, TakenFor::INTEGER),
                    _ => {}
                }
            }
        }
    }

    /// See [`Numbers::signed`].
    fn signed(&mut self, e: &'a MicroExpr) -> Option<(Sign, Bits, &'a MicroExpr)> {
        let (op, of, at) = masked(e)?;
        let mask = match self.masks.get(&at) {
            Some(mask) => *mask,
            None => {
                let mask = self.around.image?.constant_bytes(Va(at), 8)?.try_into().ok()?;
                self.masks.insert(at, mask);
                mask
            }
        };
        Sign::of(op, mask).map(|(sign, bits)| (sign, bits, of))
    }

    fn reads(&mut self, holder: Holder<'a>) {
        if let Holder::Var(v) = holder {
            self.read.insert(v);
        }
    }

    fn makes(&mut self, dst: Holder<'a>, what: TakenFor) {
        let made = self.made.entry(dst).or_default();
        *made = made.or(what);
    }

    /// `dst` is what a call of `target` gives.
    fn made_by(&mut self, target: &'a CallTarget, dst: Holder<'a>) {
        let bits = match target {
            CallTarget::Intrinsic(name) => scalar_result_bits(name),
            _ => self.given_by(target),
        };
        if let Some(bits) = bits {
            self.makes(dst, TakenFor::floating(Reading::said(bits)));
        }
    }

    /// How wide the number is that a function called returns, asked once for each.
    fn given_by(&mut self, target: &'a CallTarget) -> Option<Bits> {
        if let Some((_, known)) = self.given_by.iter().find(|(t, _)| *t == target) {
            return *known;
        }
        let bits = (self.around.given_by)(target);
        self.given_by.push((target, bits));
        bits
    }

    /// `e`, whose value the operation around it reads as `how`.
    fn expr(&mut self, e: &'a MicroExpr, how: TakenFor) {
        // What a call may be passed is in a register, and that is all that is known of it.
        if let Some((_, MicroExpr::Var(_))) = crate::interface::as_possible(e) {
            return;
        }
        if let Some(holder) = self.holder(e) {
            self.reads(holder);
            let taken = self.taken.entry(holder).or_default();
            *taken = taken.or(how);
        }
        match e {
            MicroExpr::Load { addr, bits, .. } => {
                if let (Some(at), 32 | 64) = (stated(addr), *bits) {
                    self.constants.push((at, *bits));
                }
                self.expr(addr, TakenFor::INTEGER);
            }
            MicroExpr::AddrOf(inner) => self.expr(inner, TakenFor::INTEGER),
            // Bits taken apart and put together, which says nothing of what the operands are:
            // but where it is the sign of a number that is.
            MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, l, r) => match self.signed(e) {
                Some((_, bits, of)) => self.expr(of, TakenFor::floating(Reading::said(bits))),
                None => {
                    self.expr(l, TakenFor::default());
                    self.expr(r, TakenFor::default());
                }
            },
            MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => {
                self.expr(l, TakenFor::INTEGER);
                self.expr(r, TakenFor::INTEGER);
            }
            // `movd xmm0, eax`: all that the operation reads is in it.
            MicroExpr::Cast { expr: inner, bits, .. } if how.width().is_some_and(|read| read <= *bits) => self.expr(inner, how),
            MicroExpr::Unary(_, inner) | MicroExpr::Cast { expr: inner, .. } => self.expr(inner, TakenFor::default()),
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, TakenFor::default());
                self.expr(a, how);
                self.expr(b, how);
            }
            MicroExpr::Call { target, args } => self.call(target, args),
            MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }

    fn call(&mut self, target: &'a CallTarget, args: &'a [MicroExpr]) {
        let how = match target {
            CallTarget::Intrinsic(name) => match Reading::by(name) {
                Some(reading) => TakenFor::floating(reading),
                // A packed integer operation: `paddd`, `vpcmpeqq`.
                None if name.trim_start_matches('_').trim_start_matches('v').starts_with('p') => TakenFor::INTEGER,
                None => TakenFor::default(),
            },
            CallTarget::Indirect(e) => {
                self.expr(e, TakenFor::INTEGER);
                self.given_by(target);
                TakenFor::default()
            }
            CallTarget::Direct { .. } => {
                self.given_by(target);
                TakenFor::default()
            }
        };
        for a in args {
            self.expr(a, how);
        }
    }

    /// Each holder's one floating-point width, with what reads its copies and what they
    /// were made by.
    fn settle(mut self) -> Numbers {
        let mut next: Vec<&'a str> = self.read.iter().copied().collect();
        while let Some(dst) = next.pop() {
            for from in self.joins.remove(dst).unwrap_or_default() {
                self.copies.push((Holder::Var(from), Holder::Var(dst)));
                next.push(from);
            }
        }
        // Marks are only ever added, four to a holder, so this ends.
        loop {
            let mut changed = false;
            for &(from, to) in &self.copies {
                let read = self.taken.get(&to).copied().unwrap_or_default();
                let had = self.taken.get(&from).copied().unwrap_or_default();
                if had.or(read) != had {
                    self.taken.insert(from, had.or(read));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // What makes a value says what it is, and else what reads it.
        let says = |h: &Holder<'a>| self.made.get(h).or_else(|| self.taken.get(h)).copied().filter(|t| t.said);
        let known = self.made.keys().chain(self.taken.keys());
        let mut numbers: HashMap<Holder<'a>, Bits> = known.filter_map(|h| Some((*h, says(h)?.width()?))).collect();
        // Where neither does, it is what the values it is copied from and to are, over as
        // many copies as it takes to come to one that says; and nothing where those differ.
        let mut open: HashMap<Holder<'a>, Vec<Holder<'a>>> = HashMap::new();
        for &(from, to) in &self.copies {
            for (one, other) in [(from, to), (to, from)] {
                if says(&one).is_none() {
                    open.entry(one).or_default().push(other);
                }
            }
        }
        let mut seen: HashSet<Holder<'a>> = HashSet::new();
        for start in open.keys() {
            let mut group: Vec<Holder<'a>> = seen.insert(*start).then_some(*start).into_iter().collect();
            let (mut at, mut all) = (0, TakenFor::default());
            while let Some(h) = group.get(at) {
                for beside in &open[h] {
                    match says(beside) {
                        Some(what) => all = all.or(what),
                        None => group.extend(seen.insert(*beside).then_some(*beside)),
                    }
                }
                at += 1;
            }
            if let Some(bits) = all.width() {
                numbers.extend(group.into_iter().map(|h| (h, bits)));
            }
        }
        let mut out = Numbers::default();
        out.made.extend(self.made.iter().filter_map(|(holder, what)| if let Holder::Var(v) = holder { Some((v.to_string(), what.integer)) } else { None }));
        for (holder, bits) in numbers {
            match holder {
                // `rcx` as it came, which no line declares, is whatever stood in the register.
                Holder::Var(v) if !self.made.contains_key(&holder) && crate::ssa::is_entry_version(v) && !in_a_vector_register(v) => {}
                Holder::Var(v) => out.vars.extend([(v.to_string(), bits)]),
                Holder::Slot(at, wide) => out.slots.extend((wide == bits).then_some((at, bits))),
            }
        }
        for (holder, how) in &self.taken {
            if let (Holder::Var(v), Some(bits)) = (holder, how.width()) {
                out.guessed.insert(v.to_string(), bits);
            }
        }
        out.given_by = self.given_by.into_iter().filter_map(|(target, bits)| Some((target.clone(), bits?))).collect();
        out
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

    /// `code` as it prints, of the System V convention, with a function at 0x1100 that reads
    /// its first floating argument: `mulsd xmm0,xmm0; ret`.
    fn printed(code: &[u8]) -> String {
        use crate::interface::tests::{F, printed};
        printed("sysv", code, &[0xf2, 0x0f, 0x59, 0xc0, 0xc3], F).pseudo.join("\n")
    }

    fn says(code: &[u8], texts: &[&str]) {
        let text = printed(code);
        for t in texts {
            assert!(text.contains(t), "{t}: {text}");
        }
    }

    /// `xmm0 > *(uint64_t*)rdi` is a comparison with an integer to C, and the instruction
    /// reads a `double` there.
    #[test]
    fn an_operand_in_memory_is_the_number_its_operation_reads() {
        // addsd xmm0,[rdi]; ret
        says(&[0xf2, 0x0f, 0x58, 0x07, 0xc3], &["__addsd(xmm0, *(double*)rdi)"]);
        // movsd xmm1,[rdi]; xor eax,eax; comisd xmm1,[rdi+8]; seta al; ret
        says(&[0xf2, 0x0f, 0x10, 0x0f, 0x31, 0xc0, 0x66, 0x0f, 0x2f, 0x4f, 0x08, 0x0f, 0x97, 0xc0, 0xc3], &["(*(double*)rdi > *(double*)&rdi->field_0x8)"]);
        // movss xmm1,[rdi]; xor eax,eax; comiss xmm1,[rdi+rsi*4]; seta al; ret
        says(&[0xf3, 0x0f, 0x10, 0x0f, 0x31, 0xc0, 0x0f, 0x2f, 0x0c, 0xb7, 0x0f, 0x97, 0xc0, 0xc3], &["(*(float*)rdi > ((float*)rdi)[rsi])"]);
        // cvttsd2si rax,[rdi]; ret
        says(&[0xf2, 0x48, 0x0f, 0x2c, 0x07, 0xc3], &["(*(double*)rdi)"]);
        // cvtsi2sd xmm0,[rdi]; ret
        says(&[0xf2, 0x48, 0x0f, 0x2a, 0x07, 0xc3], &["__cvtsi2sd(*(int64_t*)rdi)"]);
    }

    /// `movsd xmm0,[rdi]; ret` returns what it read, and the function's line says that is a
    /// `double`.
    #[test]
    fn what_is_returned_as_a_number_is_read_as_one() {
        says(&[0xf2, 0x0f, 0x10, 0x07, 0xc3], &["return *(double*)rdi;"]);
    }

    /// `movsd xmm0,[rdi]; movsd [rsi],xmm0` copies eight bytes, whatever they are: two
    /// `float`s of a structure as well. Nothing here takes them for one number.
    #[test]
    fn bytes_that_are_only_copied_stay_bytes() {
        // ..; xor eax,eax; ret
        says(&[0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x11, 0x06, 0x31, 0xc0, 0xc3], &["= *(uint64_t*)rdi;", "*(uint64_t*)rsi = "]);
        // sub rsp,8; movsd xmm0,[rsi]; call rdi; xor eax,eax; add rsp,8; ret: passed to who
        // does not say what it takes.
        says(&[0x48, 0x83, 0xec, 0x08, 0xf2, 0x0f, 0x10, 0x06, 0xff, 0xd7, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x08, 0xc3], &["(*(uint64_t*)rsi /* in xmm0 */"]);
    }

    /// What an operation made, or a parameter that is one, is stored as a number: through
    /// `uint64_t*` C cuts it to an integer.
    #[test]
    fn a_number_is_stored_as_one() {
        // movsd xmm1,[rdi]; mulsd xmm1,xmm1; movsd [rsi],xmm1; xor eax,eax; ret
        says(&[0xf2, 0x0f, 0x10, 0x0f, 0xf2, 0x0f, 0x59, 0xc9, 0xf2, 0x0f, 0x11, 0x0e, 0x31, 0xc0, 0xc3], &["= *(double*)rdi;", "*(double*)rsi = xmm1.2;"]);
        // movss [rdi+4],xmm0; addss xmm0,xmm0; ret
        says(&[0xf3, 0x0f, 0x11, 0x47, 0x04, 0xf3, 0x0f, 0x58, 0xc0, 0xc3], &["*(float*)&rdi->field_0x4 = xmm0;"]);
    }

    /// `void f(float *p, float x) { *p = x; }`: the function's line said `double`, and the store
    /// kept half of one. Two `float`s come in one register too, and there it says no such thing.
    #[test]
    fn a_float_that_is_only_stored_is_one_in_the_functions_line() {
        use crate::interface::tests::{F, printed};
        let line = |code: &[u8]| printed("sysv", code, &[0xc3], F);
        // movss [rdi+4],xmm0; xor eax,eax; ret
        let one = line(&[0xf3, 0x0f, 0x11, 0x47, 0x04, 0x31, 0xc0, 0xc3]);
        assert!(one.signature.contains("float xmm0") && one.pseudo.join("\n").contains("*(float*)&rdi->field_0x4 = xmm0;"), "one number: {} {:?}", one.signature, one.pseudo);
        // movss [rdi],xmm0; shufps xmm0,xmm0,0x55; movss [rsi],xmm0; xor eax,eax; ret
        let two = line(&[0xf3, 0x0f, 0x11, 0x07, 0x0f, 0xc6, 0xc0, 0x55, 0xf3, 0x0f, 0x11, 0x06, 0x31, 0xc0, 0xc3]);
        assert!(two.signature.contains("double xmm0"), "two in one register: {} {:?}", two.signature, two.pseudo);
    }

    /// `x = c ? p[0] : p[1] + y; *q = x;`: one way only loads the number, and the other says
    /// that it is one. Where the other makes an integer, neither is.
    #[test]
    fn a_value_is_a_number_on_every_way_or_on_none() {
        // test edx,edx; je 1f; movsd xmm1,[rdi]; jmp 2f; 1: movsd xmm1,[rdi+8]; addsd xmm1,xmm0;
        // 2: movsd [rsi],xmm1; xor eax,eax; ret
        let sum = [0x85, 0xd2, 0x74, 0x06, 0xf2, 0x0f, 0x10, 0x0f, 0xeb, 0x09, 0xf2, 0x0f, 0x10, 0x4f, 0x08, 0xf2, 0x0f, 0x58, 0xc8, 0xf2, 0x0f, 0x11, 0x0e, 0x31, 0xc0, 0xc3];
        says(&sum, &["= *(double*)rdi;", "__addsd(*(double*)&rdi->field_0x8, xmm0)", "*(double*)rsi = "]);
        // The same with `1: lea rax,[rdi+rdi*2]; movq xmm1,rax`.
        let product = [0x85, 0xd2, 0x74, 0x06, 0xf2, 0x0f, 0x10, 0x0f, 0xeb, 0x09, 0x48, 0x8d, 0x04, 0x7f, 0x66, 0x48, 0x0f, 0x6e, 0xc8, 0xf2, 0x0f, 0x11, 0x0e, 0x31, 0xc0, 0xc3];
        says(&product, &["= *(uint64_t*)rdi;", "*(uint64_t*)rsi = "]);
        // test edx,edx; je 1f; js 3f; movsd xmm1,[rdi]; jmp 2f; 1: movsd xmm1,[rdi+8]; addsd xmm1,xmm0; jmp 2f;
        // 3: lea rax,[rdi+rdi*2]; movq xmm1,rax; 2: ..
        let either = [
            0x85, 0xd2, 0x74, 0x08, 0x78, 0x11, 0xf2, 0x0f, 0x10, 0x0f, 0xeb, 0x14, 0xf2, 0x0f, 0x10, 0x4f, 0x08, 0xf2, 0x0f, 0x58, 0xc8, 0xeb, 0x09, 0x48, 0x8d, 0x04, 0x7f, 0x66, 0x48, 0x0f, 0x6e, 0xc8,
            0xf2, 0x0f, 0x11, 0x0e, 0x31, 0xc0, 0xc3,
        ];
        says(&either, &["= *(uint64_t*)rdi;", "__addsd(*(double*)&rdi->field_0x8, xmm0)", "*(uint64_t*)rsi = "]);
    }

    /// `*q = *p; if (c) q[1] = x + x;` where both numbers are in `xmm1` by turns. The ways meet
    /// after it, and what `xmm1` holds there nothing reads: that makes no variable of the two.
    #[test]
    fn values_in_one_register_by_turns_are_not_one_value() {
        // movq xmm1,[rdi]; movq [rsi],xmm1; test edx,edx; je 1f; movapd xmm1,xmm0; addsd xmm1,xmm1;
        // movsd [rsi+8],xmm1; 1: xor eax,eax; ret
        let turns = [
            0xf3, 0x0f, 0x7e, 0x0f, 0x66, 0x0f, 0xd6, 0x0e, 0x85, 0xd2, 0x74, 0x0d, 0x66, 0x0f, 0x28, 0xc8, 0xf2, 0x0f, 0x58, 0xc9, 0xf2, 0x0f, 0x11, 0x4e, 0x08, 0x31, 0xc0, 0xc3,
        ];
        says(&turns, &["= *(uint64_t*)rdi;", "*(uint64_t*)rsi = ", "*(double*)&rsi->field_0x8 = "]);
        // sub rsp,8; ..; 1: call rcx; xor eax,eax; add rsp,8; ret: who does not say what it takes
        // may be passed it, and that is no reader either.
        let passed = [&[0x48, 0x83, 0xec, 0x08], &turns[..25], &[0xff, 0xd1, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x08, 0xc3]].concat();
        says(&passed, &["= *(uint64_t*)rdi;", "*(uint64_t*)rsi = ", " in xmm1"]);
    }

    /// `double x = a; if (p) x += *p;` kept in the frame: the slot is declared as the number
    /// it holds, and what takes its bits says that it does.
    #[test]
    fn a_slot_that_holds_a_number_is_declared_as_one() {
        // sub rsp,0x18; movsd [rsp+8],xmm0; test rdi,rdi; je 1f; addsd xmm0,[rdi]; movsd [rsp+8],xmm0; 1:
        let kept = [0x48, 0x83, 0xec, 0x18, 0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08, 0x48, 0x85, 0xff, 0x74, 0x0a, 0xf2, 0x0f, 0x58, 0x07, 0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08];
        // movsd xmm0,[rsp+8]; mulsd xmm0,[rsp+8]; add rsp,0x18; ret
        let product = [&kept[..], &[0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08, 0xf2, 0x0f, 0x59, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3]].concat();
        says(&product, &["    double local_8;", "    local_8 = xmm0;", "__mulsd(local_8, local_8)"]);
        // mov rax,[rsp+8]; and rax,15; add rsp,0x18; ret
        let bits = [&kept[..], &[0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xe0, 0x0f, 0x48, 0x83, 0xc4, 0x18, 0xc3]].concat();
        says(&bits, &["    double local_8;", "    local_8 = xmm0;", "(*(uint64_t*)&local_8 & 0xf)"]);
        // mov rax,[rsp+8]; add rax,1; ..: a sum of integers, and the slot is one.
        let sum = [&kept[..], &[0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc0, 0x01, 0x48, 0x83, 0xc4, 0x18, 0xc3]].concat();
        says(&sum, &["    uint64_t local_8;", "    *(double*)&local_8 = xmm0;", "(local_8 + 0x1)"]);
    }
}
