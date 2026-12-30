// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Parts of the frame: which bytes of it are one variable.
//!
//! A slot is named by its distance from one origin ([`crate::frame::SlotNames`]) and used to
//! be a variable for every distance. Sixteen bytes stored at one and four read from the
//! middle of them printed as two variables, and nothing on the page said that the second
//! holds what the first was given:
//!
//! ```text
//! int64_t local_neg_4;   local_neg_4 = -0x1;   ...   rax = (int32_t)local_0;
//! ```
//!
//! So the bytes that are known to be one object are one variable here, of bytes, and every
//! access to it says which of them and how wide. They are known to be from what is printed:
//!
//! * two accesses share bytes, or an address is taken of the middle of what is accessed;
//! * an access or an address is at a computed index: it may be to any of the slots that
//!   follow the one it starts from without a gap, and into the gap after them; where a mask,
//!   a remainder or a loop bounds the index, to exactly the elements it can name;
//! * a slot is accessed through a variable that holds the address of another one, by a known
//!   distance: `v = &local_8; v->field_neg_0x8 = 1;`;
//! * a slot is read that nothing printed stores to, while the address of one below it is
//!   handed out: what is read can only have come through that address, so the slot is in
//!   the object the address is of;
//! * the other way round, a slot is stored to that nothing printed reads: `s.b = 2; f(&s)`
//!   gives the store a reader only in whoever has the address;
//! * a loop goes over them with a pointer ([`ends`]), as often as it goes round ([`walks`]);
//! * the address of a slot is handed out, and no access says how wide the slot is: whoever
//!   has the address may write up to the next place known, so the object has the room up to
//!   there. As one byte, it had the callee write over the variables beside it.
//!
//! All but the first reach over what no access joins, so they stop at what is no object of the
//! function: what its caller put there (the return address and up) and the slots of the
//! registers it gives back.
//!
//! A slot by itself is a variable of its own type, as it always was.

use std::collections::{BTreeMap, BTreeSet};

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt, Repeated};

use crate::render::RenderNames;
use crate::ssa::SsaBlock;
use crate::typeinfer::LocalVar;
use walks::Walks;

mod ends;
mod walks;
pub(crate) use ends::Ends;

/// Bytes of the frame by the offsets its slots are named by: the first, and the one after
/// the last.
pub(crate) type Span = (i64, i64);

fn meet(a: Span, b: Span) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// How many bytes behind a variable of `width` are more than what aligns the next one, or,
/// `at_the_end` of the frame, the frame. In 3 986 functions of eight programs of known
/// source, 45 of the 48 gaps shorter than eight bytes behind a variable whose address goes on
/// are of four to seven, behind an `int` or a pointer; there are 17 longer ones, and six of
/// the seven looked up are an array or a structure read at its start.
fn aligning(width: i64, at_the_end: bool) -> i64 {
    match (at_the_end, width) {
        (true, _) => 16,
        // A `char` or a `bool` stands right before the next one: nothing in between is aligned.
        (false, ..=2) => 1,
        (false, _) => 8,
    }
}

/// The variables of a function that more than one place of the frame is in.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Parts {
    /// In order, and none meets another.
    spans: Vec<Span>,
    /// Those with an index that nothing bounds, by their first byte: how long they are is what
    /// the frame has room for.
    unbounded: BTreeSet<i64>,
    pub(crate) ends: Ends,
}

impl Parts {
    /// The parts the text of `blocks` has, where `names` is what it is printed with,
    /// `declared` what its slots are declared as one by one, and `foreign` asks for the
    /// bytes that are no object of the function.
    ///
    /// A slot the user gave a type to is what the user says, and no part takes it in.
    pub(crate) fn of(blocks: &[SsaBlock], names: &RenderNames, declared: &[LocalVar], foreign: impl FnOnce() -> Vec<Span>) -> Parts {
        let by_user: BTreeSet<i64> = declared.iter().filter(|l| l.type_override.is_some()).map(|l| l.offset).collect();
        let foreign = std::cell::LazyCell::new(foreign);
        let own = |span: Span| by_user.range(span.0..span.1).next().is_none() && !foreign.iter().any(|f| meet(*f, span));
        let walks = Walks::of(blocks, names);
        let (ends, gone) = ends::ends(blocks, names, &walks, own);
        let mut seen = Seen::of(blocks, names, &walks, &ends, gone);
        seen.accesses.retain(|a| !by_user.contains(&a.bytes.0));
        seen.stepped.retain(|s| !by_user.contains(&s.element.0));

        // Each slot at the widest it is accessed at or declared as.
        let mut slots: BTreeMap<i64, i64> = BTreeMap::new();
        let elements = seen.stepped.iter().map(|s| s.element).chain(ends.objects.iter().copied());
        for (from, to) in seen.accesses.iter().map(|a| a.bytes).chain(elements) {
            let end = slots.entry(from).or_insert(to);
            *end = to.max(*end);
        }
        for l in declared {
            if let Some(end) = slots.get_mut(&l.offset) {
                *end = (*end).max(l.offset + i64::from(l.size_bits / 8));
            }
        }
        let mut spans: Vec<Span> = slots.iter().map(|(from, to)| (*from, *to)).collect();

        // The slots that follow one another from `run`.
        let on_from = |mut run: Span| {
            for (from, to) in slots.range(run.0..) {
                if *from > run.1 || !own((run.0, *to)) {
                    break;
                }
                run.1 = run.1.max(*to);
            }
            run
        };
        // Where something begins that has no end to be seen: an index nothing bounds, or an
        // address and no access.
        let mut open: BTreeSet<i64> = BTreeSet::new();
        let mut unbounded: BTreeSet<i64> = BTreeSet::new();
        let (mut stored, mut read): (Vec<Span>, Vec<Span>) = Default::default();
        for s in &seen.stepped {
            let reach = s.reach.filter(|all| own(*all)).unwrap_or_else(|| {
                open.insert(s.element.0);
                unbounded.insert(s.element.0);
                on_from(s.element)
            });
            spans.push(reach);
            if s.stores { &mut stored } else { &mut read }.push(reach);
        }
        for a in &seen.accesses {
            if a.stores { &mut stored } else { &mut read }.push(a.bytes);
        }
        // What only whoever has the address of a slot below can have stored, and what only
        // they can read.
        let elements = seen.stepped.iter().filter(|s| !s.stores).map(|s| (s.element, false));
        let one_way = seen.accesses.iter().map(|a| (a.bytes, a.stores)).chain(elements);
        for slot in one_way.filter(|(slot, stores)| !if *stores { &read } else { &stored }.iter().any(|o| meet(*o, *slot))).map(|(slot, _)| slot).collect::<BTreeSet<Span>>() {
            let stores = !read.iter().any(|o| meet(*o, slot));
            let below = seen.handed_out.range(..slot.0).chain(seen.indexed.range(..slot.0)).max().copied();
            // Or that an index nothing bounds steps over: a loop fills an array, and one element
            // of it is read by itself.
            let stepped = seen.stepped.iter().filter(|s| s.reach.is_none() && s.stores != stores && s.element.0 < slot.0).map(|s| s.element.0).max();
            if let Some(from) = below.max(stepped).filter(|_| !seen.handed_out.contains(&slot.0))
                && own((from, slot.1))
            {
                spans.push((from, slot.1));
            }
        }
        for &from in &seen.indexed {
            let byte = (from, from.saturating_add(1));
            if own(byte) {
                open.insert(from);
                unbounded.insert(from);
                spans.push(on_from(byte));
            }
        }
        for &from in seen.handed_out.iter().filter(|from| !slots.contains_key(from)) {
            let byte = (from, from.saturating_add(1));
            if !own(byte) || spans.iter().any(|s| meet(*s, byte)) {
                continue;
            }
            match declared.iter().find(|l| l.offset == from) {
                Some(l) => spans.push((from, from + i64::from(l.size_bits / 8))),
                None => {
                    open.insert(from);
                    spans.push(byte);
                }
            }
        }

        spans.sort_unstable();
        let mut joined: Vec<Span> = Vec::new();
        for span in spans {
            match joined.last_mut() {
                Some(last) if meet(*last, span) => last.1 = last.1.max(span.1),
                _ => joined.push(span),
            }
        }
        // What somebody else has the address of may go on up to the next thing known, and does
        // where nothing else says what lies between.
        let begins = std::cell::LazyCell::new(|| {
            let slots = declared.iter().map(|l| l.offset).chain(seen.addresses.iter().copied()).chain(ends.whole.iter().map(|o| o.1));
            slots.chain(joined.iter().map(|s| s.0)).chain(foreign.iter().map(|f| f.0)).collect::<BTreeSet<i64>>()
        });
        let mut longer: Vec<(usize, i64)> = Vec::new();
        for (i, &(from, to)) in joined.iter().enumerate() {
            let has_no_end = open.range(from..to).next().is_some();
            if !has_no_end && seen.handed_out.range(from..to).next().is_none() || !own((from, to)) {
                continue;
            }
            if let Some(&next) = begins.range(to..).next()
                && next - to >= if has_no_end { 1 } else { aligning(to - from, foreign.iter().any(|f| f.0 == next)) }
            {
                longer.push((i, next));
            }
        }
        drop(begins);
        // An array has the end a pointer is compared with, if of one element.
        let mut rooms: BTreeSet<i64> = joined.iter().filter(|s| ends.objects.iter().any(|o| meet(*o, **s))).map(|s| s.0).collect();
        for (i, next) in longer {
            joined[i].1 = next;
            rooms.insert(joined[i].0);
        }
        // One place alone is a slot, whatever its accesses, unless it goes on behind them. A
        // part the user's type would lie in is none either.
        joined.retain(|(from, to)| {
            let inside = (from + 1)..*to;
            let longer = slots.get(from).map_or(from + 1, |end| *end) < *to || rooms.contains(from);
            let more = longer || slots.range(inside.clone()).next().is_some() || seen.addresses.range(inside).next().is_some();
            more && by_user.range(*from..*to).next().is_none() && u32::try_from(to - from).is_ok()
        });
        // Not where a loop goes over all of it, and says how long it is.
        let unbounded = joined.iter().filter(|s| unbounded.range(s.0..s.1).next().is_some() && !ends.whole.contains(s)).map(|s| s.0).collect();
        Parts { spans: joined, unbounded, ends }
    }

    /// Declare each part once in place of the slots in it.
    pub(crate) fn declare(&self, locals: &mut Vec<LocalVar>) {
        for &(from, to) in &self.spans {
            let inside = |l: &LocalVar| (from..to).contains(&l.offset);
            let access_count = locals.iter().filter(|l| inside(l)).map(|l| l.access_count).sum();
            locals.retain(|l| !inside(l));
            locals.push(LocalVar {
                offset: from,
                name: crate::typeinfer::stack_local_name(from),
                size_bits: 8,
                signed: false,
                floating: false,
                access_count,
                type_override: None,
                elements: u32::try_from(to - from).ok(),
                unbounded: self.unbounded.contains(&from),
            });
        }
        locals.sort_by_key(|l| l.offset);
    }
}

/// An access to a slot at a known offset.
struct Access {
    bytes: Span,
    stores: bool,
}

/// An access some computed number of bytes from a slot.
struct Stepped {
    /// The bytes it is to where that number is zero.
    element: Span,
    /// All the bytes it can be to, and those, if that is known.
    reach: Option<Span>,
    stores: bool,
}

/// What the text says of the frame.
#[derive(Default)]
struct Seen {
    accesses: Vec<Access>,
    stepped: Vec<Stepped>,
    /// The slots whose address is printed.
    addresses: BTreeSet<i64>,
    /// The slots an address goes from that goes somewhere the text does not follow it to:
    /// into a call, into memory, into a variable.
    handed_out: BTreeSet<i64>,
    /// The slots an address starts from with something computed on top, which need be no
    /// start of a variable: `&own[i + 1]` starts from the middle of one.
    indexed: BTreeSet<i64>,
}

impl Seen {
    fn of<'b>(blocks: &'b [SsaBlock], names: &'b RenderNames, walks: &Walks<'b>, ends: &Ends, gone: ends::Gone) -> Seen {
        let mut reader = Reader { names, ends, walks, at: 0, seen: Seen::default() };
        for (slot, handed) in gone.starts {
            reader.seen.addresses.insert(slot);
            if handed {
                reader.seen.handed_out.insert(slot);
            }
        }
        reader.seen.stepped = gone.accesses;
        // The addresses kept in slots, and where.
        let mut kept: Vec<(i64, i64)> = Vec::new();
        for (at, b) in blocks.iter().enumerate() {
            reader.at = at;
            // `mov rax,rsp` before a loop that goes over an array with `rax`: the register is
            // another name of the stack pointer until the loop merges it with what it steps to.
            for p in b.phis.iter().filter(|p| !names.is_frame_register(&p.dst) && !gone.told.contains(&p.dst)) {
                for slot in p.inputs.iter().filter_map(|i| names.slot_at(&MicroExpr::Var(i.value.clone()))) {
                    reader.seen.addresses.insert(slot);
                    reader.seen.handed_out.insert(slot);
                }
            }
            for s in b.stmts.iter().filter(|s| !crate::render::is_noise(&s.stmt, names)) {
                match &s.stmt {
                    MicroStmt::Assign { dst, value } if gone.told.contains(dst) => reader.apart(value),
                    // Where the frame pointer is set, it is no address of an object.
                    MicroStmt::Assign { dst, value } => reader.expr(value, !names.is_frame_register(dst)),
                    MicroStmt::Store { addr, value, bits } => {
                        reader.access(addr, *bits, true);
                        match (names.slot_at(addr), names.slot_at(value)) {
                            (Some(to), Some(of)) => {
                                reader.seen.addresses.insert(of);
                                kept.push((to, of));
                            }
                            _ => reader.expr(value, true),
                        }
                    }
                    MicroStmt::Call { target, args, .. } => reader.call(target, args),
                    MicroStmt::Return(Some(e)) => reader.expr(e, true),
                    MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
                }
            }
            if let Some(c) = &b.condition {
                reader.expr(c, true);
            }
        }
        // One kept where nobody reads goes nowhere: the stack pointer as it was before an
        // array of variable length is, and what puts it back is no line of the text.
        let mut seen = reader.seen;
        let read: BTreeSet<i64> = seen.accesses.iter().filter(|a| !a.stores).map(|a| a.bytes.0).collect();
        let first = seen.handed_out.first().into_iter().chain(seen.indexed.first()).min().copied();
        let goes = |to: i64| read.contains(&to) || first.is_some_and(|first| first <= to) || !seen.stepped.is_empty();
        let going: Vec<i64> = kept.iter().filter(|(to, _)| goes(*to)).map(|(_, of)| *of).collect();
        seen.handed_out.extend(going);
        seen
    }
}

struct Reader<'b, 'w> {
    names: &'b RenderNames,
    ends: &'w Ends,
    walks: &'w Walks<'b>,
    /// The block that is read.
    at: usize,
    seen: Seen,
}

impl<'b> Reader<'b, '_> {
    /// What is computed in `e`, an address [`Ends`] tells of.
    fn apart(&mut self, e: &'b MicroExpr) {
        match e {
            _ if self.names.slot_at(e).is_some() => {}
            MicroExpr::AddrOf(e) => self.apart(e),
            MicroExpr::Cast { bits, expr, .. } if self.names.is_word_or_wider(*bits) => self.apart(expr),
            MicroExpr::Binary(BinOp::Add | BinOp::Sub, l, r) => {
                self.apart(l);
                self.apart(r);
            }
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, false);
                self.apart(a);
                self.apart(b);
            }
            _ => self.expr(e, true),
        }
    }

    /// `kept`: whether the value of `e` goes on to somewhere. What a comparison is made of
    /// does not.
    fn expr(&mut self, e: &'b MicroExpr, kept: bool) {
        if let Some(slot) = self.names.slot_at(e) {
            self.seen.addresses.insert(slot);
            if kept {
                self.seen.handed_out.insert(slot);
            }
            return;
        }
        if let Some((slot, by)) = stepped_from(e, self.names) {
            self.seen.indexed.insert(slot);
            by.into_iter().for_each(|e| self.expr(e, kept));
            return;
        }
        match e {
            MicroExpr::Load { addr, bits, .. } => self.access(addr, *bits, false),
            MicroExpr::Call { target, args } => self.call(target, args),
            // `x ^ rsp` is the check of the stack, and no address of anything.
            MicroExpr::Binary(BinOp::Xor, l, r) => {
                for side in [l, r].into_iter().filter(|side| self.names.slot_at(side).is_none()) {
                    self.expr(side, kept);
                }
            }
            MicroExpr::Compare { lhs, rhs, .. } => {
                self.expr(lhs, false);
                self.expr(rhs, false);
            }
            MicroExpr::Select { cond, a, b } => {
                self.expr(cond, false);
                self.expr(a, kept);
                self.expr(b, kept);
            }
            MicroExpr::Binary(op, l, r) => {
                let compares = crate::optimize::is_comparison(*op);
                for (side, other) in [(l, r), (r, l)] {
                    if !(compares && self.names.slot_at(side).is_some() && self.ends.beside(other).is_some()) {
                        self.expr(side, kept && !compares);
                    }
                }
            }
            _ => crate::typeinfer::expr_children(e).for_each(|c| self.expr(c, kept)),
        }
    }

    fn call(&mut self, target: &'b CallTarget, args: &'b [MicroExpr]) {
        if let CallTarget::Indirect(t) = target {
            self.expr(t, true);
        }
        if let (Some(Repeated { copies, bits }), [to, second, count]) = (Repeated::of(target), args) {
            self.repeated(to, count, bits, true);
            if copies { self.repeated(second, count, bits, false) } else { self.expr(second, true) }
            self.expr(count, true);
            return;
        }
        args.iter().for_each(|a| self.expr(a, true));
    }

    /// `count` elements one after another from `addr` up, which is as far as it goes: the
    /// address is given to nobody.
    fn repeated(&mut self, addr: &'b MicroExpr, count: &'b MicroExpr, bits: Bits, stores: bool) {
        let size = i64::from(bits / 8);
        let element = |slot: i64| (slot, slot.saturating_add(size));
        let last = |n: i128| i64::try_from(n - 1).ok()?.checked_mul(size);
        if let Some(slot) = self.slot_behind(addr) {
            self.seen.addresses.insert(slot);
            let most = match self.constant(count, 0) {
                Some(0) => return,
                Some(n) => Some(n),
                None => self.walks.numbers(count, self.at).map(|(_, most)| i128::from(most.max(1))),
            };
            let (from, to) = element(slot);
            let reach = most.and_then(last).map(|last| (from, to.saturating_add(last)));
            self.seen.stepped.push(Stepped { element: (from, to), reach, stores });
        } else if let Some((slot, by)) = stepped_from(addr, self.names) {
            self.seen.stepped.push(Stepped { element: element(slot), reach: None, stores });
            by.into_iter().for_each(|e| self.expr(e, true));
        } else {
            self.expr(addr, true);
        }
    }

    /// The slot `addr` is of, also where the text keeps the slot's address in a variable:
    /// `v = &local_8; … v` and `v + 0x10`.
    fn slot_behind(&self, addr: &MicroExpr) -> Option<i64> {
        self.names.slot_at(addr).or_else(|| self.slot_kept(addr).map(|(of, by)| of + by))
    }

    /// The slot whose address the variable `addr` starts from holds, and what is added to it.
    fn slot_kept(&self, addr: &MicroExpr) -> Option<(i64, i64)> {
        let (kept, by) = match addr {
            MicroExpr::Var(v) => (v, 0),
            MicroExpr::Binary(BinOp::Add, l, r) => match (l.as_ref(), r.as_ref()) {
                (MicroExpr::Var(v), MicroExpr::Const { value, .. }) => (v, i64::try_from(*value).ok()?),
                _ => return None,
            },
            _ => return None,
        };
        let of = self.names.slot_at(self.walks.value(kept)?)?;
        of.checked_add(by).map(|_| (of, by))
    }

    fn constant(&self, e: &MicroExpr, depth: usize) -> Option<i128> {
        match e {
            MicroExpr::Const { value, .. } => Some(*value),
            MicroExpr::Var(v) if depth < 8 => self.constant(self.walks.value(v)?, depth + 1),
            _ => None,
        }
    }

    fn access(&mut self, addr: &'b MicroExpr, bits: Bits, stores: bool) {
        let bytes = |slot: i64| (slot, slot.saturating_add(i64::from((bits / 8).max(1))));
        if let Some(slot) = self.names.slot_at(addr) {
            self.seen.accesses.push(Access { bytes: bytes(slot), stores });
        } else if let Some((slot, by)) = stepped_from(addr, self.names) {
            // The text goes from the slot, so that is of the object too.
            let reach = self.walks.slots(addr, self.at).map(|(least, most)| (slot.min(least), bytes(slot.max(most)).1));
            self.seen.stepped.push(Stepped { element: bytes(slot), reach, stores });
            by.into_iter().for_each(|e| self.expr(e, true));
        } else if let Some((of, by)) = self.slot_kept(addr) {
            // `v = &local_8; … v->field_neg_0x8`: C reaches it from there only inside one
            // object, so it goes from the lower of the two to the end of the upper one.
            let element = bytes(of + by.min(0));
            self.seen.stepped.push(Stepped { element, reach: Some((element.0, bytes(of + by.max(0)).1)), stores });
        } else {
            self.expr(addr, true);
        }
    }
}

/// `e` as an index and the bytes from one element to the next.
pub(crate) fn scaled(e: &MicroExpr) -> (&MicroExpr, i128) {
    match e {
        MicroExpr::Binary(BinOp::Mul, l, r) => match (l.as_ref(), r.as_ref()) {
            (index, MicroExpr::Const { value, .. }) | (MicroExpr::Const { value, .. }, index) if *value > 0 => (index, *value),
            _ => (e, 1),
        },
        MicroExpr::Binary(BinOp::Shl, l, r) => match r.as_ref() {
            MicroExpr::Const { value, .. } if (0..32).contains(value) => (l, 1 << value),
            _ => (e, 1),
        },
        _ => (e, 1),
    }
}

/// An address that is a slot's and something computed on top: the slot, and what is added
/// to its address. The constants are the slot's wherever in the sum they stand, for
/// `[rsp+rax*4+0x20]` reads as `(rsp + rax*4) + 0x20`, and starts from the slot at 0x20.
pub(crate) fn stepped_from<'e>(addr: &'e MicroExpr, names: &RenderNames) -> Option<(i64, Vec<&'e MicroExpr>)> {
    fn terms<'e>(e: &'e MicroExpr, names: &RenderNames, constant: &mut i128, out: &mut Vec<&'e MicroExpr>) {
        match e {
            MicroExpr::Const { value, .. } => *constant += value,
            MicroExpr::AddrOf(x) => terms(x, names, constant, out),
            MicroExpr::Cast { bits, expr, .. } if names.is_word_or_wider(*bits) => terms(expr, names, constant, out),
            MicroExpr::Binary(BinOp::Add, l, r) => {
                terms(l, names, constant, out);
                terms(r, names, constant, out);
            }
            MicroExpr::Binary(BinOp::Sub, l, r) if matches!(r.as_ref(), MicroExpr::Const { .. }) => {
                let MicroExpr::Const { value, .. } = r.as_ref() else { return };
                *constant -= value;
                terms(l, names, constant, out);
            }
            _ => out.push(e),
        }
    }
    let (mut constant, mut by) = (0i128, Vec::new());
    terms(addr, names, &mut constant, &mut by);
    let from = by.iter().position(|e| names.slot_at(e).is_some())?;
    let slot = names.slot_at(by.remove(from))?.checked_add(i64::try_from(constant).ok()?)?;
    (!by.is_empty()).then_some((slot, by))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use crate::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, Pass, PseudoFunction};

    /// The body of these bytes, in a process whose convention is Windows'. What such a body
    /// must return, the processor says of the same shapes: `po_*` and `pf_*` of
    /// `oracle/shapes.c`.
    fn decompiled(code: &str, style: DecompStyle, var_types: &[(&str, &str)]) -> PseudoFunction {
        let code: Vec<u8> = code.as_bytes().chunks(2).map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap()).collect();
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        let var_types: HashMap<String, String> = var_types.iter().map(|(k, t)| (k.to_string(), t.to_string())).collect();
        let input = DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: Default::default(), var_types, struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap()
    }

    fn printed(code: &str) -> String {
        decompiled(code, DecompStyle::Ssa, &[]).pseudo.join("\n")
    }

    fn says(text: &str, lines: &[&str]) {
        for line in lines {
            assert!(text.contains(line), "`{line}` is not in\n{text}");
        }
    }

    /// `movups [rsp],xmm0; mov eax,[rsp+8]`.
    const WIDE: &str = "4883ec180f1104248b4424084883c418c3";

    /// ```text
    /// mov rsi,rsp; lea r9,[rsp+0x20]; again: mov [rsi],rdi; add rsi,8; cmp rsi,r9; jne again
    /// ```
    /// between `sub rsp,0x28; mov [rsp+0x20],rcx` and `mov rax,[rsp+0x18]; add rax,[rsp+0x20]`:
    /// the address after the array is another variable's, and C puts that one anywhere.
    #[test]
    fn a_pointer_that_goes_over_an_array_ends_at_the_end_of_it() {
        let text = printed("4883ec2848894c24204889e64c8d4c242048893e4883c6084c39ce75f4488b44241848034424204883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "uint64_t local_20;", "= &local_0;", "&local_0[0x20]", "*(uint64_t*)&local_0[0x18]"]);
        assert!(!text.contains("&local_20"), "{text}");
    }

    /// The same loop under `test edi,edi; je` past it: what `r9` holds meets there what it held
    /// before, and nobody reads it.
    #[test]
    fn an_end_that_meets_another_value_nobody_reads_is_an_end() {
        let text = printed("4883ec2848894c24204889e685ff74114c8d4c242048893e4883c6084c39ce75f4488b44241848034424204883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "&local_0[0x20]"]);
        assert!(!text.contains("&local_20"), "{text}");
        // Merges that only read each other, round a loop. `next: test [rdx],1; je out; mov
        // rsi,rsp; lea r9,[rsp+0x20]; again: cmp [rsi],rdi; je found; add rsi,8; cmp rsi,r9; jne
        // again; mov rsi,r9; found: mov [rdx],rsi; out: add rdx,8; sub ecx,1; jne next`: who
        // looks for a value and has not found it is given the end, which is said as the array's.
        let text = printed("4883ec280f1104240f11442410f60201741c4889e64c8d4c242048393e740c4883c6084c39ce75f24c89ce4889324883c20883e90175d6488b4424184883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "= &local_0[0x20];"]);
        assert!(!text.contains("local_20"), "{text}");
    }

    /// `lea r9,[rsp+0x18]; again: mov [rsi],rdi; cmp rsi,r9; je out; add rsi,8; jmp again`: the
    /// last element is stored to before it is compared, and is of the array.
    #[test]
    fn a_pointer_compared_after_it_is_used_goes_over_that_element_too() {
        let text = printed("4883ec284889e64c8d4c241848893e4c39ce74064883c608ebf2488b4424184883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "&local_0[0x18]", "= *(uint64_t*)&local_0[0x18];"]);
    }

    /// `again: mov rax,[rsi]; add rdx,rax; add rdx,[rsi+8]; add rsi,8; cmp rsi,r9; jne again` up
    /// to `rsp+0x18`: each round reads the element after its own, and the last one at the end.
    #[test]
    fn an_array_goes_on_to_what_the_last_round_reads() {
        let text = printed("4883ec284889e64c8d4c241831d2488b064801c2480356084883c6084c39ce75ed4889d04883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "&local_0[0x18]"]);
    }

    /// The compare stands before the loop's body, `jmp test; again: mov [rsi],rdi; add rsi,8;
    /// test: cmp rsi,r9; jne again`: where it is equal nothing is stored.
    #[test]
    fn a_pointer_used_after_its_comparison_has_ended_there() {
        let text = printed("4883ec2848894c24204889e64c8d4c2420eb0748893e4883c6084c39ce75f4488b44241848034424204883c428c3");
        says(&text, &["uint8_t local_0[0x20];", "uint64_t local_20;", "&local_0[0x20]"]);
    }

    /// `mov rcx,rsp; xor eax,eax; again: mov [rcx],edx; add eax,1; add rcx,4; cmp eax,11; jne
    /// again` between `mov [rsp+0x2c],r8d` and the read of it: how often the loop goes round
    /// says how many elements the array has, and the slot behind them is another variable.
    #[test]
    fn a_loop_that_counts_says_how_long_the_array_is() {
        let text = printed("4883ec38448944242c4889e131c0891183c0014883c10483f80b75f28b4424280344242c4883c438c3");
        says(&text, &["uint8_t local_0[0x2c];\n", "uint32_t local_2c;", "*(uint32_t*)&local_0[0x28]"]);
        // `mov [rsp+rax*4],edx; add rax,1; cmp rax,8; jne again`: the same of an index.
        let text = printed("4883ec384c8944242031c08914844883c0014883f80875f38b44240c48034424204883c438c3");
        says(&text, &["uint8_t local_0[0x20];\n", "uint64_t local_20;", "((uint32_t*)&local_0)["]);
    }

    /// `lea rcx,[rsp+0x1c]; lea r9,[rsp-4]; again: mov [rcx],edx; sub rcx,4; cmp rcx,r9; jne
    /// again`: it ends one element before the first, which is no variable below the array.
    #[test]
    fn a_pointer_that_goes_down_ends_before_the_first_element() {
        let text = printed("4883ec38488d4c241c4c8d4c24fc89114883e9044c39c975f58b44240c4883c438c3");
        says(&text, &["uint8_t local_0[0x20];\n", "&local_0[0x1c]", "&local_0[-0x4]"]);
        assert!(!text.contains("local_neg_4"), "{text}");
        // From the element after a slot of its own, down to it.
        let text = printed("4883ec3844890424488d4c241c4989e189114883e9044c39c975f58b44240c0304244883c438c3");
        says(&text, &["uint32_t local_0;", "uint8_t local_4[0x1c];\n", "&local_4[-0x4]", "local_0 = "]);
        // `lea rcx,[rsp+0x20]; mov r9,rsp; again: sub rcx,4; mov [rcx],edx; cmp rcx,r9; jne
        // again`: it starts after the last one.
        let text = printed("4883ec384c89442420488d4c24204989e14883e90489114c39c975f58b44240c48034424204883c438c3");
        says(&text, &["uint8_t local_0[0x20];\n", "uint64_t local_20;", "= &local_0[0x20];"]);
    }

    /// `again: mov eax,[rcx]; test eax,eax; je next; … add rcx,4; cmp rcx,r9; jne again; …; next:
    /// add rcx,4; cmp rcx,r9; jne again`: a loop with a `continue`, which compares the same before
    /// each of its two ways back.
    #[test]
    fn a_loop_that_ends_in_two_places_ends_at_one_address() {
        let text = printed("4883ec3848894424204889e14c8d4c24208b0185c0740d01c24883c1044c39c975efeb094883c1044939c975e48b44240c48034424204801d04883c438c3");
        says(&text, &["uint8_t local_0[0x20];\n", "uint64_t local_20;", "= &local_0[0x20];"]);
        // One of the two is `cmp rcx,r10`, `rsp+0x10`: a round of the other way goes past that,
        // and nothing says how far.
        let text = printed("4883ec3848894424204889e14c8d4c24204c8d5424108b0185c0740d01c24883c1044c39c975efeb094883c1044939ca75e48b44240c48034424204801d04883c438c3");
        says(&text, &["nothing here bounds an index into it", "= &local_0[0x20];", "= &local_0[0x10];"]);
        assert!(!text.contains("&local_10") && !text.contains("&local_20"), "{text}");
    }

    /// `char buf[64], *p = buf + 63; do *p-- = c; while (c >>= 3); if (p >= buf) *p = '-';`: the
    /// loop does not say how far it goes, and what `p` is compared with is where the array starts.
    #[test]
    fn a_pointer_that_goes_down_to_what_it_is_compared_with_may_stand_there() {
        let text = printed("4883ec4848895424404c8d4c243f4989e24188114983e90148c1ea0375f34d39d1720441c6012d0fb644243f48034424404883c448c3");
        says(&text, &["uint8_t local_0[0x48];", "nothing here bounds an index into it", "= &local_0[0x3f];", "&local_0))"]);
        assert!(!text.contains("local_1") && !text.contains("[-0x"), "{text}");
    }

    /// `lea r9,[rsp+0x10]; lea r10,[rsp+0x20]; test cl,1; cmovne r10,r9`: the loop ends in the
    /// middle of the array or at its end, and each is said from its start.
    #[test]
    fn an_end_chosen_of_two_is_of_the_array_as_well() {
        let text = printed("4883ec484c894424204c8d4c24104c8d542420f6c1014d0f45d14889e14889114883c1084c39d175f4488b44240848034424204883c448c3");
        says(&text, &["uint8_t local_0[0x20];\n", "uint64_t local_20;", "&local_0[0x10]", "&local_0[0x20]"]);
        assert!(!text.contains("&local_20"), "{text}");
    }

    /// `and ecx,3; lea rax,[rsp+rcx*4]; lea r9,[rsp+rcx*4+0x78]; again: mov [rax],edx; add
    /// rax,0x14; cmp rax,r9; jne again`: one column of six rows. Where it starts is one of four
    /// elements, and it ends six rows on whichever it is.
    #[test]
    fn a_pointer_that_starts_at_an_index_ends_as_many_steps_on() {
        let text = printed("4881ec880000004c8944247883e103488d048c4c8d4c8c7889104883c0144c39c875f58b44241448034424784881c488000000c3");
        says(&text, &["uint8_t local_0[0x74];\n", "uint64_t local_78;", "(&local_0[0x78] + "]);
        assert!(!text.contains("&local_78"), "{text}");
        // `lea rax,[rdi+rcx*4]; lea r9,[rdi+rcx*4+0x68]; mov r10,rsp; again: mov edx,[rax]; mov
        // [r10],edx; add r10,4; add rax,8; cmp rax,r9; jne again`: the column has thirteen rows
        // wherever it starts, and so many elements are copied from it.
        let text = printed("4883ec484c8944243883e103488d048f4c8d4c8f684989e28b104189124983c2044883c0084c39c875ee8b44241048034424384883c448c3");
        says(&text, &["uint8_t local_0[0x34];\n", "uint64_t local_38;"]);
    }

    /// `mov rcx,rsp; lea r9,[rsp+0x1c]; again: … add rcx,4; sub r9,4; cmp rcx,r9; jb again`.
    #[test]
    fn two_pointers_that_go_towards_each_other_are_of_one_array() {
        let text = printed("4883ec384c894424204889e14c8d4c241c8b01458b114489114189014883c1044983e9044c39c972e88b44240c48034424204883c438c3");
        says(&text, &["uint8_t local_0[0x20];\n", "uint64_t local_20;", "= &local_0[0x1c];"]);
    }

    /// `lea r9,[rsp+0x20]` is where a loop over the first array ends and one over the second
    /// starts. C has one address for both only inside of one variable.
    #[test]
    fn an_end_that_another_loop_starts_from_joins_the_two() {
        let text = printed("4883ec484c8d4c24204889e04889104883c0084c39c875f44c8d5424404989094983c1084d39d175f4488b44240848034424284883c448c3");
        says(&text, &["uint8_t local_0[0x40];\n", "= &local_0[0x20];", "*(uint64_t*)&local_0[0x28]"]);
        assert!(!text.contains("local_20"), "{text}");
    }

    /// `mov [rax+rcx*4],edx; add rax,8; cmp rax,r9; jne again`: nothing says how far from the
    /// pointer the store is, and where the pointer itself goes is still of the array.
    #[test]
    fn an_index_from_a_stepped_pointer_leaves_what_that_goes_over() {
        let text = printed("4883ec384c894424204889e04c8d4c24108914884883c0084c39c875f48b44240c48034424204883c438c3");
        says(&text, &["uint8_t local_0[0x20];    // nothing here bounds an index into it", "&local_0[0x10]", "uint64_t local_20;"]);
    }

    /// `mov [rsp+rcx*4],edx`, and `lea r9,[rsp+rcx*4]` as the end of a loop: nothing bounds
    /// `rcx`, so how long the array is stays unknown, and its declaration says so.
    #[test]
    fn an_array_that_nothing_bounds_says_so() {
        for code in ["4883ec384c8944242089148c8b44240c48034424204883c438c3", "4883ec384c894424204889e04c8d0c8c89104883c0044c39c875f58b44240c48034424204883c438c3"] {
            let text = printed(code);
            says(&text, &["uint8_t local_0[0x20];    // nothing here bounds an index into it", "uint64_t local_20;"]);
        }
    }

    /// The four bytes read were stored as the third quarter of sixteen, and the text named
    /// them as a variable nothing sets.
    #[test]
    fn bytes_read_from_the_middle_of_what_was_stored_are_of_one_variable() {
        let text = printed(WIDE);
        says(&text, &["uint8_t local_0[0x10];", "*(__m128*)&local_0 = ", "*(uint32_t*)&local_0[0x8]"]);
        assert!(!text.contains("local_8"), "{text}");
        // `mov [rsp-8],edi; mov [rsp-4],esi; mov rax,[rsp-8]`: the other way round.
        let text = printed("897c24f8897424fc488b4424f8c3");
        says(&text, &["uint8_t local_neg_8[0x8];", "*(uint32_t*)&local_neg_8 = ", "*(uint32_t*)&local_neg_8[0x4] = ", "*(uint64_t*)&local_neg_8;"]);
    }

    /// `mov [rsp],rdi; mov [rsp+4],rsi; mov rax,[rsp]`: neither of the two holds the other,
    /// and the variable is as long as both.
    #[test]
    fn two_slots_of_which_neither_holds_the_other_are_one_variable() {
        let text = printed("4883ec1848893c244889742404488b04244883c418c3");
        says(&text, &["uint8_t local_0[0xc];", "*(uint64_t*)&local_0 = ", "*(uint64_t*)&local_0[0x4] = "]);
    }

    /// `mov [rsp],rdi; lea rcx,[rsp+4]; call f; mov rax,[rsp]`: what the callee does to its
    /// four bytes it does to the upper half of the eight. As a variable beside them, the
    /// text had it change nothing that is read.
    #[test]
    fn an_address_of_the_middle_of_what_is_accessed_is_of_the_same_variable() {
        let text = printed("4883ec1848893c24488d4c2404e8fb000000488b04244883c418c3");
        says(&text, &["uint8_t local_0[0x18];", "*(uint64_t*)&local_0 = ", "(&local_0[0x4])"]);
        // The same at the end of the frame, with no room behind it.
        let text = printed("4883ec1848897c2410488d4c2414e8fb000000488b4424104883c418c3");
        says(&text, &["uint8_t local_10[0x8];", "*(uint64_t*)&local_10 = ", "(&local_10[0x4])"]);
    }

    /// The style that declares nothing names the same variable, or the two texts of one
    /// function would not be of one frame.
    #[test]
    fn a_style_without_declarations_names_the_same_variable() {
        let text = decompiled(WIDE, DecompStyle::Goto, &[]).pseudo.join("\n");
        says(&text, &["*(__m128*)&local_0 = ", "*(uint32_t*)&local_0[0x8]"]);
        let list = decompiled(WIDE, DecompStyle::Ssa, &[]).variables;
        let locals: Vec<&str> = list.iter().filter(|v| v.name.starts_with("local_")).map(|v| v.key.as_str()).collect();
        assert_eq!(locals, ["local_0"]);
    }

    /// `and esi,3; mov [rsp+rsi*8-0x28],rdx` over an array of four with a slot right behind
    /// it: the array is the four elements the index can name, and the slot is its own.
    #[test]
    fn an_array_ends_where_its_index_does() {
        let text = printed("48897c24d848897c24e048897c24f048895424f883e603488954f4d8488b4424f048034424e0482b4424f8c3");
        says(&text, &["uint8_t local_neg_28[0x20];", "((uint64_t*)&local_neg_28)[", "*(uint64_t*)&local_neg_28[0x18]", "uint64_t local_neg_8;"]);
    }

    /// `mov eax,[rsp+rcx*4]` over three slots in a row and, right behind them, the
    /// register the function saves: nothing bounds the index, so it may go on to there, and
    /// what is saved for the caller is no element.
    #[test]
    fn an_array_of_unknown_length_stops_at_a_saved_register() {
        let text = printed("534883ec104889f3893c2489742404895424088b048c01d84883c4105bc3");
        says(&text, &["uint8_t local_0[0x10];", "((uint32_t*)&local_0)[rcx]", "*(uint32_t*)&local_0[0x4] = "]);
        // The style that shows the save, and a fourth slot that reaches up to it.
        let code = "534883ec104889f3893c2489742404895424088954240c8b048c01d84883c4105bc3";
        let text = decompiled(code, DecompStyle::Structured, &[]).pseudo.join("\n");
        says(&text, &["uint8_t local_0[0x10];", "&local_10 = rbx.0;"]);
    }

    /// `mov rdi,rsp; call f; mov eax,[rsp+4]; add eax,[rsp+0xc]`: nothing here stores to
    /// either slot, and the callee has the address of what lies below them.
    #[test]
    fn what_only_a_callee_can_have_filled_is_in_the_object_it_was_given() {
        // As a Windows function hands it over, in `rcx`.
        let text = printed("4883ec184889e1e8fb0000008b4424040344240c4883c418c3");
        says(&text, &["uint8_t local_0[0x10];", "(&local_0)", "*(uint32_t*)&local_0[0x4]", "*(uint32_t*)&local_0[0xc]"]);
    }

    /// The same with a store of the caller's own to the second slot: what is read there is
    /// what was stored, and the two are two variables as far as anyone can say.
    #[test]
    fn a_slot_the_function_stores_to_is_no_part_of_what_it_hands_over() {
        let text = printed("4883ec18897424084889e1e8fb0000008b0424034424084883c418c3");
        says(&text, &["uint32_t local_0;", "uint32_t local_8;", "local_8 = "]);
        assert!(!text.contains("uint8_t local_"), "{text}");
    }

    /// A call through a slot of the object says which bytes the callee's address is.
    #[test]
    fn a_call_through_a_part_says_which_bytes_it_reads() {
        let text = printed("4883ec184889e1e8fb000000488b0c24ff5424084883c418c3");
        says(&text, &["uint8_t local_0[0x10];", "(**(uint64_t*)&local_0[0x8])("]);
    }

    /// An address with something added steps by bytes, as the machine's does: `&local_0` of
    /// an array is a step of the whole of it to C.
    #[test]
    fn a_step_into_a_part_is_one_of_bytes() {
        // mov [rsp],rdi; mov byte [rsp+rsi+2],0; mov byte [rsp+4],1; lea rcx,[rsp+rsi]; call f; mov rax,[rsp]
        let text = printed("4883ec1848893c24c644340200c644240401488d0c34e8fb000000488b04244883c418c3");
        says(&text, &["uint8_t local_0[0x18];", "*(uint8_t*)(&local_0[0x2] + rsi", "(&local_0[0x0] + rsi"]);
    }

    /// What the user says a slot is stands, and what lies around it is as it was.
    #[test]
    fn a_slot_with_a_type_of_the_users_is_no_part_of_another() {
        let text = decompiled(WIDE, DecompStyle::Ssa, &[("local_8", "float")]).pseudo.join("\n");
        says(&text, &["__m128 local_0;", "float local_8;", "local_0 = ", "local_8"]);
        assert!(!text.contains("[0x"), "{text}");
    }

    /// `mov rcx,rsp; call f` over 32 bytes with a slot of the function's own behind them, and
    /// `lea rcx,[rsp+8]` with a saved register behind: the callee may write up to there. As
    /// one byte, compiled, it wrote over whatever lay beside it.
    #[test]
    fn an_object_known_by_its_address_has_the_room_up_to_the_next() {
        let text = printed("4883ec3848895424204889e1e8fb000000488b4424204883c438c3");
        says(&text, &["uint8_t local_0[0x20];    // only its address is used", "uint64_t local_20;", "(&local_0 "]);
        let text = printed("534883ec204889cb488d4c2408e8fb0000004889d84883c4205bc3");
        says(&text, &["uint8_t local_8[0x18];    // only its address is used", "(&local_8)"]);
    }

    /// `lea rbx,[rsp+8]; mov [rbx-8],rcx; …; mov rax,[rbx+8]`: a compiler goes both ways
    /// from an address it keeps, and the text does from the variable that holds it. As
    /// `&local_8` of a variable that begins there, the step down was out of it.
    #[test]
    fn what_is_reached_from_a_kept_address_is_of_its_variable() {
        // push rbx; sub rsp,0x30; lea rbx,[rsp+8]; mov [rbx-8],rcx; mov [rsp+0x20],r8;
        // mov rcx,rbx; call f; mov rax,[rbx-8]; add rax,[rbx+8]; add rax,[rsp+0x20]; …
        let text = printed("534883ec30488d5c240848894bf84c894424204889d9e8fb000000488b43f84803430848034424204883c4305bc3");
        says(&text, &["uint8_t local_0[0x20];", "uint64_t local_20;", "= &local_0[0x8];", "->field_neg_0x8 = rcx;"]);
        // The same up, over a slot with a name of its own: lea rbx,[rsp+8]; mov [rsp+0x10],r8; …; mov rax,[rbx+8]; ret
        let text = printed("534883ec30488d5c24084c894424104889d9e8fb000000488b43084883c4305bc3");
        assert!(!text.contains("local_10"), "{text}");
    }

    /// `rep movsq` of two words onto `[rsp]`, where each was stored and is read by itself:
    /// the two are one variable of sixteen bytes, what is read of it is what was copied, and
    /// the slot behind them is another. As a variable of eight, the copy ran over its end.
    #[test]
    fn a_repeated_copy_is_of_as_many_bytes_as_it_says() {
        let text = printed("4883ec3848890c2448895424084c894424184889e74c89ceb902000000f348a5488b0424480344240848034424184883c438c3");
        says(&text, &["uint8_t local_0[0x10];", "__rep_movsq(&local_0, r9, ", "(*(uint64_t*)&local_0 + *(uint64_t*)&local_0[0x8]) + local_18"]);
        // `rep stosq` of `n & 3` words: at the most three, and `[rsp+0x20]` is none of them.
        let text = printed("4883ec3848890c2448895424204889e74489c183e10331c0f348ab488b042448034424204883c438c3");
        says(&text, &["uint8_t local_0[0x18];", "__rep_stosq(&local_0, "]);
    }

    /// `prefetcht0 [rsp+8]; pause` between a store and the read of it: neither touches
    /// memory, and the value read is the one stored.
    #[test]
    fn a_hint_leaves_memory_as_it_was() {
        let text = printed("4883ec1848894c24080f184c2408f390488b4424084883c418c3");
        says(&text, &["__prefetcht0(&local_8);", "__pause();", "return rcx;"]);
    }

    /// `s.a = ..; s.b = ..; s.c = ..; f(&s)`: nothing here reads the two behind the first,
    /// so whoever has the address does.
    #[test]
    fn what_only_a_callee_can_read_is_in_the_object_it_is_given() {
        let text = printed("4883ec18890c24895424044c894424084889e1e8fb0000004883c418c3");
        says(&text, &["uint8_t local_0[0x10];", "*(uint32_t*)&local_0 = ", "*(uint32_t*)&local_0[0x4] = ", "*(uint64_t*)&local_0[0x8] = "]);
    }

    /// `v[0] = 0; f(v); v[0]` with 36 bytes behind the four, and the same with the eight
    /// that align a frame: the first is an array, the second a number.
    #[test]
    fn a_slot_whose_address_goes_on_is_longer_than_its_access_where_more_than_alignment_follows() {
        let text = printed("4883ec28c70424000000004889e1e8fb0000008b04244883c428c3");
        says(&text, &["uint8_t local_0[0x28];", "*(uint32_t*)&local_0 = 0x0;"]);
        let text = printed("4883ec28c744241c00000000488d4c241ce8fb0000008b44241c4883c428c3");
        says(&text, &["uint32_t local_1c;", "local_1c = 0x0;", "(&local_1c)"]);
    }

    /// `lea rbp,[rsp-0x20]` and then `sub rsp,0x40`: where the frame pointer stands, in the
    /// middle of an array, is no place of the function's, and setting it is no statement.
    #[test]
    fn a_frame_pointer_in_the_middle_of_an_object_does_not_end_it() {
        let text = printed("55488d6c24e04883ec4048895518488d4c2410e8fb000000488b45184883c4405dc3");
        says(&text, &["uint8_t local_neg_10[0x28];", "local_18 = ", "(&local_neg_10"]);
        assert!(!text.contains("rbp"), "the frame pointer is in\n{text}");
    }

    /// `mov rdi,rsp; call f; lea rbp,[rsp+4]; 1: add eax,[rbp]; add rbp,4; lea rcx,[rsp+0x10];
    /// cmp rbp,rcx; jne 1b`: the register is a pointer that goes over an array, and where it
    /// starts is a statement. Nothing gave the variable a value.
    #[test]
    fn a_pointer_in_the_register_of_the_frame_is_given_where_it_starts() {
        let text = printed("554883ec204889e7e800010000488d6c240431c00345004883c504488d4c24104839cd75ef4883c4205dc3");
        says(&text, &[" = &local_4;\n", " + 0x4);\n"]);
    }

    /// `mov [rsp+8],rcx; and edx,7; movzx eax,[rsp+rdx+8]`: a byte of the eight at 8. It was
    /// said from the slot the stack pointer is at, `(&local_0 + rdx) + 0x8`: past the end of
    /// a variable of one byte, and with no word of the one it reads.
    #[test]
    fn an_index_into_one_slot_is_said_from_that_slot() {
        let text = printed("4883ec1848894c240883e2070fb64414084883c418c3");
        says(&text, &["uint64_t local_8;", "*(uint8_t*)((uint8_t*)&local_8 + "]);
        assert!(!text.contains("local_0"), "{text}");
        // `mov [rsp+8],rcx; and edx,3; mov ax,[rsp+rdx*2+8]`, and an address made of it.
        let text = printed("4883ec1848894c240883e203668b4454084883c418c3");
        says(&text, &["((uint16_t*)&local_8)["]);
        assert!(!text.contains("local_0"), "{text}");
    }

    /// `for (i = 0; i < 16; i++) a[i] = 1; … (uint8_t)a[13]`: nothing else stores to the element
    /// read, so it is one of those the loop stores, which are sixteen. It was a variable nobody
    /// gives a value, and the array ended where it stood.
    #[test]
    fn an_element_read_by_itself_is_of_the_array_a_loop_fills() {
        let text = printed("4881ec9800000031c048c744c4080100000048ffc04883f81075ee0fb64424704881c498000000c3");
        says(&text, &["uint8_t local_8[0x80];\n", "((uint64_t*)&local_8)[", "*(uint8_t*)&local_8[0x68]"]);
        assert!(!text.contains("local_70"), "{text}");
    }

    /// `mov rax,rsp; lea rcx,[rsp+0x20]; 1: mov [rax],rdi; add rax,8; cmp rax,rcx; jne 1b`: an
    /// array gone over by a pointer. The declarations gave it one byte.
    #[test]
    fn an_array_a_pointer_goes_over_has_its_room() {
        let text = printed("4883ec384889e0488d4c24204889384883c0084839c875f4488b4424084883c438c3");
        says(&text, &["uint8_t local_0[0x20];", "&local_0;", "*(uint64_t*)&local_0[0x8]"]);
    }

    /// `lea rcx,[rsp+rdx*4+0x10]`, and `mov [rsp+rcx*4],edx; mov eax,[rsp+r8*4]`: an index
    /// nothing bounds goes over the whole room, and the address is of the slot the constant
    /// says, wherever in the sum it stands.
    #[test]
    fn an_index_goes_over_the_room_behind_its_slot() {
        let text = printed("4883ec38488d4c9410e8fb0000004883c438c3");
        says(&text, &["uint8_t local_10[0x28];", "(&local_10[0x0] + (rdx * 0x4))"]);
        let text = printed("4883ec4889148c428b04844883c448c3");
        says(&text, &["uint8_t local_0[0x48];", "((uint32_t*)&local_0)[rcx] = ", "((uint32_t*)&local_0)[r8]"]);
    }
}
