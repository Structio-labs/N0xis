// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What the memory rules know of a function's own frame.
//!
//! **Where an address is** has one home, [`crate::ssa::Frame`]: an offset from the
//! stack pointer at entry, whichever register the instruction names it by. A frame
//! set up with `lea rbp,[rsp+0x40]` reaches one slot as `rsp+0x50` and as
//! `rbp+0x10`, and the optimizer used to key memory by the register: a store
//! through one name did not replace what the other had stored, and `return` gave
//! the value from before it (`rewritten(5,7)` printed 5, the processor returns 7).
//!
//! This module adds what comparing two accesses needs beside the offset:
//!
//! * which names hold an address formed from the stack pointer **at an offset
//!   nothing here knows** (past an `alloca`, an `and rsp,-16`, a merge of two
//!   depths, a computed index). An access through one may touch any slot;
//! * which slots only the prologue and the epilogue use, which nothing else touches
//!   whatever is known of the address, and which a call reads as its arguments;
//! * where the stack pointer stands when a block is entered, which is what says
//!   which slots a call writes over by position.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{BinOp, CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;

use crate::Ctx;
use crate::ssa::{Frame, Moves, SsaBlock};

/// What [`FrameView`] asks of the target: read once from the context, since every
/// round of the optimizer builds a view.
#[derive(Clone, Debug, Default)]
pub(crate) struct FrameTarget {
    sp: Option<&'static str>,
    word_bytes: Option<u8>,
    /// Bytes between the stack pointer at a call and its first stack argument: Win64's
    /// home space for the four register arguments.
    home_space: i128,
    /// Registers a callee gives back as it found them, so that an entry value stored
    /// from one is a save and never data.
    preserved: HashSet<String>,
    /// Vector registers are in no register file here: every one not listed as
    /// volatile is preserved, where the convention lists any.
    volatile_vectors: Option<HashSet<&'static str>>,
}

impl FrameTarget {
    pub(crate) fn of(ctx: &Ctx) -> FrameTarget {
        let sp = ctx.arch.stack_pointer();
        let (mut preserved, mut volatile_vectors) = (HashSet::new(), None);
        if let Some(cc) = crate::ir::abi_conv(ctx) {
            let regs = ctx.arch.regs();
            let lost: HashSet<&str> = cc.volatile.iter().chain(cc.int_args).chain([&cc.ret]).filter_map(|&r| regs.name(r)).collect();
            preserved = regs.all().iter().map(|r| r.name).filter(|n| !lost.contains(n) && Some(*n) != sp).map(str::to_string).collect();
            volatile_vectors = (!cc.volatile_float.is_empty()).then(|| cc.volatile_float.iter().copied().collect());
        }
        let word_bytes = ctx.arch.pointer_size();
        let win64 = sp == Some("rsp") && word_bytes == Some(8) && n0xis_sources::MemorySource::abi_name(ctx.source) != "sysv";
        FrameTarget { sp, word_bytes, home_space: if win64 { 0x20 } else { 0 }, preserved, volatile_vectors }
    }

    /// Does a call put its return address on the stack? On x86 it does.
    pub(crate) fn pushes_return_address(&self) -> bool {
        self.sp == Some("rsp")
    }

    pub(crate) fn is_return_address(&self, base: &Base, off: i128) -> bool {
        self.pushes_return_address() && *base == Base::Frame && (0..self.word_bytes.map_or(0, i128::from)).contains(&off)
    }

    fn is_preserved(&self, register: &str) -> bool {
        self.preserved.contains(register)
            || self.volatile_vectors.as_ref().is_some_and(|v| register.starts_with("xmm") && !v.contains(register))
    }
}

/// What an offset is measured from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Base {
    /// The stack pointer at entry: a slot of this function's frame, or of its
    /// caller's above it. It has no register name, so one slot cannot have two.
    Frame,
    /// Nothing: a fixed address, a global. Two different ones do not overlap.
    Absolute,
    /// The value of one SSA name. Where that is a stack pointer whose own place is
    /// unknown (`and rsp,-16`), every address a constant away from it is measured
    /// from it, so the slots of an aligned frame have one name each too.
    Var(String),
}

impl From<&str> for Base {
    fn from(name: &str) -> Base {
        Base::Var(name.to_string())
    }
}

impl std::fmt::Display for Base {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Base::Frame => f.write_str("frame"),
            Base::Absolute => f.write_str("__abs"),
            Base::Var(name) => f.write_str(name),
        }
    }
}

/// Where an access goes, as far as that is known.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Place {
    /// A constant away from a base.
    At(Base, i128),
    /// Formed from the stack pointer and something not constant, `[rsp+rcx*8+0x20]`:
    /// some slot of the frame, and nothing says which.
    SomewhereInFrame,
    /// Some address with no simple form, not formed from the stack pointer.
    Unknown,
}

/// A slot of the frame: what its offset is from, the offset, and its bytes.
type Slot = (Base, i128, i128);

pub(crate) fn overlap(a_off: i128, a_bytes: i128, b_off: i128, b_bytes: i128) -> bool {
    a_off < b_off + b_bytes && b_off < a_off + a_bytes
}

/// The frame of one state of a function's blocks. See the module's text.
#[derive(Clone, Debug, Default)]
pub(crate) struct FrameView {
    sp: Option<&'static str>,
    entry: Frame,
    /// What has no place from entry and is a constant away from a version of the stack
    /// pointer that lost its own: which one, and how far.
    lost: HashMap<String, (Base, i128)>,
    /// Every name whose value is formed from the stack pointer, placed or not.
    derived: HashSet<String>,
    /// Where the stack pointer stands at each block's entry.
    sp_in: Vec<Option<(Base, i128)>>,
}

impl FrameView {
    pub(crate) fn of(blocks: &[SsaBlock], target: &FrameTarget) -> FrameView {
        let Some(sp) = target.sp else { return FrameView::default() };
        let moves = Moves::of(blocks, target.word_bytes);
        let entry = moves.offsets_from(&format!("{sp}.0"));
        let derived = derived_names(blocks, sp);
        let mut view = FrameView { sp: Some(sp), entry, lost: HashMap::new(), derived, sp_in: Vec::new() };
        let unplaced = blocks.iter().flat_map(|b| {
            b.phis.iter().map(|p| p.dst.as_str()).chain(b.stmts.iter().filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                _ => None,
            }))
        });
        for name in unplaced.filter(|n| root(n) == sp) {
            if view.place_name(name).is_none() {
                let from = moves.root(name);
                let base = Base::Var(from.to_string());
                for (led, off) in moves.offsets_from(from).iter() {
                    view.lost.entry(led.clone()).or_insert_with(|| (base.clone(), *off));
                }
            }
        }
        view.sp_in = view.stack_pointer_at_entries(blocks, sp);
        view
    }

    fn place_name(&self, name: &str) -> Option<(Base, i128)> {
        self.entry.get(name).map(|off| (Base::Frame, off)).or_else(|| self.lost.get(name).cloned())
    }

    fn place_in_frame(&self, e: &MicroExpr) -> Option<(Base, i128)> {
        let (name, c) = self.entry.split(e)?;
        self.place_name(name).map(|(base, off)| (base, self.entry.wrap(off + c)))
    }

    /// The one answer to where an address points, for every memory rule.
    pub(crate) fn place(&self, addr: &MicroExpr) -> Place {
        if let Some((base, off)) = self.place_in_frame(addr) {
            return Place::At(base, off);
        }
        match simple_address(addr) {
            Some((base, off)) => Place::At(base, off),
            None if self.is_derived(addr) => Place::SomewhereInFrame,
            None => Place::Unknown,
        }
    }

    /// Is this place a slot of the frame, at a known offset or not?
    pub(crate) fn in_frame(&self, place: &Place) -> bool {
        match place {
            Place::At(base, _) => self.is_frame_base(base),
            Place::SomewhereInFrame => true,
            Place::Unknown => false,
        }
    }

    pub(crate) fn is_frame_base(&self, base: &Base) -> bool {
        match base {
            Base::Frame => true,
            Base::Absolute => false,
            Base::Var(name) => self.is_derived_name(name),
        }
    }

    /// Is `base` the frame itself, not merely some address in it: the entry stack
    /// pointer, or one whose place from there is lost?
    pub(crate) fn is_stack_pointer(&self, base: &Base) -> bool {
        match base {
            Base::Frame => true,
            Base::Absolute => false,
            Base::Var(name) => self.sp.is_some_and(|sp| root(name) == sp),
        }
    }

    fn is_derived_name(&self, name: &str) -> bool {
        self.derived.contains(name) || self.sp.is_some_and(|sp| root(name) == sp)
    }

    /// Is the value of `e` formed from the stack pointer? What a load reads and what
    /// a call returns is not, and neither is the answer of a comparison.
    pub(crate) fn is_derived(&self, e: &MicroExpr) -> bool {
        self.sp.is_some() && formed_from(e, &|name| self.is_derived_name(name))
    }

    /// Where the stack pointer stands when block `b` is entered.
    pub(crate) fn stack_pointer_in(&self, b: usize) -> Option<(Base, i128)> {
        self.sp_in.get(b).cloned().flatten()
    }

    /// Where a statement leaves the stack pointer, if it moves it.
    pub(crate) fn moves_stack_pointer(&self, stmt: &MicroStmt) -> Option<Option<(Base, i128)>> {
        match stmt {
            MicroStmt::Assign { dst, .. } if self.sp.is_some_and(|sp| root(dst) == sp) => Some(self.place_name(dst)),
            _ => None,
        }
    }

    fn stack_pointer_at_entries(&self, blocks: &[SsaBlock], sp: &str) -> Vec<Option<(Base, i128)>> {
        let index: HashMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
        // Not seen, or seen and what is known of it.
        let mut at: Vec<Option<Option<(Base, i128)>>> = vec![None; blocks.len()];
        let mut work = Vec::new();
        if !blocks.is_empty() {
            at[0] = Some(Some((Base::Frame, 0)));
            work.push(0);
        }
        // A block no edge leads to is entered from somewhere nothing here knows.
        let mut entered = vec![false; blocks.len()];
        for t in blocks.iter().flat_map(|b| &b.successors).filter_map(|s| index.get(&s.to.0)) {
            entered[*t] = true;
        }
        for i in 1..blocks.len() {
            if !entered[i] {
                at[i] = Some(None);
                work.push(i);
            }
        }
        while let Some(i) = work.pop() {
            let merged = blocks[i].phis.iter().find(|p| p.var == sp).map(|p| self.place_name(&p.dst));
            let mut here = merged.unwrap_or_else(|| at[i].clone().flatten());
            for s in &blocks[i].stmts {
                if let Some(moved) = self.moves_stack_pointer(&s.stmt) {
                    here = moved;
                }
            }
            for t in blocks[i].successors.iter().filter_map(|s| index.get(&s.to.0)).copied() {
                let next = match &at[t] {
                    None => here.clone(),
                    Some(known) if *known == here => continue,
                    Some(None) => continue,
                    Some(Some(_)) => None,
                };
                at[t] = Some(next);
                work.push(t);
            }
        }
        for (i, b) in blocks.iter().enumerate() {
            if let Some(p) = b.phis.iter().find(|p| p.var == sp) {
                at[i] = Some(self.place_name(&p.dst));
            }
        }
        at.into_iter().map(Option::flatten).collect()
    }
}

/// What some slots of the frame are for, where the convention says it. Read once,
/// from the blocks before propagation, where every access is still in the form its
/// instruction has; a slot's offset means the same in every round after.
#[derive(Clone, Debug, Default)]
pub(crate) struct SlotRoles {
    /// The slots only the prologue and the epilogue use: every store there keeps the
    /// entry value of a register the convention preserves, and every load puts it back
    /// in that register. No object of the program lies on one, so no address the
    /// program computes leads there. A register stored and never put back is a save
    /// only in a function that never returns: one that does owes it to its caller.
    pub(crate) saves: Vec<Slot>,
    /// The stores that give a call an argument, by their instruction: to the words from
    /// where the convention puts the first one up, as far as they are written and not
    /// read back here. The callee is handed no address for them, and nothing in this
    /// function reads them, so they look like stores nobody can see: `push 5; call f`
    /// lost the 5.
    pub(crate) arguments: HashSet<Va>,
}

/// One access to the frame, as [`SlotRoles`] asks of it.
struct Access<'b> {
    slot: Slot,
    /// The register whose entry value a store keeps, or that a load puts back.
    keeps: Option<&'b str>,
    load: bool,
    /// A load whose value something reads. `pop rcx` after a call takes the argument
    /// away, and is no reading of it.
    used: bool,
    at: Va,
}

/// What every access to one slot says of it together.
struct SlotUse<'b> {
    slot: Slot,
    /// The register all of them keep or put back, if it is one.
    keeps: Option<&'b str>,
    loaded: bool,
    read: bool,
    stores: Vec<Va>,
}

impl SlotRoles {
    pub(crate) fn of(blocks: &[SsaBlock], view: &FrameView, target: &FrameTarget) -> SlotRoles {
        let returns = blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s.stmt, MicroStmt::Return(_)));
        let mut seen: Vec<SlotUse> = Vec::new();
        let mut index: HashMap<Slot, usize> = HashMap::new();
        for a in frame_accesses(blocks, view, target) {
            let i = *index.entry(a.slot.clone()).or_insert_with(|| {
                seen.push(SlotUse { slot: a.slot, keeps: a.keeps, loaded: false, read: false, stores: Vec::new() });
                seen.len() - 1
            });
            let slot = &mut seen[i];
            slot.keeps = slot.keeps.filter(|k| a.keeps == Some(k));
            slot.loaded |= a.load;
            slot.read |= a.load && a.used;
            if !a.load {
                slot.stores.push(a.at);
            }
        }
        let over = |slot: &Slot| {
            let (base, off, bytes) = slot.clone();
            seen.iter().filter(move |o| o.slot.0 == base && overlap(o.slot.1, o.slot.2, off, bytes))
        };
        let mut roles = SlotRoles::default();
        for s in seen.iter().filter(|s| s.keeps.is_some() && !s.stores.is_empty()) {
            if over(&s.slot).count() == 1 && (!returns || s.loaded) {
                roles.saves.push(s.slot.clone());
            }
        }
        let Some(word) = target.word_bytes.map(i128::from) else { return roles };
        let saves = roles.saves.clone();
        let written = |slot: &Slot| {
            let mut there = over(slot).peekable();
            there.peek().is_some() && there.all(|o| !o.read) && !saves.contains(slot)
        };
        for (base, sp, tail) in calls_from(blocks, view) {
            // A jump leaves the return address where this function's caller put it.
            let first = sp + target.home_space + if tail && target.pushes_return_address() { word } else { 0 };
            let slot = |k: i128| (base.clone(), first + k * word, word);
            // One word nothing writes is what aligns the argument after it.
            let end = (0..).find(|k| !written(&slot(*k)) && !written(&slot(k + 1))).unwrap_or(0);
            roles.arguments.extend(over(&(base.clone(), first, end * word)).flat_map(|s| s.stores.iter().copied()));
        }
        roles
    }

    pub(crate) fn is_save(&self, base: &Base, off: i128) -> bool {
        self.saves.iter().any(|(b, at, bytes)| b == base && (*at..at + bytes).contains(&off))
    }
}

/// Where the stack pointer stands at each call, and whether the call is a jump that
/// ends the function.
fn calls_from(blocks: &[SsaBlock], view: &FrameView) -> Vec<(Base, i128, bool)> {
    let mut out: Vec<(Base, i128, bool)> = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        let mut sp = view.stack_pointer_in(i);
        let last = b.stmts.iter().rposition(|s| matches!(s.stmt, MicroStmt::Call { .. }));
        for (k, s) in b.stmts.iter().enumerate() {
            if let Some(moved) = view.moves_stack_pointer(&s.stmt) {
                sp = moved;
            }
            if matches!(&s.stmt, MicroStmt::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)))
                && let Some((base, off)) = &sp
            {
                let call = (base.clone(), *off, b.terminator == "tail-call" && Some(k) == last);
                if !out.contains(&call) {
                    out.push(call);
                }
            }
        }
    }
    out
}

fn frame_accesses<'b>(blocks: &'b [SsaBlock], view: &FrameView, target: &FrameTarget) -> Vec<Access<'b>> {
    let slot_of = |addr: &MicroExpr, bits: n0xis_arch::Bits| match view.place(addr) {
        Place::At(base, off) if view.is_stack_pointer(&base) => Some((base, off, i128::from(bits.max(8) / 8))),
        _ => None,
    };
    let (read, computed_with) = names_read(blocks);
    let mut seen: Vec<Access> = Vec::new();
    for b in blocks {
        for (i, s) in b.stmts.iter().enumerate() {
            let mut whole: Option<&MicroExpr> = None;
            match &s.stmt {
                MicroStmt::Store { addr, value, bits } => {
                    let keeps = bare_var(value).and_then(|v| v.strip_suffix(".0")).filter(|r| target.is_preserved(r));
                    seen.extend(slot_of(addr, *bits).map(|slot| Access { slot, keeps, load: false, used: false, at: s.va }));
                }
                MicroStmt::Assign { dst, value } => {
                    if let Some((addr, bits)) = bare_load(value) {
                        // `pop`: the same instruction moves the stack pointer. The lift
                        // gives every call every argument register, so what one takes
                        // bare is no evidence that the value popped is wanted.
                        let pop = b.stmts.get(i + 1).is_some_and(|n| n.va == s.va && view.moves_stack_pointer(&n.stmt).is_some());
                        let used = if pop { computed_with.contains(dst.as_str()) } else { read.contains(dst.as_str()) };
                        seen.extend(slot_of(addr, bits).map(|slot| Access { slot, keeps: Some(root(dst)), load: true, used, at: s.va }));
                        whole = Some(addr);
                    }
                }
                _ => {}
            }
            let mut inner = |addr: &MicroExpr, bits| seen.extend(slot_of(addr, bits).map(|slot| Access { slot, keeps: None, load: true, used: true, at: s.va }));
            match whole {
                Some(addr) => each_load(addr, &mut inner),
                None => crate::optimize::stmt_read_exprs(&s.stmt).into_iter().for_each(|e| each_load(e, &mut inner)),
            }
        }
        if let Some(c) = &b.condition {
            each_load(c, &mut |addr, bits| seen.extend(slot_of(addr, bits).map(|slot| Access { slot, keeps: None, load: true, used: true, at: b.end })));
        }
    }
    seen
}

/// The names something reads, and those something reads otherwise than as a bare
/// argument of a call. A merge reads what it merges where its own result is read.
fn names_read(blocks: &[SsaBlock]) -> (HashSet<&str>, HashSet<&str>) {
    let (mut read, mut computed_with): (HashSet<&str>, HashSet<&str>) = Default::default();
    for b in blocks {
        for s in &b.stmts {
            let call = matches!(&s.stmt, MicroStmt::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)));
            for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                let bare = call && matches!(e, MicroExpr::Var(_));
                crate::optimize::walk_expr_vars(e, &mut |v| {
                    read.insert(v);
                    if !bare {
                        computed_with.insert(v);
                    }
                });
            }
            if let MicroStmt::Unlifted { reads, .. } = &s.stmt {
                read.extend(reads.regs().iter().map(String::as_str));
                computed_with.extend(reads.regs().iter().map(String::as_str));
            }
        }
        if let Some(c) = &b.condition {
            crate::optimize::walk_expr_vars(c, &mut |v| {
                read.insert(v);
                computed_with.insert(v);
            });
        }
    }
    for names in [&mut read, &mut computed_with] {
        loop {
            let before = names.len();
            for p in blocks.iter().flat_map(|b| &b.phis) {
                if names.contains(p.dst.as_str()) {
                    names.extend(p.inputs.iter().map(|i| i.value.as_str()));
                }
            }
            if names.len() == before {
                break;
            }
        }
    }
    (read, computed_with)
}

/// The offset each slot of the frame is named by. A slot's name is the offset its
/// address was formed with ([`crate::typeinfer::stack_local_name`]), and a slot two
/// registers reach had two: `one_slot` wrote `local_50`, returned `local_10`, and
/// nothing said they were one. The name is the frame pointer's where it reaches the
/// slot, since that register stays where it is through the body, and else the first
/// the instructions use; of several, one no other slot has.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SlotNames {
    at: Frame,
    /// By offset from the stack pointer at entry.
    named: BTreeMap<i128, i64>,
    /// Every offset a slot is named by, and those of slots reached from a stack pointer
    /// at no known place, which are named as they are spelled.
    taken: HashSet<i64>,
    /// The versions of the stack pointer the text gives as a variable: one at no known
    /// place that is not the stack pointer moved by a constant, `rsp.2 = (rsp.1 -
    /// rax.2)`, and what a merge joins with one.
    shown: HashSet<String>,
}

impl SlotNames {
    /// Read off the blocks before propagation, so that every form of the function
    /// that is printed calls a slot the same.
    pub(crate) fn of(blocks: &[SsaBlock], at: Frame, sp: Option<&str>) -> SlotNames {
        // The offsets each slot is formed with, the frame pointer's first.
        let mut spelled: BTreeMap<i128, Vec<i64>> = BTreeMap::new();
        let mut taken: HashSet<i64> = HashSet::new();
        let mut note = |addr: &MicroExpr| {
            let Some((Base::Var(base), off)) = simple_address(addr) else { return };
            let Ok(off) = i64::try_from(off) else { return };
            let Some(from) = at.get(&base) else {
                if sp == Some(root(&base)) {
                    taken.insert(off);
                }
                return;
            };
            let offsets = spelled.entry(from + i128::from(off)).or_default();
            match root(&base) {
                _ if offsets.contains(&off) => {}
                "rbp" => offsets.insert(0, off),
                "rsp" => offsets.push(off),
                _ => {}
            }
        };
        for b in blocks {
            for s in &b.stmts {
                if let MicroStmt::Store { addr, .. } = &s.stmt {
                    note(addr);
                }
                crate::optimize::stmt_read_exprs(&s.stmt).into_iter().for_each(|e| each_address(e, &mut note));
            }
            if let Some(c) = &b.condition {
                each_address(c, &mut note);
            }
        }
        let mut named: BTreeMap<i128, i64> = BTreeMap::new();
        // The frame pointer's own place is its offset 0, where no other slot is called
        // that: what is read beside it is written `rbp.1->field_neg_0x30`, and after
        // `rbp.1 = &local_neg_8` that read as a slot 8 bytes below the one it is.
        let own: BTreeSet<i128> = blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } if root(dst) == "rbp" => at.get(dst),
                _ => None,
            })
            .collect();
        for (slot, offsets) in spelled.iter().filter(|(slot, o)| o.len() == 1 && !own.contains(slot)) {
            named.insert(*slot, offsets[0]);
            taken.insert(offsets[0]);
        }
        for slot in own {
            if taken.insert(0) {
                named.insert(slot, 0);
            }
        }
        for (slot, offsets) in &spelled {
            // One only some other register reaches is not spelled by its place at all.
            let (false, Some(first)) = (named.contains_key(slot), offsets.first()) else { continue };
            let offset = offsets.iter().find(|o| !taken.contains(o)).unwrap_or(first);
            named.insert(*slot, *offset);
            taken.insert(*offset);
        }
        let mut shown: HashSet<String> = blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value } => sp.filter(|sp| root(dst) == *sp && at.get(dst).is_none() && !is_bookkeeping(value, sp)).map(|_| dst.clone()),
                _ => None,
            })
            .collect();
        loop {
            let before = shown.len();
            for p in blocks.iter().flat_map(|b| &b.phis).filter(|p| sp == Some(p.var.as_str())) {
                if shown.contains(&p.dst) || p.inputs.iter().any(|i| shown.contains(&i.value)) {
                    shown.insert(p.dst.clone());
                    shown.extend(p.inputs.iter().map(|i| i.value.clone()));
                }
            }
            if shown.len() == before {
                break;
            }
        }
        SlotNames { at, named, taken, shown }
    }

    /// The offset the slot at `base + off` is named by: `off` itself where the slot
    /// is reached one way, or where `base` is at no known place in the frame. A slot no
    /// instruction spells, the sum of two that do, does not take another slot's name.
    pub(crate) fn offset(&self, base: &str, off: i64) -> i64 {
        let Some(slot) = self.at.get(base).map(|from| from + i128::from(off)) else { return off };
        let free = |o: &i64| !self.taken.contains(o);
        self.named.get(&slot).copied().unwrap_or_else(|| [off, slot as i64].into_iter().find(free).unwrap_or(off))
    }

    /// `e` as a name and a constant away from it, as [`Frame`] reads one.
    pub(crate) fn split<'e>(&self, e: &'e MicroExpr) -> Option<(&'e str, i128)> {
        self.at.split(e)
    }

    /// Does the text give this version of the stack pointer as a variable? Its moves by
    /// a constant are not shown, so a version they lead to is an address and no name.
    pub(crate) fn is_shown(&self, sp_version: &str) -> bool {
        self.shown.contains(sp_version)
    }
}

/// Is `e` built only from the stack pointer and constants, at any depth? A one-level
/// check missed `rsp.2 = ((rsp.0 & -0x20) + -0x80)` — align, then allocate — which is
/// how a function needing 32-byte alignment opens, and which survived on a Qt build the
/// first version was not measured against.
pub(crate) fn is_bookkeeping(e: &MicroExpr, sp: &str) -> bool {
    match e {
        MicroExpr::Var(n) => root(n) == sp,
        MicroExpr::Const { .. } => true,
        MicroExpr::Binary(_, l, r) => is_bookkeeping(l, sp) && is_bookkeeping(r, sp),
        MicroExpr::Unary(_, v) | MicroExpr::Cast { expr: v, .. } | MicroExpr::AddrOf(v) => is_bookkeeping(v, sp),
        _ => false,
    }
}

/// Every address in `e`: read from, or taken as a value.
fn each_address<'e>(e: &'e MicroExpr, f: &mut impl FnMut(&'e MicroExpr)) {
    if let MicroExpr::Load { addr: x, .. } | MicroExpr::AddrOf(x) = e {
        f(x);
    }
    if let MicroExpr::Call { target: CallTarget::Indirect(t), .. } = e {
        each_address(t, f);
    }
    for c in crate::typeinfer::expr_children(e) {
        each_address(c, f);
    }
}

/// The address a variable and a constant spell, or a constant by itself, with nothing
/// asked of the frame. `None` for anything richer: an index, a nested expression.
fn simple_address(addr: &MicroExpr) -> Option<(Base, i128)> {
    match addr {
        MicroExpr::Var(name) => Some((Base::Var(name.clone()), 0)),
        // A fixed absolute address, a global. Two different constants name two
        // different memory locations, so keying them lets a store to one global
        // stop clobbering a load of another (sound: they cannot alias). A store
        // through a *register* base still clobbers these (the register could
        // hold the global's address), handled by the different-base rule.
        MicroExpr::Const { value, .. } => Some((Base::Absolute, *value)),
        MicroExpr::Binary(BinOp::Add, l, r) => match (l.as_ref(), r.as_ref()) {
            (MicroExpr::Var(name), MicroExpr::Const { value, .. }) => Some((Base::Var(name.clone()), *value)),
            (MicroExpr::Const { value, .. }, MicroExpr::Var(name)) => Some((Base::Var(name.clone()), *value)),
            _ => None,
        },
        // `base - k` is the slot `k` bytes below `base` — how the A32 lift
        // spells every negative offset (`str r3, [sp, #-8]`, the slots a
        // `push` writes). Without this arm none of those was a location at all,
        // so no store to one was ever forwarded, and a store to one was an
        // unknown-address store to everything else.
        MicroExpr::Binary(BinOp::Sub, l, r) => match (l.as_ref(), r.as_ref()) {
            (MicroExpr::Var(name), MicroExpr::Const { value, .. }) => Some((Base::Var(name.clone()), value.checked_neg()?)),
            _ => None,
        },
        _ => None,
    }
}

fn root(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn bare_var(e: &MicroExpr) -> Option<&str> {
    match e {
        MicroExpr::Var(v) => Some(v),
        MicroExpr::Cast { expr, .. } => bare_var(expr),
        _ => None,
    }
}

fn bare_load(e: &MicroExpr) -> Option<(&MicroExpr, n0xis_arch::Bits)> {
    match e {
        MicroExpr::Load { addr, bits, .. } => Some((addr, *bits)),
        MicroExpr::Cast { expr, .. } => bare_load(expr),
        _ => None,
    }
}

/// Every load in `e`, an indirect call's target included: its address and width.
pub(crate) fn each_load<'e>(e: &'e MicroExpr, f: &mut impl FnMut(&'e MicroExpr, n0xis_arch::Bits)) {
    if let MicroExpr::Load { addr, bits, .. } = e {
        f(addr, *bits);
    }
    if let MicroExpr::Call { target: CallTarget::Indirect(t), .. } = e {
        each_load(t, f);
    }
    for c in crate::typeinfer::expr_children(e) {
        each_load(c, f);
    }
}

fn formed_from(e: &MicroExpr, is: &impl Fn(&str) -> bool) -> bool {
    match e {
        MicroExpr::Var(name) => is(name),
        MicroExpr::AddrOf(x) | MicroExpr::Unary(_, x) | MicroExpr::Cast { expr: x, .. } => formed_from(x, is),
        MicroExpr::Binary(op, l, r) => !crate::optimize::is_comparison(*op) && (formed_from(l, is) || formed_from(r, is)),
        MicroExpr::Select { a, b, .. } => formed_from(a, is) || formed_from(b, is),
        // An intrinsic computes a value from its operands.
        MicroExpr::Call { target: CallTarget::Intrinsic(_), args } => args.iter().any(|a| formed_from(a, is)),
        MicroExpr::Load { .. }
        | MicroExpr::Call { .. }
        | MicroExpr::Compare { .. }
        | MicroExpr::Const { .. }
        | MicroExpr::OpaqueFlags { .. }
        | MicroExpr::Unknown(_) => false,
    }
}

/// See [`FrameView::derived`]. The versions of the stack pointer itself are not
/// listed: their name says it.
fn derived_names(blocks: &[SsaBlock], sp: &str) -> HashSet<String> {
    let mut derived: HashSet<String> = HashSet::new();
    // A block nothing here leads to, a landing pad or an unresolved jump's arm, holds
    // versions defined nowhere: a register that keeps a frame address elsewhere may
    // keep one there. Named by the register, since that is all that is known.
    let defined: HashSet<&str> = blocks
        .iter()
        .flat_map(|b| {
            b.phis.iter().map(|p| p.dst.as_str()).chain(b.stmts.iter().filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                MicroStmt::Call { ret, .. } => ret.as_deref(),
                _ => None,
            }))
        })
        .collect();
    let mut undefined: Vec<&str> = Vec::new();
    crate::optimize::each_var(blocks, &mut |v| {
        if !v.ends_with(".0") && !defined.contains(v) {
            undefined.push(v);
        }
    });
    undefined.sort_unstable();
    undefined.dedup();
    loop {
        let before = derived.len();
        for b in blocks {
            for p in &b.phis {
                if !derived.contains(&p.dst) && p.inputs.iter().any(|i| root(&i.value) == sp || derived.contains(&i.value)) {
                    derived.insert(p.dst.clone());
                }
            }
            for s in &b.stmts {
                if let MicroStmt::Assign { dst, value } = &s.stmt
                    && !derived.contains(dst)
                    && formed_from(value, &|v| root(v) == sp || derived.contains(v))
                {
                    derived.insert(dst.clone());
                }
            }
        }
        if !undefined.is_empty() {
            let registers: HashSet<String> = derived.iter().map(|d| root(d).to_string()).collect();
            derived.extend(undefined.iter().filter(|v| registers.contains(root(v))).map(|v| v.to_string()));
        }
        if derived.len() == before {
            return derived;
        }
    }
}

#[cfg(test)]
mod tests {
    use n0xis_arch::{MicroExpr, MicroStmt, X64};
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use crate::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, OptArtifact, OptimizePass, Pass, SsaPass};

    /// The bytes in a process whose convention is Windows', which is where these
    /// frames come from. What each returns there, the processor says of the same
    /// shapes in `oracle/frame_slots.S`.
    fn optimized(code: Vec<u8>) -> OptArtifact {
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        OptimizePass.run(&ctx, SsaPass.run(&ctx, cfg).unwrap()).unwrap()
    }

    fn printed(code: Vec<u8>, style: DecompStyle) -> String {
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        let input = DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().pseudo.join("\n")
    }

    /// The registers the caller put a value in, `rcx`, `rdx` and `r8`, whose value
    /// some store left in the function still writes.
    fn stored(opt: &OptArtifact) -> Vec<&str> {
        let mut out: Vec<&str> = opt
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Store { value: MicroExpr::Var(v), .. } => Some(v.as_str()),
                _ => None,
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// Was any value carried to a load of it, the restore of `rbp` at the end aside?
    fn forwarded(opt: &OptArtifact) -> bool {
        opt.delta.iter().any(|d| d.pass == "mem-forward" && !d.summary.contains("[frame-8]"))
    }

    /// Does the function load what it returns, and not state a value for it?
    fn returns_a_load(opt: &OptArtifact) -> bool {
        fn has_load(e: &MicroExpr) -> bool {
            matches!(e, MicroExpr::Load { .. }) || crate::typeinfer::expr_children(e).into_iter().any(has_load)
        }
        opt.blocks.iter().flat_map(|b| &b.stmts).any(|s| match &s.stmt {
            MicroStmt::Return(Some(e)) => has_load(e),
            MicroStmt::Assign { dst, value } => dst.starts_with("rax.") && has_load(value),
            _ => false,
        })
    }

    /// `f(&v)`, the address of the first of three fields: every field is written before
    /// the call, one of them by the frame's other name, and the callee reads them. The
    /// second and the third were removed as stores nobody could see. The saved `rbp` is
    /// still one: no address the program computes leads to it.
    #[test]
    fn an_object_handed_over_keeps_every_store_to_it() {
        let opt = optimized(vec![
            0x55, // push rbp
            0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, // sub rsp,0x80
            0x48, 0x8d, 0x6c, 0x24, 0x40, // lea rbp,[rsp+0x40]
            0x48, 0x89, 0x4d, 0x10, // mov [rbp+0x10],rcx
            0x48, 0x89, 0x55, 0x18, // mov [rbp+0x18],rdx
            0x4c, 0x89, 0x44, 0x24, 0x60, // mov [rsp+0x60],r8
            0x48, 0x8d, 0x4d, 0x10, // lea rcx,[rbp+0x10]
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0x23
            0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00, // add rsp,0x80
            0x5d, // pop rbp
            0xc3, // ret
        ]);
        assert_eq!(stored(&opt), ["r8.0", "rcx.0", "rdx.0"], "a store to an object that was handed over is gone: {:#?}", opt.blocks);
    }

    /// `f(end)`: the address handed over is one past the object, which lies below it.
    #[test]
    fn an_object_handed_over_by_its_end_keeps_every_store_to_it() {
        let opt = optimized(vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28],rcx
            0x48, 0x89, 0x54, 0x24, 0x30, // mov [rsp+0x30],rdx
            0x48, 0x8d, 0x4c, 0x24, 0x38, // lea rcx,[rsp+0x38]
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0x18
            0x48, 0x83, 0xc4, 0x48, // add rsp,0x48
            0xc3, // ret
        ]);
        assert_eq!(stored(&opt), ["rcx.0", "rdx.0"], "a store below the address handed over is gone: {:#?}", opt.blocks);
    }

    /// The callee is given the first field and may write the second: what is read from
    /// it after the call is read, and not what was stored before.
    #[test]
    fn a_field_read_after_the_call_that_may_change_it_is_read() {
        let opt = optimized(vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28],rcx
            0x48, 0x89, 0x54, 0x24, 0x30, // mov [rsp+0x30],rdx
            0x48, 0x8d, 0x4c, 0x24, 0x28, // lea rcx,[rsp+0x28]
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0x18
            0x48, 0x8b, 0x44, 0x24, 0x30, // mov rax,[rsp+0x30]
            0x48, 0x83, 0xc4, 0x48, // add rsp,0x48
            0xc3, // ret
        ]);
        assert!(returns_a_load(&opt), "a value from before the call is returned: {:#?}", opt.blocks);
    }

    /// The same where the call's result is used once, by the next instruction, and the
    /// call is folded into it: it is still a call, and it still came first.
    #[test]
    fn a_call_folded_into_an_expression_is_still_a_call() {
        let opt = optimized(vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28],rcx
            0x48, 0x89, 0x54, 0x24, 0x30, // mov [rsp+0x30],rdx
            0x48, 0x8d, 0x4c, 0x24, 0x28, // lea rcx,[rsp+0x28]
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0x18
            0x48, 0x83, 0xc0, 0x01, // add rax,0x1
            0x48, 0x8b, 0x4c, 0x24, 0x30, // mov rcx,[rsp+0x30]
            0x48, 0x01, 0xc8, // add rax,rcx
            0x48, 0x83, 0xc4, 0x48, // add rsp,0x48
            0xc3, // ret
        ]);
        assert!(!forwarded(&opt), "a value was carried over a folded call: {:#?}", opt.delta);
    }

    /// `[rbp+0x10]` and `[rsp+0x50]` are one slot where `rbp = rsp + 0x40`: the second
    /// store replaces the first.
    #[test]
    fn a_store_by_the_frames_other_name_replaces_what_was_there() {
        let opt = optimized(vec![
            0x55, // push rbp
            0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, // sub rsp,0x80
            0x48, 0x8d, 0x6c, 0x24, 0x40, // lea rbp,[rsp+0x40]
            0x48, 0x89, 0x4d, 0x10, // mov [rbp+0x10],rcx
            0x48, 0x89, 0x54, 0x24, 0x50, // mov [rsp+0x50],rdx
            0x48, 0x8b, 0x45, 0x10, // mov rax,[rbp+0x10]
            0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00, // add rsp,0x80
            0x5d, // pop rbp
            0xc3, // ret
        ]);
        let returned = opt.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match &s.stmt {
            MicroStmt::Return(Some(e)) => Some(e),
            _ => None,
        });
        assert_eq!(returned, Some(&MicroExpr::var("rdx.0")), "the slot's other name was not seen to be the slot: {:#?}", opt.blocks);
    }

    /// A field written through one register and then through the other has one name, the
    /// frame pointer's, in every form the function is printed in: `[rsp+0x58]` is
    /// `[rbp+0x18]` here, and printed as `local_58` it hid that the first is replaced.
    #[test]
    fn a_slot_two_registers_reach_has_one_name() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, // sub rsp,0x80
            0x48, 0x8d, 0x6c, 0x24, 0x40, // lea rbp,[rsp+0x40]
            0x48, 0x89, 0x4d, 0x10, // mov [rbp+0x10],rcx
            0x48, 0x89, 0x55, 0x18, // mov [rbp+0x18],rdx
            0x4c, 0x89, 0x44, 0x24, 0x58, // mov [rsp+0x58],r8
            0x48, 0x8d, 0x4d, 0x10, // lea rcx,[rbp+0x10]
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0x23
            0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00, // add rsp,0x80
            0x5d, // pop rbp
            0xc3, // ret
        ];
        for style in [DecompStyle::Ssa, DecompStyle::Goto] {
            let text = printed(code.clone(), style);
            let writes = text.lines().filter(|l| l.contains("local_18 = ")).count();
            assert!(writes == 2 && !text.contains("local_58"), "one slot has two names: {text}");
        }
    }

    /// `mov [rcx],rsp` hands over the object at the bottom of the frame. No move of the
    /// stack pointer prints, so `rsp.2` there was a name nothing says anything of; and
    /// what is written to `[rsp]` before the frame grew is not the object.
    #[test]
    fn the_stack_pointer_handed_over_is_the_address_of_its_slot() {
        let code = vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x14, 0x24, // mov [rsp],rdx
            0x48, 0x83, 0xec, 0x20, // sub rsp,0x20
            0x48, 0x89, 0x21, // mov [rcx],rsp
            0x48, 0x83, 0xc4, 0x68, // add rsp,0x68
            0xc3, // ret
        ];
        for style in [DecompStyle::Ssa, DecompStyle::Goto] {
            let text = printed(code.clone(), style);
            assert!(text.contains(" = &local_neg_68;") && !text.contains("rsp."), "the object handed over is not named: {text}");
        }
    }

    /// `push rbp; mov rbp,rsp`: the slot the frame pointer points at is the one its
    /// other slots are counted from, not the eighth byte below the entry.
    #[test]
    fn the_frame_pointers_own_place_is_its_offset_zero() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x89, 0x29, // mov [rcx],rbp
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        assert!(text.contains(" = &local_0;"), "the frame pointer is not where it is said to be: {text}");
    }

    /// `sub rsp,rcx` in a loop: the stack pointer is a variable of the function there, so
    /// what it is before the loop is said as well.
    #[test]
    fn a_stack_pointer_a_loop_moves_is_assigned_before_it() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xec, 0x20, // sub rsp,0x20
            0x48, 0x29, 0xcc, // sub rsp,rcx
            0x48, 0x89, 0x22, // mov [rdx],rsp
            0x49, 0xff, 0xc8, // dec r8
            0x75, 0xf5, // jne 0x8
            0xc9, // leave
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        let name = text.lines().find_map(|l| l.trim().strip_suffix(" - rcx);")?.split_once(" = (").map(|(to, _)| to)).unwrap_or_else(|| panic!("no allocation: {text}"));
        assert!(text.contains(&format!("{name} = &local_neg_20;")), "{name} is read before anything assigns it: {text}");
    }

    /// `mov rax,rsp; mov [rax+8],rcx`: a slot neither the stack pointer nor the frame
    /// pointer spells has no name of its own to give, and is still decompiled.
    #[test]
    fn a_slot_only_another_register_reaches_is_no_trouble() {
        let code = vec![
            0x48, 0x89, 0xe0, // mov rax,rsp
            0x48, 0x89, 0x48, 0x08, // mov [rax+8],rcx
            0x48, 0x8b, 0x40, 0x08, // mov rax,[rax+8]
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        assert!(text.contains("return rcx;"), "the value stored there is lost: {text}");
    }

    /// `sub rsp,rcx` is shown, and what is handed over is what it made.
    #[test]
    fn a_stack_pointer_the_text_defines_keeps_its_name() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x29, 0xcc, // sub rsp,rcx
            0x48, 0x89, 0xe1, // mov rcx,rsp
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 0xf
            0xc9, // leave
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Goto);
        assert!(text.contains("rsp.2 = ") && text.contains("rcx.1 = rsp.2;"), "the allocation lost its name: {text}");
    }

    /// `push 5; call f; pop rcx`: the stack argument is read by the callee alone, and
    /// what takes it off the stack again is no reading of it.
    #[test]
    fn what_a_call_is_given_on_the_stack_is_stored() {
        let code = vec![
            0x48, 0x83, 0xec, 0x20, // sub rsp,0x20: the home space
            0x48, 0x89, 0x54, 0x24, 0x28, // mov [rsp+0x28],rdx
            0x52, // push rdx
            0x48, 0x83, 0xec, 0x20, // sub rsp,0x20
            0xe8, 0x00, 0x00, 0x00, 0x00, // call .+5
            0x48, 0x83, 0xc4, 0x20, // add rsp,0x20
            0x59, // pop rcx
            0x48, 0x83, 0xc4, 0x20, // add rsp,0x20
            0xc3, // ret
        ];
        let opt = optimized(code);
        assert_eq!(stored(&opt), ["rdx.0"], "the argument stays and the home slot does not: {:#?}", opt.blocks);
    }

    /// An address whose offset nothing here knows may be the slot another access names:
    /// two depths of the stack that meet, an `alloca`, `and rsp,-16`, an index. The
    /// value stored before such a store is not what is read after it.
    #[test]
    fn a_store_at_an_unknown_depth_may_be_to_any_slot() {
        let merged = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xec, 0x40, // sub rsp,0x40
            0x48, 0x89, 0x55, 0xd0, // mov [rbp-0x30],rdx
            0x48, 0x85, 0xc9, // test rcx,rcx
            0x74, 0x04, // je 0x15
            0x48, 0x83, 0xec, 0x10, // sub rsp,0x10
            0x4c, 0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20],r8
            0x48, 0x8b, 0x45, 0xd0, // mov rax,[rbp-0x30]
            0x48, 0x89, 0xec, // mov rsp,rbp
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let allocated = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xec, 0x40, // sub rsp,0x40
            0x48, 0x89, 0x55, 0xd0, // mov [rbp-0x30],rdx
            0x48, 0x29, 0xcc, // sub rsp,rcx
            0x4c, 0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20],r8
            0x48, 0x8b, 0x45, 0xd0, // mov rax,[rbp-0x30]
            0x48, 0x89, 0xec, // mov rsp,rbp
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let aligned = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xec, 0x38, // sub rsp,0x38
            0x48, 0x83, 0xe4, 0xf0, // and rsp,0xfffffffffffffff0
            0x48, 0x89, 0x55, 0xd0, // mov [rbp-0x30],rdx
            0x4c, 0x89, 0x44, 0x24, 0x10, // mov [rsp+0x10],r8
            0x48, 0x8b, 0x45, 0xd0, // mov rax,[rbp-0x30]
            0x48, 0x89, 0xec, // mov rsp,rbp
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let indexed = vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x54, 0x24, 0x28, // mov [rsp+0x28],rdx
            0x4c, 0x89, 0x44, 0xcc, 0x28, // mov [rsp+rcx*8+0x28],r8
            0x48, 0x8b, 0x44, 0x24, 0x28, // mov rax,[rsp+0x28]
            0x48, 0x83, 0xc4, 0x48, // add rsp,0x48
            0xc3, // ret
        ];
        for (name, code) in [("merged", merged), ("allocated", allocated), ("aligned", aligned), ("indexed", indexed)] {
            let opt = optimized(code);
            assert!(returns_a_load(&opt) && !forwarded(&opt), "{name}: a value was carried over a store that may replace it: {:#?}", opt.blocks);
            assert_eq!(stored(&opt), ["r8.0", "rdx.0"], "{name}: a store that may be read is gone: {:#?}", opt.blocks);
        }
    }

    /// `v[i]` reads one of the slots stored to, and nothing says which: both stores stay.
    #[test]
    fn a_load_at_a_computed_index_reads_any_slot() {
        let opt = optimized(vec![
            0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
            0x48, 0x89, 0x54, 0x24, 0x28, // mov [rsp+0x28],rdx
            0x4c, 0x89, 0x44, 0x24, 0x30, // mov [rsp+0x30],r8
            0x48, 0x8b, 0x44, 0xcc, 0x28, // mov rax,[rsp+rcx*8+0x28]
            0x48, 0x83, 0xc4, 0x48, // add rsp,0x48
            0xc3, // ret
        ]);
        assert_eq!(stored(&opt), ["r8.0", "rdx.0"], "a store the indexed load may read is gone: {:#?}", opt.blocks);
    }
}
