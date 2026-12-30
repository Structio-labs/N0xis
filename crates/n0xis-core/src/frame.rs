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

use std::collections::{HashMap, HashSet};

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

    pub(crate) fn home_space(&self) -> i128 {
        self.home_space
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

/// Where the names that hold an address of the frame lead: from the stack pointer at
/// entry, and where that is lost, from the version that lost it.
#[derive(Clone, Debug, Default, PartialEq)]
struct Places {
    entry: Frame,
    /// What has no place from entry and is a constant away from a version of the stack
    /// pointer that lost its own: which one, and how far.
    lost: HashMap<String, (Base, i128)>,
}

impl Places {
    fn of(blocks: &[SsaBlock], sp: &str, word_bytes: Option<u8>) -> Places {
        let moves = Moves::of(blocks, word_bytes);
        let mut places = Places { entry: moves.offsets_from(&format!("{sp}.0")), lost: HashMap::new() };
        for name in definitions(blocks).filter(|n| root(n) == sp) {
            if places.of_name(name).is_none() {
                let from = moves.root(name);
                let base = Base::Var(from.to_string());
                for (led, off) in moves.offsets_from(from).iter() {
                    places.lost.entry(led.clone()).or_insert_with(|| (base.clone(), *off));
                }
            }
        }
        places
    }

    /// The same, with the blocks no edge leads to. What comes there is a jump that was not
    /// read, or an unwinder out of an instruction the graph has no edge from, and both
    /// leave the stack pointer where it stood. (A landing pad entered from calls has its
    /// edges, and its place in the frame along them.) So take it to be, in all of them,
    /// where the function's first such jump or call has it: if then every one has it there,
    /// those blocks' own among them, no way in leaves it elsewhere. For names only: no
    /// store is dropped on the word of this.
    fn with_unled_blocks(self, blocks: &[SsaBlock], sp: &'static str, word_bytes: Option<u8>) -> Places {
        let led: HashSet<u64> = blocks.iter().flat_map(|b| &b.successors).map(|s| s.to.0).collect();
        if blocks.iter().skip(1).all(|b| led.contains(&b.start.0)) {
            return self;
        }
        let mut unset: HashSet<&str> = HashSet::new();
        for b in blocks {
            for s in &b.stmts {
                crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| crate::optimize::walk_expr_vars(e, &mut |v| _ = unset.insert(v)));
            }
            b.condition.iter().for_each(|c| crate::optimize::walk_expr_vars(c, &mut |v| _ = unset.insert(v)));
            unset.extend(b.phis.iter().flat_map(|p| &p.inputs).map(|i| i.value.as_str()));
        }
        let entry = format!("{sp}.0");
        unset.retain(|v| root(v) == sp && **v != entry);
        for v in definitions(blocks) {
            unset.remove(v);
        }
        if unset.is_empty() {
            return self;
        }
        let Some((base, depth)) = self.at_ways_out(blocks, sp, None).into_iter().flatten().next().or_else(|| self.after(blocks.first()?, sp)) else {
            return self;
        };
        let from = match &base {
            Base::Var(name) => name.clone(),
            _ => entry,
        };
        let roots: Vec<(&str, i128)> = std::iter::once((from.as_str(), 0)).chain(unset.into_iter().map(|v| (v, depth))).collect();
        let led = Moves::of(blocks, word_bytes).offsets_from_all(&roots);
        let mut taken = self.clone();
        if base == Base::Frame {
            taken.entry = led;
        } else {
            taken.lost.extend(led.iter().map(|(name, off)| (name.clone(), (base.clone(), *off))));
        }
        let there = Some((base, depth));
        let ways = taken.at_ways_out(blocks, sp, there.clone());
        if !ways.is_empty() && ways.iter().all(|w| *w == there) { taken } else { self }
    }

    /// Where the stack pointer stands at each call and each jump that was not read, with
    /// `unled` for where it stands on entry to a block nothing leads to.
    fn at_ways_out(&self, blocks: &[SsaBlock], sp: &'static str, unled: Option<(Base, i128)>) -> Vec<Option<(Base, i128)>> {
        let view = FrameView { sp: Some(sp), places: self.clone(), ..FrameView::default() };
        let mut ways = Vec::new();
        for (b, mut here) in blocks.iter().zip(view.stack_pointer_at_entries(blocks, sp, unled)) {
            for s in &b.stmts {
                if let Some(moved) = view.moves_stack_pointer(&s.stmt) {
                    here = moved;
                }
                let called = matches!(&s.stmt, MicroStmt::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)));
                if called && b.terminator != "tail-call" {
                    ways.push(here.clone());
                }
            }
            if ends_in_unread_jump(b) {
                ways.push(here);
            }
        }
        ways
    }

    /// Where a block leaves the stack pointer, if it moves it.
    fn after(&self, b: &SsaBlock, sp: &str) -> Option<(Base, i128)> {
        let last = b.stmts.iter().rev().find_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } if root(dst) == sp => Some(dst.as_str()),
            _ => None,
        });
        self.of_name(last?)
    }

    fn of_name(&self, name: &str) -> Option<(Base, i128)> {
        self.entry.get(name).map(|off| (Base::Frame, off)).or_else(|| self.lost.get(name).cloned())
    }

    fn of_expr(&self, e: &MicroExpr) -> Option<(Base, i128)> {
        let (name, c) = self.entry.split(e)?;
        self.of_name(name).map(|(base, off)| (base, self.entry.wrap(off + c)))
    }
}

/// Does control leave this block by an indirect jump whose targets were not read?
pub(crate) fn ends_in_unread_jump(b: &SsaBlock) -> bool {
    b.terminator == "ijmp" && !b.successors.iter().any(|s| s.kind == "switch-case")
}

/// Every name a merge or an assignment defines.
fn definitions(blocks: &[SsaBlock]) -> impl Iterator<Item = &str> {
    blocks.iter().flat_map(|b| {
        b.phis.iter().map(|p| p.dst.as_str()).chain(b.stmts.iter().filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
            _ => None,
        }))
    })
}

/// The frame of one state of a function's blocks. See the module's text.
#[derive(Clone, Debug, Default)]
pub(crate) struct FrameView {
    sp: Option<&'static str>,
    places: Places,
    /// Every name whose value is formed from the stack pointer, placed or not.
    derived: HashSet<String>,
    /// Where the stack pointer stands at each block's entry.
    sp_in: Vec<Option<(Base, i128)>>,
}

impl FrameView {
    pub(crate) fn of(blocks: &[SsaBlock], target: &FrameTarget) -> FrameView {
        let Some(sp) = target.sp else { return FrameView::default() };
        let places = Places::of(blocks, sp, target.word_bytes);
        let mut view = FrameView { sp: Some(sp), places, derived: derived_names(blocks, sp), sp_in: Vec::new() };
        view.sp_in = view.stack_pointer_at_entries(blocks, sp, None);
        view
    }

    fn place_name(&self, name: &str) -> Option<(Base, i128)> {
        self.places.of_name(name)
    }

    /// The one answer to where an address points, for every memory rule.
    pub(crate) fn place(&self, addr: &MicroExpr) -> Place {
        if let Some((base, off)) = self.places.of_expr(addr) {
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
            MicroStmt::Assign { dst, .. } | MicroStmt::Call { ret: Some(dst), .. } if self.sp.is_some_and(|sp| root(dst) == sp) => Some(self.place_name(dst)),
            _ => None,
        }
    }

    fn stack_pointer_at_entries(&self, blocks: &[SsaBlock], sp: &str, unled: Option<(Base, i128)>) -> Vec<Option<(Base, i128)>> {
        let index: HashMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
        // Not seen, or seen and what is known of it.
        let mut at: Vec<Option<Option<(Base, i128)>>> = vec![None; blocks.len()];
        let mut work = Vec::new();
        if !blocks.is_empty() {
            at[0] = Some(Some((Base::Frame, 0)));
            work.push(0);
        }
        // A block no edge leads to is entered from somewhere nothing here knows, unless
        // the caller takes it to be somewhere.
        let mut entered = vec![false; blocks.len()];
        for t in blocks.iter().flat_map(|b| &b.successors).filter_map(|s| index.get(&s.to.0)) {
            entered[*t] = true;
        }
        for i in 1..blocks.len() {
            if !entered[i] {
                at[i] = Some(unled.clone());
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
                None => crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| each_load(e, &mut inner)),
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

/// What the slots of the frame are called: each by its distance from one origin, and by
/// nothing else, so two names are as far apart as their slots whichever registers reach
/// them. A name used to be the offset its address was formed with: a slot two registers
/// reach had two, two slots reached at different depths shared one, and the frame
/// pointer's own place, named by its distance from entry among slots named by theirs
/// from it, read as 8 bytes below where it is.
///
/// The origin is where the register most slots are addressed from points, the frame
/// pointer before the stack pointer, so most names are the offset the instructions have.
///
/// A stack pointer at no known distance from the origin (moved in a loop, or by a value)
/// leads to no slot that could be named: it is a variable of the text.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SlotNames {
    places: Places,
    /// `None` for a renderer given no function: a name is then the offset as written.
    origin: Option<(Base, i128)>,
    /// The versions of the stack pointer the text gives as variables, for something
    /// printed reads them ([`Self::said_in`]).
    said: HashSet<String>,
    /// Versions at a known place that a merge joins into one of those, or into another register
    /// that is at none. Where the merge has one name with them, what they are is what it starts
    /// from.
    joined: HashSet<String>,
    /// Versions of other registers that only moves of the stack pointer read, moves the
    /// text does not give: the size a probe was handed, the `r11` a frame is left through.
    spent: HashSet<String>,
}

impl SlotNames {
    /// Read off the blocks before propagation, so that every form of the function
    /// that is printed calls a slot the same.
    pub(crate) fn of(blocks: &[SsaBlock], sp: &'static str, word_bytes: Option<u8>) -> SlotNames {
        let places = Places::of(blocks, sp, word_bytes).with_unled_blocks(blocks, sp, word_bytes);
        // A stack pointer aligned (`and rsp,-32`), or moved by what a call returned (the
        // probe before a frame of a page or more: `call; sub rsp,rax`), is no known
        // distance from entry, and is one address all the same: moved once, before
        // anything repeats. The slots of such a function are counted from there.
        let once = blocks.first().filter(|b| !blocks.iter().flat_map(|b| &b.successors).any(|s| s.to == b.start));
        let moved_once: HashSet<&str> = once
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } if root(dst) == sp => Some(dst.as_str()),
                _ => None,
            })
            .collect();
        let one_address = |base: &Base| match base {
            Base::Frame => true,
            Base::Absolute => false,
            Base::Var(name) => moved_once.contains(name.as_str()),
        };
        // How many slots are addressed from each place: from the frame pointer, from the
        // stack pointer, and those the stack pointer comes to point at. The last are what
        // a `push` saves and a `pop` gives back: above an aligned frame, they say nothing
        // of where it is.
        let pointed_at: HashSet<(Base, i128)> = definitions(blocks).filter(|n| root(n) == sp).filter_map(|n| places.of_name(n)).collect();
        let mut from: HashMap<(Base, i128), [usize; 3]> = HashMap::new();
        let mut note = |addr: &MicroExpr| {
            let Some((Base::Var(name), off)) = simple_address(addr) else { return };
            let by_frame_pointer = root(&name) == "rbp";
            if (by_frame_pointer || root(&name) == sp)
                && let Some(place) = places.of_name(&name).filter(|(base, _)| one_address(base))
            {
                let slot = (place.0.clone(), place.1 + off);
                let how = if by_frame_pointer { 0 } else if pointed_at.contains(&slot) { 2 } else { 1 };
                from.entry(place).or_default()[how] += 1;
            }
        };
        for b in blocks {
            for s in &b.stmts {
                if let MicroStmt::Store { addr, .. } = &s.stmt {
                    note(addr);
                }
                crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| each_address(e, &mut note));
            }
            if let Some(c) = &b.condition {
                each_address(c, &mut note);
            }
        }
        // The part of the frame most of them are in, then the place in it.
        let mut parts: HashMap<&Base, usize> = HashMap::new();
        for ((base, _), [by_fp, by_sp, _]) in &from {
            *parts.entry(base).or_default() += by_fp + by_sp;
        }
        let part = parts.into_iter().max_by_key(|(base, n)| (*n, **base == Base::Frame)).map_or(Base::Frame, |(base, _)| base.clone());
        let most = from.iter().filter(|((base, _), _)| *base == part).max_by_key(|((_, off), seen)| (**seen, -off));
        // With no slot addressed, the lowest the stack pointer goes.
        let lowest = || definitions(blocks).filter(|n| root(n) == sp).filter_map(|n| places.entry.get(n)).min().unwrap_or(0);
        let origin = (part.clone(), most.map_or_else(lowest, |((_, off), _)| *off));
        SlotNames { places, origin: Some(origin), ..SlotNames::default() }
    }

    /// The offset the slot at `base + off` is named by, or `None` where that address is
    /// at no known distance from the others: there is no name to give then, and the
    /// address prints as the value it is.
    pub(crate) fn offset(&self, base: &str, off: i64) -> Option<i64> {
        let Some((part, origin)) = &self.origin else { return Some(off) };
        let (_, place) = self.places.of_name(base).filter(|(base, _)| base == part)?;
        i64::try_from(self.places.entry.wrap(place + i128::from(off) - origin)).ok()
    }

    /// Is every slot called what it was called while a name was the offset its address
    /// was formed with, from whichever version of `rsp` or `rbp` that was? See
    /// [`slots_named_as_written`], which asks this of a function.
    ///
    /// Yes only where every such version an address may be formed from stands at the
    /// origin: the offset from it is then the distance from the origin, whichever of
    /// them it was. A name could be formed from any version something printed reads, so
    /// this asks where each one read stands, and not only those now in an address: a
    /// `lea rax,[rsp+8]` was folded into the access through `rax`. Two reads led to
    /// no name: one that gives the stack pointer its next value, for such a definition
    /// was never folded into a use, unless it is a copy, which stands where what it
    /// copies does; and one for flags nothing reads, as `sub rsp,0x28` writes them.
    fn all_as_written(&self, blocks: &[SsaBlock], sp: &str) -> bool {
        let at_origin = |v: &str| !matches!(root(v), "rsp" | "rbp") || self.offset(v, 0) == Some(0);
        let all_at_origin = |e: &MicroExpr| {
            let mut all = true;
            crate::optimize::walk_expr_vars(e, &mut |v| all &= at_origin(v));
            all
        };
        let (read, _) = names_read(blocks);
        blocks.iter().all(|b| {
            let merged = b.phis.iter().filter(|p| !matches!(root(&p.dst), "rsp" | "rbp") && read.contains(p.dst.as_str()));
            merged.flat_map(|p| &p.inputs).all(|i| at_origin(&i.value))
                && b.condition.iter().all(all_at_origin)
                && b.stmts.iter().all(|s| match &s.stmt {
                    MicroStmt::Assign { dst, value } if self.is_move(dst, value, sp) => true,
                    MicroStmt::Assign { dst, .. } if root(dst) == n0xis_arch::FLAGS_VAR && !read.contains(dst.as_str()) => true,
                    other => crate::optimize::stmt_read_exprs(other).all(all_at_origin),
                })
        })
    }

    /// The bytes of the frame that are no object of the function, by the offsets slots are
    /// named by: from the return address up, which is the caller's (the parameters' homes
    /// and the words of the stack among it), and where registers the caller wants back are
    /// kept ([`SlotRoles`]). `blocks` are the ones before propagation. Of a frame at no known
    /// distance from entry, only the second is known.
    pub(crate) fn not_the_functions_own(&self, blocks: &[SsaBlock], target: &FrameTarget) -> Vec<(i64, i64)> {
        let Some((part, origin)) = &self.origin else { return Vec::new() };
        let named = |off: i128| i64::try_from(off - origin).ok();
        let saves = SlotRoles::of(blocks, &FrameView::of(blocks, target), target).saves;
        let saves = saves.iter().filter(|(base, ..)| base == part).filter_map(|(_, off, bytes)| Some((named(*off)?, named(off + bytes)?)));
        let callers = (*part == Base::Frame).then(|| named(0)).flatten().map(|from| (from, i64::MAX));
        saves.chain(callers).collect()
    }

    /// `e` as a name and a constant away from it, as [`Frame`] reads one.
    pub(crate) fn split<'e>(&self, e: &'e MicroExpr) -> Option<(&'e str, i128)> {
        self.places.entry.split(e)
    }

    /// The same names for the blocks that are printed, knowing which versions of the
    /// stack pointer they read and cannot call an address.
    pub(crate) fn said_in(mut self, blocks: &[SsaBlock], sp: &str) -> SlotNames {
        if self.origin.is_none() {
            return self;
        }
        let mut defs: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut merges: HashSet<&str> = HashSet::new();
        let mut work: Vec<&str> = Vec::new();
        let mut started: HashSet<String> = HashSet::new();
        for b in blocks {
            for p in b.phis.iter().filter(|p| root(&p.dst) == sp) {
                merges.insert(&p.dst);
                defs.entry(&p.dst).or_default().extend(p.inputs.iter().map(|i| i.value.as_str()));
            }
            // A merge into another register reads what it merges, and one that stands at no known
            // place is a variable: `rbp = &a[1]` before a loop that moves it.
            for p in b.phis.iter().filter(|p| root(&p.dst) != sp) {
                let from = p.inputs.iter().map(|i| i.value.as_str());
                if self.offset(&p.dst, 0).is_none() {
                    started.extend(from.clone().filter(|v| root(v) != sp && self.offset(v, 0).is_some()).map(str::to_string));
                }
                work.extend(from);
            }
            for s in &b.stmts {
                let to = match &s.stmt {
                    MicroStmt::Assign { dst, value } if self.is_move(dst, value, sp) => Some(dst),
                    _ => None,
                };
                for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                    crate::optimize::walk_expr_vars(e, &mut |v| match to {
                        Some(dst) => defs.entry(dst).or_default().push(v),
                        None => work.push(v),
                    });
                }
                if let MicroStmt::Unlifted { reads, .. } = &s.stmt {
                    work.extend(reads.regs().iter().map(String::as_str));
                }
            }
            if let Some(c) = &b.condition {
                crate::optimize::walk_expr_vars(c, &mut |v| work.push(v));
            }
        }
        let read: HashSet<&str> = work.iter().copied().collect();
        let (mut said, mut joined): (HashSet<String>, HashSet<String>) = (HashSet::new(), started);
        while let Some(v) = work.pop() {
            if root(v) == sp && self.offset(v, 0).is_none() && said.insert(v.to_string()) {
                let from = defs.get(v).into_iter().flatten().copied();
                if merges.contains(v) {
                    joined.extend(from.clone().filter(|v| self.offset(v, 0).is_some()).map(str::to_string));
                }
                work.extend(from);
            }
        }
        let (shown, hidden): (Vec<_>, Vec<_>) = defs.iter().filter(|(dst, _)| !merges.contains(*dst)).partition(|(dst, _)| said.contains(**dst));
        let shown: HashSet<&str> = shown.into_iter().flat_map(|(_, from)| from).copied().collect();
        let spent = hidden.into_iter().flat_map(|(_, from)| from).filter(|v| root(v) != sp && !read.contains(*v) && !shown.contains(*v));
        self.spent = spent.map(|v| v.to_string()).collect();
        self.said = said;
        self.joined = joined;
        self
    }

    /// Is this a move of the stack pointer, and no statement of the program? One by a
    /// constant is, and so is any other that leaves it at a known distance from entry:
    /// by a size in a register, or back from the register it was kept in. So is a copy of
    /// another register, or a constant from one: `mov rsp, rax` after `rax = alloca(n)`.
    pub(crate) fn is_move(&self, dst: &str, value: &MicroExpr, sp: &str) -> bool {
        root(dst) == sp && (is_bookkeeping(value, sp) || self.places.entry.get(dst).is_some() || self.split(value).is_some())
    }

    /// Does the text give this version of the stack pointer as a variable? The others
    /// are addresses, and their moves by a constant are not shown.
    pub(crate) fn is_said(&self, sp_version: &str) -> bool {
        self.said.contains(sp_version)
    }

    /// Is this a version nothing but the frame's own arithmetic reads?
    pub(crate) fn is_spent(&self, version: &str) -> bool {
        self.spent.contains(version)
    }

    /// Is this what a variable of the text starts from, where the two have one name?
    pub(crate) fn is_joined(&self, version: &str) -> bool {
        self.joined.contains(version)
    }
}

/// Is every stack slot of the function called what it was called before slots were named
/// from one origin ([`SlotNames`])? A name was the offset its address was formed with,
/// so `local_18` could be two slots, and one slot `local_18` before a `push` and
/// `local_20` after it. What a user saved under such a name can be said of the slot that
/// has it now only where the answer here is yes; no is "not shown to be", for the
/// function may still have a name that did not change.
///
/// It is asked of the form before propagation, whose addresses are the ones the code
/// writes, and it is of these instructions: a build that ended the function elsewhere
/// may have shown a slot of code that is not read here.
pub fn slots_named_as_written(ctx: &Ctx, cfg: crate::CfgArtifact) -> Result<bool, crate::CoreError> {
    // On another target no slot had a name, and none has one now.
    let Some(sp @ "rsp") = ctx.arch.stack_pointer() else { return Ok(true) };
    let cfg = crate::pointer_tail::with_tail_calls_through_pointers(ctx, cfg)?;
    let ssa = crate::Pass::run(&crate::SsaPass, ctx, cfg)?;
    Ok(ssa.raw_flow.slots.all_as_written(&ssa.blocks, sp))
}

/// What the words over the return address were called while they were slots of the frame,
/// each with the parameter it is now (`local_8` → `arg6`). A name a user saved for one is a
/// name of that parameter. In a function whose slots kept their names, that is
/// ([`slots_named_as_written`]); in another the names here say nothing of a saved one.
///
/// Only the words the body reads, writes or points to: a parameter that is on the line for
/// the one after it (`arg6` of a function that reads `arg7`) was no slot of any listing,
/// and no name can have been saved for it.
pub fn slot_names_of_parameters(ctx: &Ctx, cfg: crate::CfgArtifact) -> Result<std::collections::BTreeMap<String, String>, crate::CoreError> {
    let (Some(sp @ "rsp"), Some(past)) = (ctx.arch.stack_pointer(), crate::stack_args::Past::of(ctx)) else { return Ok(Default::default()) };
    let cfg = crate::pointer_tail::with_tail_calls_through_pointers(ctx, cfg)?;
    let flow = crate::Pass::run(&crate::SsaPass, ctx, cfg)?.raw_flow;
    let slots = &flow.slots;
    let entry = format!("{sp}.0");
    let named = |k: usize| {
        let off = slots.offset(&entry, i64::try_from(past.own(k)).ok()?)?;
        Some((crate::typeinfer::stack_local_name(off), crate::stack_args::arg_name(past.regs + k)))
    };
    Ok((0..crate::stack_args::Past::MOST).filter(|k| past.touched(&flow, *k)).filter_map(named).collect())
}

/// Is `e` built only from the stack pointer and constants, at any depth? A one-level
/// check missed `rsp.2 = ((rsp.0 & -0x20) + -0x80)` — align, then allocate — which is
/// how a function needing 32-byte alignment opens, and which survived on a Qt build the
/// first version was not measured against.
fn is_bookkeeping(e: &MicroExpr, sp: &str) -> bool {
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
    // A block nothing here leads to, an unresolved jump's arm most often, holds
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
    use std::collections::HashMap;

    use n0xis_arch::{BinOp, MicroExpr, MicroStmt, X64};
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use super::root;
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
        decompiled(code, style).pseudo.join("\n")
    }

    fn decompiled(code: Vec<u8>, style: DecompStyle) -> crate::PseudoFunction {
        names_are_distances(&code);
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        let input = DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap()
    }

    /// Any two slots a function names are as far apart as their addresses. The
    /// addresses are worked out here from the lift alone, on a stack pointer of a given
    /// value, and not by what gives the names; a version a merge defines has none.
    fn names_are_distances(code: &[u8]) {
        fn value(e: &MicroExpr, defs: &HashMap<&str, &MicroExpr>) -> Option<i128> {
            match e {
                MicroExpr::Const { value, .. } => Some(*value),
                MicroExpr::Var(v) if v == "rsp.0" => Some(0x7fff_f008),
                MicroExpr::Var(v) => value(defs.get(v.as_str())?, defs),
                MicroExpr::AddrOf(x) | MicroExpr::Cast { bits: 64, expr: x, .. } => value(x, defs),
                MicroExpr::Binary(BinOp::Add, l, r) => Some(value(l, defs)? + value(r, defs)?),
                MicroExpr::Binary(BinOp::Sub, l, r) => Some(value(l, defs)? - value(r, defs)?),
                MicroExpr::Binary(BinOp::And, l, r) => Some(value(l, defs)? & value(r, defs)?),
                _ => None,
            }
        }
        let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let ssa = SsaPass.run(&ctx, CfgPass.run(&ctx, CfgInput::new(Va(0x1000), code.len())).unwrap()).unwrap();
        let slots = &ssa.raw_flow.slots;
        let defs: HashMap<&str, &MicroExpr> = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value } => Some((dst.as_str(), value)),
                _ => None,
            })
            .collect();
        let named: Vec<(&str, i128, i128)> = std::iter::once("rsp.0")
            .chain(defs.keys().copied())
            .filter(|v| matches!(root(v), "rsp" | "rbp"))
            .filter_map(|v| Some((v, i128::from(slots.offset(v, 0)?), value(&MicroExpr::var(v), &defs)?)))
            .collect();
        for (a, name, at) in &named {
            for (b, other, there) in &named {
                assert_eq!(name - other, at - there, "{a} and {b} are not as far apart as their names say");
            }
        }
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
            matches!(e, MicroExpr::Load { .. }) || crate::typeinfer::expr_children(e).any(has_load)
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
            // The second word of the object the callee is given.
            let writes = text.lines().filter(|l| l.contains("&local_10[0x8] = ")).count();
            assert!(writes == 2 && !text.contains("local_58") && !text.contains("local_18"), "one slot has two names: {text}");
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
            assert!(text.contains(" = &local_neg_20;") && !text.contains("rsp."), "the object handed over is not named: {text}");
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

    /// `sub rsp,rcx` in a loop: a block is taken each time round, and the stack pointer it
    /// is taken from is no variable the text has to say the start of.
    #[test]
    fn a_stack_pointer_a_loop_moves_is_a_block_each_time() {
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
        let name = text.lines().find_map(|l| l.trim().strip_suffix(" = alloca(rcx);")).unwrap_or_else(|| panic!("no allocation: {text}"));
        assert!(text.contains(&format!("*(uint64_t*)rdx = {name};")) && !text.contains("local"), "{text}");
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

    /// A saved name may be placed only where every slot is called what it was while a
    /// name was the offset as written. A `push` alone ends that: its store is 8 below
    /// one depth, and the slot 8 below the next had the same name.
    #[test]
    fn slots_kept_their_names_only_where_one_place_addresses_them() {
        let kept = |code: &[u8]| {
            let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
            let arch = X64::new();
            let ctx = Ctx::new(&snap, &arch);
            let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), code.len())).unwrap();
            super::slots_named_as_written(&ctx, cfg).unwrap()
        };
        const SUB_18: [u8; 4] = [0x48, 0x83, 0xec, 0x18];
        const ADD_18: [u8; 4] = [0x48, 0x83, 0xc4, 0x18];
        const STORE_8: [u8; 4] = [0x89, 0x4c, 0x24, 0x08]; // mov [rsp+8],ecx
        const LOAD_8: [u8; 4] = [0x8b, 0x44, 0x24, 0x08]; // mov eax,[rsp+8]
        const RET: [u8; 1] = [0xc3];
        assert!(kept(&[&STORE_8[..], &LOAD_8, &RET].concat()), "a stack pointer that never moves");
        assert!(kept(&[&SUB_18[..], &STORE_8, &LOAD_8, &ADD_18, &RET].concat()), "one place for the whole body");
        // lea rax,[rsp+8]; mov [rax+4],ecx
        let through = [0x48, 0x8d, 0x44, 0x24, 0x08, 0x89, 0x48, 0x04];
        assert!(kept(&[&SUB_18[..], &through, &LOAD_8, &ADD_18, &RET].concat()), "an address formed from that place");

        assert!(!kept(&[&STORE_8[..], &SUB_18, &LOAD_8, &ADD_18, &RET].concat()), "`local_8` before the move and after it are two slots");
        assert!(!kept(&[&[0x53][..], &SUB_18, &STORE_8, &LOAD_8, &ADD_18, &[0x5b], &RET].concat()), "push rbx");
        // push rbp; mov rbp,rsp; mov [rbp-8],ecx; mov eax,[rbp-8]; pop rbp
        let framed = [0x55, 0x48, 0x89, 0xe5, 0x89, 0x4d, 0xf8, 0x8b, 0x45, 0xf8, 0x5d];
        assert!(!kept(&[&framed[..], &RET].concat()), "the save of rbp and the slot at rbp-8 were both `local_neg_8`");
        // mov rax,rsp; sub rsp,0x18; mov [rax+8],ecx
        assert!(!kept(&[&[0x48, 0x89, 0xe0][..], &SUB_18, &[0x89, 0x48, 0x08], &LOAD_8, &ADD_18, &RET].concat()), "a copy of an earlier place");
        // mov ecx,[rbp+8], with rbp the caller's
        assert!(!kept(&[&SUB_18[..], &[0x8b, 0x4d, 0x08], &STORE_8, &LOAD_8, &ADD_18, &RET].concat()), "`rbp+8` was `local_8` whatever rbp held");
    }

    /// `push rax; lea rdx,[rsp+4]; mov rcx,rsp`: two slots four bytes apart, one by an
    /// offset the instruction has and one by none. They were `local_4` and `local_neg_8`.
    #[test]
    fn two_slots_are_as_far_apart_as_their_names() {
        let code = vec![
            0x50, // push rax
            0x48, 0x8d, 0x54, 0x24, 0x04, // lea rdx,[rsp+4]
            0x48, 0x89, 0xe1, // mov rcx,rsp
            0x48, 0x89, 0x17, // mov [rdi],rdx
            0x48, 0x89, 0x4f, 0x08, // mov [rdi+8],rcx
            0x58, // pop rax
            0xc3, // ret
        ];
        // The processor writes two addresses four apart, into the eight bytes pushed. As two
        // variables, `&local_4` and `&local_0`, they were as far apart as a compiler puts two
        // variables: 1 byte the other way.
        let text = printed(code.clone(), DecompStyle::Ssa);
        assert!(text.contains("uint8_t local_0[0x8];"), "the slot the body names is not declared: {text}");
        for text in [text, printed(code, DecompStyle::Goto)] {
            assert!(text.contains("&local_0[0x4];") && text.contains("&local_0;") && !text.contains("local_neg"), "two names tell another distance than their slots have: {text}");
        }
    }

    /// `mov [rbp+rax*4-0x30],edx` beside `[rbp-0x34]`: the array is written from the
    /// frame pointer, and the slots are named from it. Written from `&local_neg_8`, which
    /// is where the frame pointer is by its distance from entry, it was 8 bytes off. Written
    /// as `(&local_0 + i * 4) + -0x30` it was beside the `local_neg_2c` read next: for 1 and
    /// 7 the processor returns 8, and the text returned 1.
    #[test]
    fn an_array_and_the_slots_beside_it_have_one_origin() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0xc7, 0x45, 0xcc, 0x01, 0x00, 0x00, 0x00, // mov dword [rbp-0x34],1
            0x48, 0x63, 0xc6, // movsxd rax,esi
            0x89, 0x54, 0x85, 0xd0, // mov [rbp+rax*4-0x30],edx
            0x8b, 0x45, 0xd4, // mov eax,[rbp-0x2c]
            0x03, 0x45, 0xcc, // add eax,[rbp-0x34]
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        for part in ["((uint32_t*)&local_neg_30)[", "&local_neg_30[0x4]", "local_neg_34 = "] {
            assert!(text.contains(part), "the array is not where its slots are, no `{part}`: {text}");
        }
        assert!(!text.contains("&local_0"), "the array is written from another variable: {text}");
    }

    /// The probe loop of a variable-length array: `sub rsp,0x1000; or qword [rsp+0xff8],0`
    /// until the stack pointer is where it goes. At the loop's head it is one of many
    /// addresses, so it is a variable, given before the loop and in it, and what is
    /// written beside it is no slot. The text compared `&local_0`, and wrote `local_ff8`.
    #[test]
    fn a_stack_pointer_of_no_known_depth_leads_to_no_slot() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x89, 0xe1, // mov rcx,rsp
            0x48, 0x29, 0xf1, // sub rcx,rsi
            0x48, 0x39, 0xcc, // cmp rsp,rcx
            0x74, 0x11, // je 0x20
            0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00, // sub rsp,0x1000
            0x48, 0x89, 0xbc, 0x24, 0xf8, 0x0f, 0x00, 0x00, // mov [rsp+0xff8],rdi
            0xeb, 0xea, // jmp 0xa
            0x48, 0x89, 0x27, // mov [rdi],rsp
            0xc9, // leave
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let stored = lines.iter().find_map(|l| l.strip_prefix("*(uint64_t*)rdi.0 = ")?.strip_suffix(';')).unwrap_or_else(|| panic!("nothing is stored: {text}"));
        let given: Vec<&&str> = lines.iter().filter(|l| l.starts_with(&format!("{stored} = "))).collect();
        assert!(!stored.contains("local") && given.len() == 2 && given[0].ends_with("= &local_0;"), "the stack pointer is not a variable given on both ways in: {text}");
        assert!(!text.contains("local_ff8"), "a slot at no known depth is named: {text}");
    }

    /// `mov eax,0x2000; call probe; sub rsp,rax`: a frame of a page or more. Its slots
    /// keep their names, each as far from the others as its address is.
    #[test]
    fn a_frame_a_probe_gives_the_size_of_keeps_its_names() {
        let code = vec![
            0x53, // push rbx
            0xb8, 0x00, 0x20, 0x00, 0x00, // mov eax,0x2000
            0xe8, 0xf5, 0x0f, 0x00, 0x00, // call 0x2000
            0x48, 0x29, 0xc4, // sub rsp,rax
            0x48, 0x89, 0x54, 0x24, 0x40, // mov [rsp+0x40],rdx
            0x48, 0x8d, 0x44, 0x24, 0x48, // lea rax,[rsp+0x48]
            0x48, 0x89, 0x07, // mov [rdi],rax
            0x48, 0x89, 0x67, 0x08, // mov [rdi+8],rsp
            0x48, 0x81, 0xc4, 0x00, 0x20, 0x00, 0x00, // add rsp,0x2000
            0x5b, // pop rbx
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        assert!(text.contains("&local_0[0x40] = ") && text.contains("= &local_48;") && text.contains("= &local_0;"), "the frame has lost its names: {text}");
        assert!(!text.contains("&local_0 = "), "an address is assigned to: {text}");
    }

    /// The same probe where it is known to leave `rax` as it was, as a compiler's own does:
    /// the frame is as far from entry as the size says, and a slot has one name whether it
    /// is reached from the stack pointer or from the frame pointer taken before the probe.
    #[test]
    fn a_frame_a_known_probe_gives_the_size_of_is_measured_from_entry() {
        let mut code = vec![
            0x55, // push rbp
            0x48, 0x8d, 0xac, 0x24, 0x00, 0xf0, 0xff, 0xff, // lea rbp,[rsp-0x1000]
            0xb8, 0x00, 0x20, 0x00, 0x00, // mov eax,0x2000
            0xe8, 0x1d, 0x00, 0x00, 0x00, // call 0x1030
            0x48, 0x29, 0xc4, // sub rsp,rax
            0x48, 0x89, 0x54, 0x24, 0x40, // mov [rsp+0x40],rdx
            0x48, 0x8b, 0x85, 0x40, 0xf0, 0xff, 0xff, // mov rax,[rbp-0xfc0]
            0x48, 0x81, 0xc4, 0x00, 0x20, 0x00, 0x00, // add rsp,0x2000
            0x5d, // pop rbp
            0xc3, // ret
        ];
        code.resize(0x30, 0xcc);
        code.push(0xc3); // the probe: ret
        let text = printed(code, DecompStyle::Ssa);
        assert!(!text.contains("rsp") && !text.contains("rbp"), "the frame is counted from a register: {text}");
        assert!(text.contains("return rdx"), "the slot read from rbp is not the one written from rsp: {text}");
        assert!(!text.contains("0x2000"), "the size of the frame is a statement of the program: {text}");
    }

    /// The slot read in a block only an unread `jmp rax` leads to, from a frame of 0x28
    /// bytes, or, with `deeper`, of 0x28 on one way to such a jump and 0x30 on the other.
    fn behind_an_unread_jump(deeper: bool) -> crate::PseudoFunction {
        let mut code = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0x48, 0x89, 0x74, 0x24, 0x10, // mov [rsp+0x10],rsi
            0x83, 0xff, 0x0a, // cmp edi,0xa
            0x77, 0x0c, // ja 0x101a
            0xff, 0xe0, // jmp rax
            0x48, 0x8b, 0x44, 0x24, 0x10, // mov rax,[rsp+0x10]
            0x48, 0x83, 0xc4, 0x28, // add rsp,0x28
            0xc3, // ret
        ];
        code.extend_from_slice(if deeper {
            &[0x56, 0xff, 0xe2] // push rsi; jmp rdx
        } else {
            &[0x48, 0x83, 0xc4, 0x28, 0xc3] // add rsp,0x28; ret
        });
        decompiled(code, DecompStyle::Ssa)
    }

    /// The jump leaves the stack pointer where it stood, so what is read behind it is
    /// the slot written before it, and the store has a reader.
    #[test]
    fn code_behind_an_unread_jump_reads_the_frame_of_the_jump() {
        let text = behind_an_unread_jump(false).pseudo.join("\n");
        assert!(text.contains("local_10 = rsi.0;") && text.contains(" = local_10;"), "the slot has lost its name behind the jump: {text}");
    }

    /// `mov [rsp+0x10],rdx; jmp rax`, and nothing behind it: what the jump leads to is not
    /// in the text, and runs on this frame. The store went as one nothing reads.
    #[test]
    fn a_store_before_an_unread_jump_is_kept() {
        let code = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0x48, 0x89, 0x54, 0x24, 0x10, // mov [rsp+0x10],rdx
            0xff, 0xe0, // jmp rax
        ];
        let text = printed(code, DecompStyle::Ssa);
        assert!(text.contains("local_10 = rdx"), "a store what is jumped to may read is gone: {text}");
    }

    /// With two such jumps at two depths nothing says which one leads there. What it
    /// reads was `local_10`, a slot it may not be; it is an offset from a value nothing
    /// on the page gives, and is counted so.
    #[test]
    fn a_stack_pointer_nothing_gives_is_said_to_be_that() {
        let f = behind_an_unread_jump(true);
        let text = f.pseudo.join("\n");
        assert!(text.contains("(rsp.") && !text.contains("= local_10"), "a slot at no known depth is named: {text}");
        // Ten instructions: the two jumps are a mark each, and this value another.
        assert!(f.quality < 0.75, "the text does not count a value nothing gives: {}: {text}", f.quality);
    }

    /// `and rsp,-32`: the frame is no known distance from entry, and its slots have one
    /// all the same from each other. Its slots are named; the save above it is not.
    #[test]
    fn an_aligned_frames_slots_are_named_from_where_it_is() {
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xe4, 0xe0, // and rsp,-32
            0x48, 0x83, 0xec, 0x40, // sub rsp,0x40
            0x48, 0x89, 0x74, 0x24, 0x10, // mov [rsp+0x10],rsi
            0x48, 0x8d, 0x44, 0x24, 0x10, // lea rax,[rsp+0x10]
            0x48, 0x89, 0x07, // mov [rdi],rax
            0x48, 0x89, 0x67, 0x08, // mov [rdi+8],rsp
            0xc9, // leave
            0xc3, // ret
        ];
        let text = printed(code, DecompStyle::Ssa);
        assert!(text.contains("local_10 = rsi.0;") && text.contains("= &local_10;") && text.contains("= &local_0;"), "the aligned frame has lost its names: {text}");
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
