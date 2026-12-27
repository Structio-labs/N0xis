// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! A block of its own stack a function takes by a size known only while it runs: C's
//! `alloca` and an array of variable length.
//!
//! The machine moves its stack pointer down by the size, and the block is what lies
//! between where it was and where it is. Printed as that arithmetic, `v = &local - size`,
//! the text is a pointer into this function's other variables, and what is written
//! through it goes over them. It is one statement of C, `v = alloca(size)`.
//!
//! Three steps. [`past_probe_calls`] and [`past_probes`] work on the lift. A compiler that
//! guards the stack touches each page of the block before it goes on. A Windows one calls a
//! helper that does, for a frame of a known size too where it is a page or more: the size is
//! in a register, the helper gives every register back, and the call is no statement of the
//! program. Another does it in place, in a loop that ends where the stack pointer is at the
//! block's end, and what is left of the loop is that end. [`settle`] works on the versions,
//! where the size can be followed back through the registers it was worked out in.

use std::collections::{BTreeMap, HashMap, HashSet};

use n0xis_arch::{Arch, BinOp, CallTarget, MicroExpr, MicroStmt, UnOp, FLAGS_VAR};
use n0xis_contracts::Va;

use crate::ir::{CfgArtifact, CfgInput, CfgPass, Successor};
use crate::lift::{LiftPass, LiftedFunction, LiftedStmt};
use crate::ssa::{ssa_root, Frame, Moves, SsaBlock, SsaStmt};
use crate::{Ctx, Pass};

/// The name the block is taken by, C's own.
pub(crate) const ALLOCA: &str = "alloca";

/// `e` without the casts and address marks that leave a value of the target's word as it is.
fn bare(mut e: &MicroExpr, word_bits: u32) -> &MicroExpr {
    loop {
        match e {
            MicroExpr::Cast { bits, expr, .. } if u32::from(*bits) >= word_bits => e = expr,
            MicroExpr::AddrOf(inner) => e = inner,
            _ => return e,
        }
    }
}

/// The register the stack pointer is compared with, and whether the condition holds where
/// the two are the same.
fn meets(condition: &MicroExpr, sp: &str, word_bits: u32) -> Option<(String, bool)> {
    let MicroExpr::Binary(op, l, r) = condition else { return None };
    let when_same = match op {
        BinOp::Eq => true,
        BinOp::Ne => false,
        _ => return None,
    };
    let other = match (bare(l, word_bits), bare(r, word_bits)) {
        (MicroExpr::Var(a), MicroExpr::Var(b)) if a == sp && b != sp => b,
        (MicroExpr::Var(a), MicroExpr::Var(b)) if b == sp && a != sp => a,
        _ => return None,
    };
    Some((other.clone(), when_same))
}

/// What a block of the lift does, where all it does is test the stack pointer, or move it
/// down by a page and touch that page.
struct Page {
    /// Bytes the stack pointer goes down by, 0 where it only stands.
    step: i128,
}

/// See [`Page`]: `None` where the block does anything else.
fn page_of(stmts: &[LiftedStmt], sp: &str, word_bytes: u8) -> Option<Page> {
    let frame = Frame::nowhere(Some(word_bytes));
    let mut step = 0;
    for s in stmts {
        match &s.stmt {
            MicroStmt::Nop => {}
            MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR => {}
            MicroStmt::Assign { dst, value } if dst == sp && step == 0 => match frame.split(value) {
                Some((base, off)) if base == sp && frame.wrap(off) < 0 => step = -frame.wrap(off),
                _ => return None,
            },
            // What was just taken belongs to nothing yet, and a zero put there is a touch.
            MicroStmt::Store { addr, bits, value: MicroExpr::Const { value: 0, .. } } => match frame.split(addr) {
                Some((base, off)) if base == sp && off >= 0 && off + i128::from(*bits) / 8 <= step => {}
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(Page { step })
}

/// Is this a touch: a store that puts back what is there, `or qword ptr [rsp+rdx-8], 0` or
/// clang's `xor`? A compiler writes one for the page fault alone. (With `lock` it is a
/// fence and no store.)
fn is_touch(stmt: &MicroStmt) -> bool {
    matches!(stmt, MicroStmt::Store { addr, value: MicroExpr::Binary(BinOp::Or | BinOp::Xor, l, r), .. }
        if matches!(r.as_ref(), MicroExpr::Const { value: 0, .. }) && matches!(l.as_ref(), MicroExpr::Load { addr: from, .. } if **from == *addr))
}

/// Takes out the calls of a stack probe: `mov eax, size; call probe; sub rsp, rax`. Read as
/// a call like another, it gave `rax` a result, and the frame, its slots and whatever was in
/// a register over the call were lost with the size.
pub(crate) fn past_probe_calls(ctx: &Ctx, lifted: &mut LiftedFunction) {
    // On 32-bit x86 the helper moves the stack pointer itself, and its call is that move.
    if ctx.arch.name() != "x86-64" {
        return;
    }
    let Some(sp) = ctx.arch.stack_pointer() else { return };
    for block in &mut lifted.blocks {
        let mut probes: Vec<Va> = Vec::new();
        for (i, s) in block.stmts.iter().enumerate() {
            let MicroStmt::Call { target: CallTarget::Direct { va: callee }, .. } = &s.stmt else { continue };
            // What the stack pointer goes down by next is a register nothing has written since.
            let next = block.stmts[i + 1..].iter().find(|n| matches!(&n.stmt, MicroStmt::Assign { dst, .. } if dst == sp) || matches!(n.stmt, MicroStmt::Call { .. }));
            let Some(MicroStmt::Assign { value: MicroExpr::Binary(BinOp::Sub, from, by), .. }) = next.map(|n| &n.stmt) else { continue };
            let (MicroExpr::Var(from), MicroExpr::Var(size)) = (from.as_ref(), by.as_ref()) else { continue };
            let since = block.stmts[i + 1..].iter().filter(|n| n.va != s.va).take_while(|n| next.is_some_and(|next| !std::ptr::eq(*n, next)));
            if from == sp && size != sp && !since.into_iter().any(|n| matches!(&n.stmt, MicroStmt::Assign { dst, .. } if dst == size)) && crate::callee::is_probe(ctx, *callee) {
                probes.push(s.va);
            }
        }
        for s in block.stmts.iter_mut().filter(|s| probes.contains(&s.va)) {
            s.stmt = MicroStmt::Nop;
        }
    }
}

/// Is this the name of a stack probe that leaves the stack pointer to its caller? Asked
/// where its body is another image's.
pub(crate) fn is_probes_name(name: &str) -> bool {
    let name = name.rsplit_once('!').map_or(name, |(_, name)| name);
    matches!(name.trim_start_matches('_'), "chkstk" | "chkstk_ms")
}

/// What a register or a word of the frame holds inside a probe: what the register named had
/// at its entry, or anything else.
type Holds = Option<String>;

/// How things stand between two statements of a function that may be a probe.
#[derive(Clone, PartialEq)]
struct Standing {
    /// How far the stack pointer is from where it was at entry.
    sp: i128,
    /// The registers written.
    regs: BTreeMap<String, Holds>,
    /// The words of its own frame that keep a register.
    kept: BTreeMap<i128, String>,
}

impl Standing {
    /// What is so on either of two ways.
    fn join(&mut self, other: &Standing) -> bool {
        let before = self.clone();
        for (reg, holds) in &other.regs {
            let own = Some(reg.clone());
            let mine = self.regs.entry(reg.clone()).or_insert(own);
            if mine != holds {
                *mine = None;
            }
        }
        for (reg, holds) in &mut self.regs {
            if !other.regs.contains_key(reg) && holds.as_ref() != Some(reg) {
                *holds = None;
            }
        }
        self.kept.retain(|at, reg| other.kept.get(at) == Some(reg));
        *self != before
    }
}

/// Is `value`, or as much below zero, a constant anywhere in `e`?
fn says(e: &MicroExpr, value: i128) -> bool {
    matches!(e, MicroExpr::Const { value: v, .. } if v.abs() == value) || crate::typeinfer::expr_children(e).any(|c| says(c, value))
}

/// Does the function at `va` touch pages of the stack and do nothing else: write no memory
/// but its own frame and the bytes it touches, and give back every register, the stack
/// pointer too? Then a call to it is none of the program's. `false` is "not known to".
pub(crate) fn probes_the_stack(ctx: &Ctx, va: Va, scan: usize) -> bool {
    /// A page of the stack, as every x86-64 system has it.
    const PAGE: i128 = 0x1000;
    const LONGEST: usize = 64;
    let (Some(sp), Some(word_bytes)) = (ctx.arch.stack_pointer(), ctx.arch.pointer_size()) else { return false };
    let plain = Ctx { noreturn_on_demand: false, ..*ctx };
    let Ok(cfg) = CfgPass.run(&plain, CfgInput::new(va, scan)) else { return false };
    if cfg.start != va || cfg.insn_count > LONGEST || cfg.end_by.is_cut() || cfg.blocks.is_empty() {
        return false;
    }
    let Ok(lifted) = LiftPass.run(&plain, cfg.clone()) else { return false };
    let (succ, _) = crate::dom::block_graph(&cfg);
    let Some(entry) = cfg.blocks.iter().position(|b| b.start == va) else { return false };
    // Every way out is a `ret`: a jump to another function has no edge.
    if cfg.blocks.iter().zip(&succ).any(|(b, next)| b.terminator != "ret" && (next.is_empty() || b.terminator == "cjmp" && next.len() < 2)) {
        return false;
    }
    let frame = Frame::nowhere(Some(word_bytes));
    let word = i128::from(word_bytes);
    let mut by_pages = false;
    let step = |at: &mut Standing, stmt: &MicroStmt, by_pages: &mut bool| -> bool {
        let own = |at: &Standing, addr: &MicroExpr| frame.split(addr).filter(|(base, _)| *base == sp).map(|(_, off)| frame.wrap(at.sp + off));
        *by_pages |= crate::optimize::stmt_read_exprs(stmt).any(|e| says(e, PAGE));
        match stmt {
            MicroStmt::Nop => true,
            MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR => true,
            MicroStmt::Assign { dst, value } if dst == sp => {
                let to = own(at, value);
                at.sp = to.unwrap_or(1);
                // What it leaves above the stack pointer is nobody's any more.
                at.kept.retain(|off, _| *off >= at.sp);
                to.is_some_and(|to| to <= 0)
            }
            MicroStmt::Assign { dst, value } => {
                let holds = match value {
                    MicroExpr::Var(from) => at.regs.get(from).cloned().unwrap_or_else(|| Some(from.clone())),
                    MicroExpr::Load { addr, bits, .. } if i128::from(*bits) == word * 8 => own(at, addr).and_then(|off| at.kept.get(&off).cloned()),
                    _ => None,
                };
                at.regs.insert(dst.clone(), holds);
                true
            }
            MicroStmt::Store { addr, value, bits } => match own(at, addr) {
                // `push` stores before it moves the pointer.
                Some(off) if off < 0 && off >= at.sp - word && off + i128::from(*bits) / 8 <= 0 => {
                    at.kept.retain(|to, _| *to + word <= off || off + i128::from(*bits) / 8 <= *to);
                    if let MicroExpr::Var(from) = value
                        && i128::from(*bits) == word * 8
                        && let Some(reg) = at.regs.get(from).cloned().unwrap_or_else(|| Some(from.clone()))
                    {
                        at.kept.insert(off, reg);
                    }
                    true
                }
                Some(_) => false,
                // Below the stack pointer, where nothing is anyone's: a zero, or what is there.
                None => is_touch(stmt) || matches!(value, MicroExpr::Const { value: 0, .. }),
            },
            MicroStmt::Return(_) => at.sp == 0 && at.regs.iter().all(|(reg, holds)| holds.as_ref() == Some(reg)),
            MicroStmt::Call { .. } | MicroStmt::Unlifted { .. } => false,
        }
    };
    let mut standing: Vec<Option<Standing>> = vec![None; cfg.blocks.len()];
    standing[entry] = Some(Standing { sp: 0, regs: BTreeMap::new(), kept: BTreeMap::new() });
    let mut work = vec![entry];
    while let Some(i) = work.pop() {
        let mut at = standing[i].clone().expect("a block with a way to it");
        if !lifted.blocks[i].stmts.iter().all(|s| step(&mut at, &s.stmt, &mut by_pages)) {
            return false;
        }
        for &next in &succ[i] {
            let changed = match &mut standing[next] {
                Some(there) if there.sp != at.sp => return false,
                Some(there) => there.join(&at),
                there => {
                    *there = Some(at.clone());
                    true
                }
            };
            if changed && !work.contains(&next) {
                work.push(next);
            }
        }
    }
    by_pages && cfg.blocks.iter().any(|b| b.terminator == "ret")
}

/// The blocks of a function while its probes are taken out.
struct Graph<'c> {
    cfg: &'c mut CfgArtifact,
    lifted: &'c mut LiftedFunction,
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
}

impl Graph<'_> {
    /// Block `i` goes to `to` and nowhere else.
    fn send(&mut self, i: usize, to: usize) {
        self.cfg.blocks[i].successors = vec![Successor { to: self.cfg.blocks[to].start, kind: "jmp".to_string(), confidence: 1.0 }];
        self.cfg.blocks[i].terminator = "jmp".to_string();
    }

    /// Nothing leads to block `i` any more, and nothing is left in it.
    fn empty(&mut self, i: usize) {
        self.cfg.blocks[i].successors = Vec::new();
        self.cfg.blocks[i].terminator = "jmp".to_string();
        self.lifted.blocks[i].stmts.clear();
    }

    /// The block before the page's own and the one after the loop, where all the loop does
    /// is move the stack pointer and what comes after sets it whatever it is then:
    /// `while (end < rsp) { touch; rsp -= page; } rsp = end`, as clang has it.
    fn for_nothing(&self, sp: &str, i: usize) -> Option<(usize, usize)> {
        let mentions = |e: &MicroExpr| {
            let mut found = false;
            crate::optimize::walk_expr_vars(e, &mut |v| found |= v == sp);
            found
        };
        let ([head], [before]) = (self.succ[i].as_slice(), self.pred[i].as_slice()) else { return None };
        let end = match self.succ[*head].as_slice() {
            [a, b] if *a == i => *b,
            [a, b] if *b == i => *a,
            _ => return None,
        };
        let once = |s: &LiftedStmt| match &s.stmt {
            MicroStmt::Nop => true,
            MicroStmt::Assign { dst, value } => dst == FLAGS_VAR || dst != sp && !mentions(value),
            _ => false,
        };
        let sets = |s: &LiftedStmt| matches!(&s.stmt, MicroStmt::Assign { dst, value } if dst == sp && !mentions(value));
        let reads = |s: &LiftedStmt| crate::optimize::stmt_read_exprs(&s.stmt).any(mentions) || matches!(s.stmt, MicroStmt::Call { .. } | MicroStmt::Unlifted { .. } | MicroStmt::Return(_));
        let set = self.lifted.blocks[end].stmts.iter().find(|s| sets(s) || reads(s) || matches!(&s.stmt, MicroStmt::Assign { dst, .. } if dst == sp))?;
        (head == before && end != *head && sets(set) && self.lifted.blocks[*head].stmts.iter().all(once)).then_some((*head, end))
    }

    /// Where block `i` goes once the stack pointer is the register it compares it with, and
    /// that register. The comparison has to stand after the block last moved the pointer.
    fn leaves(&self, arch: &dyn Arch, sp: &str, word_bits: u32, i: usize) -> Option<(usize, String)> {
        let (b, stmts) = (&self.cfg.blocks[i], &self.lifted.blocks[i].stmts);
        let at = stmts.iter().rposition(|s| matches!(&s.stmt, MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR))?;
        let MicroStmt::Assign { value: flags, .. } = &stmts[at].stmt else { return None };
        if b.terminator != "cjmp" {
            return None;
        }
        let (other, when_same) = meets(&arch.branch_condition(&b.insns.last()?.mnemonic, flags), sp, word_bits)?;
        if stmts[at..].iter().any(|s| matches!(&s.stmt, MicroStmt::Assign { dst, .. } if *dst == other || dst == sp)) {
            return None;
        }
        let to = b.successors.iter().find(|s| s.kind == if when_same { "cjmp-true" } else { "cjmp-false" })?.to;
        Some((self.cfg.blocks.iter().position(|b| b.start == to)?, other))
    }
}

/// Takes the loops that touch a block's pages out of the lift, and out of `cfg`, whose
/// edges they are: after one the stack pointer is the register it was compared with, on
/// every way out. A touch by itself goes too, and the branch that is there for it.
pub(crate) fn past_probes(arch: &dyn Arch, cfg: &mut CfgArtifact, lifted: &mut LiftedFunction) {
    let (Some(sp), Some(word_bytes)) = (arch.stack_pointer(), arch.pointer_size()) else { return };
    let word_bits = u32::from(word_bytes) * 8;
    let mut touched = Vec::new();
    for (i, b) in lifted.blocks.iter_mut().enumerate() {
        for s in b.stmts.iter_mut().filter(|s| is_touch(&s.stmt)) {
            s.stmt = MicroStmt::Nop;
            touched.push(i);
        }
    }
    let back = |b: &crate::ir::CfgBlock| matches!(b.terminator.as_str(), "cjmp" | "jmp" | "fall") && b.successors.iter().any(|s| s.to <= b.start);
    let loops: Vec<usize> = (0..cfg.blocks.len())
        .filter(|&i| back(&cfg.blocks[i]) && page_of(&lifted.blocks[i].stmts, sp, word_bytes).is_some_and(|p| p.step > 0))
        .collect();
    if loops.is_empty() && touched.is_empty() {
        return;
    }
    let (succ, pred) = crate::dom::block_graph(cfg);
    let mut graph = Graph { cfg, lifted, succ, pred };
    for &i in &loops {
        if let Some((head, end)) = graph.for_nothing(sp, i) {
            graph.send(head, end);
            graph.empty(i);
            continue;
        }
        // The page's own block tests the pointer and comes back to itself, or goes back to
        // one that does nothing else.
        let only_tests = |b: usize| page_of(&graph.lifted.blocks[b].stmts, sp, word_bytes).is_some_and(|p| p.step == 0);
        let test = match graph.succ[i].as_slice() {
            of if of.contains(&i) => i,
            [head] if graph.succ[*head].contains(&i) && graph.pred[i] == [*head] && only_tests(*head) => *head,
            _ => continue,
        };
        let Some((end, other)) = graph.leaves(arch, sp, word_bits, test).filter(|(end, _)| *end != i && *end != test) else { continue };
        // Every other way to the end is by the same comparison.
        let same = |b: &usize| graph.leaves(arch, sp, word_bits, *b).is_some_and(|(to, r)| to == end && r == other);
        if !graph.pred[end].iter().all(|b| *b == test || same(b)) {
            continue;
        }
        // Every way in is a test that can go straight to the end, or the loop stands in the
        // path and is an empty block of it.
        let ways_in: Vec<usize> = graph.pred[i].iter().copied().filter(|b| *b != i).collect();
        if ways_in.iter().all(|b| *b == test || same(b)) {
            ways_in.iter().for_each(|b| graph.send(*b, end));
            graph.empty(i);
        } else {
            graph.lifted.blocks[i].stmts.clear();
            graph.send(i, end);
        }
        let va = graph.cfg.blocks[end].start;
        graph.lifted.blocks[end].stmts.insert(0, LiftedStmt { va, stmt: MicroStmt::Assign { dst: sp.to_string(), value: MicroExpr::Var(other) } });
    }
    // `test rdx,rdx; je on; or qword ptr [rsp+rdx-8],0; on:`, with nothing left in the
    // block the branch goes round.
    for i in touched.into_iter().filter(|i| !loops.contains(i)) {
        let left = graph.lifted.blocks[i].stmts.iter().any(|s| !matches!(&s.stmt, MicroStmt::Nop) && !matches!(&s.stmt, MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR));
        let [on] = *graph.succ[i].as_slice() else { continue };
        if left {
            continue;
        }
        // The bytes that align the block have an edge into it as well, and nothing goes there.
        for before in graph.pred[i].clone() {
            if graph.cfg.blocks[before].terminator == "cjmp" && graph.succ[before].iter().all(|s| *s == i || *s == on) {
                graph.send(before, on);
            }
        }
    }
}

/// `cfg` with the edges its versions have: [`past_probes`] took loops and branches out of
/// them.
pub(crate) fn with_edges_of(mut cfg: CfgArtifact, blocks: &[SsaBlock]) -> CfgArtifact {
    for (b, of) in cfg.blocks.iter_mut().zip(blocks) {
        if b.terminator != of.terminator || b.successors.len() != of.successors.len() || b.successors.iter().zip(&of.successors).any(|(a, b)| a.to != b.to) {
            b.terminator.clone_from(&of.terminator);
            b.successors.clone_from(&of.successors);
        }
    }
    cfg
}

/// A version that is the stack pointer less an amount only the run knows.
struct Taken {
    /// Where it is written.
    at: (usize, usize),
    /// What it is taken from: a version, and how far from it.
    from: (String, i128),
    size: MicroExpr,
}

struct Reader<'b> {
    moves: Moves<'b>,
    frame: Frame,
    defs: HashMap<&'b str, ((usize, usize), &'b MicroExpr)>,
    /// What is stored at a constant from a version, and how wide each time.
    stores: HashMap<&'b str, Vec<(i128, u32, &'b MicroExpr)>>,
    sp: &'b str,
    word_bits: u32,
}

impl<'b> Reader<'b> {
    /// What a load of a word reads, where one statement alone stores there: without
    /// optimization a compiler keeps the block's end in a variable of its own.
    fn kept(&self, value: &'b MicroExpr) -> Option<&'b MicroExpr> {
        let MicroExpr::Load { addr, bits, .. } = bare(value, self.word_bits) else { return None };
        let (base, off) = self.frame.split(addr)?;
        let (off, bits) = (self.frame.wrap(off), u32::from(*bits));
        let ends = |at: i128, bits: u32| at + i128::from(bits / 8);
        let mut there = self.stores.get(base)?.iter().filter(|(at, wide, _)| *at < ends(off, bits) && off < ends(*at, *wide));
        let (Some((at, wide, value)), None) = (there.next(), there.next()) else { return None };
        (*at == off && *wide == bits && bits == self.word_bits).then_some(*value)
    }

    /// The version `v` is a constant from, or a copy of through a variable of the frame.
    fn root(&self, v: &str) -> String {
        let mut v = self.moves.root(v);
        for _ in 0..=self.defs.len() {
            let from = self.defs.get(v).and_then(|(_, value)| self.frame.split(self.kept(value)?));
            match from {
                Some((from, 0)) => v = self.moves.root(from),
                _ => break,
            }
        }
        v.to_string()
    }

    /// The stack pointer's version a value is a constant from, through plain copies.
    fn stands_on(&self, e: &MicroExpr) -> Option<(String, i128)> {
        let (mut v, mut off) = self.frame.split(e).map(|(v, off)| (v.to_string(), off))?;
        for _ in 0..=self.defs.len() {
            if ssa_root(&v) == self.sp {
                return Some((v, self.frame.wrap(off)));
            }
            let (_, value) = self.defs.get(v.as_str())?;
            let (next, more) = self.frame.split(self.kept(value).unwrap_or(value))?;
            (v, off) = (next.to_string(), off + more);
        }
        None
    }

    /// `v` as the stack less an amount only the run knows, where its definition says so.
    fn taken(&self, v: &str) -> Option<Taken> {
        let (at, value) = self.defs.get(v)?;
        let (from, size) = match bare(value, self.word_bits) {
            MicroExpr::Binary(BinOp::Sub, l, x) => (l, x.as_ref().clone()),
            MicroExpr::Binary(BinOp::Add, l, r) => match (bare(l, self.word_bits), bare(r, self.word_bits)) {
                (_, MicroExpr::Unary(UnOp::Neg, x)) => (l, x.as_ref().clone()),
                (MicroExpr::Unary(UnOp::Neg, x), _) => (r, x.as_ref().clone()),
                _ => return None,
            },
            _ => return None,
        };
        if self.stands_on(&size).is_some() {
            return None;
        }
        Some(Taken { at: *at, from: self.stands_on(from)?, size })
    }

    /// `e` as one version's bits under a mask, through the definitions.
    fn masked(&self, e: &MicroExpr, depth: u8) -> (MicroExpr, u128) {
        let whole = if self.word_bits >= 128 { u128::MAX } else { (1 << self.word_bits) - 1 };
        if depth == 0 {
            return (e.clone(), whole);
        }
        match e {
            MicroExpr::Cast { signed, bits, expr } if !signed || u32::from(*bits) >= self.word_bits => {
                let (of, mask) = self.masked(expr, depth - 1);
                (of, mask & if u32::from(*bits) >= self.word_bits { whole } else { (1 << u32::from(*bits)) - 1 })
            }
            MicroExpr::Binary(BinOp::And, l, r) => match r.as_ref() {
                MicroExpr::Const { value, .. } => {
                    let (of, mask) = self.masked(l, depth - 1);
                    (of, mask & (*value as u128) & whole)
                }
                _ => (e.clone(), whole),
            },
            MicroExpr::Var(v) => match self.defs.get(v.as_str()) {
                Some((_, value @ (MicroExpr::Cast { .. } | MicroExpr::Binary(BinOp::And, ..) | MicroExpr::Var(_)))) => {
                    let (of, mask) = self.masked(value, depth - 1);
                    // What stands behind it is another version, or nothing was found.
                    if matches!(of, MicroExpr::Var(_)) { (of, mask) } else { (e.clone(), whole) }
                }
                _ => (e.clone(), whole),
            },
            _ => (e.clone(), whole),
        }
    }

    /// Two sizes taken one after the other as one: the pages of a size and what is left
    /// under a page are the size.
    fn sum(&self, a: MicroExpr, b: MicroExpr) -> MicroExpr {
        let ((of, left), (of_b, right)) = (self.masked(&a, 8), self.masked(&b, 8));
        if of == of_b && matches!(of, MicroExpr::Var(_)) && left & right == 0 {
            if (left | right).count_ones() == self.word_bits {
                return of;
            }
            let bits = self.word_bits as n0xis_arch::Bits;
            let shift = 128 - self.word_bits;
            let value = (((left | right) << shift) as i128) >> shift;
            return MicroExpr::binary(BinOp::And, of, MicroExpr::constant(value, bits));
        }
        MicroExpr::binary(BinOp::Add, a, b)
    }
}

/// Every version read by something besides a comparison or a step of the stack pointer:
/// `carried` holds the statements that only take one version to the next.
fn read_for_itself<'b>(blocks: &'b [SsaBlock], carried: &HashSet<(usize, usize)>) -> HashSet<&'b str> {
    fn vars<'e>(e: &'e MicroExpr, out: &mut HashSet<&'e str>) {
        if let MicroExpr::Var(v) = e {
            out.insert(v);
        }
        crate::typeinfer::expr_children(e).for_each(|c| vars(c, out));
    }
    let mut out = HashSet::new();
    for (b, block) in blocks.iter().enumerate() {
        out.extend(block.phis.iter().flat_map(|p| p.inputs.iter().map(|i| i.value.as_str())));
        for (i, s) in block.stmts.iter().enumerate() {
            let flags = matches!(&s.stmt, MicroStmt::Assign { dst, .. } if ssa_root(dst) == FLAGS_VAR);
            if !flags && !carried.contains(&(b, i)) {
                crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| vars(e, &mut out));
            }
        }
    }
    out
}

/// Gives each block taken by a size only the run knows its one statement. `below` is what a
/// call's callee may use of its caller's stack under the convention (Win64's 32 bytes),
/// which lies under the block where nothing says how far.
pub(crate) fn settle(blocks: &mut [SsaBlock], arch: &dyn Arch, below: i128) {
    let (Some(sp), Some(word_bytes)) = (arch.stack_pointer(), arch.pointer_size()) else { return };
    let frame = Frame::nowhere(Some(word_bytes));
    // Nearly every function moves its stack pointer by constants alone.
    let by_constants = |value: &MicroExpr| frame.split(value).is_some_and(|(v, _)| ssa_root(v) == sp);
    if !blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(&s.stmt, MicroStmt::Assign { dst, value } if ssa_root(dst) == sp && !by_constants(value))) {
        return;
    }
    let found = {
        let mut defs = HashMap::new();
        let mut stores: HashMap<&str, Vec<_>> = HashMap::new();
        for (b, block) in blocks.iter().enumerate() {
            for (i, s) in block.stmts.iter().enumerate() {
                match &s.stmt {
                    MicroStmt::Assign { dst, value } => {
                        defs.insert(dst.as_str(), ((b, i), value));
                    }
                    MicroStmt::Store { addr, value, bits } => {
                        if let Some((base, off)) = frame.split(addr) {
                            stores.entry(base).or_default().push((frame.wrap(off), u32::from(*bits), value));
                        }
                    }
                    _ => {}
                }
            }
        }
        let reader = Reader { moves: Moves::of(blocks, Some(word_bytes)), frame: frame.clone(), defs, stores, sp, word_bits: u32::from(word_bytes) * 8 };
        takes(blocks, &reader, below)
    };
    // From the last statement of a block to its first, so that the places stay.
    for Written { at: (b, i), dst, block, under, size } in found {
        let va = blocks[b].stmts[i].va;
        let call = MicroStmt::Call { target: CallTarget::Intrinsic(ALLOCA.to_string()), args: vec![size], ret: Some(block.clone()) };
        blocks[b].stmts[i].stmt = call;
        if block != dst {
            let word = n0xis_arch::Bits::from(word_bytes) * 8;
            // An address in the block is so far from the block, and not from the stack pointer
            // below it: `f(rsp + 0x20)` is `f(block)`.
            let at: HashMap<String, i128> = Moves::of(blocks, Some(word_bytes)).offsets_from(&dst).placed().filter(|(v, _)| ssa_root(v) == sp).map(|(v, off)| (v.to_string(), off)).collect();
            crate::optimize::for_each_block_expr_mut(blocks, |e| {
                // `lea rcx, [rsp+0x20]` is the address of what was named there, and the block's
                // name is an address by itself.
                if let MicroExpr::AddrOf(of) = e
                    && matches!(of.as_ref(), MicroExpr::Var(v) if *v == block)
                {
                    return Some(MicroExpr::Var(block.clone()));
                }
                let (v, off) = frame.split(e)?;
                let off = frame.wrap(at.get(v)? + off) - under;
                (off >= 0).then(|| if off == 0 { MicroExpr::Var(block.clone()) } else { MicroExpr::binary(BinOp::Add, MicroExpr::Var(block.clone()), MicroExpr::constant(off, word)) })
            });
            let value = MicroExpr::binary(BinOp::Sub, MicroExpr::Var(block), MicroExpr::constant(under, word));
            blocks[b].stmts.insert(i + 1, SsaStmt { va, stmt: MicroStmt::Assign { dst, value } });
        }
    }
}

/// One block's statement: what is written at `at` is the stack pointer `dst`, `under` bytes
/// below the block, which `block` names.
struct Written {
    at: (usize, usize),
    dst: String,
    block: String,
    under: i128,
    size: MicroExpr,
}

fn takes(blocks: &[SsaBlock], reader: &Reader, below: i128) -> Vec<Written> {
    let sp = reader.sp;
    // By the version written, in the order found. A stack pointer's version leads back to
    // the one that is not a constant from another, and that one's own base may be such a
    // version too.
    let mut all: Vec<(String, Taken)> = Vec::new();
    let mut work: Vec<String> = blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } if ssa_root(dst) == sp => Some(reader.root(dst)),
            _ => None,
        })
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(v) = work.pop() {
        if !seen.insert(v.clone()) {
            continue;
        }
        if let Some(t) = reader.taken(&v) {
            work.push(reader.root(&t.from.0));
            // A frame is given back by its size, `add rsp, 0x2000`, where a probe nobody could
            // read said what to take. A block has its size nowhere but in a register, and goes
            // with the frame around it.
            let given_back = reader.moves.offsets_from(&v).placed().any(|(name, off)| ssa_root(name) == sp && off > 0);
            if !given_back {
                all.push((v, t));
            }
        }
    }
    if all.is_empty() {
        return Vec::new();
    }
    // A version that only the next step of the stack pointer reads names no block: the
    // pages of a size are taken first and the rest of it after them.
    let root_of = |v: &str| reader.root(v);
    let mut carried: HashSet<(usize, usize)> = all.iter().map(|(_, t)| t.at).collect();
    for (v, (at, value)) in &reader.defs {
        if ssa_root(v) == sp && reader.frame.split(value).is_some() {
            carried.insert(*at);
        }
    }
    let read = read_for_itself(blocks, &carried);
    let names_a_block = |v: &str| read.iter().any(|r| root_of(r) == *v);
    let mut out = Vec::new();
    let next_of: HashMap<String, usize> = all.iter().enumerate().fold(HashMap::new(), |mut m, (_, (_, t))| {
        *m.entry(root_of(&t.from.0)).or_insert(0) += 1;
        m
    });
    let swallowed: HashSet<String> = all.iter().map(|(v, _)| v).filter(|v| next_of.get(*v) == Some(&1) && !names_a_block(v)).cloned().collect();
    for (v, t) in &all {
        if swallowed.contains(v) {
            continue;
        }
        let (mut size, mut off) = (t.size.clone(), t.from.1);
        let mut base = root_of(&t.from.0);
        while swallowed.contains(&base)
            && let Some((_, before)) = all.iter().find(|(b, _)| *b == base)
        {
            size = reader.sum(before.size.clone(), size);
            off += before.from.1;
            base = root_of(&before.from.0);
        }
        // The versions of the stack pointer between two steps can be constants apart.
        if off != 0 {
            size = MicroExpr::binary(BinOp::Sub, size, MicroExpr::constant(off, reader.word_bits as n0xis_arch::Bits));
        }
        let at = reader.moves.offsets_from(v);
        let pointed = crate::ssa::pointed_offsets(blocks, &at, sp).into_iter().filter(|off| *off >= 0).min();
        let calls = blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(&s.stmt, MicroStmt::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_))));
        let under = match pointed {
            Some(off) => off & !0xf,
            None if calls => below,
            None => 0,
        };
        let block = if under == 0 { v.clone() } else { unused(blocks, ssa_root(v), out.len()) };
        out.push(Written { at: t.at, dst: v.clone(), block, under, size });
    }
    out.sort_by_key(|w| std::cmp::Reverse(w.at));
    out
}

/// A version of `root` nothing in the function has, `more` past the first such.
fn unused(blocks: &[SsaBlock], root: &str, more: usize) -> String {
    let number = |v: &str| (ssa_root(v) == root).then(|| v.rsplit_once('.').and_then(|(_, n)| n.parse::<usize>().ok())).flatten();
    let written = blocks.iter().flat_map(|b| {
        let phis = b.phis.iter().map(|p| p.dst.as_str());
        phis.chain(b.stmts.iter().filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
            MicroStmt::Call { ret: Some(ret), .. } => Some(ret.as_str()),
            _ => None,
        }))
    });
    let last = written.filter_map(number).max().unwrap_or(0);
    format!("{root}.{}", last + 1 + more)
}

#[cfg(test)]
mod tests {
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use crate::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, Pass};

    /// The body of the function these bytes start with, in a process whose convention is
    /// Windows'. The functions of `oracle/alloca.c` are run against such bodies by
    /// `oracle/decomp-behaviour/behave.py --only alloca`.
    fn printed(code: &str) -> String {
        let code: Vec<u8> = code.as_bytes().chunks(2).map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap()).collect();
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().pseudo.join("\n")
    }

    fn says(text: &str, lines: &[&str], not: &[&str]) {
        for line in lines {
            assert!(text.contains(line), "`{line}` is not in\n{text}");
        }
        for line in not {
            assert!(!text.contains(line), "`{line}` is in\n{text}");
        }
    }

    /// `rax = (rcx*4 + 15) & -16; sub rsp,rax; mov [rsp],rdx; mov rax,[rsp+rcx*2]`, as it is
    /// and as gcc and clang -O0 write it where every page is touched. One statement each
    /// time, and none of the loops that do the touching.
    #[test]
    fn a_block_of_the_stack_is_one_statement() {
        let plain = "554889e5488d048d0f0000004883e0f04829c448891424488b044cc9c3";
        let gcc = "554889e5488d048d0f0000004989e04989c1482500f0ffff4983e1f04929c04c39c474154881ec0010000048838c24f80f0000004c39c475eb4181e1ff0f00004c29cc4d85c974064a834c0cf80048891424488b044cc9c3";
        let clang = "554889e54883ec10488d0c8d0f0000004883e1f04889e04829c8488945f8488b45f84839e0730e48833424004881ec00100000ebe9488b45f84889c4488910488b0450c9c3";
        for code in [plain, gcc, clang] {
            let text = printed(code);
            says(&text, &["((rcx * 0x4) + 0xf)", "= alloca((", " & -0x10));"], &["while", "do {", "0x1000", "0xfff", "&local", "if ("]);
        }
    }

    /// The helper a Windows compiler calls first, mingw's (`push rcx; push rax; ...`): the
    /// block lies over the 32 bytes the convention gives the next callee.
    #[test]
    fn a_block_taken_after_a_probe_is_one_statement() {
        let text = printed("554889e54883ec20488d410f4883e0f0e80f0000004829c4488d4c2420e800100000c9c35150483d00100000488d4c241872194881e90010000048830900482d00100000483d0010000077e74829c1488309005859c3");
        says(&text, &["rsp.6 = alloca(((rcx + 0xf) & -0x10));", "sub_2022(rsp.6"], &["local", "sub_1024", "call-clobbered"]);
    }

    /// `mov eax,0x2008; call probe; sub rsp,rax`: a frame of more than a page, by mingw's
    /// helper and by MSVC's. It has its size, its slots, and the argument the function was
    /// given in `r8`.
    #[test]
    fn a_large_frame_is_a_frame_whoever_touches_its_pages() {
        let body = "b808200000e8230000004829c44c898424002000004889e1e800100000488b8424002000004881c408200000c3";
        let mingw = "5150483d00100000488d4c241872194881e90010000048830900482d00100000483d0010000077e74829c1488309005859c3";
        let msvc = "4883ec104c8914244c895c24084d31db4c8d5424184929c24d0f42d3654c8b1c25100000004d39da7316664181e200f04d8d9b00f0ffff41c603004d39da75f04c8b14244c8b5c24084883c410c3";
        for probe in [mingw, msvc] {
            let text = printed(&format!("{body}{probe}"));
            says(&text, &["uint8_t local_0[0x2000];", "uint64_t local_2000;", "local_2000 = r8;", "(&local_0 "], &["rsp", "sub_102D", "alloca"]);
        }
    }

    /// The same function after a helper that leaves something else in `rcx`: it changes what
    /// its caller sees, so the call is one like another and is printed.
    #[test]
    fn a_function_that_gives_a_register_back_changed_is_no_probe() {
        let text = printed("b808200000e8230000004829c44c898424002000004889e1e800100000488b8424002000004881c408200000c35150483d00100000488d4c241872194881e90010000048830900482d00100000483d0010000077e74829c148830900584883c408c3");
        says(&text, &["sub_102D("], &["alloca"]);
    }
}
