// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! How far an address of the frame goes, and how great an index gets.
//!
//! ```text
//! mov rcx,rsp; again: mov [rcx],edx; add eax,1; add rcx,4; cmp eax,11; jne again
//! ```
//!
//! Nothing here says that the array has eleven elements but the loop, and it says so of `eax`.
//! So a loop is asked how often it goes round, by the comparisons it leaves after, and what is
//! stepped in it goes as far as that many steps.
//!
//! A value is a sum: of what cannot be taken apart, each so many times, and of a constant
//! between two bounds. The distance from where a pointer starts to where it ends is known also
//! where neither is: `&own + i*4` and `&own + i*4 + 0x78`.
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};

use n0xis_arch::{BinOp, MicroExpr, MicroStmt};

use crate::render::RenderNames;
use crate::ssa::{PhiInput, SsaBlock};

/// Farther than any address is from another.
const FAR: i128 = 1 << 100;

fn near(v: i128) -> bool {
    v.abs() < FAR / 2
}

fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 { a.abs() } else { gcd(b, a % b) }
}

/// What a sum is not taken apart into.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Leaf<'b> {
    Var(&'b str),
    Expr(&'b MicroExpr),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Sum<'b> {
    /// How many addresses of the frame are in it: one in a pointer, none in a distance.
    frames: i128,
    terms: Vec<(Leaf<'b>, i128)>,
    lo: i128,
    hi: i128,
    /// Of the values between the two, only those a multiple of this from `lo`; 0 for one.
    every: i128,
}

impl<'b> Sum<'b> {
    fn between(lo: i128, hi: i128) -> Self {
        Sum { frames: 0, terms: Vec::new(), lo, hi, every: i128::from(lo != hi) }
    }

    fn leaf(leaf: Leaf<'b>) -> Self {
        Sum { terms: vec![(leaf, 1)], ..Self::between(0, 0) }
    }

    fn times(mut self, by: i128) -> Self {
        let scale = |v: i128| v.saturating_mul(by).clamp(-FAR, FAR);
        self.frames *= by;
        self.terms.iter_mut().for_each(|(_, n)| *n = scale(*n));
        (self.lo, self.hi) = if by < 0 { (scale(self.hi), scale(self.lo)) } else { (scale(self.lo), scale(self.hi)) };
        self.every = scale(self.every).abs();
        self
    }

    fn plus(mut self, other: &Sum<'b>) -> Self {
        self.frames += other.frames;
        for (leaf, n) in &other.terms {
            match self.terms.iter_mut().find(|(l, _)| l == leaf) {
                Some((_, m)) => *m += n,
                None => self.terms.push((*leaf, *n)),
            }
        }
        self.terms.retain(|(_, n)| *n != 0);
        self.lo = (self.lo + other.lo).clamp(-FAR, FAR);
        self.hi = (self.hi + other.hi).clamp(-FAR, FAR);
        self.every = gcd(self.every, other.every);
        self
    }

    fn minus(self, other: &Sum<'b>) -> Self {
        self.plus(&other.clone().times(-1))
    }

    /// Both start from the same place.
    fn is_beside(&self, other: &Sum<'b>) -> bool {
        self.frames == other.frames && self.terms.len() == other.terms.len() && self.terms.iter().all(|t| other.terms.contains(t))
    }

    /// One of the two, whichever.
    fn or(self, other: &Sum<'b>) -> Option<Self> {
        self.is_beside(other).then(|| Sum {
            every: gcd(gcd(self.every, other.every), if near(self.lo) && near(other.lo) { self.lo - other.lo } else { 1 }),
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
            ..self
        })
    }

    fn is_number(&self) -> bool {
        self.frames == 0 && self.terms.is_empty()
    }
}

/// A comparison a loop goes on after, `l op r`: every round of it runs through one of these
/// blocks, and `at` is known to have been come to by all of them.
struct Test<'b> {
    blocks: Vec<usize>,
    at: usize,
    op: BinOp,
    l: &'b MicroExpr,
    r: &'b MicroExpr,
}

struct Loop<'b> {
    body: HashSet<usize>,
    tests: Vec<Test<'b>>,
}

struct Flow<'b> {
    dom: crate::dom::DomTree,
    /// By the block each begins with.
    loops: HashMap<usize, Loop<'b>>,
}

pub(super) struct Walks<'b> {
    blocks: &'b [SsaBlock],
    names: &'b RenderNames,
    values: HashMap<&'b str, &'b MicroExpr>,
    merges: HashMap<&'b str, (usize, &'b [PhiInput])>,
    flow: OnceCell<Flow<'b>>,
    sums: RefCell<HashMap<&'b str, Sum<'b>>>,
    rounds: RefCell<HashMap<(usize, usize), Option<i128>>>,
    /// What is being answered further up: the variables, and the loops asked how far they go.
    doing: RefCell<Vec<&'b str>>,
    asking: RefCell<Vec<usize>>,
    /// How much of one question is left to follow.
    left: Cell<u32>,
}

/// How much is followed for one address.
const FOLLOWED: u32 = 1000;

impl<'b> Walks<'b> {
    pub(super) fn of(blocks: &'b [SsaBlock], names: &'b RenderNames) -> Self {
        let mut walks = Walks {
            blocks,
            names,
            values: HashMap::new(),
            merges: HashMap::new(),
            flow: OnceCell::new(),
            sums: RefCell::default(),
            rounds: RefCell::default(),
            doing: RefCell::default(),
            asking: RefCell::default(),
            left: Cell::new(0),
        };
        for (at, b) in blocks.iter().enumerate() {
            walks.merges.extend(b.phis.iter().map(|p| (p.dst.as_str(), (at, p.inputs.as_slice()))));
            for s in &b.stmts {
                if let MicroStmt::Assign { dst, value } = &s.stmt {
                    walks.values.insert(dst, value);
                }
            }
        }
        walks
    }

    /// What `v` is given. A merge has no one value.
    pub(super) fn value(&self, v: &str) -> Option<&'b MicroExpr> {
        self.values.get(v).copied()
    }

    /// Is `v` what a loop begins each round with?
    pub(super) fn is_stepped(&self, v: &str) -> bool {
        self.merges.get(v).is_some_and(|(at, _)| self.flow().loops.contains_key(at))
    }

    /// The least and the greatest slot the address `e` is of, where the block `at` reads or
    /// writes through it.
    pub(super) fn slots(&self, e: &'b MicroExpr, at: usize) -> Option<(i64, i64)> {
        self.bounds(e, at, 1)
    }

    /// The least and the greatest a number of the block `at` can be.
    pub(super) fn numbers(&self, e: &'b MicroExpr, at: usize) -> Option<(i64, i64)> {
        self.bounds(e, at, 0)
    }

    /// [`Self::slots`] of a variable.
    pub(super) fn slots_of(&self, v: &'b str, at: usize) -> Option<(i64, i64)> {
        self.known(&self.sum_of(v), at, 1)
    }

    fn bounds(&self, e: &'b MicroExpr, at: usize, frames: i128) -> Option<(i64, i64)> {
        self.known(&self.sum(e), at, frames)
    }

    fn known(&self, sum: &Sum<'b>, at: usize, frames: i128) -> Option<(i64, i64)> {
        self.left.set(FOLLOWED);
        let sum = self.settled(sum, None, at)?;
        let known = sum.frames == frames && sum.terms.is_empty() && near(sum.lo) && near(sum.hi);
        if known { Some((i64::try_from(sum.lo).ok()?, i64::try_from(sum.hi).ok()?)) } else { None }
    }

    /// The shortest step `v` takes from one round of its loop to the next.
    pub(super) fn step(&self, v: &'b str) -> Option<i64> {
        self.left.set(FOLLOWED);
        let (at, inputs) = *self.merges.get(v)?;
        let by = self.step_of(v, inputs, self.flow().loops.get(&at)?)?;
        i64::try_from(by.lo.abs().min(by.hi.abs())).ok()
    }

    /// A block that a round of the loop of `v` ends with.
    pub(super) fn last_of_round(&self, v: &str) -> Option<usize> {
        let (at, inputs) = self.merges.get(v)?;
        let body = &self.flow().loops.get(at)?.body;
        inputs.iter().filter_map(|i| i.from_block).find(|b| body.contains(b))
    }

    fn sum_of(&self, v: &'b str) -> Sum<'b> {
        if let Some(sum) = self.sums.borrow().get(v) {
            return sum.clone();
        }
        let apart = |value: &MicroExpr| match value {
            MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::AddrOf(_) => true,
            MicroExpr::Cast { bits, .. } => *bits >= 32,
            MicroExpr::Binary(BinOp::Add | BinOp::Sub, ..) => true,
            MicroExpr::Binary(BinOp::Mul | BinOp::Shl, _, by) => matches!(by.as_ref(), MicroExpr::Const { .. }),
            _ => false,
        };
        // What a variable is given before anything else is known of it: one set by itself is
        // set in a loop the merges do not say.
        self.sums.borrow_mut().insert(v, Sum::leaf(Leaf::Var(v)));
        let sum = match self.values.get(v) {
            Some(value) if apart(value) || self.names.slot_at(value).is_some() => Some(self.sum(value)).filter(|s| s.terms.len() <= 8),
            _ => None,
        };
        let sum = sum.unwrap_or_else(|| Sum::leaf(Leaf::Var(v)));
        self.sums.borrow_mut().insert(v, sum.clone());
        sum
    }

    fn sum(&self, e: &'b MicroExpr) -> Sum<'b> {
        if let Some(slot) = self.names.slot_at(e) {
            return Sum { frames: 1, ..Sum::between(slot.into(), slot.into()) };
        }
        let constant = |e: &MicroExpr| match e {
            MicroExpr::Const { value, bits } => Some(signed(*value, *bits)),
            _ => None,
        };
        match e {
            MicroExpr::Var(v) => self.sum_of(v),
            MicroExpr::Const { value, bits } => Sum::between(signed(*value, *bits), signed(*value, *bits)),
            MicroExpr::AddrOf(e) => self.sum(e),
            MicroExpr::Cast { bits, expr, .. } if *bits >= 32 => {
                Some(self.sum(expr)).filter(|s| s.frames == 0 || self.names.is_word_or_wider(*bits)).unwrap_or_else(|| Sum::leaf(Leaf::Expr(e)))
            }
            MicroExpr::Binary(BinOp::Add, l, r) => self.sum(l).plus(&self.sum(r)),
            MicroExpr::Binary(BinOp::Sub, l, r) => self.sum(l).minus(&self.sum(r)),
            MicroExpr::Binary(BinOp::Mul, l, r) if constant(r).is_some() => self.sum(l).times(constant(r).unwrap_or(1)),
            MicroExpr::Binary(BinOp::Shl, l, r) if constant(r).is_some_and(|by| (0..32).contains(&by)) => self.sum(l).times(1 << constant(r).unwrap_or(0)),
            _ => Sum::leaf(Leaf::Expr(e)),
        }
    }

    /// `sum` with each of its terms as far as it can be told, but `keep`.
    fn settled(&self, sum: &Sum<'b>, keep: Option<&'b str>, at: usize) -> Option<Sum<'b>> {
        let mut out = Sum { terms: Vec::new(), ..sum.clone() };
        for (leaf, by) in &sum.terms {
            out = match leaf {
                Leaf::Var(v) if Some(*v) == keep => out.plus(&Sum::leaf(*leaf).times(*by)),
                _ => out.plus(&self.of_leaf(*leaf, keep, at)?.times(*by)),
            };
        }
        Some(out)
    }

    fn of_leaf(&self, leaf: Leaf<'b>, keep: Option<&'b str>, at: usize) -> Option<Sum<'b>> {
        self.left.set(self.left.get().checked_sub(1)?);
        let v = match leaf {
            Leaf::Var(v) => v,
            Leaf::Expr(e) => return self.of_value(e, keep, at),
        };
        if self.doing.borrow().contains(&v) {
            return None;
        }
        self.doing.borrow_mut().push(v);
        let sum = match (self.merges.get(v), self.values.get(v)) {
            (Some((from, inputs)), _) => match self.flow().loops.get(from) {
                Some(of) => self.stepped(v, inputs, (*from, of), keep, at),
                None => self.any_of(inputs.iter().map(|i| self.settled(&self.sum_of(&i.value), keep, at))),
            },
            (None, Some(value)) => self.of_value(value, keep, at),
            (None, None) => None,
        };
        self.doing.borrow_mut().pop();
        sum
    }

    fn any_of(&self, mut sums: impl Iterator<Item = Option<Sum<'b>>>) -> Option<Sum<'b>> {
        let first = sums.next()??;
        sums.try_fold(first, |all, one| all.or(&one?))
    }

    /// What no sum is made of, by what it is computed with.
    fn of_value(&self, e: &'b MicroExpr, keep: Option<&'b str>, at: usize) -> Option<Sum<'b>> {
        let of = |e: &'b MicroExpr| self.settled(&self.sum(e), keep, at);
        let number = |e: &'b MicroExpr| of(e).filter(|s| s.is_number() && s.lo >= 0);
        // The greatest a value without a sign can be by its width.
        let widest = |e: &MicroExpr| match e {
            MicroExpr::Cast { signed: false, bits, .. } if *bits <= 64 => (1i128 << bits) - 1,
            _ => (1i128 << 64) - 1,
        };
        match e {
            MicroExpr::Binary(BinOp::And, l, r) => {
                let (of, mask) = match (l.as_ref(), r.as_ref()) {
                    (e, MicroExpr::Const { value, .. }) | (MicroExpr::Const { value, .. }, e) if *value >= 0 => (e, *value),
                    _ => return None,
                };
                Some(Sum::between(0, number(of).map_or(mask, |s| s.hi.min(mask))))
            }
            MicroExpr::Binary(op @ (BinOp::UMod | BinOp::UDiv | BinOp::Shr), l, r) => {
                let MicroExpr::Const { value: by, .. } = r.as_ref() else { return None };
                let greatest = number(l).map_or_else(|| widest(l), |s| s.hi);
                match op {
                    BinOp::UMod if *by > 0 => Some(Sum::between(0, greatest.min(by - 1))),
                    BinOp::UDiv if *by > 0 => Some(Sum::between(0, greatest / by)),
                    BinOp::Shr if (0..64).contains(by) => Some(Sum::between(0, greatest >> by)),
                    _ => None,
                }
            }
            MicroExpr::Binary(op, ..) if crate::optimize::is_comparison(*op) => Some(Sum::between(0, 1)),
            // A cast that keeps every bit such a value has.
            MicroExpr::Cast { signed, bits, expr } => {
                let greatest = 1i128 << (*bits - u32::from(*signed)).min(126);
                of(expr).filter(|s| s.is_number() && s.hi < greatest && s.lo >= if *signed { -greatest } else { 0 })
            }
            MicroExpr::Select { a, b, .. } => of(a)?.or(&of(b)?),
            _ => None,
        }
    }

    /// What is added to `v` from one round of its loop to the next.
    fn step_of(&self, v: &'b str, inputs: &'b [PhiInput], of: &Loop) -> Option<Sum<'b>> {
        let back = inputs.iter().filter_map(|i| Some((i, i.from_block.filter(|b| of.body.contains(b))?)));
        let next = self.any_of(back.map(|(i, from)| self.settled(&self.sum_of(&i.value), Some(v), from)))?;
        Some(next.minus(&Sum::leaf(Leaf::Var(v)))).filter(Sum::is_number)
    }

    fn starts<'s>(&'s self, inputs: &'b [PhiInput], of: &'s Loop) -> impl Iterator<Item = Sum<'b>> + 's {
        inputs.iter().filter(|i| i.from_block.is_none_or(|b| !of.body.contains(&b))).map(|i| self.sum_of(&i.value))
    }

    /// `v`, which the loop `(from, of)` begins each round with, in the block `at`.
    fn stepped(&self, v: &'b str, inputs: &'b [PhiInput], (from, of): (usize, &Loop<'b>), keep: Option<&'b str>, at: usize) -> Option<Sum<'b>> {
        let start = self.any_of(self.starts(inputs, of).map(|s| self.settled(&s, keep, from)))?;
        let step = self.step_of(v, inputs, of)?;
        if step.lo == 0 && step.hi == 0 {
            return Some(start);
        }
        if step.lo < 0 && step.hi > 0 {
            return None;
        }
        // Both ways are one, seen from where it goes to.
        let way = if step.hi > 0 { 1 } else { -1 };
        let (from_start, step) = (start.clone().times(way), step.times(way));
        let mut far = FAR;
        if !self.asking.borrow().contains(&from) {
            for (n, test) in of.tests.iter().enumerate() {
                let gone_on = of.body.contains(&at) && test.blocks.iter().any(|b| *b != at && self.flow().dom.dominates(*b, at));
                if let Some(most) = self.stops(v, &from_start, &step, way, test, from, keep, gone_on) {
                    far = far.min(most.max(from_start.hi));
                }
                if let Some(rounds) = self.rounds(from, of, n) {
                    let steps = (rounds - 1 - i128::from(gone_on)).max(0);
                    far = far.min(from_start.hi.saturating_add(steps.saturating_mul(step.hi)));
                }
            }
        }
        let every = gcd(gcd(from_start.every, step.every), step.lo);
        Some(Sum { hi: far.min(FAR), every, ..from_start }.times(way))
    }

    /// The greatest `v`, stepping up by `step`, is where `test` compares it by itself, or after
    /// the loop has `gone_on`.
    #[allow(clippy::too_many_arguments)]
    fn stops(&self, v: &'b str, start: &Sum<'b>, step: &Sum<'b>, way: i128, test: &Test<'b>, from: usize, keep: Option<&'b str>, gone_on: bool) -> Option<i128> {
        for (own, other, op) in test.sides() {
            let own = self.sum(own).minus(&Sum::leaf(Leaf::Var(v))).times(way);
            let Some(goes_on) = GoesOn::of(op, way).filter(|_| own.is_number()) else { continue };
            self.asking.borrow_mut().push(from);
            let end = self.settled(&self.sum(other), keep, test.at);
            self.asking.borrow_mut().pop();
            let end = end?.times(way);
            if !end.is_beside(start) || !near(end.hi) {
                return None;
            }
            // Between where it is compared and where it ends there are only whole steps.
            let steps = gcd(gcd(gcd(step.lo, step.every), gcd(start.every, end.every)), end.hi - start.lo - own.lo);
            let last = if goes_on == GoesOn::UpToAndAt { end.hi } else { end.hi - steps.max(1) };
            let most = match goes_on {
                _ if gone_on => last,
                GoesOn::UnlessAt => end.hi,
                _ => last + step.hi,
            };
            return Some(most - own.lo);
        }
        None
    }

    /// How many times at the most the test `n` is come to, once the loop is entered.
    fn rounds(&self, from: usize, of: &Loop<'b>, n: usize) -> Option<i128> {
        let test = &of.tests[n];
        if let Some(rounds) = self.rounds.borrow().get(&(from, n)) {
            return *rounds;
        }
        let first = self.asking.borrow().is_empty();
        self.asking.borrow_mut().push(from);
        let rounds = test.sides().into_iter().find_map(|(own, other, op)| {
            let own = self.sum(own);
            let [(Leaf::Var(v), 1)] = own.terms[..] else { return None };
            let (_, inputs) = self.merges.get(v).filter(|(at, _)| *at == from)?;
            let step = self.step_of(v, inputs, of).filter(|s| s.lo == s.hi && s.lo != 0)?;
            let goes_on = GoesOn::of(op, step.lo.signum())?;
            let end = self.sum(other).minus(&own.minus(&Sum::leaf(Leaf::Var(v))));
            let mut most = 0;
            for start in self.starts(inputs, of) {
                let way = self.settled(&end.clone().minus(&start), None, test.at)?.times(step.lo.signum());
                let step = step.lo.abs();
                if !way.is_number() || !near(way.hi) || way.hi < 0 && goes_on == GoesOn::UnlessAt {
                    return None;
                }
                most = most.max(match goes_on {
                    _ if way.hi < 0 => 1,
                    GoesOn::UnlessAt => way.hi / step + 1,
                    GoesOn::UpTo => (way.hi + step - 1) / step + 1,
                    GoesOn::UpToAndAt => way.hi / step + 2,
                });
            }
            Some(most)
        });
        self.asking.borrow_mut().pop();
        if first {
            self.rounds.borrow_mut().insert((from, n), rounds);
        }
        rounds
    }

    fn flow(&self) -> &Flow<'b> {
        self.flow.get_or_init(|| {
            let edges: Vec<_> = self.blocks.iter().map(|b| (b.start, b.successors.as_slice())).collect();
            let (_, pred) = crate::dom::block_graph_of(&edges);
            let dom = crate::dom::DomTree::forward(pred.len(), &pred);
            let mut loops = HashMap::new();
            for from in 0..pred.len() {
                let back: Vec<usize> = pred[from].iter().copied().filter(|b| dom.dominates(from, *b)).collect();
                if back.is_empty() {
                    continue;
                }
                let (mut body, mut left) = (HashSet::from([from]), back.clone());
                while let Some(b) = left.pop() {
                    if body.insert(b) {
                        left.extend(&pred[b]);
                    }
                }
                let mut found: Vec<Test<'b>> = body.iter().filter(|b| back.iter().any(|last| dom.dominates(**b, *last))).filter_map(|at| self.test(*at, &body)).collect();
                found.sort_by_key(|t| t.at);
                let all_run = |blocks: &[usize]| back.iter().all(|last| blocks.iter().any(|b| dom.dominates(*b, *last)));
                let (mut tests, apart): (Vec<_>, Vec<_>) = found.into_iter().partition(|t| all_run(&t.blocks));
                // A loop with a `continue` compares the same before each way back.
                let mut alike: Vec<Test<'b>> = Vec::new();
                for t in apart {
                    match alike.iter_mut().find(|a| self.is_the_same(a, &t)) {
                        Some(a) => a.blocks.extend(t.blocks),
                        None => alike.push(t),
                    }
                }
                tests.extend(alike.into_iter().filter(|t| all_run(&t.blocks)).map(|t| Test { at: from, ..t }));
                loops.insert(from, Loop { body, tests });
            }
            Flow { dom, loops }
        })
    }

    /// Do the two compare the same values?
    fn is_the_same(&self, a: &Test<'b>, b: &Test<'b>) -> bool {
        b.sides().into_iter().any(|(l, r, op)| op == a.op && self.sum(l) == self.sum(a.l) && self.sum(r) == self.sum(a.r))
    }

    /// What the block `at` compares to go on in the loop of `body`.
    fn test(&self, at: usize, body: &HashSet<usize>) -> Option<Test<'b>> {
        let b = &self.blocks[at];
        let goes_on = |kind: &str| {
            let to = b.successors.iter().find(|s| s.kind == kind)?.to;
            Some(body.iter().any(|b| self.blocks[*b].start == to))
        };
        let holds = match (goes_on("cjmp-true")?, goes_on("cjmp-false")?) {
            (true, false) => true,
            (false, true) => false,
            _ => return None,
        };
        self.compared(b.condition.as_ref()?, holds, 0).map(|(op, l, r)| Test { blocks: vec![at], at, op, l, r })
    }

    /// The comparison `e` is, or, where it `holds` not, the opposite one.
    fn compared(&self, e: &'b MicroExpr, holds: bool, depth: usize) -> Option<(BinOp, &'b MicroExpr, &'b MicroExpr)> {
        match e {
            MicroExpr::Var(v) if depth < 8 => self.compared(self.values.get(v.as_str())?, holds, depth + 1),
            MicroExpr::Binary(op @ (BinOp::Eq | BinOp::Ne), l, r) if matches!(r.as_ref(), MicroExpr::Const { value: 0, .. }) && self.is_truth(l) => {
                self.compared(l, holds == (*op == BinOp::Ne), depth + 1)
            }
            MicroExpr::Binary(op, l, r) if crate::optimize::is_comparison(*op) => Some((if holds { *op } else { opposite(*op)? }, l, r)),
            _ => None,
        }
    }

    fn is_truth(&self, e: &MicroExpr) -> bool {
        matches!(e, MicroExpr::Binary(op, ..) if crate::optimize::is_comparison(*op))
    }
}

/// While what is compared, stepping up, is what a loop goes on.
#[derive(Clone, Copy, PartialEq)]
enum GoesOn {
    UnlessAt,
    UpTo,
    UpToAndAt,
}

impl GoesOn {
    /// By `v op end`, where `v` goes the `way` up or down.
    fn of(op: BinOp, way: i128) -> Option<GoesOn> {
        Some(match (op, way > 0) {
            (BinOp::Ne, _) => GoesOn::UnlessAt,
            (BinOp::Ult | BinOp::Slt, true) | (BinOp::Ugt | BinOp::Sgt, false) => GoesOn::UpTo,
            (BinOp::Ule | BinOp::Sle, true) | (BinOp::Uge | BinOp::Sge, false) => GoesOn::UpToAndAt,
            _ => return None,
        })
    }
}

impl<'b> Test<'b> {
    /// Each side as the one that goes, and the other as where it ends.
    fn sides(&self) -> [(&'b MicroExpr, &'b MicroExpr, BinOp); 2] {
        [(self.l, self.r, self.op), (self.r, self.l, turned(self.op))]
    }
}

/// `r op l` for `l op r`.
fn turned(op: BinOp) -> BinOp {
    match op {
        BinOp::Ult => BinOp::Ugt,
        BinOp::Ugt => BinOp::Ult,
        BinOp::Ule => BinOp::Uge,
        BinOp::Uge => BinOp::Ule,
        BinOp::Slt => BinOp::Sgt,
        BinOp::Sgt => BinOp::Slt,
        BinOp::Sle => BinOp::Sge,
        BinOp::Sge => BinOp::Sle,
        op => op,
    }
}

/// What holds where `op` does not.
fn opposite(op: BinOp) -> Option<BinOp> {
    Some(match op {
        BinOp::Eq => BinOp::Ne,
        BinOp::Ne => BinOp::Eq,
        BinOp::Ult => BinOp::Uge,
        BinOp::Uge => BinOp::Ult,
        BinOp::Ule => BinOp::Ugt,
        BinOp::Ugt => BinOp::Ule,
        BinOp::Slt => BinOp::Sge,
        BinOp::Sge => BinOp::Slt,
        BinOp::Sle => BinOp::Sgt,
        BinOp::Sgt => BinOp::Sle,
        _ => return None,
    })
}

/// A constant of `bits`, as what is added is meant: the greatest of them is one less.
fn signed(value: i128, bits: n0xis_arch::Bits) -> i128 {
    match bits {
        1..=64 if value >= 1 << (bits - 1) => value - (1 << bits),
        _ => value,
    }
}
