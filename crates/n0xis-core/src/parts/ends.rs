// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What the pointers of a loop go over, and where they start and end.
//!
//! ```text
//! lea rsi,[rsp]; lea r9,[rsp+0x20]; again: mov [rsi],rax; add rsi,8; cmp rsi,r9; jne again
//! ```
//!
//! `rsp+0x20` is no variable: it is the address after the last element, and whatever the
//! compiler put there is another object. Printed as the address of a variable of its own, it is
//! wherever a C compiler puts that one, and the loop never meets it. A pointer that goes down
//! ends one element before the first, and may start after the last.
//!
//! So the pointers that are made of one another or compared with one another are of one object,
//! which is all that is read and written through them ([`super::walks`]), and an address beside
//! it that is only where one of them starts or ends is said from its first byte.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt, Repeated};

use super::walks::Walks;
use super::{Span, Stepped, meet};
use crate::render::RenderNames;
use crate::ssa::SsaBlock;

/// The objects of the frame that pointers go over, and what the text says from inside of one.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Ends {
    pub(super) objects: BTreeSet<Span>,
    /// Those that nothing goes into but as far as is known.
    pub(super) whole: BTreeSet<Span>,
    /// The variables given an address of such an object, and a byte of it.
    given: HashMap<String, i64>,
    /// The pointers that go over one, and a byte of it.
    going: HashMap<String, i64>,
}

impl Ends {
    /// The byte of an object that what `dst` is given is said from.
    pub(crate) fn said_from(&self, dst: &str) -> Option<i64> {
        self.given.get(dst).copied()
    }

    /// The same for an address that is compared with `pointer`.
    pub(crate) fn beside(&self, pointer: &MicroExpr) -> Option<i64> {
        if self.going.is_empty() {
            return None;
        }
        match pointer {
            MicroExpr::Var(v) => self.going.get(v).copied(),
            MicroExpr::AddrOf(e) => self.beside(e),
            MicroExpr::Binary(BinOp::Add | BinOp::Sub, l, r) => self.beside(l).or_else(|| self.beside(r)),
            _ => None,
        }
    }
}

/// What [`super::Seen`] is told of the objects.
#[derive(Default)]
pub(super) struct Gone {
    pub(super) accesses: Vec<Stepped>,
    /// The addresses inside of one that a pointer starts from, and whether that pointer goes on
    /// to somewhere the text does not follow it to.
    pub(super) starts: Vec<(i64, bool)>,
    /// The variables whose value is nothing but such an address.
    pub(super) told: HashSet<String>,
}

/// Where the text has the address of a slot.
#[derive(Clone, Copy)]
enum By<'b> {
    /// Where another variable is made of this one.
    Held(&'b str),
    /// Where a variable of the group is made of it, or it is compared with one.
    Here,
    /// Where a merge takes it, and no statement says it.
    Merge,
}

/// The variables that point into one object.
#[derive(Default)]
struct Group<'b> {
    members: Vec<&'b str>,
    roots: Vec<(i64, By<'b>)>,
    /// Those of the roots that a pointer is compared with.
    ends: BTreeSet<i64>,
    accesses: Vec<Stepped>,
    /// Something is done with a pointer but an access, a step or a comparison.
    handed: bool,
    /// An access goes nobody knows how far from one: whether it writes.
    open: BTreeSet<bool>,
    /// A pointer comes from nobody knows where.
    unknown: bool,
}

struct Finder<'b, 'w> {
    names: &'b RenderNames,
    walks: &'w Walks<'b>,
    /// The variables that hold the address of one slot.
    held: HashMap<&'b str, i64>,
    /// The variables that point into the frame, and hold no one address.
    points: HashMap<&'b str, usize>,
    /// By variable of `points`: another one of its group, or itself.
    of: Vec<usize>,
    groups: Vec<Group<'b>>,
    /// Those of `held` something else is done with.
    elsewhere: HashSet<&'b str>,
    at: usize,
}

/// `own` is whether all of these bytes may be one object of the function.
pub(super) fn ends<'b>(blocks: &'b [SsaBlock], names: &'b RenderNames, walks: &Walks<'b>, own: impl Fn(Span) -> bool) -> (Ends, Gone) {
    let mut finder = Finder { names, walks, held: HashMap::new(), points: HashMap::new(), of: Vec::new(), groups: Vec::new(), elsewhere: HashSet::new(), at: 0 };
    finder.point(blocks);
    // Most functions have none, and are not read any further.
    if finder.points.is_empty() {
        return Default::default();
    }
    finder.of = (0..finder.points.len()).collect();
    finder.groups.resize_with(finder.points.len(), Group::default);
    let points: Vec<(&'b str, usize)> = finder.points.iter().map(|(v, i)| (*v, *i)).collect();
    points.into_iter().for_each(|(v, i)| finder.groups[i].members.push(v));
    finder.read(blocks);
    finder.objects(own)
}

/// Whether the text knows more of these pointers than of any address: one of them is stepped.
fn goes(group: &Group, walks: &Walks) -> bool {
    group.members.iter().any(|v| walks.is_stepped(v))
}

impl<'b> Finder<'b, '_> {
    /// Which variables point into the frame.
    fn point(&mut self, blocks: &'b [SsaBlock]) {
        let mut made_of: HashMap<&'b str, Vec<&'b str>> = HashMap::new();
        let mut found: Vec<&'b str> = Vec::new();
        for b in blocks {
            for s in &b.stmts {
                let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
                if let Some(slot) = self.names.slot_at(value) {
                    self.held.insert(dst, slot);
                    continue;
                }
                let mut of_a_slot = false;
                pointers(value, self.names, &mut |p| match p {
                    Pointer::Slot(_) => of_a_slot = true,
                    Pointer::Var(v) => made_of.entry(v).or_default().push(dst),
                });
                if of_a_slot && !self.names.is_frame_register(dst) {
                    found.push(dst);
                }
            }
        }
        let mut merged: Vec<&'b str> = Vec::new();
        for p in blocks.iter().flat_map(|b| &b.phis).filter(|p| !self.names.is_frame_register(&p.dst)) {
            for i in &p.inputs {
                if self.slot_of(&i.value).is_some() {
                    merged.push(&p.dst);
                }
                made_of.entry(&i.value).or_default().push(&p.dst);
            }
        }
        // One held is what others are made of too.
        found.extend(self.held.keys().filter_map(|v| made_of.get(v)).flatten().copied());
        found.extend(merged);
        while let Some(v) = found.pop() {
            if self.held.contains_key(v) || self.points.contains_key(v) {
                continue;
            }
            let next = self.points.len();
            self.points.insert(v, next);
            found.extend(made_of.get(v).into_iter().flatten().copied());
        }
    }

    /// The slot a variable is the address of.
    fn slot_of(&self, v: &str) -> Option<i64> {
        self.held.get(v).copied().or_else(|| self.names.slot_at(&MicroExpr::Var(v.to_string())))
    }

    fn group(&self, v: &str) -> Option<usize> {
        let mut i = *self.points.get(v)?;
        while self.of[i] != i {
            i = self.of[i];
        }
        Some(i)
    }

    fn join(&mut self, a: usize, b: usize) {
        if a != b {
            self.of[b] = a;
            let of_b = std::mem::take(&mut self.groups[b]);
            let of_a = &mut self.groups[a];
            of_a.members.extend(of_b.members);
            of_a.roots.extend(of_b.roots);
            of_a.ends.extend(of_b.ends);
            of_a.accesses.extend(of_b.accesses);
            of_a.handed |= of_b.handed;
            of_a.open.extend(of_b.open);
            of_a.unknown |= of_b.unknown;
        }
    }

    fn read(&mut self, blocks: &'b [SsaBlock]) {
        let read = read(blocks);
        for (at, b) in blocks.iter().enumerate() {
            self.at = at;
            for p in b.phis.iter().filter(|p| read.contains(p.dst.as_str())) {
                let Some(of) = self.group(&p.dst) else { continue };
                for i in &p.inputs {
                    let of = self.group(&p.dst).unwrap_or(of);
                    match (self.group(&i.value), self.held.contains_key(i.value.as_str()), self.slot_of(&i.value)) {
                        (Some(other), ..) => self.join(of, other),
                        (None, true, Some(slot)) => self.groups[of].roots.push((slot, By::Held(&i.value))),
                        (None, false, Some(slot)) => self.groups[of].roots.push((slot, By::Merge)),
                        _ => self.groups[of].unknown = true,
                    }
                }
            }
            for s in b.stmts.iter().filter(|s| !crate::render::is_noise(&s.stmt, self.names)) {
                match &s.stmt {
                    MicroStmt::Assign { dst, value } if !self.held.contains_key(dst.as_str()) => match self.group(dst) {
                        Some(of) => self.made(value, of),
                        None => self.other(value),
                    },
                    MicroStmt::Store { addr, value, bits } => {
                        self.access(addr, *bits, true);
                        self.other(value);
                    }
                    stmt => crate::optimize::stmt_read_exprs(stmt).filter(|_| !matches!(stmt, MicroStmt::Assign { .. })).for_each(|e| self.other(e)),
                }
            }
            b.condition.iter().for_each(|e| self.other(e));
        }
    }

    /// `e`, which a pointer of the group `of` is made of.
    fn made(&mut self, e: &'b MicroExpr, of: usize) {
        let mut found = Vec::new();
        pointers(e, self.names, &mut |p| found.push(p));
        for p in &found {
            let of = self.root(of);
            match *p {
                Pointer::Slot(slot) => self.groups[of].roots.push((slot, By::Here)),
                Pointer::Var(v) => match (self.group(v), self.held.get(v)) {
                    (Some(other), _) => self.join(of, other),
                    (None, Some(slot)) => self.groups[of].roots.push((*slot, By::Held(v))),
                    // An index, or what nobody knows, where nothing else is a pointer.
                    (None, None) => {}
                },
            }
        }
        // Of a choice, each side is one.
        let each = |e: &'b MicroExpr, f: &Self| {
            let mut any = false;
            pointers(e, f.names, &mut |p| any |= matches!(p, Pointer::Slot(_)) || matches!(p, Pointer::Var(v) if f.points.contains_key(v) || f.held.contains_key(v)));
            any
        };
        if let MicroExpr::Select { a, b, .. } = e
            && !(each(a, self) && each(b, self))
        {
            let of = self.root(of);
            self.groups[of].unknown = true;
        }
        self.apart(e);
    }

    fn root(&self, mut i: usize) -> usize {
        while self.of[i] != i {
            i = self.of[i];
        }
        i
    }

    /// What is computed in `e`, the address of something, besides where that points.
    fn apart(&mut self, e: &'b MicroExpr) {
        match e {
            _ if self.names.slot_at(e).is_some() => {}
            MicroExpr::Var(_) => {}
            MicroExpr::AddrOf(e) => self.apart(e),
            MicroExpr::Cast { bits, expr, .. } if self.names.is_word_or_wider(*bits) => self.apart(expr),
            MicroExpr::Binary(BinOp::Add | BinOp::Sub, l, r) => {
                self.apart(l);
                self.apart(r);
            }
            MicroExpr::Select { cond, a, b } => {
                self.other(cond);
                self.apart(a);
                self.apart(b);
            }
            _ => self.other(e),
        }
    }

    fn access(&mut self, addr: &'b MicroExpr, bits: Bits, stores: bool) {
        self.apart(addr);
        let mut through = None;
        let mut held = None;
        pointers(addr, self.names, &mut |p| {
            if let Pointer::Var(v) = p {
                through = through.or_else(|| self.group(v));
                held = held.or(self.held.contains_key(v).then_some(v));
            }
        });
        self.elsewhere.extend(held);
        let Some(of) = through else { return };
        let size = i64::from((bits / 8).max(1));
        match self.walks.slots(addr, self.at) {
            Some((lo, hi)) => self.groups[of].accesses.push(Stepped { element: (lo, lo.saturating_add(size)), reach: Some((lo, hi.saturating_add(size))), stores }),
            None => {
                self.groups[of].open.insert(stores);
            }
        }
    }

    /// `e`, whose value is no pointer of ours.
    fn other(&mut self, e: &'b MicroExpr) {
        match e {
            MicroExpr::Var(v) => {
                if let Some(of) = self.group(v) {
                    self.groups[of].handed = true;
                } else if self.held.contains_key(v.as_str()) {
                    self.elsewhere.insert(v);
                }
            }
            MicroExpr::Load { addr, bits, .. } => self.access(addr, *bits, false),
            MicroExpr::Call { target, args } => self.call(target, args),
            MicroExpr::Binary(op, l, r) if crate::optimize::is_comparison(*op) => self.compared(l, r, By::Here),
            MicroExpr::Binary(BinOp::Sub, l, r) => self.compared(l, r, By::Merge),
            _ => crate::typeinfer::expr_children(e).for_each(|c| self.other(c)),
        }
    }

    fn call(&mut self, target: &'b CallTarget, args: &'b [MicroExpr]) {
        if let CallTarget::Indirect(t) = target {
            self.other(t);
        }
        // As far as its count says, which is not followed.
        if Repeated::of(target).is_some() {
            for (i, a) in args.iter().enumerate() {
                pointers(a, self.names, &mut |p| {
                    if let Pointer::Var(v) = p
                        && let Some(of) = self.group(v)
                    {
                        self.groups[of].open.insert(i == 0);
                    }
                });
            }
        }
        args.iter().for_each(|a| self.other(a));
    }

    /// Two that are compared, or the one taken from the other: pointers of one object, or
    /// numbers. `by`: how the text has a slot's address there.
    fn compared(&mut self, l: &'b MicroExpr, r: &'b MicroExpr, by: By<'b>) {
        let one = |e: &'b MicroExpr, f: &Self| {
            let (mut of, mut root) = (None, None);
            pointers(e, f.names, &mut |p| match p {
                Pointer::Slot(slot) => root = root.or(Some((slot, by))),
                Pointer::Var(v) => {
                    of = of.or_else(|| f.group(v));
                    root = root.or(f.held.get(v).map(|slot| (*slot, By::Held(v))));
                }
            });
            (of, root)
        };
        match (one(l, self), one(r, self)) {
            ((Some(of), _), (Some(other), _)) => self.join(of, other),
            ((Some(of), _), (None, Some(root))) | ((None, Some(root)), (Some(of), _)) => {
                self.groups[of].roots.push(root);
                self.groups[of].ends.insert(root.0);
            }
            ((None, l), (None, r)) => {
                let held = [l, r].into_iter().flatten().filter_map(|(_, by)| if let By::Held(v) = by { Some(v) } else { None });
                self.elsewhere.extend(held);
            }
            // What is taken from a pointer leaves one that nobody follows.
            ((Some(of), _), _) | (_, (Some(of), _)) => self.groups[of].handed |= matches!(by, By::Merge),
        }
        self.apart(l);
        self.apart(r);
    }

    /// What the groups go over, where that is known of one.
    fn objects(self, own: impl Fn(Span) -> bool) -> (Ends, Gone) {
        let mut found: BTreeMap<usize, Span> = BTreeMap::new();
        for (i, g) in self.groups.iter().enumerate() {
            if !g.unknown && !g.members.is_empty() && goes(g, self.walks)
                && let Some(object) = self.object(g)
            {
                found.insert(i, object);
            }
        }
        // An address a variable holds is said once, and all who are made of it say it so.
        loop {
            found.retain(|_, object| own(*object));
            let mut used: HashMap<&str, Vec<(i64, Option<usize>)>> = HashMap::new();
            for (i, g) in self.groups.iter().enumerate() {
                for (slot, by) in &g.roots {
                    if let By::Held(v) = by {
                        used.entry(v).or_default().push((*slot, found.contains_key(&i).then_some(i)));
                    }
                }
            }
            let mut longer = false;
            for (v, uses) in &used {
                let slot = uses[0].0;
                let object = |i: &Option<usize>| i.and_then(|i| found.get(&i).copied());
                let after = uses.iter().all(|(_, i)| object(i).is_some_and(|o| o.1 == slot));
                let before = uses.iter().all(|(_, i)| object(i).is_some_and(|o| slot < o.0)) && uses.iter().filter_map(|(_, i)| object(i)).map(|o| o.0).collect::<BTreeSet<i64>>().len() == 1;
                if (after || before) && !self.elsewhere.contains(v) {
                    continue;
                }
                for object in uses.iter().filter_map(|(_, i)| *i).collect::<BTreeSet<usize>>() {
                    let object = found.get_mut(&object).expect("one that was found");
                    let with = (object.0.min(slot), object.1.max(slot.saturating_add(1)));
                    longer |= with != *object;
                    *object = with;
                }
            }
            if !longer {
                break;
            }
        }
        let (mut ends, mut gone) = (Ends::default(), Gone::default());
        for (i, g) in self.groups.into_iter().enumerate() {
            let Some(object) = found.get(&i) else { continue };
            ends.objects.insert(*object);
            if g.open.is_empty() {
                ends.whole.insert(*object);
            }
            gone.accesses.extend(g.accesses);
            gone.accesses.extend(g.open.into_iter().map(|stores| Stepped { element: *object, reach: None, stores }));
            for (slot, by) in &g.roots {
                if meet(*object, (*slot, slot.saturating_add(1))) {
                    gone.starts.push((*slot, g.handed));
                }
                if let By::Held(v) = by {
                    ends.given.insert(v.to_string(), object.0);
                    if !self.elsewhere.contains(v) {
                        gone.told.insert(v.to_string());
                    }
                }
            }
            for v in g.members {
                gone.told.insert(v.to_string());
                ends.given.insert(v.to_string(), object.0);
                ends.going.insert(v.to_string(), object.0);
            }
        }
        (ends, gone)
    }

    /// All that the pointers of a group reach, and the addresses they are made of but one after
    /// the last element or before the first. Where nobody knows how far they go, that is from
    /// where they start to what they are compared with.
    fn object(&self, g: &Group<'b>) -> Option<Span> {
        let steps = g.members.iter().filter(|v| self.walks.is_stepped(v)).filter_map(|v| self.walks.step(v)).filter(|by| *by > 0);
        let step = steps.min();
        let element = step.unwrap_or(1);
        let mut all: Option<Span> = None;
        let mut reach = |lo: i64, hi: i64| all = Some(all.map_or((lo, hi), |a| (a.0.min(lo), a.1.max(hi))));
        for a in &g.accesses {
            let (from, to) = a.reach?;
            reach(from, to);
        }
        // Nothing is read or written here: whoever is given the pointer does. Or it is not known
        // where, and at the least that is where the pointers go.
        let mut is_known = true;
        if g.accesses.is_empty() || !g.open.is_empty() {
            for v in g.members.iter().filter(|v| self.walks.is_stepped(v)) {
                match self.walks.last_of_round(v).and_then(|at| self.walks.slots_of(v, at)) {
                    Some((lo, hi)) => reach(lo, hi.saturating_add(element)),
                    None => is_known = false,
                }
            }
        }
        if !is_known {
            if g.ends.is_empty() {
                return None;
            }
            g.roots.iter().filter(|(slot, _)| !g.ends.contains(slot)).for_each(|(slot, _)| reach(*slot, slot.saturating_add(1)));
        }
        let (first, last) = all?;
        let mut all = (first, last);
        for (slot, by) in &g.roots {
            let is_end = !is_known && g.ends.contains(slot);
            if is_end && *slot >= last {
                all.1 = all.1.max(*slot);
            } else if is_end && *slot < first {
                // Whether the pointer may stand at it or only after it, nobody knows: a write
                // before the first element would be to no variable of the text.
                all.0 = all.0.min(*slot);
            } else if *slot >= last && slot - last < element && !matches!(by, By::Merge) {
                // An element whose last bytes nobody reads.
                all.1 = all.1.max(*slot);
            } else if *slot < first && first - slot < 2 * element && !matches!(by, By::Merge) {
                all.0 = all.0.min(slot + element);
            } else {
                all = (all.0.min(*slot), all.1.max(slot.saturating_add(1)));
            }
        }
        Some(all)
    }
}

/// The variables a statement reads, and what merges that are read are made of.
fn read(blocks: &[SsaBlock]) -> HashSet<&str> {
    let mut read: HashSet<&str> = HashSet::new();
    for b in blocks {
        let read_by = b.stmts.iter().flat_map(|s| crate::optimize::stmt_read_exprs(&s.stmt)).chain(&b.condition);
        read_by.for_each(|e| crate::optimize::walk_expr_vars(e, &mut |v| {
            read.insert(v);
        }));
    }
    let merges: HashMap<&str, &crate::ssa::Phi> = blocks.iter().flat_map(|b| &b.phis).map(|p| (p.dst.as_str(), p)).collect();
    let mut left: Vec<&str> = read.iter().copied().filter(|v| merges.contains_key(v)).collect();
    while let Some(v) = left.pop() {
        for i in &merges[v].inputs {
            if read.insert(&i.value) && merges.contains_key(i.value.as_str()) {
                left.push(&i.value);
            }
        }
    }
    read
}

/// Where the value of an expression can point, wherever in the sum that stands.
enum Pointer<'b> {
    Slot(i64),
    Var(&'b str),
}

/// The addresses `e` may be made of by adding a number.
fn pointers<'b>(e: &'b MicroExpr, names: &RenderNames, f: &mut impl FnMut(Pointer<'b>)) {
    if let Some(slot) = names.slot_at(e) {
        return f(Pointer::Slot(slot));
    }
    match e {
        MicroExpr::Var(v) => f(Pointer::Var(v)),
        MicroExpr::AddrOf(e) => pointers(e, names, f),
        MicroExpr::Cast { bits, expr, .. } if names.is_word_or_wider(*bits) => pointers(expr, names, f),
        MicroExpr::Binary(BinOp::Add, l, r) => {
            pointers(l, names, f);
            pointers(r, names, f);
        }
        MicroExpr::Binary(BinOp::Sub, l, r) if matches!(r.as_ref(), MicroExpr::Const { .. }) => pointers(l, names, f),
        MicroExpr::Select { a, b, .. } => {
            pointers(a, names, f);
            pointers(b, names, f);
        }
        _ => {}
    }
}
