// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! An unresolved jump with the frame given back is a tail call through a pointer.
//!
//! `return f(x);` through a register compiles to `jmp *%rax` with the stack pointer
//! where it came in: whatever runs next returns to this function's caller, as a tail
//! call does. `__longjmp`'s `mov %r8,%rsp; jmp *%rdx` is a jump too, and goes nowhere
//! a caller can see. Telling the two apart is a question about the stack pointer's
//! value, which only the SSA answers, so the graph asks here, and only when it has a
//! jump to ask about. The one rule for it: `function summary`'s `returns` reads it, and
//! a body is to read the same.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use n0xis_arch::{BinOp, MicroExpr, MicroStmt, JUMP_TARGET_VAR};
use n0xis_contracts::Va;

use crate::ssa::{Frame, SsaBlock};
use crate::switch::CodeOf;
use crate::{CfgArtifact, Ctx, Pass, SsaPass};

/// How many definitions back the jump's address is followed. Past it, it is not known.
const MAX_DEFS: usize = 16;

/// How many words of a table are read to see what it holds. A longer one is not known.
const MAX_WORDS: usize = 4096;

impl CfgArtifact {
    /// The blocks whose unresolved jump ([`CfgArtifact::unresolved_jumps`]) is a tail
    /// call through a pointer, by id. A jump is one when both of these hold:
    /// - the stack pointer there is where it was at entry, so on top of it is the
    ///   return address this function was called with: the frame is given back, and
    ///   whatever runs next returns to this function's caller;
    /// - its address is no place inside this function ([`Address::leaves`]). A computed
    ///   `goto` in a function with no frame is `jmp [table + index*8]` as a call through
    ///   a table of functions is, and only what the table holds tells them apart.
    ///
    /// The first is the proof only where the return address is on the stack, as on
    /// x86 of either width. A machine that keeps it in a register (`lr`) would need
    /// the register shown intact as well, which nothing here does: none is one there.
    pub(crate) fn tail_calls_through_pointers(&self, ctx: &Ctx) -> BTreeSet<usize> {
        let candidates: Vec<usize> = self.unresolved_jumps().map(|b| b.id).collect();
        let Some(sp) = ctx.arch.stack_pointer() else { return BTreeSet::new() };
        if candidates.is_empty() || ctx.arch.name() != "x86-64" {
            return BTreeSet::new();
        }
        let Ok(ssa) = SsaPass.run(ctx, self.clone()) else { return BTreeSet::new() };
        let frame = crate::ssa::frame_offsets(&ssa.blocks, sp, ctx.arch.pointer_size());
        let versions = crate::callee::Versions::of(self, &ssa.blocks);
        let mut of: HashMap<&str, Def> = HashMap::new();
        for b in &ssa.blocks {
            of.extend(b.phis.iter().map(|p| (p.dst.as_str(), Def::Either(p.inputs.iter().map(|i| MicroExpr::Var(i.value.clone())).collect()))));
            of.extend(b.stmts.iter().filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value } => Some((dst.as_str(), Def::Is(value))),
                _ => None,
            }));
        }
        let address = Address { ctx, cfg: self, blocks: &ssa.blocks, of, frame, own: CodeOf::jump(ctx, self.start), names_its_own: OnceCell::new() };
        candidates
            .into_iter()
            .filter(|&id| {
                let Some(b) = ssa.blocks.get(id).filter(|b| b.id == id) else { return false };
                let Some((si, target)) = b.stmts.iter().enumerate().rev().find_map(|(i, s)| match &s.stmt {
                    MicroStmt::Assign { dst, value } if dst.split('.').next() == Some(JUMP_TARGET_VAR) => Some((i, value)),
                    _ => None,
                }) else {
                    return false;
                };
                let at = versions.before(id, si, sp).and_then(|v| address.frame.get(&v));
                at == Some(0)
                    && match address.constant(target) {
                        Some(to) => address.is_elsewhere(to),
                        None => address.leaves(target, 0, &mut HashSet::new()),
                    }
            })
            .collect()
    }
}

/// What a name of the SSA is given: a value, or one of the values that meet at a join.
enum Def<'a> {
    Is(&'a MicroExpr),
    Either(Vec<MicroExpr>),
}

impl Def<'_> {
    fn values(&self) -> &[MicroExpr] {
        match self {
            Def::Is(e) => std::slice::from_ref(e),
            Def::Either(names) => names,
        }
    }
}

/// Where an address a load reads lies.
enum Place {
    /// In the image, at an address the code names, and whether an index is added to it.
    Image { at: u64, indexed: bool },
    /// In this function's frame.
    Frame,
    /// Behind a pointer the function was given or read: an object's slot (`[rax+0x18]`).
    Object,
    /// A table behind such a pointer, or an address that could not be followed.
    Unknown,
}

/// What a function's code says of the address one of its jumps goes to.
struct Address<'a> {
    ctx: &'a Ctx<'a>,
    cfg: &'a CfgArtifact,
    blocks: &'a [SsaBlock],
    of: HashMap<&'a str, Def<'a>>,
    frame: Frame,
    /// The code this function is, as the image states it. `None` where it states nothing.
    own: Option<CodeOf<'a>>,
    names_its_own: OnceCell<bool>,
}

impl Address<'_> {
    /// Whether the address `e` is certainly no place inside this function, so that a
    /// jump there leaves it.
    ///
    /// A value the function was given, or that a call gave it, is none: it is not this
    /// function's to name. One of several values is none where each of them is. What was
    /// read out of memory is none where this function names no place of its own at all
    /// ([`Self::names_a_place_of_its_own`]): `goto *state->resume` reads an object's slot
    /// as a call of a method does, and the function that has such labels names them.
    /// What was read by an index out of the image's own table is none where the table
    /// holds functions' starts.
    ///
    /// `seen` holds the joins on the way: one that comes back to itself adds no value,
    /// and each is asked once.
    fn leaves(&self, e: &MicroExpr, depth: usize, seen: &mut HashSet<String>) -> bool {
        if depth > MAX_DEFS {
            return false;
        }
        match e {
            MicroExpr::Const { value, .. } => self.is_a_function(*value as u64),
            MicroExpr::Var(v) => match self.of.get(v.as_str()) {
                Some(def) => !seen.insert(v.clone()) || def.values().iter().all(|d| self.leaves(d, depth + 1, seen)),
                None => true,
            },
            MicroExpr::Select { a, b, .. } => self.leaves(a, depth + 1, seen) && self.leaves(b, depth + 1, seen),
            // `lea`'s value is the address itself.
            MicroExpr::Cast { expr: x, .. } | MicroExpr::AddrOf(x) => self.leaves(x, depth, seen),
            MicroExpr::Load { addr, .. } => {
                (match self.place(addr) {
                    Place::Image { at, indexed: true } => self.holds_functions(at),
                    Place::Image { indexed: false, .. } | Place::Frame | Place::Object => true,
                    Place::Unknown => false,
                }) && !self.names_a_place_of_its_own()
            }
            MicroExpr::Call { .. } | MicroExpr::Unknown(_) => true,
            // Worked out from a value: a table's word and its base, an entry's tag taken
            // off. None is a place of this function where none of its parts is read by an
            // index, and it names none.
            MicroExpr::Unary(..) | MicroExpr::Binary(..) => self.worked_out_of(e, depth, &mut HashSet::new()),
            MicroExpr::Compare { .. } | MicroExpr::OpaqueFlags { .. } => false,
        }
    }

    /// Whether `e`, a part of an address worked out from several, says nothing of a place
    /// inside this function: a number of itself does not, and neither does a value that
    /// is not read by an index.
    fn worked_out_of(&self, e: &MicroExpr, depth: usize, seen: &mut HashSet<String>) -> bool {
        if depth > MAX_DEFS || self.names_a_place_of_its_own() {
            return false;
        }
        match e {
            MicroExpr::Const { .. } | MicroExpr::Call { .. } | MicroExpr::Unknown(_) => true,
            MicroExpr::Var(v) => match self.of.get(v.as_str()) {
                Some(def) => !seen.insert(v.clone()) || def.values().iter().all(|d| self.worked_out_of(d, depth + 1, seen)),
                None => true,
            },
            MicroExpr::Load { addr, .. } => matches!(self.place(addr), Place::Image { indexed: false, .. } | Place::Frame | Place::Object),
            MicroExpr::Unary(_, x) | MicroExpr::AddrOf(x) | MicroExpr::Cast { expr: x, .. } => self.worked_out_of(x, depth, seen),
            MicroExpr::Binary(_, l, r) => self.worked_out_of(l, depth, seen) && self.worked_out_of(r, depth, seen),
            MicroExpr::Compare { .. } | MicroExpr::Select { .. } | MicroExpr::OpaqueFlags { .. } => false,
        }
    }

    /// Where `addr` lies: the terms of its sum, each looked up through the names it goes by.
    fn place(&self, addr: &MicroExpr) -> Place {
        let mut at = 0u64;
        let (mut framed, mut scaled, mut others) = (false, false, 0usize);
        let mut terms = vec![(addr, 0usize)];
        while let Some((e, depth)) = terms.pop() {
            if depth > MAX_DEFS {
                return Place::Unknown;
            }
            match e {
                MicroExpr::Const { value, .. } => at = at.wrapping_add(*value as u64),
                MicroExpr::Var(v) if self.frame.get(v).is_some() => framed = true,
                MicroExpr::Var(v) => match self.of.get(v.as_str()) {
                    Some(Def::Is(d)) => terms.push((d, depth + 1)),
                    _ => others += 1,
                },
                MicroExpr::Binary(BinOp::Add, l, r) => terms.extend([(&**l, depth), (&**r, depth)]),
                // An i386 address is its sum cut to 32 bits, and an index is widened.
                MicroExpr::Cast { expr: x, .. } | MicroExpr::AddrOf(x) => terms.push((x, depth)),
                MicroExpr::Binary(BinOp::Mul | BinOp::Shl, ..) => (scaled, others) = (true, others + 1),
                _ => others += 1,
            }
        }
        if self.ctx.arch.pointer_size() == Some(4) {
            at = u64::from(at as u32);
        }
        match (framed, others) {
            (true, _) => Place::Frame,
            (false, 0) => Place::Image { at, indexed: false },
            // An object's slot is a small number past a pointer: past the first page, the
            // number is an address in the image and the pointer is an index.
            // A pointer to a virtual method is an offset in bytes past the object's table of
            // them, two values added as they are (`[rdx+rax-1]`).
            (false, 1 | 2) if !scaled && (at < 0x1000 || at >> 63 == 1 || !self.ctx.source.contains(Va(at))) => Place::Object,
            // An index and a number: the number is the table's address.
            (false, 1) => Place::Image { at, indexed: true },
            _ => Place::Unknown,
        }
    }

    /// Whether this function's code names a place inside itself, other than its start: a
    /// number that is one, or the address of data that holds one. A label's address is
    /// known nowhere but in its function, so where that names none, no pointer it reads
    /// is one. The tables its own switches were read from are not such data: they are
    /// accounted for.
    fn names_a_place_of_its_own(&self) -> bool {
        *self.names_its_own.get_or_init(|| {
            let read: BTreeSet<u64> = self.cfg.switches.iter().filter(|s| s.resolved).filter_map(|s| s.table).map(|t| t.0).collect();
            let named = |e: &MicroExpr| {
                let mut left = vec![e];
                while let Some(e) = left.pop() {
                    if let MicroExpr::Const { value, .. } = e
                        && let Ok(at) = u64::try_from(*value)
                        && (self.is_inside(at) || !read.contains(&at) && self.words(at).any(|w| self.is_inside(w)))
                    {
                        return true;
                    }
                    left.extend(crate::typeinfer::expr_children(e));
                }
                false
            };
            self.blocks.iter().flat_map(|b| &b.stmts).any(|s| match &s.stmt {
                MicroStmt::Assign { value, .. } => named(value),
                MicroStmt::Store { addr, value, .. } => named(addr) || named(value),
                MicroStmt::Call { args, .. } => args.iter().any(named),
                MicroStmt::Return(Some(value)) => named(value),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => false,
            })
        })
    }

    /// Whether the words at `at` are functions' starts, as far as they are addresses of
    /// code. Where they end is not asked: a word a jump can reach is an address of code,
    /// and one inside this function is refused wherever it stands after `at`
    /// ([`Self::names_a_place_of_its_own`], which reads the same words).
    fn holds_functions(&self, at: u64) -> bool {
        self.words(at).next().is_some_and(|w| self.is_a_function(w))
    }

    /// The pointer-sized words from `at` on, as long as each is an address in a function
    /// the image states.
    fn words(&self, at: u64) -> impl Iterator<Item = u64> + '_ {
        let width = usize::from(self.ctx.arch.pointer_size().unwrap_or(8));
        (0..MAX_WORDS as u64)
            .map_while(move |i| {
                let word = self.ctx.source.read(Va(at.checked_add(i * width as u64)?), width).ok().filter(|w| w.len() == width)?;
                Some(word.iter().rev().fold(0, |sum, byte| sum << 8 | u64::from(*byte)))
            })
            .take_while(|w| self.ctx.function_holding(Va(*w)).is_some())
    }

    /// The one address `e` is, through the names it goes by.
    fn constant<'e>(&'e self, mut e: &'e MicroExpr) -> Option<u64> {
        for _ in 0..MAX_DEFS {
            e = match e {
                MicroExpr::Const { value, .. } => return Some(*value as u64),
                MicroExpr::Cast { expr: x, .. } | MicroExpr::AddrOf(x) => x,
                MicroExpr::Var(v) => match self.of.get(v.as_str())? {
                    Def::Is(d) => d,
                    Def::Either(_) => return None,
                },
                _ => return None,
            };
        }
        None
    }

    /// Whether `at` is in another function the image states, or is this one's start: where
    /// a `jmp` to it by name would be a tail call. One of several addresses has to be a
    /// function's start ([`Self::is_a_function`]): a compiler lays a label's code apart from
    /// its function where it seldom runs, and only a choice of labels is jumped to so.
    fn is_elsewhere(&self, at: u64) -> bool {
        self.is_a_function(at) || !self.is_inside(at) && self.ctx.function_holding(Va(at)).is_some()
    }

    /// Whether a function the image states starts at `at`; this one's own start is one.
    fn is_a_function(&self, at: u64) -> bool {
        self.ctx.function_holding(Va(at)).is_some_and(|f| f.start.0 == at)
    }

    fn is_inside(&self, at: u64) -> bool {
        at != self.cfg.start.0
            && match &self.own {
                Some(own) => own.holds(Va(at)),
                None => (self.cfg.start.0..self.cfg.end.0).contains(&at),
            }
    }
}

#[cfg(test)]
mod tests {
    use crate::ir::{CfgInput, CfgPass};
    use crate::{Ctx, Pass};
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    fn tails(bytes: Vec<u8>) -> usize {
        let n = bytes.len();
        let snap = Snapshot::builder().region(Va(0x1000), bytes).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), n)).expect("cfg builds");
        assert_eq!(cfg.unresolved_jumps().count(), 1, "{:?}", cfg.blocks);
        cfg.tail_calls_through_pointers(&ctx).len()
    }

    /// `return f(x);` through a register: `mov rax,[rdi]; jmp rax`, the frame given back.
    #[test]
    fn a_jump_through_a_pointer_with_the_frame_given_back_is_a_tail_call() {
        assert_eq!(tails(vec![0x48, 0x8b, 0x07, 0xff, 0xe0]), 1);
    }

    /// `__longjmp`: `mov rsp,r8; jmp rdx`, the stack pointer is not the one it came in with.
    #[test]
    fn a_jump_with_another_stack_is_no_tail_call() {
        assert_eq!(tails(vec![0x4c, 0x89, 0xc4, 0xff, 0xe2]), 0);
    }

    /// A computed `goto` through a table of label addresses: `jmp [rdi*8+0x2000]`, and the
    /// same read into a register first. Its targets are in the function.
    #[test]
    fn a_jump_read_out_of_a_table_is_no_tail_call() {
        assert_eq!(tails(vec![0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]), 0);
        assert_eq!(tails(vec![0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x00, 0x00, 0xff, 0xe0]), 0);
    }

    /// The tail calls found in `code` at 0x1000, a function of 0x100 bytes the image
    /// states, with two more at 0x1100 and 0x1200, and `words` at 0x2000.
    fn tails_among_functions(code: &[u8], words: &[u64]) -> usize {
        let mut bytes = code.to_vec();
        bytes.resize(0x300, 0xcc);
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let snap = Snapshot::builder().region(Va(0x1000), bytes).region(Va(0x2000), data).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1100)), (Va(0x1100), Va(0x1200)), (Va(0x1200), Va(0x1300))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 0x100)).expect("cfg builds");
        assert_eq!(cfg.unresolved_jumps().count(), 1, "{:?}", cfg.blocks);
        cfg.tail_calls_through_pointers(&ctx).len()
    }

    /// `return table[i](x);` and `goto *labels[i];` are the same instructions in a function
    /// with no frame: `mov eax,edi; lea rcx,[2000]; jmp [rcx+rax*8]`. What the table holds
    /// tells them apart: the starts of functions, or places in this one. One place in this
    /// one among the words is enough, and so is a first word that is neither.
    #[test]
    fn a_jump_through_a_table_is_a_tail_call_where_the_table_holds_functions() {
        let code = [0x89, 0xf8, 0x48, 0x8d, 0x0d, 0xf7, 0x0f, 0x00, 0x00, 0xff, 0x24, 0xc1];
        assert_eq!(tails_among_functions(&code, &[0x1100, 0x1200, 0x1000, 0]), 1, "functions, this one among them");
        assert_eq!(tails_among_functions(&code, &[0x100c, 0x1010, 0]), 0, "labels");
        assert_eq!(tails_among_functions(&code, &[0x1100, 0x1200, 0x100c, 0]), 0, "a label after functions");
        assert_eq!(tails_among_functions(&code, &[0x1104, 0x1200, 0]), 0, "a place in another function");
        assert_eq!(tails_among_functions(&code, &[0, 0x1100]), 0, "nothing known of the first word");
    }

    /// One of two addresses, picked before the jump: `cmp edi,1; lea rax,[1100];
    /// lea rcx,[1200]; cmove rax,rcx; jmp rax`. A tail call where both are functions; a
    /// label of this function for one of them is a `goto`.
    #[test]
    fn a_jump_to_one_of_two_addresses_is_a_tail_call_where_both_are_functions() {
        let code = |second: u32| {
            let mut c = vec![0x83, 0xff, 0x01, 0x48, 0x8d, 0x05, 0xf6, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x0d];
            c.extend_from_slice(&second.wrapping_sub(0x1011).to_le_bytes());
            c.extend_from_slice(&[0x48, 0x0f, 0x44, 0xc1, 0xff, 0xe0]);
            c
        };
        assert_eq!(tails_among_functions(&code(0x1200), &[]), 1, "two functions");
        assert_eq!(tails_among_functions(&code(0x1017), &[]), 0, "a function and a label");
        assert_eq!(tails_among_functions(&code(0x1204), &[]), 0, "a function and a place in another");
    }

    /// The same by a branch: `lea rax,[1100]; test edi,edi; je +7; lea rax,[1200]; jmp rax`,
    /// where the two meet at a join, and an address that comes in a register,
    /// `mov rax,rsi`, in place of the first.
    #[test]
    fn a_jump_to_what_meets_at_a_join_is_a_tail_call_where_every_value_is() {
        let code = |second: u32| {
            let mut c = vec![0x48, 0x8d, 0x05, 0xf9, 0x00, 0x00, 0x00, 0x85, 0xff, 0x74, 0x07, 0x48, 0x8d, 0x05];
            c.extend_from_slice(&second.wrapping_sub(0x1012).to_le_bytes());
            c.extend_from_slice(&[0xff, 0xe0]);
            c
        };
        assert_eq!(tails_among_functions(&code(0x1200), &[]), 1, "two functions");
        assert_eq!(tails_among_functions(&code(0x1014), &[]), 0, "a function and a label");
        let mut given = code(0x1200);
        given[..7].copy_from_slice(&[0x48, 0x89, 0xf0, 0x90, 0x90, 0x90, 0x90]);
        assert_eq!(tails_among_functions(&given, &[]), 1, "a value given and a function");
    }

    /// A table written on the stack and read by an index after it is given back:
    /// `sub rsp,18; lea rax,[A]; mov [rsp],rax; lea rax,[B]; mov [rsp+8],rax; and edi,1;
    /// mov rax,[rsp+rdi*8]; add rsp,18; jmp rax`. Functions or labels, by what the code
    /// names.
    #[test]
    fn a_jump_through_a_table_on_the_stack_is_a_tail_call_where_no_label_is_named() {
        let code = |second: u32| {
            let mut c = vec![0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x05, 0xf5, 0x00, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0x48, 0x8d, 0x05];
            c.extend_from_slice(&second.wrapping_sub(0x1016).to_le_bytes());
            c.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x08, 0x83, 0xe7, 0x01, 0x48, 0x8b, 0x04, 0xfc, 0x48, 0x83, 0xc4, 0x18, 0xff, 0xe0]);
            c
        };
        assert_eq!(tails_among_functions(&code(0x1200), &[]), 1, "two functions");
        assert_eq!(tails_among_functions(&code(0x1028), &[]), 0, "a function and a label");
    }

    /// `goto *state->resume;` and `state->run(state)` are `mov rax,[rdi+8]; jmp rax`. The
    /// function that has the labels names one: `lea rcx,[label]; mov [rdi+8],rcx` before
    /// the jump, or data that holds one.
    #[test]
    fn a_jump_through_a_slot_is_no_tail_call_in_a_function_that_names_its_labels() {
        let code = |named: u32| {
            let mut c = vec![0x48, 0x8b, 0x47, 0x08, 0x48, 0x8d, 0x0d];
            c.extend_from_slice(&named.wrapping_sub(0x100b).to_le_bytes());
            c.extend_from_slice(&[0x48, 0x89, 0x4f, 0x08, 0xff, 0xe0]);
            c
        };
        assert_eq!(tails_among_functions(&code(0x1100), &[]), 1, "names a function");
        assert_eq!(tails_among_functions(&code(0x1011), &[]), 0, "names a label");
        assert_eq!(tails_among_functions(&code(0x2000), &[0x1100, 0]), 1, "names data that holds a function");
        assert_eq!(tails_among_functions(&code(0x2000), &[0x1100, 0x1011]), 0, "names data that holds a label");
    }

    /// A call through a pointer to a member, as `std::call_once` of libstdc++ makes it: the
    /// function's address, or an odd offset into the object's table of virtual ones, `mov
    /// rax,rsi; test al,1; je +8; mov rdx,[rdi]; mov rax,[rdx+rax-1]; jmp rax`. A table read
    /// with a scaled index through a pointer that is given, `[rdx+rax*8]`, may be any.
    #[test]
    fn a_call_through_a_pointer_to_a_member_is_a_tail_call() {
        let member = [0x48, 0x89, 0xf0, 0xa8, 0x01, 0x74, 0x08, 0x48, 0x8b, 0x17, 0x48, 0x8b, 0x44, 0x02, 0xff, 0xff, 0xe0];
        assert_eq!(tails_among_functions(&member, &[]), 1, "an odd offset added to the table as it is");
        let scaled = [0x48, 0x89, 0xf0, 0xa8, 0x01, 0x74, 0x07, 0x48, 0x8b, 0x17, 0x48, 0x8b, 0x04, 0xc2, 0xff, 0xe0];
        assert_eq!(tails_among_functions(&scaled, &[]), 0);
    }

    /// A function that goes on in an `__except` after a call that may throw: `push rbx; mov
    /// rbx,rsi; call [rdi]; mov rax,rbx; pop rbx; jmp rax`, then the block of it, `ud2`. The
    /// block that ends in the jump has the pad among its successors, and the jump is no
    /// less one whose target the graph has not found.
    #[test]
    fn a_tail_call_after_a_call_that_may_throw_is_one() {
        let code = vec![0x53, 0x48, 0x89, 0xf3, 0xff, 0x17, 0x48, 0x89, 0xd8, 0x5b, 0xff, 0xe0, 0x0f, 0x0b];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let eh = [crate::EhRegion { try_start: Va(0x1004), try_end: Va(0x1006), landing_pad: Va(0x100c), pushed_arguments: false, entered: crate::PadEntry::WithTheCode }];
        let ctx = Ctx::new(&snap, &arch).with_eh(&eh);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 14)).expect("cfg builds");
        assert_eq!(cfg.blocks[0].successors.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(), ["eh"]);
        assert_eq!(cfg.tail_calls_through_pointers(&ctx).len(), 1, "a block with a pad among its successors: {:?}", cfg.blocks);
    }

    /// `lea rdx,[address]; jmp rdx`: a call of what is there, in another function as at the
    /// start of one, and a `goto` where it is in this one.
    #[test]
    fn a_jump_to_one_address_is_a_tail_call_where_it_is_in_another_function() {
        let code = |to: u32| {
            let mut c = vec![0x48, 0x8d, 0x15];
            c.extend_from_slice(&to.wrapping_sub(0x1007).to_le_bytes());
            c.extend_from_slice(&[0xff, 0xe2, 0x90, 0xc3]);
            c
        };
        assert_eq!([0x1100, 0x1104, 0x1000].map(|to| tails_among_functions(&code(to), &[])), [1, 1, 1], "one address in a function");
        assert_eq!([0x100a, 0x3000].map(|to| tails_among_functions(&code(to), &[])), [0, 0], "in this function, and where nothing is stated");
    }
}
