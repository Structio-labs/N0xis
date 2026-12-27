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
//! * an access is at a computed index: it may be to any of the slots that follow the one it
//!   starts from without a gap, and where the index has a known greatest value, to exactly
//!   the elements up to it;
//! * a slot is read that nothing printed stores to, while the address of one below it is
//!   handed out: what is read can only have come through that address, so the slot is in
//!   the object the address is of.
//!
//! The last two reach over slots no access joins, so they stop at what is no object of the
//! function: what its caller put there (the return address and up) and the slots of the
//! registers it gives back.
//!
//! A slot by itself is a variable of its own type, as it always was.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt};

use crate::render::RenderNames;
use crate::ssa::SsaBlock;
use crate::typeinfer::LocalVar;

/// Bytes of the frame by the offsets its slots are named by: the first, and the one after
/// the last.
pub(crate) type Span = (i64, i64);

fn meet(a: Span, b: Span) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The variables of a function that more than one place of the frame is in.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Parts {
    /// In order, and none meets another.
    spans: Vec<Span>,
}

impl Parts {
    /// The parts the text of `blocks` has, where `names` is what it is printed with,
    /// `declared` what its slots are declared as one by one, and `foreign` asks for the
    /// bytes that are no object of the function.
    ///
    /// A slot the user gave a type to is what the user says, and no part takes it in.
    pub(crate) fn of(blocks: &[SsaBlock], names: &RenderNames, declared: &[LocalVar], foreign: impl FnOnce() -> Vec<Span>) -> Parts {
        let mut seen = Seen::of(blocks, names);
        let by_user: BTreeSet<i64> = declared.iter().filter(|l| l.type_override.is_some()).map(|l| l.offset).collect();
        seen.accesses.retain(|a| !by_user.contains(&a.bytes.0));
        seen.stepped.retain(|s| !by_user.contains(&s.element.0));

        // Each slot at the widest it is accessed at or declared as.
        let mut slots: BTreeMap<i64, i64> = BTreeMap::new();
        for (from, to) in seen.accesses.iter().map(|a| a.bytes).chain(seen.stepped.iter().map(|s| s.element)) {
            let end = slots.entry(from).or_insert(to);
            *end = to.max(*end);
        }
        for l in declared {
            if let Some(end) = slots.get_mut(&l.offset) {
                *end = (*end).max(l.offset + i64::from(l.size_bits / 8));
            }
        }
        let mut spans: Vec<Span> = slots.iter().map(|(from, to)| (*from, *to)).collect();

        let foreign = std::cell::LazyCell::new(foreign);
        let own = |span: Span| by_user.range(span.0..span.1).next().is_none() && !foreign.iter().any(|f| meet(*f, span));
        let mut stored: Vec<Span> = Vec::new();
        for s in &seen.stepped {
            let reach = match s.last {
                Some(last) => Some((s.element.0, s.element.1.saturating_add(last))).filter(|all| own(*all)),
                None => {
                    let mut run = s.element;
                    for (from, to) in slots.range(run.0..) {
                        if *from > run.1 || !own((run.0, *to)) {
                            break;
                        }
                        run.1 = run.1.max(*to);
                    }
                    Some(run)
                }
            };
            let reach = reach.unwrap_or(s.element);
            spans.push(reach);
            if s.stores {
                stored.push(reach);
            }
        }
        stored.extend(seen.accesses.iter().filter(|a| a.stores).map(|a| a.bytes));
        let read = seen.accesses.iter().filter(|a| !a.stores).map(|a| a.bytes).chain(seen.stepped.iter().filter(|s| !s.stores).map(|s| s.element));
        for slot in read.collect::<BTreeSet<Span>>() {
            if stored.iter().any(|s| meet(*s, slot)) {
                continue;
            }
            if let Some(from) = seen.handed_out.range(..=slot.0).next_back()
                && *from < slot.0
                && own((*from, slot.1))
            {
                spans.push((*from, slot.1));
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
        // One place alone is a slot, whatever its accesses. A part the user's type would lie
        // in is none either.
        joined.retain(|(from, to)| {
            let inside = (from + 1)..*to;
            let more = slots.range(inside.clone()).next().is_some() || seen.addresses.range(inside).next().is_some();
            more && by_user.range(*from..*to).next().is_none() && u32::try_from(to - from).is_ok()
        });
        Parts { spans: joined }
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
                access_count,
                type_override: None,
                elements: u32::try_from(to - from).ok(),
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

/// An access some computed number of bytes up from a slot.
struct Stepped {
    /// The bytes it is to where that number is zero.
    element: Span,
    /// The greatest that number can be, if it is known.
    last: Option<i64>,
    stores: bool,
}

/// What the text says of the frame.
#[derive(Default)]
struct Seen {
    accesses: Vec<Access>,
    stepped: Vec<Stepped>,
    /// The slots whose address is printed.
    addresses: BTreeSet<i64>,
    /// Those of them whose address goes somewhere the text does not follow it to: into a
    /// call, into memory, into a variable.
    handed_out: BTreeSet<i64>,
}

impl Seen {
    fn of(blocks: &[SsaBlock], names: &RenderNames) -> Seen {
        let mut values: HashMap<&str, &MicroExpr> = HashMap::new();
        for s in blocks.iter().flat_map(|b| &b.stmts) {
            if let MicroStmt::Assign { dst, value } = &s.stmt {
                values.insert(dst, value);
            }
        }
        let mut reader = Reader { names, values, seen: Seen::default() };
        for b in blocks {
            for s in b.stmts.iter().filter(|s| !crate::render::is_noise(&s.stmt, names)) {
                match &s.stmt {
                    // Where the frame pointer is set, it is no address of an object.
                    MicroStmt::Assign { dst, value } => reader.expr(value, !names.is_frame_register(dst)),
                    MicroStmt::Store { addr, value, bits } => {
                        reader.access(addr, *bits, true);
                        reader.expr(value, true);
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
        reader.seen
    }
}

struct Reader<'b> {
    names: &'b RenderNames,
    /// What each variable is given. A merge has no entry: it has no one value.
    values: HashMap<&'b str, &'b MicroExpr>,
    seen: Seen,
}

impl<'b> Reader<'b> {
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
                let kept = kept && !crate::optimize::is_comparison(*op);
                self.expr(l, kept);
                self.expr(r, kept);
            }
            _ => crate::typeinfer::expr_children(e).for_each(|c| self.expr(c, kept)),
        }
    }

    fn call(&mut self, target: &'b CallTarget, args: &'b [MicroExpr]) {
        if let CallTarget::Indirect(t) = target {
            self.expr(t, true);
        }
        args.iter().for_each(|a| self.expr(a, true));
    }

    fn access(&mut self, addr: &'b MicroExpr, bits: Bits, stores: bool) {
        let bytes = |slot: i64| (slot, slot.saturating_add(i64::from((bits / 8).max(1))));
        if let Some(slot) = self.names.slot_at(addr) {
            self.seen.accesses.push(Access { bytes: bytes(slot), stores });
        } else if let Some((slot, by)) = stepped_from(addr, self.names) {
            let last = match by.as_slice() {
                [one] => {
                    let (index, stride) = scaled(one);
                    self.greatest(index, 0).and_then(|most| i64::try_from(most.checked_mul(stride)?).ok())
                }
                _ => None,
            };
            self.seen.stepped.push(Stepped { element: bytes(slot), last, stores });
            by.into_iter().for_each(|e| self.expr(e, true));
        } else {
            self.expr(addr, true);
        }
    }

    /// The greatest value `e` can have, where a mask says it.
    fn greatest(&self, e: &MicroExpr, depth: usize) -> Option<i128> {
        match e {
            MicroExpr::Binary(BinOp::And, l, r) => match (l.as_ref(), r.as_ref()) {
                (_, MicroExpr::Const { value, .. }) | (MicroExpr::Const { value, .. }, _) => Some(*value).filter(|v| *v >= 0),
                _ => None,
            },
            // A cast that keeps every bit such a value has.
            MicroExpr::Cast { signed, bits, expr } => {
                let kept = (*bits - Bits::from(*signed)).min(126);
                self.greatest(expr, depth).filter(|v| *v < 1i128 << kept)
            }
            MicroExpr::Var(v) if depth < 8 => self.greatest(self.values.get(v.as_str())?, depth + 1),
            _ => None,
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
        says(&text, &["uint8_t local_0[0x8];", "*(uint64_t*)&local_0 = ", "(&local_0[0x4])"]);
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
    /// register the function saves: nothing bounds the index, and what is saved for the
    /// caller is no element.
    #[test]
    fn an_array_of_unknown_length_stops_at_a_saved_register() {
        let text = printed("534883ec104889f3893c2489742404895424088b048c01d84883c4105bc3");
        says(&text, &["uint8_t local_0[0xc];", "((uint32_t*)&local_0)[rcx]", "*(uint32_t*)&local_0[0x4] = "]);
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
        says(&text, &["uint8_t local_0[0x8];", "*(uint8_t*)(&local_0[0x2] + rsi", "(&local_0[0x0] + rsi"]);
    }

    /// What the user says a slot is stands, and what lies around it is as it was.
    #[test]
    fn a_slot_with_a_type_of_the_users_is_no_part_of_another() {
        let text = decompiled(WIDE, DecompStyle::Ssa, &[("local_8", "float")]).pseudo.join("\n");
        says(&text, &["__m128 local_0;", "float local_8;", "local_0 = ", "local_8"]);
        assert!(!text.contains("[0x"), "{text}");
    }
}
