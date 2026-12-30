// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What the callers of a function, inside its own image, do with the register of its result.
//!
//! A body says what stands in that register at its `ret`, and not whether it was put there
//! for the caller: a counter just stored and a counter returned are the same code. A caller
//! that reads the register after the call, before anything writes it, says that it was. One
//! that writes over it first says nothing of that kind: a result may be dropped.
//!
//! The callers are found by the bytes of a direct call, over the whole code of the image and
//! once ([`Arch::transfers_by_bytes`](n0xis_arch::Arch::transfers_by_bytes)). A call through
//! a pointer, or through a stub another image's caller goes by, is not among them, so no
//! caller here is no evidence.

use std::collections::BTreeSet;

use n0xis_arch::InsnKind;
use n0xis_contracts::Va;

use crate::Ctx;

/// What is known of the result of one function from the calls to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// After one call at least it is read.
    Read,
    /// After each call something else is written there, or another call is made.
    Dropped,
    /// Nobody here calls it, or what follows some call is not known.
    NotSaid,
}

/// The direct calls and jumps of an image: where each goes and where it is, from the first
/// address of its code, in order of the first. The lowest bit of the second is a call's.
pub(crate) struct Transfers {
    base: u64,
    at: Vec<(u32, u32)>,
}

/// How much of the code is read at a time.
const WINDOW: usize = 1 << 20;
/// How far a direct call that begins in a window goes past it.
const PAST: usize = 4;
/// How many calls to one function are looked at, and how many instructions after one.
const MOST_CALLS: usize = 32;
const MOST_AFTER: usize = 48;

impl Transfers {
    /// Of the image at hand, or `None` where the instruction set does not say what a call
    /// looks like, or the code is too long for the form they are kept in.
    pub(crate) fn of(ctx: &Ctx) -> Option<Transfers> {
        let ranges = ctx.source.code_ranges();
        let base = ranges.iter().map(|(va, _)| va.0).min()?;
        let end = ranges.iter().map(|(va, size)| va.0.saturating_add(*size)).max()?;
        if end - base > u64::from(u32::MAX >> 1) {
            return None;
        }
        let code = |va: u64| ranges.iter().any(|(start, size)| va >= start.0 && va - start.0 < *size);
        let mut at = Vec::new();
        for (start, size) in &ranges {
            let mut done = 0u64;
            while done < *size {
                let from = start.0 + done;
                let bytes = ctx.source.read(Va(from), WINDOW + PAST).unwrap_or_default();
                let known = ctx.arch.transfers_by_bytes(&bytes, Va(from), &mut |t| {
                    if t.at.0 - from < WINDOW as u64 && code(t.to.0) {
                        at.push(((t.to.0 - base) as u32, ((t.at.0 - base) as u32) << 1 | u32::from(t.call)));
                    }
                });
                if !known {
                    return None;
                }
                done += WINDOW as u64;
            }
        }
        at.sort_unstable();
        at.dedup();
        Some(Transfers { base, at })
    }

    /// The calls and jumps to `va`: where each is, and whether it is a call.
    fn to(&self, va: Va) -> impl Iterator<Item = (Va, bool)> + Clone + '_ {
        let to = va.0.checked_sub(self.base).and_then(|o| u32::try_from(o).ok());
        let from = to.map_or(self.at.len(), |to| self.at.partition_point(|(t, _)| *t < to));
        self.at[from..].iter().take_while(move |(t, _)| Some(*t) == to).map(|(_, s)| (Va(self.base + u64::from(s >> 1)), s & 1 == 1))
    }

    /// What is done with `reg`, the register of a result, after the calls to `va`.
    pub(crate) fn wanted(&self, ctx: &Ctx, va: Va, reg: &str) -> Wanted {
        let sites = self.to(va);
        let count = sites.clone().count();
        let (mut dropped, mut other) = (false, count == 0);
        for (site, call) in sites.step_by(count.div_ceil(MOST_CALLS).max(1)) {
            // One that ends in this function passes the result on to callers of its own.
            match call.then(|| after(ctx, site, reg)) {
                Some(Wanted::Read) => return Wanted::Read,
                Some(Wanted::Dropped) => dropped = true,
                Some(Wanted::NotSaid) | None => other = true,
            }
        }
        if dropped && !other { Wanted::Dropped } else { Wanted::NotSaid }
    }
}

/// What the code after the call at `site` does with `reg`, on each way from there.
fn after(ctx: &Ctx, site: Va, reg: &str) -> Wanted {
    let decode = |va: Va| ctx.source.read(va, 16).ok().and_then(|b| ctx.arch.decode(&b, va).ok());
    let Some(call) = decode(site) else { return Wanted::NotSaid };
    let (mut seen, mut work, mut said, mut left) = (BTreeSet::new(), vec![Va(site.0 + u64::from(call.len))], Wanted::Dropped, MOST_AFTER);
    while let Some(mut at) = work.pop() {
        while seen.insert(at) {
            let insn = if left == 0 { None } else { decode(at) };
            left = left.saturating_sub(1);
            let Some(insn) = insn.filter(|i| !matches!(i.kind, InsnKind::Invalid | InsnKind::Int | InsnKind::Ret) && !ctx.arch.is_trap(i)) else {
                said = Wanted::NotSaid;
                break;
            };
            let next = Va(at.0 + u64::from(insn.len));
            if ctx.arch.is_padding(&insn) {
                at = next;
                continue;
            }
            let regs = ctx.arch.reg_access(&insn);
            // `push` makes room on the stack with whatever register there is.
            let makes_room = insn.mnemonic.starts_with("push");
            if regs.reads.iter().any(|r| r == reg) {
                if !makes_room {
                    return Wanted::Read;
                }
                said = Wanted::NotSaid;
                break;
            }
            if regs.writes.iter().any(|r| r == reg) {
                // A write that may not be made leaves the result there for what comes after.
                if insn.mnemonic.starts_with("cmov") {
                    return Wanted::Read;
                }
                break;
            }
            match (insn.kind, insn.target) {
                // A function of 32-bit code may be given its first argument there.
                (InsnKind::Call, _) if ctx.arch.pointer_size() != Some(8) => {
                    said = Wanted::NotSaid;
                    break;
                }
                (InsnKind::Call, _) => break,
                (InsnKind::Jump, Some(to)) => at = to,
                (InsnKind::CondJump, Some(to)) => {
                    work.push(to);
                    at = next;
                }
                (InsnKind::Jump | InsnKind::CondJump, None) => {
                    said = Wanted::NotSaid;
                    break;
                }
                _ => at = next,
            }
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfgInput, CfgPass, DecompInput, DecompPass, DecompStyle, Pass};
    use n0xis_arch::X64;
    use n0xis_sources::{MemorySource, Snapshot, SourceError, SourceId};

    /// Bytes from [`F`] on, all of them code.
    struct Code(Snapshot, u64);
    impl Code {
        fn of(bytes: Vec<u8>) -> Code {
            let size = bytes.len() as u64;
            Code(Snapshot::builder().region(Va(F), bytes).build(), size)
        }
    }
    impl MemorySource for Code {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, SourceError> {
            self.0.read(va, len)
        }
        fn contains(&self, va: Va) -> bool {
            self.0.contains(va)
        }
        fn code_range(&self) -> Option<(Va, u64)> {
            Some((Va(F), self.1))
        }
        fn identity(&self) -> Option<SourceId> {
            self.0.identity()
        }
        fn label(&self) -> String {
            self.0.label()
        }
    }

    const F: u64 = 0x1000;
    /// Where the callee and the caller of the function printed stand.
    const G: u64 = 0x1100;
    const C: u64 = 0x1180;

    /// The code of an image, `(where, what)`, with nothing else in it.
    fn image(parts: &[(u64, &[u8])]) -> Code {
        let mut bytes = vec![0xcc; 0x200];
        for (at, code) in parts {
            bytes[(at - F) as usize..][..code.len()].copy_from_slice(code);
        }
        Code::of(bytes)
    }

    fn signature(parts: &[(u64, &[u8])]) -> String {
        let (snap, arch) = (image(parts), X64::new());
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().signature
    }

    /// `call to`, or `jmp to`, at `at`.
    fn goes(opcode: u8, at: u64, to: u64) -> Vec<u8> {
        [&[opcode][..], &(to.wrapping_sub(at + 5) as i32).to_le_bytes()].concat()
    }

    /// A counter stored and left in the register: `mov rax,[rcx]; add rax,1; mov [rcx],rax;
    /// ret`. What a caller does next says whether it is returned.
    #[test]
    fn a_caller_that_reads_the_result_says_there_is_one() {
        let f = [0x48, 0x8b, 0x01, 0x48, 0x83, 0xc0, 0x01, 0x48, 0x89, 0x01, 0xc3];
        let said = |after: &[u8]| signature(&[(F, &f), (C, &[&goes(0xe8, C, F)[..], after].concat())]);
        assert!(signature(&[(F, &f)]).starts_with("/*unknown*/ "));
        // test rax,rax; ret
        assert!(said(&[0x48, 0x85, 0xc0, 0xc3]).starts_with("uint64_t "), "{}", said(&[0x48, 0x85, 0xc0, 0xc3]));
        // cmp qword [rdx],0; je +3; mov eax,1; ret; and past the jump mov rbx,rax
        let past = [0x48, 0x83, 0x3a, 0x00, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x48, 0x89, 0xc3, 0xc3];
        assert!(said(&past).starts_with("uint64_t "), "{}", said(&past));
        // xor eax,eax; ret: written over, which says nothing here. So do push rax and ret.
        for after in [&[0x31, 0xc0, 0xc3][..], &[0x50, 0x48, 0x85, 0xc0, 0xc3], &[0xc3]] {
            assert!(said(after).starts_with("/*unknown*/ "), "{after:x?}: {}", said(after));
        }
    }

    /// `f: call g; ret`, where `g` gives a value: `f` returns it or drops it. A caller of `f`
    /// that writes over it leaves that open; one that ends in `f` passes it on, and no caller
    /// at all says nothing against it.
    #[test]
    fn a_value_out_of_a_call_that_every_caller_drops_is_not_said_to_be_returned() {
        let f = [&[0x48, 0x83, 0xec, 0x28][..], &goes(0xe8, F + 4, G), &[0x48, 0x83, 0xc4, 0x28, 0xc3]].concat();
        let g = [0x48, 0x8d, 0x41, 0x01, 0xc3]; // lea rax,[rcx+1]; ret
        let said = |caller: &[u8]| signature(&[(F, &f), (G, &g), (C, caller)]);
        assert!(said(&[]).starts_with("uint64_t "), "{}", said(&[]));
        let drops = [&goes(0xe8, C, F)[..], &[0x31, 0xc0, 0xc3]].concat();
        assert!(said(&drops).starts_with("/*unknown*/ "), "{}", said(&drops));
        let passes = [&drops[..], &goes(0xe9, C + 8, F)].concat();
        assert!(said(&passes).starts_with("uint64_t "), "{}", said(&passes));
        // What is made for the `ret` and nothing else stays one, whoever drops it.
        let made = signature(&[(F, &g), (C, &drops)]);
        assert!(made.starts_with("uint64_t "), "{made}");
    }

    /// A call that begins in one window and ends in the next is found, and found once.
    #[test]
    fn a_call_across_two_windows_is_found_once() {
        let at = F + WINDOW as u64 - 2;
        let mut bytes = vec![0x90; WINDOW + 0x100];
        bytes[WINDOW - 2..WINDOW + 3].copy_from_slice(&goes(0xe8, at, F + 0x20));
        let (snap, arch) = (Code::of(bytes), X64::new());
        let all = Transfers::of(&Ctx::new(&snap, &arch)).unwrap();
        assert_eq!(all.to(Va(F + 0x20)).collect::<Vec<_>>(), vec![(Va(at), true)]);
        assert_eq!(all.to(Va(F + 0x21)).count(), 0);
    }
}
