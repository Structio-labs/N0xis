// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **What an exception landing pad is entered with.** No instruction leads to a pad: the
//! unwinder does, out of a call that threw, and what the registers hold there is stated by
//! no instruction either. Two of them are the unwinder's own, the exception object and the
//! selector ([`n0xis_arch::LandingPad`]). What the convention preserves is as it was at the
//! call, which the edge from there carries (the graph cuts a block after each call that may
//! throw), and what it lets a call destroy holds nothing, whichever call it was. The stack
//! pointer is the one of the call, unless arguments were on the stack for it: the unwinder
//! takes them off.
//!
//! Without the first, a pad read the registers of a call that came back: `_Unwind_Resume`
//! was given what `operator new` had returned.

use std::collections::{BTreeMap, BTreeSet};

use n0xis_arch::{CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;

use crate::coalesce::SYNTHETIC_VA_BASE;
use crate::eh::PadEntry;
use crate::ir::{CfgArtifact, CfgBlock, Successor, EH_EDGE};
use crate::lift::LiftedStmt;
use crate::ssa::SsaBlock;
use crate::Ctx;

/// The value a pad finds in the register for the exception object, and in the one for the
/// selector: which handler it is for, or that only a cleanup is asked for.
const EXCEPTION_OBJECT: &str = "__exception_object";
const EXCEPTION_SELECTOR: &str = "__exception_selector";

/// What the block of an `__except` finds in the register of a result ([`PadEntry::WithTheCode`]).
const EXCEPTION_CODE: &str = "__exception_code";

/// What is said of the stack pointer where it is no more the one of the call.
const STACK_POINTER_LEFT: &str = "the stack pointer the unwinder leaves";

/// Is this the selector, as the unwinder gives it? It is in the third argument's register
/// on x86-64 and in the second's on ARM64, and a call in the pad that takes fewer was
/// printed with it: `~T()(r14.2, /*call-clobbered*/, v9)`.
pub(crate) fn is_the_selector(value: &MicroExpr) -> bool {
    matches!(value, MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } if name == EXCEPTION_SELECTOR)
}

/// Is this a value the unwinder gives?
pub(crate) fn is_the_unwinders(value: &MicroExpr) -> bool {
    match value {
        MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => name == EXCEPTION_OBJECT || name == EXCEPTION_CODE || is_the_selector(value),
        MicroExpr::Unknown(why) => why == STACK_POINTER_LEFT,
        _ => false,
    }
}

/// The statements at the head of each pad.
pub(crate) struct LandingPads(BTreeMap<Va, Vec<MicroStmt>>);

impl LandingPads {
    pub(crate) fn of(ctx: &Ctx, cfg: &CfgArtifact) -> LandingPads {
        let mut pads: BTreeMap<Va, Vec<MicroStmt>> = BTreeMap::new();
        let Some((conv, entered)) = crate::ir::abi_conv(ctx).and_then(|c| Some((c, c.landing_pad?))) else { return LandingPads(pads) };
        let branched = targets(cfg, |kind| kind != EH_EDGE);
        let unknown = |why: &str| MicroExpr::Unknown(why.to_string());
        let regs = ctx.arch.regs();
        let destroyed: Vec<&str> = conv.volatile.iter().filter(|r| **r != entered.object && **r != entered.selector).filter_map(|r| regs.name(*r)).chain(conv.volatile_float.iter().copied()).collect();
        for pad in targets(cfg, |kind| kind == EH_EDGE) {
            let stated = match cfg.blocks.iter().find(|b| b.start == pad) {
                Some(entry) if crate::coalesce::is_synthetic_va(pad) => entry.successors[0].to,
                _ => pad,
            };
            let ranges = || ctx.eh.unwrap_or(&[]).iter().filter(|r| r.landing_pad == stated);
            let by = |entry: PadEntry| ranges().any(|r| r.entered == entry);
            if by(PadEntry::AsAFunction) {
                continue;
            }
            // Where a branch leads to a pad too, and it has no entry of its own
            // ([`with_an_entry_of_their_own`]), nothing true of both ways in can be said.
            let given = |what: &str| match branched.contains(&pad) {
                true => unknown("the unwinder's, or what a branch brings"),
                false => MicroExpr::Call { target: CallTarget::Intrinsic(what.to_string()), args: Vec::new() },
            };
            // The stack pointer is no more the one of the call, and no slot is named by it.
            let moved = ranges().any(|r| r.pushed_arguments);
            let (object, selector) = match by(PadEntry::WithTheCode) {
                true => (given(EXCEPTION_CODE), unknown(n0xis_arch::CALL_CLOBBER)),
                false => (given(EXCEPTION_OBJECT), given(EXCEPTION_SELECTOR)),
            };
            let head = [(entered.object, object), (entered.selector, selector)]
                .into_iter()
                .filter_map(|(reg, value)| Some((regs.name(reg)?, value)))
                .chain(ctx.arch.stack_pointer().filter(|_| moved).map(|sp| (sp, unknown(STACK_POINTER_LEFT))))
                .chain(destroyed.iter().filter(|_| !branched.contains(&pad)).map(|r| (*r, unknown(n0xis_arch::CALL_CLOBBER))))
                .map(|(dst, value)| MicroStmt::Assign { dst: dst.to_string(), value })
                .collect();
            pads.insert(pad, head);
        }
        LandingPads(pads)
    }

    pub(crate) fn head(&self, at: Va) -> Vec<LiftedStmt> {
        self.0.get(&at).into_iter().flatten().map(|s| LiftedStmt { va: at, stmt: s.clone() }).collect()
    }
}

fn targets(cfg: &CfgArtifact, of: impl Fn(&str) -> bool) -> BTreeSet<Va> {
    cfg.blocks.iter().flat_map(|b| &b.successors).filter(|s| of(&s.kind)).map(|s| s.to).collect()
}

/// `cfg` with an entry for the unwinder before each pad that a branch, or the block above
/// it, leads to as well: gcc at `-O0` runs out of an inner cleanup into the pad of the
/// `try` around it, with the exception put back in its registers. The two ways in bring
/// different values, and the pad merges them as any block does.
///
/// For a body that is printed, and not in the graph itself, whose blocks are all code.
pub(crate) fn with_an_entry_of_their_own(ctx: &Ctx, mut cfg: CfgArtifact) -> CfgArtifact {
    if crate::ir::abi_conv(ctx).is_none_or(|c| c.landing_pad.is_none()) {
        return cfg;
    }
    let branched = targets(&cfg, |kind| kind != EH_EDGE);
    let both: Vec<Va> = targets(&cfg, |kind| kind == EH_EDGE).into_iter().filter(|pad| branched.contains(pad)).collect();
    for (i, pad) in both.into_iter().enumerate() {
        // Apart from the addresses given to the edges split later.
        let entry = Va(SYNTHETIC_VA_BASE + (1 << 56) + i as u64);
        for s in cfg.blocks.iter_mut().flat_map(|b| &mut b.successors).filter(|s| s.kind == EH_EDGE && s.to == pad) {
            s.to = entry;
        }
        let to = Successor { to: pad, kind: "jmp".into(), confidence: 1.0 };
        cfg.blocks.push(CfgBlock { id: cfg.blocks.len(), start: entry, end: entry, terminator: "jmp".into(), successors: vec![to], insns: Vec::new() });
    }
    cfg
}

/// Leaves out what the unwinder gives and nothing reads: a cleanup asks for no selector.
/// Known only once each call has the arguments its callee takes, for until then a call is
/// given every register there is.
pub(crate) fn drop_unread(blocks: &mut [SsaBlock]) {
    let mut given: BTreeSet<String> = BTreeSet::new();
    for s in blocks.iter().flat_map(|b| &b.stmts) {
        if let MicroStmt::Assign { dst, value } = &s.stmt
            && is_the_unwinders(value)
        {
            given.insert(dst.clone());
        }
    }
    if given.is_empty() {
        return;
    }
    let mut read: BTreeSet<String> = BTreeSet::new();
    for b in blocks.iter() {
        for s in &b.stmts {
            crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| crate::ssa::collect_expr_vars(e, &mut read));
            if let MicroStmt::Unlifted { reads, .. } = &s.stmt {
                read.extend(reads.regs().iter().cloned());
            }
        }
        b.condition.iter().for_each(|c| crate::ssa::collect_expr_vars(c, &mut read));
    }
    // A merge nothing reads reads nothing, and one that takes what is given here is given
    // it along with the rest.
    loop {
        let before = (read.len(), given.len());
        for p in blocks.iter().flat_map(|b| &b.phis) {
            if read.contains(&p.dst) {
                read.extend(p.inputs.iter().map(|i| i.value.clone()));
            }
            if p.inputs.iter().any(|i| given.contains(&i.value)) {
                given.insert(p.dst.clone());
            }
        }
        if (read.len(), given.len()) == before {
            break;
        }
    }
    for b in blocks.iter_mut() {
        b.phis.retain(|p| read.contains(&p.dst) || !given.contains(&p.dst));
        b.stmts.retain(|s| !matches!(&s.stmt, MicroStmt::Assign { dst, value } if is_the_unwinders(value) && !read.contains(dst)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfgInput, CfgPass, DecompInput, DecompPass, DecompStyle, EhRegion, Pass};
    use n0xis_sources::{MemorySource, Snapshot, SourceError};

    /// Bytes under the convention of this name.
    struct Under(&'static str, Snapshot);

    impl MemorySource for Under {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, SourceError> {
            self.1.read(va, len)
        }
        fn contains(&self, va: Va) -> bool {
            self.1.contains(va)
        }
        fn label(&self) -> String {
            self.1.label()
        }
        fn abi_name(&self) -> &'static str {
            self.0
        }
    }

    /// `rbx = a(rdi); b(rbx); rbx = rbx + 1; b(rbx); return rbx`, and a pad for the last two
    /// calls which gives what `rbx` holds, and the exception, to `c`.
    const TWO_CALLS_ONE_PAD: &[u8] = &[
        0x53, // 1000 push rbx
        0xff, 0x15, 0xf9, 0x0f, 0x00, 0x00, // 1001 call [2000h]
        0x48, 0x89, 0xc3, // 1007 mov rbx, rax
        0x48, 0x89, 0xdf, // 100a mov rdi, rbx
        0xff, 0x15, 0xf5, 0x0f, 0x00, 0x00, // 100d call [2008h]
        0x48, 0xff, 0xc3, // 1013 inc rbx
        0x48, 0x89, 0xdf, // 1016 mov rdi, rbx
        0xff, 0x15, 0xe9, 0x0f, 0x00, 0x00, // 1019 call [2008h]
        0x48, 0x89, 0xd8, // 101f mov rax, rbx
        0x5b, // 1022 pop rbx
        0xc3, // 1023 ret
        0x48, 0x89, 0xdf, // 1024 mov rdi, rbx
        0x48, 0x89, 0xc6, // 1027 mov rsi, rax
        0xff, 0x15, 0xe0, 0x0f, 0x00, 0x00, // 102a call [2010h]
        0x0f, 0x0b, // 1030 ud2
    ];

    fn region(from: u64, to: u64, pad: u64) -> EhRegion {
        EhRegion { try_start: Va(from), try_end: Va(to), landing_pad: Va(pad), pushed_arguments: false, entered: crate::PadEntry::WithTheException }
    }

    fn printed(code: &[u8], eh: &[EhRegion], style: DecompStyle) -> (CfgArtifact, Vec<String>) {
        printed_under("sysv", code, eh, style)
    }

    fn printed_under(abi: &'static str, code: &[u8], eh: &[EhRegion], style: DecompStyle) -> (CfgArtifact, Vec<String>) {
        let source = Under(abi, Snapshot::builder().region(Va(0x1000), code.to_vec()).build());
        let arch = n0xis_arch::X64::new();
        let ctx = Ctx::new(&source, &arch).with_eh(eh);
        // To the end of the code, as an unwind table states it: a pad comes after the return.
        let cfg = CfgPass.run(&ctx, CfgInput { start: Va(0x1000), max_bytes: code.len(), auto_end: false }).expect("a graph");
        let input = DecompInput { cfg: cfg.clone(), style, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        (cfg, DecompPass.run(&ctx, input).expect("a body").pseudo)
    }

    /// The edges to pads, by the address of the last instruction before each.
    fn thrown_from(cfg: &CfgArtifact) -> Vec<(u64, u64)> {
        let of = |b: &CfgBlock| b.successors.iter().filter(|s| s.kind == EH_EDGE).map(|s| (b.insns.last().expect("a call").va.0, s.to.0)).collect::<Vec<_>>();
        cfg.blocks.iter().flat_map(of).collect()
    }

    /// The unwinder looks a frame up by its return address less one: a range that ends
    /// where the call does has it, and one that begins there does not.
    #[test]
    fn a_pad_is_entered_from_each_call_of_its_range_and_from_nothing_else() {
        let (cfg, _) = printed(TWO_CALLS_ONE_PAD, &[region(0x1007, 0x101f, 0x1024)], DecompStyle::Ssa);
        assert_eq!(thrown_from(&cfg), [(0x100d, 0x1024), (0x1019, 0x1024)]);
    }

    /// The pad's `rbx` is one of two values, and its `rax` is what neither call returned.
    #[test]
    fn a_pad_reads_what_each_call_left_and_what_the_unwinder_gives() {
        let (_, text) = printed(TWO_CALLS_ONE_PAD, &[region(0x1007, 0x101f, 0x1024)], DecompStyle::Ssa);
        let text = text.join("\n");
        let (body, pad) = text.split_once("exception landing pad").unwrap_or_else(|| panic!("a pad in {text}"));
        assert!(pad.contains("__exception_object()"), "{text}");
        assert!(!pad.contains("rbx.0"), "{text}");
        let given = pad.split_once("(**(uint64_t*)(0x2010))(").map(|(_, rest)| rest.split([',', ')']).next().unwrap_or_default()).unwrap_or_else(|| panic!("a call in {text}"));
        assert_eq!(body.matches(&format!("{given} = ")).count(), 2, "`{given}` is what each call left: {text}");
    }

    /// The pad passes two arguments, and the selector lies in the register of a third.
    #[test]
    fn a_call_in_a_pad_is_not_given_the_selector_for_lying_there() {
        let (_, text) = printed(TWO_CALLS_ONE_PAD, &[region(0x1007, 0x101f, 0x1024)], DecompStyle::Ssa);
        let call = text.iter().find_map(|l| l.split_once("(**(uint64_t*)(0x2010))(")).unwrap_or_else(|| panic!("a call in {text:#?}")).1;
        assert_eq!(call.matches(", ").count(), 1, "{text:#?}");
        assert!(!text.join("\n").contains("__exception_selector"), "nothing asks for it: {text:#?}");
    }

    /// A function reads the same whether its calls may throw or not: no label, no jump and
    /// no name comes of the cuts.
    #[test]
    fn a_body_reads_the_same_with_a_pad_as_without() {
        // The pad reads no register but the unwinder's own.
        let mut code = TWO_CALLS_ONE_PAD.to_vec();
        code[0x24..0x27].copy_from_slice(&[0x90; 3]);
        for style in [DecompStyle::Ssa, DecompStyle::Structured, DecompStyle::Goto] {
            let (_, without) = printed(&code[..0x24], &[], style);
            let (_, with) = printed(&code, &[region(0x1007, 0x101f, 0x1024)], style);
            let end = with.iter().position(|l| l.contains("exception landing pad") || l.starts_with("block_1:")).unwrap_or_else(|| panic!("a pad in {with:#?}"));
            let said = |t: &[String]| t.iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && l != "}" && !l.starts_with("block_") && !l.starts_with("// block_")).collect::<Vec<_>>();
            assert_eq!(said(&with[..end]), said(&without), "{style:?}");
        }
    }

    /// A range with a pad and no call in it: compiled so that a load may throw, and which
    /// of the instructions a pad is entered from is not to be read from the table.
    #[test]
    fn no_pad_is_entered_from_the_calls_where_other_instructions_throw() {
        let (cfg, text) = printed(TWO_CALLS_ONE_PAD, &[region(0x1007, 0x100d, 0x1024), region(0x100d, 0x101f, 0x1024)], DecompStyle::Ssa);
        assert_eq!(thrown_from(&cfg), []);
        assert!(!text.join("\n").contains("__exception_object"), "{text:#?}");
    }

    /// Where arguments were pushed for the call, the unwinder takes them off, and a slot
    /// the pad reads is not the one the stack pointer of the call would name.
    #[test]
    fn no_slot_is_named_in_a_pad_past_pushed_arguments() {
        // push rbx; sub rsp,10h; mov [rsp+8],rdi; call [2000h]; add rsp,10h; pop rbx; ret;
        // pad: mov rdi,[rsp+8]; call [2010h]; ud2
        let code = [
            0x53, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7c, 0x24, 0x08, 0xff, 0x15, 0xf0, 0x0f, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3, // 1016:
            0x48, 0x8b, 0x7c, 0x24, 0x08, 0xff, 0x15, 0xef, 0x0f, 0x00, 0x00, 0x0f, 0x0b,
        ];
        let given = |pushed_arguments| {
            let (_, text) = printed(&code, &[EhRegion { pushed_arguments, ..region(0x100a, 0x1010, 0x1016) }], DecompStyle::Ssa);
            text.iter().find_map(|l| l.split_once("(**(uint64_t*)(0x2010))(")).unwrap_or_else(|| panic!("a call in {text:#?}")).1.to_string()
        };
        assert_eq!(given(false), "rdi);", "what the function stored there");
        assert!(given(true) != "rdi);" && !given(true).contains("local_"), "{}", given(true));
    }

    /// The call is printed inside the statement that takes what it returned, which is past
    /// the place the pad is entered from; what it wrote before it threw is written.
    #[test]
    fn a_pad_reads_what_the_call_that_threw_may_have_written() {
        // sub rsp,18h; mov [rsp+8],rdi; lea rdi,[rsp+8]; call [2000h]; add rax,5; add rsp,18h;
        // ret; pad: mov rdi,[rsp+8]; call [2010h]; ud2
        let code = [
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8d, 0x7c, 0x24, 0x08, 0xff, 0x15, 0xec, 0x0f, 0x00, 0x00, // 1014:
            0x48, 0x83, 0xc0, 0x05, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 101d:
            0x48, 0x8b, 0x7c, 0x24, 0x08, 0xff, 0x15, 0xe8, 0x0f, 0x00, 0x00, 0x0f, 0x0b,
        ];
        let (_, text) = printed(&code, &[region(0x100e, 0x1014, 0x101d)], DecompStyle::Ssa);
        let given = text.iter().find_map(|l| l.split_once("(**(uint64_t*)(0x2010))(")).unwrap_or_else(|| panic!("a call in {text:#?}")).1;
        assert!(!given.starts_with("rdi)") && !given.starts_with("rdi,") && given != ");", "what was stored before the call: {text:#?}");
    }

    /// On Win64 a pad of GCC's is entered as anywhere, and the block of an `__except` with
    /// the exception's code. Neither is what the call returned, which both were given.
    #[test]
    fn a_pad_on_windows_is_given_what_its_table_says() {
        // sub rsp,28h; call [2000h]; add rsp,28h; ret; pad: mov rcx,rax; call [2010h]; ud2
        let code = [
            0x48, 0x83, 0xec, 0x28, 0xff, 0x15, 0xf6, 0x0f, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3, // 100f:
            0x48, 0x89, 0xc1, 0xff, 0x15, 0xf8, 0x0f, 0x00, 0x00, 0x0f, 0x0b,
        ];
        for (entered, given) in [(PadEntry::WithTheException, "__exception_object()"), (PadEntry::WithTheCode, "__exception_code()")] {
            let (_, text) = printed_under("win64", &code, &[EhRegion { entered, ..region(0x1004, 0x100a, 0x100f) }], DecompStyle::Ssa);
            let call = text.iter().find_map(|l| l.split_once("(**(uint64_t*)(0x2010))(")).unwrap_or_else(|| panic!("a call in {text:#?}")).1;
            assert!(call.starts_with(given), "{text:#?}");
            assert!(text[0].contains("(void)"), "what a pad reads is no parameter: {text:#?}");
        }
    }
}
