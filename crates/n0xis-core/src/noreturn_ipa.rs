// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Whole-program noreturn propagation — the CFG-fidelity follow-on ROADMAP
//! Phase 10 (priority 0) left open.
//!
//! [`crate::noreturn`] names the *imports* that never return (`ExitProcess`,
//! `abort`, …). But an application binary rarely calls those directly: it wraps them in
//! its own `FatalError`/`Assert`/`Panic` helper — a stripped `sub_XXXX`, not a
//! named import — and calls *that* everywhere. Until the wrapper is itself known
//! to be noreturn, every caller keeps a dead fall-through in its CFG, and the
//! decompiler emits confidently-wrong C for the bytes after the call (the exact
//! `sound over complete` violation, CONCEPT §3 rule 6).
//!
//! This pass closes the loop with a **monotone fixpoint over the call graph**:
//!
//! 1. A function *returns* iff, in its own CFG, some reachable path reaches a
//!    returning exit (`ret`, or an exit we cannot prove non-returning — a
//!    tail-call, an unresolved indirect branch, an edge leaving the analyzed
//!    window). A function whose every reachable exit is a call to a noreturn
//!    function — or which loops forever with no exit at all — does **not**
//!    return.
//! 2. Seed with the imports (already resolved by name inside `CfgPass`), then
//!    re-derive every function's CFG with the growing noreturn set fed in via
//!    [`Ctx::with_noreturn`], so a `call` to a now-known-noreturn `sub_XXXX`
//!    ends its block like a `call ExitProcess`. Repeat until no function flips.
//!
//! The set only grows and every function flips at most once, so it converges in
//! at most *N* rounds. It is **sound over complete**: a function is flagged
//! noreturn only when *provably* so — every ambiguous exit is read as "may
//! return", so the pass never prunes a live path, only dead ones.

use std::collections::{BTreeSet, HashMap, HashSet};

use n0xis_contracts::Va;
use serde::{Deserialize, Serialize};

use crate::{CfgArtifact, CfgInput, CfgPass, CoreError, Ctx, Pass};

/// Functions to analyze (their entry addresses) and the per-function decode
/// window. The caller supplies the entry set — typically `function discover`'s
/// output, or a hand-picked list.
pub struct NoReturnInput {
    /// Function entry addresses.
    pub functions: Vec<Va>,
    /// Byte window pulled per function (its maximum extent).
    pub max_bytes: usize,
}

/// The proven-noreturn function set, plus how the fixpoint got there.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct NoReturnArtifact {
    /// Entry addresses proven never to return, ascending.
    pub noreturn: Vec<Va>,
    /// How many distinct functions were considered.
    pub considered: usize,
    /// Fixpoint rounds run (≥1; >1 means propagation across the call graph
    /// actually happened, not just direct import calls).
    pub rounds: usize,
    /// How many functions the image has, when the caller knows — so a partial
    /// answer says so.
    ///
    /// This is a **whole-program** fixpoint, and it was reporting
    /// `considered: 4096` on a 15 470-function image with nothing to say that
    /// the other 11 374 were never looked at. A caller whose callee fell
    /// outside the window silently kept its dead fall-through. An incomplete
    /// result is fine; one that cannot be told from a complete one is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
    /// `true` when `considered` is fewer than the functions available.
    pub truncated: bool,
}

/// The whole-program noreturn fixpoint as a [`Pass`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoReturnPropagatePass;

impl Pass for NoReturnPropagatePass {
    type In = NoReturnInput;
    type Out = NoReturnArtifact;

    fn name(&self) -> &'static str {
        "noreturn.propagate"
    }

    fn run(&self, ctx: &Ctx, input: NoReturnInput) -> Result<NoReturnArtifact, CoreError> {
        Ok(propagate_noreturn(ctx, &input.functions, input.max_bytes))
    }
}

/// Run the fixpoint directly. `ctx.noreturn` (if the caller already set one) is
/// used as the seed, so this composes: a prior result can be extended.
pub fn propagate_noreturn(ctx: &Ctx, functions: &[Va], max_bytes: usize) -> NoReturnArtifact {
    // De-duplicate entries while preserving determinism.
    let mut seen_fn = HashSet::new();
    let mut funcs: Vec<Va> = functions.iter().copied().filter(|f| seen_fn.insert(f.0)).collect();

    let mut noreturn: HashSet<Va> = ctx.noreturn.cloned().unwrap_or_default();
    let mut rounds = 0usize;

    // Jacobi iteration: each round rebuilds every not-yet-flagged function with
    // the set frozen at the round's start, collecting the ones that flip.
    // Monotone (the set only grows) and bounded (each function flips once), so
    // `funcs.len() + 1` rounds is a hard ceiling — the extra guard is defensive.
    loop {
        rounds += 1;
        let frozen = noreturn.clone();
        let sub = Ctx {
            source: ctx.source,
            arch: ctx.arch,
            symbols: ctx.symbols,
            modules: ctx.modules,
            noreturn: Some(&frozen),
            noreturn_on_demand: ctx.noreturn_on_demand,
            lift_asks_callees: ctx.lift_asks_callees,
            vtables: ctx.vtables,
            subclassed: ctx.subclassed,
            eh: ctx.eh,
            functions: ctx.functions,
            type_flow: ctx.type_flow,
            layout: ctx.layout,
            table_bases: ctx.table_bases,
            string_ends: ctx.string_ends,
            image: ctx.image,
        };

        let mut newly: Vec<Va> = Vec::new();
        // A function only a slot reaches: the caller's entry list is discovery's,
        // and discovery lists a direct call's target. Rust's panics are reached
        // this way and no other, so without them every wrapper stays "may return".
        let mut reached: Vec<Va> = Vec::new();
        for &f in &funcs {
            if noreturn.contains(&f) {
                continue;
            }
            // A function we cannot even build a CFG for is left as "may return"
            // — never flagged on missing evidence.
            if let Ok(cfg) = CfgPass.run(&sub, CfgInput::new(f, max_bytes)) {
                reached.extend(cfg.callsites.iter().filter(|c| c.via_slot.is_some()).filter_map(|c| c.target).filter(|t| seen_fn.insert(t.0)));
                if !function_returns(&cfg, &frozen) {
                    newly.push(f);
                }
            }
        }
        let grew = !reached.is_empty();
        funcs.extend(reached);

        if newly.is_empty() && !grew {
            break;
        }
        noreturn.extend(newly);

        if rounds > funcs.len() + 1 {
            break; // unreachable given monotonicity; a belt-and-braces stop
        }
    }

    let mut out: Vec<Va> = noreturn.into_iter().collect();
    out.sort_by_key(|v| v.0);
    NoReturnArtifact {
        noreturn: out,
        considered: funcs.len(),
        total: None,
        truncated: false,
        rounds,
    }
}

/// The block falls off the function's end, and that end is the one the image
/// states, right after the call the block ends in: `call exit@plt` last, with the
/// next byte another function's. Where the end was decided by the heuristic, or
/// reading stopped, what follows is not known and this is `false`.
fn runs_off_its_stated_end_after_a_call(cfg: &CfgArtifact, b: &crate::ir::CfgBlock) -> bool {
    b.terminator == "fall"
        && matches!(cfg.end_by, crate::ir::GraphEnd::Stated)
        && b.insns.last().is_some_and(|i| i.flow == n0xis_arch::InsnKind::Call && i.va.0 + u64::from(i.len) == cfg.end.0)
}

/// Whether a function hands control back to its caller, as far as its graph says.
/// Serialized as `true`, `false`, or `{"unknown": true}`, the way the summary's `ret`
/// beside it says it does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returns {
    /// A reachable `ret`, or a tail call to a function not proven to stay.
    Yes,
    /// Every reachable path ends in something that does not come back, or none ends.
    Never,
    /// No path is seen to return, and one ends where nothing here can tell: an
    /// indirect jump with no table behind it (`__longjmp`'s `jmp *%rdx`), an `int`, an
    /// edge out of the analysed window, a body that runs off an end nobody stated.
    /// These were said to return: `returns: true` of `__longjmp` as a fact.
    NotKnown,
}

impl Serialize for Returns {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Returns::Yes => s.serialize_bool(true),
            Returns::Never => s.serialize_bool(false),
            Returns::NotKnown => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("unknown", &true)?;
                m.end()
            }
        }
    }
}

/// Does this function's CFG have a reachable **returning** exit? `true` unless it is
/// proven not to: [`returns`] is not [`Returns::Never`]. The one rule `ir manifest`'s
/// `no-return`, `function summary`'s `returns` and the whole-program fixpoint read.
pub(crate) fn function_returns(cfg: &CfgArtifact, noreturn: &HashSet<Va>) -> bool {
    returns(cfg, noreturn, &BTreeSet::new()) != Returns::Never
}

/// Whether this function's CFG returns, never does, or cannot be told.
///
/// [`Returns::Never`] only for a function whose every reachable exit is proven
/// non-returning — a `call-noreturn`, a trap, or a `tail-call` whose target is itself
/// noreturn — or which has no reachable exit at all (an infinite loop).
/// [`Returns::Yes`] on a reachable `ret`, or a tail call to a function not proven to
/// stay: it returns what its callee returns, and a call is taken to come back
/// everywhere else here. Any other exit (an exit we do not model, an edge leaving
/// the analyzed window, a CFG we could not build) is [`Returns::NotKnown`] unless
/// another path returns.
///
/// `noreturn` is the set proven so far, used to classify a *tail-call* exit
/// (`jmp <fn>` leaving the function): MSVC routinely compiles a throw/abort
/// wrapper as a tail-call to the noreturn helper, so a tail-call to a known
/// noreturn — by import name or by a proven address — is a non-returning exit,
/// not a return.
///
/// And a function whose body reaches the end the image states (a symbol's size,
/// an unwind entry) right after a call, with no `ret` or jump, does not return
/// there: the call does not come back, whether or not its callee has a name here.
/// A heuristic end says nothing of the kind, and gives no such answer.
pub(crate) fn returns(cfg: &CfgArtifact, noreturn: &HashSet<Va>, pointer_tails: &BTreeSet<usize>) -> Returns {
    if cfg.blocks.is_empty() {
        return Returns::NotKnown;
    }
    let by_start: HashMap<u64, usize> = cfg.blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
    let entry = by_start.get(&cfg.start.0).copied().unwrap_or(0);

    let mut seen = vec![false; cfg.blocks.len()];
    let mut stack = vec![entry];
    let mut doubt = false;
    while let Some(i) = stack.pop() {
        if seen[i] {
            continue;
        }
        seen[i] = true;
        let b = &cfg.blocks[i];
        match b.terminator.as_str() {
            "ret" => return Returns::Yes,
            // A tail call through a pointer ([`CfgArtifact::tail_calls_through_pointers`]):
            // it returns as a call to an unknown function is taken to.
            "ijmp" if pointer_tails.contains(&b.id) => return Returns::Yes,
            // An exit we cannot follow: it may come back, and may not.
            "ijmp" | "int" => doubt = true,
            // A tail-call: non-returning iff its target is itself noreturn
            // (a known import by name, or a proven function by address);
            // otherwise it returns whatever the callee returns.
            "tail-call" => {
                if !tail_call_is_noreturn(b, noreturn) {
                    return Returns::Yes;
                }
            }
            // Proven non-returning: this path ends here, a trap's too, unless the function
            // catches what the call throws. The edge to its landing pad is all that leaves
            // such a block, and the pad may well return.
            "call-noreturn" | "trap" => stack.extend(b.successors.iter().filter_map(|s| by_start.get(&s.to.0))),
            // Internal edge: keep walking, but any successor we cannot place in
            // this function's own block set leaves the analyzed window, so we
            // cannot rule out a return down that path.
            "fall" | "jmp" | "cjmp" => {
                if b.successors.is_empty() {
                    if !runs_off_its_stated_end_after_a_call(cfg, b) {
                        doubt = true;
                    }
                    continue;
                }
                for s in &b.successors {
                    match by_start.get(&s.to.0) {
                        Some(&j) => {
                            if !seen[j] {
                                stack.push(j);
                            }
                        }
                        None => doubt = true,
                    }
                }
            }
            // Something we do not model.
            _ => doubt = true,
        }
    }
    // Every reachable exit was proven non-returning, or there was no exit at all,
    // unless one of them could not be told.
    if doubt { Returns::NotKnown } else { Returns::Never }
}

/// Is a `tail-call` block's target a noreturn function? The terminating
/// instruction carries the resolved import name (`target_name`) and/or the
/// direct callee address (`target`) — a known-noreturn import by name, or an
/// address the fixpoint has already proven, makes the tail-call non-returning.
pub(crate) fn tail_call_is_noreturn(block: &crate::CfgBlock, noreturn: &HashSet<Va>) -> bool {
    let Some(last) = block.insns.last() else {
        return false;
    };
    let by_name = last
        .target_name
        .as_deref()
        .and_then(|n| n.rsplit('!').next())
        .map(crate::noreturn::is_known_noreturn)
        .unwrap_or(false);
    let by_addr = last.target.is_some_and(|t| noreturn.contains(&t));
    by_name || by_addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_contracts::{SymKind, Symbol};
    use n0xis_sources::Snapshot;

    /// `call rel32` bytes from `at` to `target`, followed by whatever trails.
    fn call_then(at: u64, target: u64, trailing: &[u8]) -> Vec<u8> {
        let rel = (target as i64 - (at as i64 + 5)) as i32;
        let mut v = vec![0xe8];
        v.extend_from_slice(&rel.to_le_bytes());
        v.extend_from_slice(trailing);
        v
    }

    fn exitprocess(va: u64) -> Symbol {
        Symbol {
            va: Va(va),
            module: "kernel32".into(),
            name: "ExitProcess".into(),
            kind: SymKind::Export,
        }
    }

    /// `call` to a function with no name here, and then the end: where the image
    /// states that end (a symbol's size, an unwind entry), the call does not come
    /// back; where it is where reading stopped or the heuristic's, nothing is known.
    /// The manifest's own `no-return` said the first of `my_die` (`call exit@plt`
    /// last on i386) and `returns` said it returns.
    #[test]
    fn a_body_that_runs_off_its_stated_end_after_a_call_does_not_return() {
        let snap = Snapshot::builder().region(Va(0x1000), call_then(0x1000, 0x2000, &[])).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let mut cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 5)).expect("cfg builds");
        assert_eq!(cfg.end, Va(0x1005));
        let none = HashSet::new();
        cfg.end_by = crate::ir::GraphEnd::Stated;
        assert!(!function_returns(&cfg, &none), "the stated end is right after the call");
        cfg.end_by = crate::ir::GraphEnd::Heuristic { by: crate::EndRule::Terminator };
        assert!(function_returns(&cfg, &none), "a heuristic end says nothing of the call");
    }

    /// A trap ends its path: a `.cold` part that is one `ud2`, and `ud2` with code
    /// after it that only a fall-through from the trap would reach. Both were read
    /// as returning, the first because the body ends in no call, the second
    /// because the trap fell into the `ret` (audit 2026-11-06, row 7).
    #[test]
    fn a_trap_ends_its_path_and_the_function_does_not_return() {
        let none = HashSet::new();
        let arch = X64::new();
        // ud2, with the end the image states right after it.
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x0f, 0x0b]).build();
        let ctx = Ctx::new(&snap, &arch);
        let mut cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 2)).expect("cfg builds");
        cfg.end_by = crate::ir::GraphEnd::Stated;
        assert_eq!(cfg.blocks[0].terminator, "trap", "{:?}", cfg.blocks);
        assert!(!function_returns(&cfg, &none), "a `.cold` part that is one `ud2` does not return");
        // ud2; mov eax, 1; ret: the `ret` is past the trap, and nothing jumps to it.
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x0f, 0x0b, 0xb8, 1, 0, 0, 0, 0xc3]).build();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 8)).expect("cfg builds");
        assert!(cfg.blocks[0].successors.is_empty(), "a trap has no fall-through: {:?}", cfg.blocks);
        assert!(!function_returns(&cfg, &none), "the `ret` after the trap is not reached");
    }

    /// `__longjmp` ends in `jmp *%rdx`: it may lose the no-return flag, since nothing
    /// here can follow it, but it is not therefore a function that returns. `returns`
    /// said `true` of it and of `_Unwind_Resume` as a fact; with a `ret` on another
    /// path it does return.
    #[test]
    fn an_unresolved_jump_is_not_a_return() {
        let none = HashSet::new();
        let arch = X64::new();
        let cfg_of = |bytes: Vec<u8>| {
            let n = bytes.len();
            let snap = Snapshot::builder().region(Va(0x1000), bytes).build();
            CfgPass.run(&Ctx::new(&snap, &arch), CfgInput::new(Va(0x1000), n)).expect("cfg builds")
        };
        // mov rax,[rdi]; jmp rax
        let cfg = cfg_of(vec![0x48, 0x8b, 0x07, 0xff, 0xe0]);
        assert_eq!(returns(&cfg, &none, &BTreeSet::new()), Returns::NotKnown, "{:?}", cfg.blocks);
        assert!(function_returns(&cfg, &none), "and so no `no-return` flag");
        // Shown a tail call through a pointer, it returns as any call is taken to.
        assert_eq!(returns(&cfg, &none, &cfg.unresolved_jumps().map(|b| b.id).collect()), Returns::Yes);
        // test edi,edi; je +2; jmp rax; ret
        let cfg = cfg_of(vec![0x85, 0xff, 0x74, 0x02, 0xff, 0xe0, 0xc3]);
        assert_eq!(returns(&cfg, &none, &BTreeSet::new()), Returns::Yes, "{:?}", cfg.blocks);
    }

    /// `mov ecx,7; int 0x29`, the fail-fast a Rust PE build ends `abort` with, and code
    /// after it that only a fall-through would reach: the process ends at the `int`.
    /// Read as an `int` that may come back, 26 functions of two Rust PE builds were
    /// said to return.
    #[test]
    fn a_fail_fast_does_not_return() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0xb9, 7, 0, 0, 0, 0xcd, 0x29, 0xb8, 1, 0, 0, 0, 0xc3]).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 13)).expect("cfg builds");
        assert_eq!(cfg.blocks[0].terminator, "trap", "{:?}", cfg.blocks);
        assert!(!function_returns(&cfg, &HashSet::new()), "nothing comes back from `int 0x29`");
        // Code follows, so the function does not end at it.
        assert_eq!(cfg.end, Va(0x100d), "{:?}", cfg.blocks);
    }

    /// `_start`'s `call __libc_start_main; hlt`, with a callee that has no name
    /// here and an end the heuristic decided: `hlt` faults in user mode, so the
    /// call does not come back, as it does not before a `ud2`.
    #[test]
    fn a_call_before_hlt_does_not_return() {
        let snap = Snapshot::builder().region(Va(0x1000), call_then(0x1000, 0x2000, &[0xf4, 0x90, 0x90])).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 8)).expect("cfg builds");
        assert_eq!(cfg.blocks[0].terminator, "call-noreturn", "{:?}", cfg.blocks);
        assert!(!function_returns(&cfg, &HashSet::new()), "`call; hlt` does not return");
    }

    #[test]
    fn a_wrapper_of_exitprocess_is_noreturn_and_propagates_to_its_caller() {
        // fatal @ 0x2000:  call ExitProcess(0x9000); ret (dead)
        // caller @ 0x1000: call fatal(0x2000);       ret (dead once fatal is known)
        // normal @ 0x3000: ret                        (plainly returns)
        let snap = Snapshot::builder()
            .region(Va(0x1000), call_then(0x1000, 0x2000, &[0xc3]))
            .region(Va(0x2000), call_then(0x2000, 0x9000, &[0xc3]))
            .region(Va(0x3000), vec![0xc3])
            .symbol(exitprocess(0x9000))
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = propagate_noreturn(&ctx, &[Va(0x1000), Va(0x2000), Va(0x3000)], 64);

        assert!(art.noreturn.contains(&Va(0x2000)), "the direct ExitProcess wrapper must be noreturn");
        assert!(art.noreturn.contains(&Va(0x1000)), "its caller must be flagged by propagation");
        assert!(!art.noreturn.contains(&Va(0x3000)), "a plain `ret` function must not be flagged");
        assert_eq!(art.noreturn, vec![Va(0x1000), Va(0x2000)]);
        assert!(art.rounds >= 2, "flagging the caller needs a second round: {}", art.rounds);
        assert_eq!(art.considered, 3);
    }

    /// `jmp rel32` bytes from `at` to `target` (a tail call when `target`
    /// leaves the function).
    fn jmp_to(at: u64, target: u64) -> Vec<u8> {
        let rel = (target as i64 - (at as i64 + 5)) as i32;
        let mut v = vec![0xe9];
        v.extend_from_slice(&rel.to_le_bytes());
        v
    }

    #[test]
    fn a_tail_call_to_a_noreturn_import_is_noreturn_and_propagates() {
        // throw @ 0x2000:  jmp ExitProcess(0x9000)   — the MSVC throw/abort
        //                  wrapper shape: a tail call, not `call; ret`.
        // caller @ 0x1000: call throw(0x2000); ret    — flagged by propagation.
        let snap = Snapshot::builder()
            .region(Va(0x1000), call_then(0x1000, 0x2000, &[0xc3]))
            .region(Va(0x2000), jmp_to(0x2000, 0x9000))
            .symbol(exitprocess(0x9000))
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = propagate_noreturn(&ctx, &[Va(0x1000), Va(0x2000)], 64);
        assert!(art.noreturn.contains(&Va(0x2000)), "a tail-call to ExitProcess must be noreturn");
        assert!(art.noreturn.contains(&Va(0x1000)), "its caller must be flagged by propagation");
    }

    #[test]
    fn a_tail_call_to_a_returning_function_is_not_flagged() {
        // f @ 0x1000: jmp g(0x2000);  g @ 0x2000: ret  — g returns, so the
        // tail call returns, so f returns. Nothing is noreturn.
        let snap = Snapshot::builder()
            .region(Va(0x1000), jmp_to(0x1000, 0x2000))
            .region(Va(0x2000), vec![0xc3])
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = propagate_noreturn(&ctx, &[Va(0x1000), Va(0x2000)], 64);
        assert!(art.noreturn.is_empty(), "a tail-call to a returning function must not be flagged: {:?}", art.noreturn);
    }

    /// `call __cxa_throw`, and the function's own handler: `mov eax,1; ret`, or a cleanup
    /// that goes on unwinding. The caller of the first gets its result back; asked on its
    /// own ([`crate::callee::never_returns`]) and by the fixpoint alike.
    #[test]
    fn a_function_that_catches_what_it_throws_returns() {
        struct SysV(Snapshot);
        impl n0xis_sources::MemorySource for SysV {
            fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, n0xis_sources::SourceError> {
                self.0.read(va, len)
            }
            fn contains(&self, va: Va) -> bool {
                self.0.contains(va)
            }
            fn label(&self) -> String {
                self.0.label()
            }
            fn identity(&self) -> Option<n0xis_sources::SourceId> {
                self.0.identity()
            }
            fn abi_name(&self) -> &'static str {
                "sysv"
            }
        }
        let named = |va: u64, name: &str| Symbol { va: Va(va), module: "libstdc++".into(), name: name.into(), kind: SymKind::Export };
        let returns = |pad: &[u8]| {
            let mut f = vec![0x48, 0x83, 0xec, 0x08]; // sub rsp, 8
            f.extend(call_then(0x1004, 0x9000, pad));
            let end = f.len() as u64;
            let source = SysV(Snapshot::builder().region(Va(0x1000), f).symbol(named(0x9000, "__cxa_throw")).symbol(named(0x9100, "_Unwind_Resume")).build());
            let eh = [crate::EhRegion { try_start: Va(0x1004), try_end: Va(0x1009), landing_pad: Va(0x1009), pushed_arguments: false, entered: crate::PadEntry::WithTheException }];
            let arch = X64::new();
            // An unwind table that names a handler states the function's end too, and the
            // handler lies past the last instruction any branch reaches.
            let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1000 + end))]);
            let ctx = Ctx::new(&source, &arch).with_symbols(&source.0).with_eh(&eh).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            let cfg = CfgPass.run(&ctx, CfgInput { start: Va(0x1000), max_bytes: end as usize, auto_end: true }).expect("a graph");
            assert_eq!(cfg.blocks[0].terminator, "call-noreturn");
            (function_returns(&cfg, &HashSet::new()), !crate::callee::never_returns(&ctx, Va(0x1000)))
        };
        // mov eax,1; add rsp,8; ret
        assert_eq!(returns(&[0xb8, 1, 0, 0, 0, 0x48, 0x83, 0xc4, 0x08, 0xc3]), (true, true));
        let resume = call_then(0x1009, 0x9100, &[]);
        assert_eq!(returns(&resume), (false, false), "a cleanup that goes on unwinding gives nothing back");
    }

    #[test]
    fn a_two_level_wrapper_chain_fully_propagates() {
        // a(0x1000) -> b(0x2000) -> c(0x3000) -> ExitProcess(0x9000)
        let snap = Snapshot::builder()
            .region(Va(0x1000), call_then(0x1000, 0x2000, &[0xc3]))
            .region(Va(0x2000), call_then(0x2000, 0x3000, &[0xc3]))
            .region(Va(0x3000), call_then(0x3000, 0x9000, &[0xc3]))
            .symbol(exitprocess(0x9000))
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = propagate_noreturn(&ctx, &[Va(0x1000), Va(0x2000), Va(0x3000)], 64);
        assert_eq!(art.noreturn, vec![Va(0x1000), Va(0x2000), Va(0x3000)], "the whole chain is noreturn");
    }

    #[test]
    fn a_function_that_returns_after_the_call_is_not_flagged() {
        // g @ 0x2000: a returning helper (just `ret`).
        // f @ 0x1000: call g; ret  — reachable ret, so f returns.
        let snap = Snapshot::builder()
            .region(Va(0x1000), call_then(0x1000, 0x2000, &[0xc3]))
            .region(Va(0x2000), vec![0xc3])
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = propagate_noreturn(&ctx, &[Va(0x1000), Va(0x2000)], 64);
        assert!(art.noreturn.is_empty(), "nothing here is noreturn: {:?}", art.noreturn);
        assert_eq!(art.rounds, 1, "a no-change run settles in one round");
    }

    #[test]
    fn the_flagged_set_prunes_a_caller_cfg_when_fed_back_in() {
        // Prove the composition the pass exists for: once `fatal` is known
        // noreturn, a caller's CFG built with the set closes the block and the
        // bytes after the call become unreachable.
        let snap = Snapshot::builder()
            .region(Va(0x1000), call_then(0x1000, 0x2000, &[0x48, 0xc7, 0xc0, 0x01, 0, 0, 0, 0xc3]))
            .region(Va(0x2000), call_then(0x2000, 0x9000, &[0xc3]))
            .symbol(exitprocess(0x9000))
            .build();
        let arch = X64::new();
        let base = Ctx::new(&snap, &arch).with_symbols(&snap);
        let art = propagate_noreturn(&base, &[Va(0x1000), Va(0x2000)], 64);

        let set: HashSet<Va> = art.noreturn.iter().copied().collect();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap).with_noreturn(&set);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).expect("cfg builds");

        assert_eq!(cfg.blocks[0].terminator, "call-noreturn", "the call to the proven-noreturn wrapper ends the block");
        assert!(cfg.blocks[0].successors.is_empty(), "no dead fall-through after a noreturn call");
    }
}
