// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`CfgPass`] — control-flow graph + block/def-use IR.
//!
//! The first real analysis pass. Over the [`Arch`](n0xis_arch::Arch) and source
//! seams it: decodes a function's linear extent (optionally auto-detecting the
//! end), computes basic-block leaders, splits blocks, wires successor edges
//! (fall / jmp / cjmp-true / cjmp-false / tail), and records per-instruction
//! register **def-use** (each read linked to its defining instruction in the
//! block). Call targets resolve to names when a [`SymbolProvider`] is present.
//!
//! Ported from the proven v0 `ir.rs` CFG core, refit to `DecodedInsn` +
//! [`Arch::reg_access`](n0xis_arch::Arch::reg_access) so no ISA decoder leaks
//! into the pass. Switch resolution and frame analysis are recognized entirely
//! by the arch seam (`Arch::detect_switch` / `Arch::analyze_frame`); arg-hint
//! recovery is a follow-on slice.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use n0xis_arch::{DecodedInsn, FrameInfo, InsnKind};
use n0xis_contracts::{SymKind, Va};
use serde::{Deserialize, Serialize};

use crate::switch::{Dispatch, ResolvedSwitch, SWITCH_CASE_CONFIDENCE, TableBases};
use crate::{Ctx, CoreError, Pass};

/// Generous linear cap; `auto_end` normally stops well before this.
const DEFAULT_MAX_INSNS: usize = 8192;

/// What to analyze.
#[derive(Clone, Copy, Debug)]
pub struct CfgInput {
    pub start: Va,
    /// Byte window to pull from the source (the function's max extent).
    pub max_bytes: usize,
    /// Stop at the detected function end (a terminator past all forward edges).
    pub auto_end: bool,
}

impl CfgInput {
    pub fn new(start: Va, max_bytes: usize) -> Self {
        CfgInput {
            start,
            max_bytes,
            auto_end: true,
        }
    }
}

/// The CFG + def-use artifact (`n0xis.ir.cfg.v1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CfgArtifact {
    pub start: Va,
    pub end: Va,
    /// How the graph's end was decided, in every graph: whether `end` is where
    /// the function ends or where reading it stopped ([`GraphEnd::is_cut`]).
    /// No default on reading it back: a kept graph from before the field is a
    /// miss, never a graph that ended by itself.
    pub end_by: GraphEnd,
    pub block_count: usize,
    pub insn_count: usize,
    pub blocks: Vec<CfgBlock>,
    pub callsites: Vec<Callsite>,
    /// Jump-table dispatches whose cases were resolved from memory (the
    /// live-source edge). Empty when the function has no recognized switch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<ResolvedSwitch>,
    /// What the prolog reveals about the stack frame (arch-recognized).
    pub frame: FrameInfo,
    pub stats: CfgStats,
}

impl CfgArtifact {
    /// An indirect jump this graph found no targets for: control goes where the function
    /// does not say, a tail call through a register or a computed goto. A jump table the
    /// graph resolved has its targets, and is not this. Whatever a caller may assume about
    /// what this function calls, clobbers or reads stops being closed here.
    pub fn leaves_by_an_unresolved_jump(&self) -> bool {
        self.unresolved_jumps().next().is_some()
    }

    /// The blocks that end in such a jump. **The one test of it**: what a body prints
    /// there, and whether it is a tail call through a pointer, start from this list.
    ///
    /// Where the unwinder may take control from a call before the jump is not where the
    /// jump goes: with that edge counted as one, a tail call at the end of a block that
    /// calls was not seen at all in a function that cleans up after itself.
    pub fn unresolved_jumps(&self) -> impl Iterator<Item = &CfgBlock> {
        self.blocks.iter().filter(|b| b.terminator == "ijmp" && b.successors.iter().all(|s| s.kind == EH_EDGE))
    }

    /// Whether each edge to a landing pad leaves from a call that may throw. A `__try` of
    /// Windows guards a range of code, and its edges leave the blocks that lie in it
    /// ([`ThrowingCalls`]): what is made of an edge that leaves from a call is not made of
    /// those, and such a function reads as it is written, its edges among the others.
    pub(crate) fn pads_are_entered_from_calls(&self) -> bool {
        let throws = |b: &&CfgBlock| b.successors.iter().any(|s| s.kind == EH_EDGE);
        self.blocks.iter().filter(throws).all(|b| b.insns.last().is_some_and(|i| i.flow == InsnKind::Call))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CfgStats {
    pub returns: usize,
    pub calls: usize,
    pub indirect_branches: usize,
    pub tail_calls: usize,
    /// Calls to a well-known noreturn import (`ExitProcess`, `abort`, …) —
    /// each one ends its block like a `ret` (terminator `"call-noreturn"`),
    /// since nothing after it is reachable (ROADMAP Phase 10, CFG fidelity).
    /// `#[serde(default)]` so a pre-existing `.n0x/ir-cache/*.json` entry
    /// (Phase 6) from before this field existed still deserializes (as `0`,
    /// same observable behavior as the old code) instead of erroring.
    #[serde(default)]
    pub noreturn_calls: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CfgBlock {
    pub id: usize,
    pub start: Va,
    pub end: Va,
    /// How the block leaves: `fall` / `jmp` / `cjmp` / `ijmp` / `ret` / `int` /
    /// `tail-call` / `call-noreturn` (a call to a well-known noreturn import —
    /// zero successors, nothing after it is reachable) / `trap` (an instruction
    /// the architecture says traps, [`n0xis_arch::Arch::is_trap`]: zero
    /// successors, and it does not come back).
    pub terminator: String,
    pub successors: Vec<Successor>,
    pub insns: Vec<IrInsn>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Successor {
    pub to: Va,
    pub kind: String,
    pub confidence: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IrInsn {
    pub va: Va,
    /// [`DecodedInsn::len`](n0xis_arch::DecodedInsn::len), as wide.
    pub len: u32,
    pub mnemonic: String,
    pub text: String,
    /// Flow classification (`seq` / `call` / `jump` / `cond_jump` / `ret` / …).
    pub flow: InsnKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Va>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub def_use: Vec<DefUse>,
    /// The instruction's condition when it executes conditionally (AArch32), e.g.
    /// `Some("eq")` — carried from the arch's stateful decode (a Thumb `IT`-block
    /// condition can't be re-derived from a standalone re-decode) so the lift
    /// reads it here. `None` for unconditional / other arches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cond: Option<String>,
    /// On a return, the argument bytes the callee pops (`ret 8` → `Some(8)`).
    /// Carried through from the decode because it is the only statement a
    /// stack-argument ABI makes about a function's arity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_adjust: Option<u16>,
}

/// A read of `reg` linked back to the instruction that last defined it in this
/// block (the local def-use chain).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DefUse {
    pub reg: String,
    pub def_index: usize,
    pub def_addr: Va,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Callsite {
    pub from: Va,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Va>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// For a call/tail-jump made *through* a memory slot (`call qword ptr
    /// [rip+disp]` — an import), the slot's address. The callee VA itself is
    /// unknowable statically (the loader fills the slot at run time), so
    /// `target` stays `None` while this pins down *which* pointer is called —
    /// which is what lets the renderer print the import's name instead of a
    /// raw dereference, and what an agent needs to correlate a callsite with
    /// a live IAT read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_slot: Option<Va>,
}

/// CFG construction pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct CfgPass;

impl Pass for CfgPass {
    type In = CfgInput;
    type Out = CfgArtifact;

    fn name(&self) -> &'static str {
        "ir.cfg"
    }

    fn run(&self, ctx: &Ctx, input: CfgInput) -> Result<CfgArtifact, CoreError> {
        self.build_graph(ctx, input)
    }
}

/// How the end of a graph [`CfgPass`] built was decided ([`CfgArtifact::end_by`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GraphEnd {
    /// An extent the image declares ended it (a symbol's size, an unwind
    /// entry), and all of it was read.
    Stated,
    /// The end heuristic decided it: a terminator no forward edge passes, a
    /// call that does not return, or the first byte that does not decode.
    Heuristic { by: crate::EndRule },
    /// Nothing states an end and the heuristic found none before the bytes the
    /// graph was built from ran out: `read` bytes from the start (the window
    /// asked for, or fewer where the readable bytes end sooner). The graph's
    /// `end` is where those bytes end, which says nothing about where the
    /// function does — on the rule-accuracy corpus 495 such ends were exactly
    /// the start plus the 4 KiB window, inside an instruction. `stated` is the
    /// extent the image claims where it claims one past what could be read
    /// (past the 1 MiB a stated extent is believed to, or past the readable
    /// bytes).
    BytesRanOut { read: usize, stated: Option<usize> },
    /// The decode stopped at its instruction limit before the bytes ended, and
    /// nothing ended the function before that: `read` bytes decoded. Only where
    /// no extent is stated, since a stated one is decoded to its end.
    InstructionCap { read: usize, stated: Option<usize> },
    /// The caller turned the end heuristic off: the whole window, by request.
    NotAsked,
}

impl GraphEnd {
    /// The graph stops where reading the function stopped, not where it ends:
    /// what is past `end` is unknown, and a body built on it must say so.
    pub fn is_cut(&self) -> bool {
        matches!(self, GraphEnd::BytesRanOut { .. } | GraphEnd::InstructionCap { .. })
    }

    /// Of a cut graph, the most a body built on it may claim to say: the share
    /// of the stated extent that was read, or one half where the image states
    /// none, since then nothing says how much is missing. `None` for a whole one.
    pub fn quality_cap(&self) -> Option<f32> {
        match *self {
            GraphEnd::BytesRanOut { read, stated: Some(s) } | GraphEnd::InstructionCap { read, stated: Some(s) } if s > 0 => Some((read as f32 / s as f32).min(1.0 - f32::EPSILON)),
            GraphEnd::BytesRanOut { .. } | GraphEnd::InstructionCap { .. } => Some(0.5),
            _ => None,
        }
    }

    /// Of a cut graph ending at `at`, where and why, in words: what a body built
    /// on it prints, before any number.
    pub fn cut_words(&self, at: Va) -> Option<String> {
        let stated = |s: Option<usize>| s.map(|s| format!(", of the {s} the image states")).unwrap_or_else(|| ", and the image states no end".to_string());
        match *self {
            GraphEnd::BytesRanOut { read, stated: s } => Some(format!("cut at {at}: {read} bytes read with no end in them{}; the function goes on", stated(s))),
            GraphEnd::InstructionCap { read, stated: s } => Some(format!("cut at {at}: the instruction limit reached after {read} bytes{}; the function goes on", stated(s))),
            _ => None,
        }
    }
}

/// Where and why a graph stops short of its function, as every answer built on
/// one states it: from [`CfgArtifact::end_by`] and nowhere else.
#[derive(Clone, Debug, Serialize)]
pub struct Cut {
    pub at: Va,
    pub end_by: GraphEnd,
    pub words: String,
}

impl CfgArtifact {
    /// Where and why this graph stops short of its function, or `None` where its
    /// end is the function's.
    pub fn cut(&self) -> Option<Cut> {
        self.end_by.cut_words(self.end).map(|words| Cut { at: self.end, end_by: self.end_by, words })
    }
}

impl CfgPass {
    /// [`Pass::run`]. How the end was decided is part of the graph
    /// ([`CfgArtifact::end_by`]). It was once kept out, so that the graph's
    /// shape on disk and in `ir cfg` stayed the same, and returned beside it to
    /// `n0xis why` alone; every other answer then read a graph cut at the window
    /// as a whole function, at quality 1.0 and with no return, which is the
    /// false claim an audit of the commands found in five of them.
    fn build_graph(&self, ctx: &Ctx, input: CfgInput) -> Result<CfgArtifact, CoreError> {
        // The declared extent is a **fact** about the function; `max_bytes` is a
        // budget for guessing when there is none. Reading only the budget and
        // then discarding a declared end that fell outside it is the worst of
        // both: `QPageSize::name` is 5 102 bytes by both `st_size` and its FDE,
        // and came back as 99 — the heuristic cut at the first indirect jump —
        // taking its 119 switch cases out of the function with it. 334 of one
        // Qt build's 15 467 declared functions are longer than the default
        // window, and every one of them was reshaped this way.
        let declared = declared_extent(ctx, input.start);
        let stated_len = declared.map(|e| e.saturating_sub(input.start.0));
        let want = match stated_len {
            // A length read out of an image is never trusted to size a read —
            // the ceiling is what a function could plausibly be, not what the
            // bytes claim.
            Some(n) => input.max_bytes.max((n as usize).min(MAX_DECLARED_EXTENT)),
            None => input.max_bytes,
        };
        let bytes = ctx.source.read(input.start, want)?;
        let end_cap = input.start.0 + bytes.len() as u64;
        // A stated extent is decoded to its end: an instruction is at least a
        // byte, so as many instructions as bytes, within the ceiling above. It
        // was 8 192 for every function, and one of 0xf38c bytes stopped at
        // 0xf434 by its own symbol table, as a whole body. Without a stated
        // extent the limit stays, and where it binds the graph says so.
        let limit = if stated_len.is_some() { bytes.len().max(DEFAULT_MAX_INSNS) } else { DEFAULT_MAX_INSNS };
        // An authoritative extent beats the heuristic outright. Two sources
        // state one, and both are read here: the linker's `st_size` on a
        // symbolized ELF (and a PE's `.pdata`, which `symbol_size` reports),
        // and the unwind tables via `Ctx::functions` — `.eh_frame` FDEs or the
        // same `.pdata`. The second matters because a stripped or
        // partially-symbolized image still carries unwind information: on one
        // Qt build `.eh_frame` states an extent for 15 467 functions where the
        // symbol table speaks for 7 105, and the two agree on every function
        // where both do. Without it the heuristic ran on the difference and
        // stretched an 82-byte function to the whole 32 KB decode window.
        //
        // This fixes BOTH failure directions the heuristic has — over-extending
        // past a `call __stack_chk_fail` into the next function, and stopping
        // short of an exception landing pad that no control-flow edge reaches.
        // With neither source the heuristic is unchanged.
        let stated_end = declared.filter(|e| *e <= end_cap);
        let (instrs, how) = match (input.auto_end, stated_end) {
            (true, Some(end)) => (decode_to_stated_end(ctx, &bytes, input.start, end, limit), GraphEnd::Stated),
            (true, None) => {
                // The heuristic reads the whole window: every direct branch in
                // it, the later ones too, decides where the function ends
                // (`truncate_to_function`), so nothing past a cut may go
                // undecoded here.
                let all = decode_stream(ctx, &bytes, input.start, limit);
                let decoded_to = all.last().map_or(input.start.0, |l| l.va.0 + u64::from(l.len));
                let read = decoded_to.saturating_sub(input.start.0) as usize;
                let ran_out = decoded_to >= end_cap;
                let limited = all.len() >= limit && input.start.0 + (read as u64) < end_cap;
                // What the image claims, where it claims more than could be read.
                let beyond = stated_len.filter(|n| *n as usize > bytes.len()).map(|n| n as usize);
                // The heuristic raises the function's end for every **direct**
                // forward branch it sees. A jump-table case target is not a
                // direct branch, so a case body emitted after the default's
                // `ret` — which is where gcc routinely puts one — fell outside
                // the function, and the resolver then dropped that case for not
                // landing on an instruction of this function. A switch silently
                // short one case is *missing control flow*, which is the CFG's
                // worst failure and the one thing downstream cannot detect.
                //
                // So: truncate, resolve whatever switches are now in view, and
                // if any of their cases lie beyond the cut, truncate again with
                // that as a floor. It only ever **extends**, only on a switch
                // whose case count a guard bounds — the same evidence the CFG
                // already trusts to create the edges — and only within the
                // analysis window. Bounded to three rounds; one is enough on
                // every corpus here, and an unbounded loop over a heuristic is
                // how a function grows to fill a 32 KB window.
                let mut floor = input.start.0;
                let (mut instrs, mut ended) = truncate_to_function(ctx, &all, input.start.0, end_cap, floor);
                for _ in 0..3 {
                    let reach = switch_case_reach(ctx, &instrs, input.start.0, end_cap);
                    if reach <= floor {
                        break;
                    }
                    floor = reach;
                    (instrs, ended) = truncate_to_function(ctx, &all, input.start.0, end_cap, floor);
                }
                // No terminator ended it, and the decode reached the end of
                // the bytes: the graph stops because they did. (A decode that
                // stopped earlier, on bytes that do not decode, is the
                // heuristic's end, as it always was.)
                let how = match ended {
                    Some(by) => GraphEnd::Heuristic { by },
                    None if ran_out && !limited => GraphEnd::BytesRanOut { read: bytes.len(), stated: beyond },
                    None if limited => GraphEnd::InstructionCap { read, stated: beyond },
                    None => GraphEnd::Heuristic { by: crate::EndRule::Undecodable },
                };
                (instrs, how)
            }
            (false, _) => (decode_stream(ctx, &bytes, input.start, limit), GraphEnd::NotAsked),
        };

        // The parts of this function placed elsewhere and entered by its jumps. Their
        // addresses are unrelated to the primary range's, routinely *below* it, so the
        // forward decode window never sees them, and a branch into one would leave the
        // function: a dispatch block's conditional branch with no successor in it.
        let instrs = fold_parts_entered(ctx, input.start, instrs);
        // And every part the unwind table states for it apart from its first
        // range: the same shape, stated by the image rather than recognized by
        // a name, so it needs no symbol table.
        let instrs = fold_detached_parts(ctx, input.start, instrs);

        build(ctx, &instrs, input.start, how)
    }
}

/// Of a function whose end the image states (`end`, inside `bytes`), every
/// instruction that starts before that end, the one that starts before it and
/// runs past it included — exactly what decoding the whole of `bytes` and
/// keeping those gives — decoded no further than they are kept.
///
/// The whole window was decoded and then cut: `bytes` is at least the default
/// window, so on a .NET image 20 000 functions with a stated end decoded 1 306
/// instructions each to keep 33, and on an ELF 1 101 to keep 158, for every
/// answer built on a graph (decompilation, `ir build`, `why`).
///
/// Why the shorter decode is the same: every decoder here walks forward one
/// instruction at a time, reads no byte past an instruction it emits as valid,
/// and emits one that needs bytes past those it was handed invalid or not at
/// all. So of a decode of the first `cut` bytes, each instruction up to the
/// last valid one is what the whole decode has there, and once the last one
/// kept is valid and reaches the end, whatever the whole decode has after it
/// starts at or past the end and is not kept. Otherwise — the end falls inside an instruction, the last one kept
/// does not decode, or the stream stopped short of the end — a wider cut is
/// tried: [`SWEEP_OVERLAP`](crate::sweep::SWEEP_OVERLAP) bytes past the end,
/// which holds any x86 or ARM instruction that starts before it, and then the
/// whole window, which is the old decode itself.
fn decode_to_stated_end(ctx: &Ctx, bytes: &[u8], start: Va, end: u64, limit: usize) -> Vec<DecodedInsn> {
    let keep = |cut: usize| -> Vec<DecodedInsn> {
        decode_stream(ctx, &bytes[..cut], start, limit).into_iter().take_while(|i| i.va.0 < end).collect()
    };
    let stated = end.saturating_sub(start.0) as usize;
    for cut in [stated, stated.saturating_add(crate::sweep::SWEEP_OVERLAP as usize)] {
        if cut >= bytes.len() {
            break;
        }
        let kept = keep(cut);
        if kept.last().is_some_and(|l| l.kind != InsnKind::Invalid && l.va.0 + u64::from(l.len) >= end) {
            return kept;
        }
    }
    keep(bytes.len())
}

/// Every decode a graph makes, so that a test can count what building one
/// cost: decoding is that cost, and nothing in the graph shows it.
fn decode_stream(ctx: &Ctx, bytes: &[u8], va: Va, max: usize) -> Vec<DecodedInsn> {
    let out = ctx.arch.decode_stream(bytes, va, max);
    #[cfg(test)]
    tests::DECODED.with(|n| n.set(n.get() + out.len()));
    out
}

/// Fold in the parts the compiler split out of the function at `start` and placed elsewhere,
/// so `build` sees one **discontiguous** function rather than a jump out of it.
///
/// gcc's `-freorder-blocks-and-partition` (default at `-O2`) moves a function's unlikely
/// blocks, a switch's default case, an error path, what a `catch` does, away from it. A part
/// is reached by a jump of its function, or by an exception, and by nothing else
/// ([`part_entered_at`]). Each is decoded to its stated end and appended after the primary
/// range, keeping the entry, the instruction at `start`, first, which the whole stack
/// downstream requires (the entry is block index 0 and id 0).
fn fold_parts_entered(ctx: &Ctx, start: Va, mut instrs: Vec<DecodedInsn>) -> Vec<DecodedInsn> {
    // Code asked about from its middle is no function, and has no parts.
    let stated = ctx.function_holding(start);
    if stated.is_some_and(|f| f.start != start) {
        return instrs;
    }
    let parent = ctx.symbols.and_then(|s| s.symbol_at(start)).map(|s| s.name).filter(|n| !n.is_empty());
    // The table of the context is the one of the function asked about. For one it calls,
    // read in the same context, none of the ranges is its own.
    let extent = start.0..instrs.last().map_or(start.0, |i| i.va.0 + u64::from(i.len));
    let of_this = |va: Va| extent.contains(&va.0) || stated.is_some_and(|f| f.holds(va));
    let own = ctx.eh.unwrap_or(&[]).iter().filter(|r| r.entered == crate::PadEntry::WithTheException && of_this(r.try_start));
    let of_pads: Vec<(Va, u64)> = own
        .map(|r| r.landing_pad)
        .filter_map(|pad| ctx.function_holding(pad))
        .filter(|f| f.start != start && f.start < f.end)
        .map(|f| (f.start, f.end.0 - f.start.0))
        .collect();

    // Addresses already decoded, or found to begin no part: each is looked at once, and a
    // branch back into the primary range is not mistaken for a new part.
    let mut seen: BTreeSet<u64> = instrs.iter().map(|i| i.va.0).collect();
    let mut from = 0;
    let mut parts = of_pads;
    // A part can jump into another, so what a part brings is looked at too.
    loop {
        let jumps = instrs[from..].iter().filter(|i| matches!(i.kind, InsnKind::Jump | InsnKind::CondJump)).filter_map(|i| i.target);
        parts.extend(jumps.filter(|t| !seen.contains(&t.0)).filter_map(|t| part_entered_at(ctx, parent.as_deref(), t, (start, &seen))));
        from = instrs.len();
        for (at, size) in std::mem::take(&mut parts) {
            // Never size a read from a stated length unbounded (the OOM rule).
            let Ok(bytes) = ctx.source.read(at, (size as usize).min(MAX_DECLARED_EXTENT)) else { continue };
            if seen.contains(&at.0) {
                continue;
            }
            let end = at.0 + bytes.len() as u64;
            let part = decode_stream(ctx, &bytes, at, bytes.len().max(DEFAULT_MAX_INSNS));
            instrs.extend(part.into_iter().filter(|i| i.va.0 < end && seen.insert(i.va.0)));
        }
        if instrs.len() == from {
            return instrs;
        }
    }
}

/// The part of the function `of` (its entry, and the addresses of its instructions) that a
/// jump of it to `at` enters, as its first address and length, where `at` is in one:
/// - the unwind table states a frame at the part's first instruction, which nothing there
///   has made ([`crate::StatedFunction::is_a_part`]);
/// - or the code the table states there jumps back into the function, past its entry;
/// - or a symbol names it so, `<parent>.cold` or `<parent>.cold.N` (gcc numbers them when a
///   function is split more than once).
///
/// Without any of them it cannot be told from a function of its own, and the jump stands as
/// one that leaves: a part entered before the function has made a frame, that never comes
/// back, in an image without names.
fn part_entered_at(ctx: &Ctx, parent: Option<&str>, at: Va, of: (Va, &BTreeSet<u64>)) -> Option<(Va, u64)> {
    if let Some(f) = ctx.function_holding(at).filter(|f| f.start != of.0) {
        let size = f.end.0.saturating_sub(f.start.0);
        if size > 0 && (f.is_a_part() || comes_back(ctx, f.start, size, of)) {
            return Some((f.start, size));
        }
    }
    let syms = ctx.symbols?;
    let name = syms.symbol_at(at).filter(|s| s.va == at)?.name;
    let of_parent = name.strip_prefix(parent?)?.strip_prefix(".cold")?;
    // One with no stated extent cannot be bounded: the jump stays as it was.
    let size = if of_parent.is_empty() || of_parent.starts_with('.') { syms.symbol_size(at)? } else { 0 };
    (size > 0).then_some((at, size))
}

/// Whether the code of `size` bytes at `part` jumps to an instruction of the function `of`
/// that is not its entry.
fn comes_back(ctx: &Ctx, part: Va, size: u64, (entry, instrs): (Va, &BTreeSet<u64>)) -> bool {
    let Ok(bytes) = ctx.source.read(part, (size as usize).min(MAX_DECLARED_EXTENT)) else { return false };
    let decoded = decode_stream(ctx, &bytes, part, bytes.len().max(DEFAULT_MAX_INSNS));
    let mut jumps = decoded.iter().filter(|i| matches!(i.kind, InsnKind::Jump | InsnKind::CondJump)).filter_map(|i| i.target);
    jumps.any(|t| t != entry && instrs.contains(&t.0))
}

/// Fold in every part of the function at `start` that the image's unwind table
/// states apart from its first range ([`crate::StatedFunction::detached`]): an
/// x64 continuation entry placed elsewhere, chained back to this function's
/// first entry. A jump into one is a branch inside this function, not a tail
/// call, and the body goes on there; without it the graph stopped at the jump.
///
/// Every part is decoded to its stated end (within the same ceiling as any
/// stated extent) and appended after what is already there, the entry staying
/// first. A part some instruction already covers (a `--size` window that
/// reaches it) is not decoded twice.
fn fold_detached_parts(ctx: &Ctx, start: Va, mut instrs: Vec<DecodedInsn>) -> Vec<DecodedInsn> {
    let Some(stated) = ctx.functions else { return instrs };
    let from = stated.extents.partition_point(|f| f.start < start);
    let parts: Vec<n0xis_sources::FunctionPart> =
        stated.extents[from..].iter().take_while(|f| f.start == start).flat_map(|f| f.detached().iter().copied()).collect();
    if parts.is_empty() {
        return instrs;
    }
    let mut present: std::collections::BTreeSet<u64> = instrs.iter().map(|i| i.va.0).collect();
    for p in parts {
        if present.contains(&p.start.0) {
            continue;
        }
        let cap = (p.end.0.saturating_sub(p.start.0) as usize).min(MAX_DECLARED_EXTENT);
        let Ok(bytes) = ctx.source.read(p.start, cap) else { continue };
        let end = p.start.0 + bytes.len() as u64;
        for c in decode_stream(ctx, &bytes, p.start, bytes.len().max(DEFAULT_MAX_INSNS)) {
            if c.va.0 < end && present.insert(c.va.0) {
                instrs.push(c);
            }
        }
    }
    instrs
}

/// Resolve the symbolic name of a branch/call target: a direct near-branch
/// operand first, falling back to the RIP-relative memory operand (an IAT
/// slot — the shape of `call qword ptr [rip+disp]` to an import, and of an
/// import thunk's `jmp`). Without the fallback the overwhelming majority of
/// real import calls resolve no name at all, silently defeating both noreturn
/// detection and thunk tail-call recognition. Single source of truth: used by
/// both the function-end heuristic and CFG construction.
/// The import a **thunk** forwards to.
///
/// A linker does not always let a call reach an IAT slot directly: it emits a
/// six-byte stub, `jmp qword ptr [rip+disp]`, and every caller calls the stub.
/// Both existing sources miss it — the stub has no symbol of its own, and the
/// *caller's* instruction is a plain direct call with no RIP operand — so the
/// callee came back as `sub_XXXX` and everything keyed on the name went blind.
///
/// Measured on a real C++ DLL: the whole-program noreturn fixpoint proved
/// **2** functions of 1 398, against 12 an independent function table finds.
/// The ten it missed are `_Xbad_alloc`, `_Xlength_error`, `terminate` and
/// their siblings — every one of which ends in a call to the
/// `_CxxThrowException` *stub*, whose name it could not see.
///
/// One decode of the target, and only for a call whose callee is otherwise
/// nameless.
pub(crate) fn thunk_import(ctx: &Ctx, target: Va) -> Option<n0xis_contracts::Symbol> {
    thunk_import_slot(ctx, target).map(|(_, sym)| sym)
}

/// [`thunk_import`], with the slot the stub jumps through.
fn thunk_import_slot(ctx: &Ctx, target: Va) -> Option<(Va, n0xis_contracts::Symbol)> {
    let bytes = ctx.source.read(target, 16).ok()?;
    let ins = ctx.arch.decode(&bytes, target).ok()?;
    if ins.kind != InsnKind::Jump || ins.target.is_some() {
        return None;
    }
    let slot = memory_slot(ctx.arch, &ins)?;
    ctx.symbols.and_then(|s| s.iat_slot(slot)).map(|sym| (slot, sym))
}

/// The symbol on a function **entry**, including the import an entry that is
/// only an import stub stands for.
///
/// One answer, so two commands cannot give an address two names. `function
/// discover`, `function summary` and `xref` each resolved this themselves, and
/// none of them knew about stubs — so a call to `_CxxThrowException` printed
/// the import's name while the function at that very address listed as
/// `sub_180049BFC`.
pub(crate) fn symbol_on_entry(ctx: &Ctx, va: Va) -> Option<n0xis_contracts::Symbol> {
    entry_symbol(ctx, va).map(|(sym, _)| sym)
}

/// [`symbol_on_entry`], with which of its two rules answered — what `n0xis why`
/// reports as the name's source, read from the rule rather than re-derived.
pub(crate) fn entry_symbol(ctx: &Ctx, va: Va) -> Option<(n0xis_contracts::Symbol, crate::NameFrom)> {
    match ctx.symbols.and_then(|s| s.symbol_at(va)).filter(|sym| sym.va == va) {
        Some(sym) => Some((sym, crate::NameFrom::Symbol)),
        None => thunk_import_slot(ctx, va).map(|(slot, sym)| (sym, crate::NameFrom::Import { slot })),
    }
}

fn resolved_target_name(ctx: &Ctx, ins: &DecodedInsn) -> Option<String> {
    ins.target
        .and_then(|t| ctx.symbols.and_then(|s| s.symbol_at(t)))
        .or_else(|| memory_slot(ctx.arch, ins).and_then(|t| ctx.symbols.and_then(|s| s.iat_slot(t))))
        .or_else(|| ins.target.and_then(|t| thunk_import(ctx, t)))
        // A PLT stub of a function this image defines: `.rela.plt` binds its slot to that
        // function, so it is called by that name. One C image calls its own exports this
        // way, and 1 190 of 1 550 calls there printed `sub_8BD0` for `luaL_checktype`.
        .or_else(|| ins.target.and_then(|t| ctx.symbols.and_then(|s| s.thunk_to(t))).and_then(|def| symbol_on_entry(ctx, def)))
        // A slot that holds a known address of this image: the function at that
        // address, named as its entry is everywhere else, or nothing. Never the
        // nearest symbol below: the word names a function, not a place in one.
        .or_else(|| slot_callee(ctx, ins).and_then(|t| symbol_on_entry(ctx, t)))
        // A function *defined in this image* — however we learned its name (an
        // export table, an ELF `.symtab`, a signature match) — is called by its
        // bare name: `crc32_z`, not `libz.so!crc32_z`. The `module!` prefix exists
        // only to route a cross-module **import** (`kernel32!CreateFileW`,
        // `MSVCP140.dll!?sputc@…`) through the demangler and keep it
        // identifier-safe, so it belongs to imports alone.
        .map(|sym| match sym.kind {
            SymKind::Import => format!("{}!{}", sym.module, sym.name),
            _ => sym.name,
        })
}

/// The memory slot a call/branch goes *through*, for the indirect-through-
/// memory shape: `call`/`jmp qword ptr [rip+disp]` on x64, and an absolute
/// operand, `jmp dword ptr [0x40724c]`, which is how a 32-bit machine names one.
/// `None` for a direct branch — there the callee address is the operand itself,
/// in `target`.
///
/// The absolute form was not read: a PE32 import thunk and an i386 PLT stub of a
/// fixed image are that form, so every call to `exit` or `abort` there went
/// through a stub with no name, and `returns: true` was said of functions that
/// end in one (audit 2026-11-06, row 7).
pub(crate) fn memory_slot(arch: &dyn n0xis_arch::Arch, ins: &DecodedInsn) -> Option<Va> {
    if ins.target.is_some() {
        return None;
    }
    if ins.rip_target.is_some() {
        return ins.rip_target;
    }
    if !matches!(ins.kind, InsnKind::Call | InsnKind::Jump) {
        return None;
    }
    match arch.stated_addresses(&ins.bare()).as_slice() {
        [slot] => Some(*slot),
        _ => None,
    }
}

/// The function a `call` or `jmp` through a memory slot goes to, where the slot
/// is known ([`n0xis_sources::SymbolProvider::slot_target`]): Rust calls almost
/// everything through one, panics included, and a call nothing resolves has no
/// name and is invisible to the whole-program fixpoint.
fn slot_callee(ctx: &Ctx, ins: &DecodedInsn) -> Option<Va> {
    ctx.symbols?.slot_target(memory_slot(ctx.arch, ins)?)
}

/// Why a call does not come back. A rule that needs no name is what a stripped
/// image has, which calls its panics through slots with nothing to say what they
/// are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallEnds {
    /// A well-known noreturn import (`ExitProcess`, `abort`, …), by name.
    Named,
    /// One of N0xis's *own* discovered functions the whole-program fixpoint
    /// ([`crate::NoReturnPropagatePass`]) proved noreturn, by address through
    /// `ctx.noreturn`: what lets a custom `FatalError`/`Assert` wrapper — a
    /// `sub_XXXX`, not a named import — prune a caller's dead fall-through
    /// (ROADMAP Phase 10, priority 0).
    Proven,
    /// The trap a compiler writes where control cannot arrive, kept in the
    /// function.
    BeforeTrap,
    /// Filler, outside the function.
    BeforeFiller,
}

impl CallEnds {
    fn rule(self) -> crate::EndRule {
        match self {
            CallEnds::Named => crate::EndRule::CallNamedNoReturn,
            CallEnds::Proven => crate::EndRule::CallProvenNoReturn,
            CallEnds::BeforeTrap => crate::EndRule::CallBeforeTrap,
            CallEnds::BeforeFiller => crate::EndRule::CallBeforeFiller,
        }
    }
}

/// Does this call come back? `after` is what the caller decoded after it (read
/// again from the image where it stops), and `goes_on_at` says whether the
/// function the caller has in hand is known to go on at an address. Both end the
/// block (and, for [`truncate_to_function`], the function).
fn noreturn_call(ctx: &Ctx, ins: &DecodedInsn, after: &[DecodedInsn], goes_on_at: &dyn Fn(u64) -> bool) -> Option<CallEnds> {
    if ins.kind != InsnKind::Call {
        return None;
    }
    let by_name = resolved_target_name(ctx, ins)
        .as_deref()
        .and_then(|n| n.rsplit('!').next())
        .is_some_and(crate::noreturn::is_known_noreturn);
    if by_name {
        return Some(CallEnds::Named);
    }
    if matches!((ctx.noreturn, ins.target.or_else(|| slot_callee(ctx, ins))), (Some(set), Some(t)) if set.contains(&t)) {
        return Some(CallEnds::Proven);
    }
    if ctx.noreturn_on_demand && ins.target.or_else(|| slot_callee(ctx, ins)).is_some_and(|t| crate::callee::never_returns(ctx, t)) {
        return Some(CallEnds::Proven);
    }
    what_follows_the_call(ctx, ins.va.0 + u64::from(ins.len), after, goes_on_at)
}

/// The instruction at `at`, from the image: where the caller's stream stopped, or
/// (a folded `.cold` partition) goes somewhere else.
fn decode_at(ctx: &Ctx, at: u64) -> Option<DecodedInsn> {
    ctx.arch.decode(&ctx.source.read(Va(at), 16).ok()?, Va(at)).ok()
}

/// Does the function stop at the trap ending `at`? A trap ends the block always,
/// and the function only where filler comes next. What else comes next is a
/// landing pad, which only the unwinder reaches, or the next block of the same
/// function: on the first Rust images with no unwind table, 41 of 41 ends cut with
/// plain code after the trap were short, and 35 of 35 with `int3` after it exact.
/// Nothing following it (the bytes end) is the end as well.
fn function_stops_at_trap(ctx: &Ctx, at: u64, next: Option<&DecodedInsn>) -> bool {
    match next.filter(|i| i.va.0 == at).cloned().or_else(|| decode_at(ctx, at)) {
        Some(ins) => ctx.arch.is_padding(&ins),
        None => true,
    }
}

/// The address filler reaches is at least this aligned, on every machine here:
/// `.p2align 3` and up. `call f; int3; mov …` with `int3` a breakpoint a person
/// wrote is the case this tells apart from filler, and it costs the ends where
/// filler stops short of it: 51 of 21 550 `call; int3` on the Rust corpus.
const FILLER_REACHES: u64 = 8;

/// Filler longer than this is not looked through: no alignment here asks for it.
const LONGEST_FILLER: u64 = 256;

/// Filler that does nothing and reaches further than this is an alignment a
/// person asked for inside a function (zstd's `__asm__(".p2align 6")` before a hot
/// loop, whose jump back is past the window here), not a function's.
const LONGEST_RUN_THROUGH_FILLER: u64 = 15;

/// What follows a call says it does not return, on any stripped image, in any
/// language: a compiler puts a trap or filler after a call that does not come
/// back, and no trap in the normal flow.
///
/// A trap, and filler that traps (`int3`), need no more than that. Filler that
/// does nothing is run if control reaches it, and three things put it after a
/// call that returns; each has real code behind it (`docs/design/RUST.md`):
///
/// - An aligned loop head or join: something jumps to where the filler ends
///   (`je F; call release; nop…; F:`, and `call init; nop…; F: … jne F`). Not
///   cured by asking only for a later jump: `je F` before the call is as common.
/// - Code nothing jumps to directly, with the function going on past it: a case of
///   a jump table, or a block clang aligns before a loop. So in a graph, whose
///   instructions say where the function goes on, a call filler follows ends a
///   block only if its function holds nothing at the end of the filler. A noreturn
///   call in mid-function with this filler keeps its false path: 9 of 3 916 such
///   calls on the corpora were in mid-function, and the two read by hand return.
/// - Statements of gcc `-O0`, `call f; nop; nop; nop; leave`: one-byte `nop`s in a
///   row are what a compiler writes as code, and no assembler fills with them on
///   a machine that has longer ones.
/// - The same, landing on an aligned address by chance: the alignment asked of
///   filler is what rules most of it out. A single unit of `nop` anywhere, and
///   two, are this shape too. (MSVC's `call f; nop` after a call in a `try` should
///   be, from what is documented of it: no image of MSVC's was measured here.)
/// - An alignment asked for by hand before a hot loop ([`LONGEST_RUN_THROUGH_FILLER`]).
fn what_follows_the_call(ctx: &Ctx, end: u64, after: &[DecodedInsn], goes_on_at: &dyn Fn(u64) -> bool) -> Option<CallEnds> {
    let mut decoded = after.iter();
    let mut next_at = |at: u64| -> Option<DecodedInsn> {
        match decoded.next() {
            Some(ins) if ins.va.0 == at => Some(ins.clone()),
            _ => {
                decoded = [].iter();
                decode_at(ctx, at)
            }
        }
    };
    let first = next_at(end)?;
    if ctx.arch.is_trap(&first) {
        return Some(CallEnds::BeforeTrap);
    }
    if !ctx.arch.is_padding(&first) {
        return None;
    }
    let traps = first.kind == InsnKind::Int;
    let step = ctx.arch.resync_step(&[]).get() as u64;
    let mut at = end + u64::from(first.len);
    let mut longest = first.len;
    while let Some(ins) = next_at(at).filter(|i| ctx.arch.is_padding(i)) {
        at += u64::from(ins.len);
        longest = longest.max(ins.len);
        if at - end > LONGEST_FILLER {
            return None;
        }
    }
    if !at.is_multiple_of(FILLER_REACHES) {
        return None;
    }
    if traps {
        return Some(CallEnds::BeforeFiller);
    }
    let fill = at - end;
    (fill > 2 * step && fill <= LONGEST_RUN_THROUGH_FILLER && longest > 1 && !goes_on_at(at)).then_some(CallEnds::BeforeFiller)
}

/// Cut the linear stream at the detected function end. Ported from v0
/// `decode_linear`'s auto-end heuristic: track the furthest forward in-range
/// edge; a terminator whose fallthrough passes it ends the function.
///
/// [`noreturn_call`] reports a call that never comes back (`ExitProcess`,
/// `abort`, …). Such a call ends the function exactly like a `ret` when no
/// forward edge reaches past it — without it the heuristic walks straight
/// into the padding/next function after a `call ExitProcess` (ROADMAP Phase
/// 10, priority 0: the follow-on the per-block CFG fix deliberately left).
/// Whether an instruction of this kind ends a block, so the next starts one.
pub(crate) fn ends_block(kind: InsnKind) -> bool {
    matches!(kind, InsnKind::CondJump | InsnKind::Jump | InsnKind::Ret | InsnKind::Int)
}

/// How far any **resolved, guard-bounded** jump table in `instrs` reaches.
///
/// Only a switch whose case count a guard bounds counts: an unbounded probe
/// walks off the end of its own table into the neighbouring one, whose entries
/// are code addresses too and so pass every check — 229 cases where the guard
/// says 29, on one real function. The bound is what makes this evidence rather
/// than a guess, and it is the same evidence the CFG uses for the edges.
fn switch_case_reach(ctx: &Ctx, instrs: &[DecodedInsn], start: u64, end_cap: u64) -> u64 {
    let mut dispatches = Vec::new();
    let by_the_ways = std::cell::LazyCell::new(|| crate::switch::by_the_ways(ctx, instrs));
    for (idx, ins) in instrs.iter().enumerate() {
        if ins.kind != InsnKind::Jump || ins.target.is_some() {
            continue;
        }
        // Where the dispatching block begins, approximately: after the last
        // instruction that ends a block. The detector reads the guard from
        // *before* that point, so offering the wrong boundary costs a bound and
        // therefore costs the extension — it cannot invent one.
        let block_start = instrs[..idx]
            .iter()
            .rposition(|i| {
                matches!(
                    i.kind,
                    InsnKind::CondJump | InsnKind::Jump | InsnKind::Ret | InsnKind::Int | InsnKind::Call
                )
            })
            .map(|p| p + 1)
            .unwrap_or(0);
        if let Some(d) = Dispatch::at(ctx, &instrs[..=idx], block_start, || by_the_ways.get(&ins.va.0).cloned()) {
            dispatches.push(d);
        }
    }
    // Where each table ends is where another the window takes begins.
    let bases = TableBases::for_graph(ctx, instrs, dispatches.iter().map(|d| &d.disp));
    let starts = crate::switch::Starts::default();
    let mut furthest = start;
    for d in &dispatches {
        let r = d.resolve(ctx, &bases, &starts);
        if !r.resolved || r.bound().is_none() {
            continue;
        }
        for c in &r.cases {
            if c.0 >= start && c.0 < end_cap && c.0 > furthest {
                furthest = c.0;
            }
        }
    }
    furthest
}

/// Returns the instructions kept, and the rule that ended them (`None`: nothing
/// did, and every instruction decoded is kept).
fn truncate_to_function(ctx: &Ctx, all: &[DecodedInsn], start: u64, end_cap: u64, floor: u64) -> (Vec<DecodedInsn>, Option<crate::EndRule>) {
    let mut max_forward_leader = start.max(floor);
    let mut cut = None;
    // Every direct branch in the window, the later ones too: a loop's jump back
    // to where filler ends comes after the call it would be read past.
    let jumps: BTreeSet<u64> = all
        .iter()
        .filter(|i| matches!(i.kind, InsnKind::Jump | InsnKind::CondJump))
        .filter_map(|i| i.target.map(|t| t.0))
        .collect();
    for (idx, ins) in all.iter().enumerate() {
        let next = ins.va.0 + ins.len as u64;
        let tgt = ins.target.map(|v| v.0).unwrap_or(0);
        let in_range = tgt != 0 && tgt >= start && tgt < end_cap;
        match ins.kind {
            InsnKind::CondJump if in_range && tgt > max_forward_leader => {
                max_forward_leader = tgt;
            }
            InsnKind::Jump => {
                let tail = !in_range;
                if !tail && tgt > max_forward_leader {
                    max_forward_leader = tgt;
                }
                if tail && next > max_forward_leader {
                    cut = Some((idx + 1, crate::EndRule::Terminator));
                    break;
                }
                if !tail && tgt < next && next > max_forward_leader {
                    cut = Some((idx + 1, crate::EndRule::Terminator));
                    break;
                }
            }
            // A trap ends its block always, and the function only where filler
            // follows it: cut at every `ud2`, a Rust function with no unwind
            // table loses the landing pad after it. Before the `int` below: `int
            // 0x29` is a trap, and follows the trap's rule.
            _ if ctx.arch.is_trap(ins) => {
                if next > max_forward_leader && function_stops_at_trap(ctx, next, all.get(idx + 1)) {
                    cut = Some((idx + 1, crate::EndRule::Terminator));
                    break;
                }
            }
            InsnKind::Ret | InsnKind::Int if next > max_forward_leader => {
                cut = Some((idx + 1, crate::EndRule::Terminator));
                break;
            }
            InsnKind::Call if next > max_forward_leader => {
                match noreturn_call(ctx, ins, &all[idx + 1..], &|at| jumps.contains(&at)) {
                    Some(CallEnds::BeforeTrap) => {
                        // The trap is the compiler's, and belongs to the function;
                        // a stream that stops before it holds no more to keep.
                        let trap_end = all.get(idx + 1).map(|t| t.va.0 + u64::from(t.len));
                        if trap_end.is_none_or(|at| function_stops_at_trap(ctx, at, all.get(idx + 2))) {
                            cut = Some(((idx + 2).min(all.len()), crate::EndRule::CallBeforeTrap));
                            break;
                        }
                    }
                    Some(ends) => {
                        cut = Some((idx + 1, ends.rule()));
                        break;
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }
    match cut {
        Some((keep, by)) => (all[..keep].to_vec(), Some(by)),
        None => (all.to_vec(), None),
    }
}

/// Largest declared extent this will read for one function. A length that comes
/// out of an image never sizes a read unbounded (the OOM rule); no real
/// function approaches this, and one that claims to is not believed.
const MAX_DECLARED_EXTENT: usize = 1 << 20;

/// The exclusive end the image itself declares for the function at `start`, from
/// either source that states one: the linker's `st_size` (and a PE's `.pdata`,
/// which `symbol_size` reports), or the unwind tables via [`Ctx::functions`].
///
/// The second matters because a stripped or partially-symbolized image still
/// carries unwind information: on one Qt build `.eh_frame` states an extent for
/// 15 467 functions where the symbol table speaks for 7 105, and the two agree
/// on every function where both do.
fn declared_extent(ctx: &Ctx, start: Va) -> Option<u64> {
    if let Some(end) = ctx.symbols.and_then(|s| s.symbol_size(start)).and_then(|n| start.0.checked_add(n))
        && end > start.0
    {
        return Some(end);
    }
    // Sorted by start (see `Ctx::functions`), so this is a lookup, not a walk:
    // a linear scan would be 15 467 comparisons per function on a Qt-sized image.
    let f = ctx.functions?.extents;
    let i = f.binary_search_by(|f| f.start.0.cmp(&start.0)).ok()?;
    Some(f[i].end.0).filter(|e| *e > start.0)
}

fn compute_leaders(instrs: &[DecodedInsn], valid: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut leaders = BTreeSet::new();
    if let Some(first) = instrs.first() {
        leaders.insert(first.va.0);
    }
    for ins in instrs {
        if matches!(
            ins.kind,
            InsnKind::CondJump | InsnKind::Jump | InsnKind::Ret | InsnKind::Int
        ) {
            let next = ins.va.0 + ins.len as u64;
            if valid.contains(&next) {
                leaders.insert(next);
            }
            if let Some(t) = ins.target
                && valid.contains(&t.0)
            {
                leaders.insert(t.0);
            }
        }
    }
    leaders
}

/// The kind of an edge the unwinder takes, from a call that threw to its landing pad.
pub(crate) const EH_EDGE: &str = "eh";

/// The calls of a function that may throw into a landing pad of it.
struct ThrowingCalls {
    /// By the call and the address it returns to, the pads.
    pads: BTreeMap<(u64, u64), Vec<u64>>,
}

impl ThrowingCalls {
    /// `None` where the convention does not say what a pad is entered with, and where any
    /// instruction may throw into one: a load that faults is what a `__try` is for.
    ///
    /// The unwinder looks a frame up by its return address less one, so a call is in a
    /// range by its last byte. No other instruction throws, unless the function was
    /// compiled so that a load or a division may (`-fnon-call-exceptions`, the default of
    /// a few languages). That shows where a range with a pad has no call in it, and then
    /// what any pad of the function is entered with is not known: none has an edge, and
    /// each is read as code nothing the engine read leads to. Where every range happens
    /// to hold a call it does not show, and the pads are read as entered from the calls.
    fn of(ctx: &Ctx, instrs: &[DecodedInsn], valid: &BTreeSet<u64>) -> Option<ThrowingCalls> {
        abi_conv(ctx)?.landing_pad?;
        if ctx.eh.unwrap_or(&[]).iter().any(|r| r.entered != crate::PadEntry::WithTheException) {
            return None;
        }
        let calls: BTreeMap<u64, u64> = instrs.iter().filter(|i| i.kind == InsnKind::Call).map(|i| (i.va.0 + u64::from(i.len), i.va.0)).collect();
        let mut pads: BTreeMap<(u64, u64), Vec<u64>> = BTreeMap::new();
        for r in ctx.eh.unwrap_or(&[]).iter().filter(|r| r.try_start < r.try_end && valid.contains(&r.landing_pad.0) && valid.contains(&r.try_start.0)) {
            let mut covered = calls.range(r.try_start.0 + 1..=r.try_end.0).peekable();
            if covered.peek().is_none() {
                return Some(ThrowingCalls { pads: BTreeMap::new() });
            }
            for (back, call) in covered {
                pads.entry((*call, *back)).or_default().push(r.landing_pad.0);
            }
        }
        Some(ThrowingCalls { pads })
    }
}

fn edge_confidence(kind: &str) -> f32 {
    match kind {
        "fall" | "jmp" | "cjmp-true" | "cjmp-false" => 1.0,
        _ => 0.8,
    }
}

/// A function's instructions with its jump tables read ([`read_tables`]).
pub(crate) struct Tabled<'a> {
    /// Without the bytes of its tables.
    pub instrs: std::borrow::Cow<'a, [DecodedInsn]>,
    /// By the address of the dispatching jump, as is what was read of its table.
    pub dispatches: BTreeMap<u64, Dispatch>,
    switches_at: BTreeMap<u64, ResolvedSwitch>,
    /// What was taken out, `[from, to)` each, in address order: a table's bytes, and
    /// those of an instruction read from before it into it.
    tables: Vec<(u64, u64)>,
}

/// Where instructions lie, to ask of many addresses without going through all of them.
/// Code apart from its function's first range is in it after the rest, whatever its address.
struct Extents {
    /// Of each, where it starts and ends, by address.
    of: Vec<(u64, u64)>,
    longest: u64,
}

impl Extents {
    fn of(instrs: &[DecodedInsn]) -> Self {
        let mut of: Vec<(u64, u64)> = instrs.iter().map(|i| (i.va.0, i.va.0 + u64::from(i.len))).collect();
        of.sort_unstable();
        let longest = of.iter().map(|(s, e)| e - s).max().unwrap_or(0);
        Extents { of, longest }
    }

    /// Whether any instruction has a byte in `[from, to)`.
    fn any_in(&self, from: u64, to: u64) -> bool {
        let before = &self.of[..self.of.partition_point(|i| i.0 < to)];
        before.iter().rev().take_while(|i| i.0 + self.longest > from).any(|i| i.1 > from)
    }
}

/// Read the jump tables of a function, and take their bytes out of its code.
///
/// MSVC puts a table after its function's last instruction, inside the extent the
/// unwind entry states, and a decode of that extent goes on into it: words like
/// `4d 3e 2e 01` are a prefix and an `add`, others a branch into the middle of a
/// case. Some of what follows a table was lost besides, since a decode ends at the
/// first byte that is no instruction.
///
/// `bases` as [`crate::switch::dispatches_of`] takes them.
pub(crate) fn read_tables<'a>(ctx: &Ctx, decoded: &'a [DecodedInsn], bases: Option<&TableBases>) -> Tabled<'a> {
    let mut instrs = std::borrow::Cow::Borrowed(decoded);
    let mut tables: Vec<(u64, u64)> = Vec::new();
    loop {
        let (dispatches, switches_at): (BTreeMap<u64, Dispatch>, BTreeMap<u64, ResolvedSwitch>) =
            crate::switch::dispatches_of(ctx, &instrs, bases).into_iter().map(|(at, (d, s))| ((at, d), (at, s))).unzip();
        let overlaps = |i: &DecodedInsn, from: u64, to: u64| i.va.0 < to && i.va.0 + u64::from(i.len) > from;
        // In address order, as the code after one table is often the next.
        let known: BTreeSet<(u64, u64)> = switches_at.values().filter_map(ResolvedSwitch::table_bytes).collect();
        if known.is_empty() {
            return Tabled { instrs, dispatches, switches_at, tables };
        }
        let mut known = known.into_iter().peekable();
        let code = Extents::of(&instrs);
        let mut kept: Option<Vec<DecodedInsn>> = None;
        // What was decoded after the tables taken out, the next one's bytes among it.
        let mut read_after: Vec<(u64, u64)> = Vec::new();
        while let Some((from, to)) = known.next() {
            if !code.any_in(from, to) && !read_after.iter().any(|&(s, e)| s < to && e > from) {
                continue;
            }
            let kept = kept.get_or_insert_with(|| instrs.to_vec());
            let Some(at) = kept.iter().position(|i| overlaps(i, from, to)) else { continue };
            let from = from.min(kept[at].va.0);
            tables.push((from, to));
            // Every table that follows with nothing between them goes with it: with each
            // read as code after the one before, and taken out in its turn, a function
            // with hundreds of them was read again for each.
            let mut to = to;
            while let Some(next) = known.next_if(|next| next.0 <= to) {
                tables.push(next);
                to = to.max(next.1);
            }
            kept.retain(|i| !overlaps(i, from, to));
            let after = code_after_table(ctx, Va(from), Va(to), &kept[at..]);
            read_after.extend(after.iter().map(|i| (i.va.0, i.va.0 + u64::from(i.len))));
            // Whatever the decode through the table read before it was in step again.
            let in_step = after.last().map_or(to, |l| l.va.0 + u64::from(l.len));
            let stale = kept[at..].iter().take_while(|i| i.va.0 >= to && i.va.0 < in_step).count();
            kept.splice(at..at + stale, after);
        }
        let Some(kept) = kept else {
            return Tabled { instrs, dispatches, switches_at, tables };
        };
        tables.sort_unstable();
        instrs = std::borrow::Cow::Owned(kept);
        // Around again: the code after a table may itself dispatch, and a jump read out
        // of a table's bytes is gone. It ends, since each round takes a table out and
        // what is taken out is not decoded again.
    }
}

/// The instructions from a table's end, `to`, up to the first that `decoded`, which
/// was read through the table, has too: that one and what follows it are right. Up to
/// the end of the function's range the table is in where there is none.
fn code_after_table(ctx: &Ctx, from: Va, to: Va, decoded: &[DecodedInsn]) -> Vec<DecodedInsn> {
    // A few instructions are enough to be in step again; the rest of the function is
    // read only where they are not.
    const FEW: usize = 32;
    let Some((_, end)) = ctx.function_holding(from).and_then(|f| f.range_holding(from)).filter(|r| r.1 > to) else { return Vec::new() };
    let whole = (end.0 - to.0) as usize;
    let mut out = Vec::new();
    for (max, len) in [(FEW, whole.min(FEW * 64)), (whole, whole)] {
        let Ok(bytes) = ctx.source.read(to, len) else { return Vec::new() };
        out = decode_stream(ctx, &bytes, to, max);
        // Both in address order: `decoded` as far as the function's range goes, and nothing past it is met.
        let mut read_through = decoded.iter().map(|i| i.va.0).peekable();
        let met = out.iter().position(|i| {
            while read_through.next_if(|&va| va < i.va.0).is_some() {}
            read_through.peek() == Some(&i.va.0)
        });
        // What starts near the end of a part of the code may be read out of an instruction cut short.
        if let Some(met) = met.filter(|&met| len == whole || out[met].va.0 + 16 <= to.0 + len as u64) {
            out.truncate(met);
            break;
        }
    }
    out
}

fn build(ctx: &Ctx, instrs: &[DecodedInsn], start: Va, end_by: GraphEnd) -> Result<CfgArtifact, CoreError> {
    let Tabled { instrs, mut switches_at, tables, .. } = read_tables(ctx, instrs, None);
    let instrs = instrs.as_ref();
    let frame = ctx.arch.analyze_frame(instrs);
    // The function's nominal end is the end of the **primary** contiguous run
    // that begins at `start` — not `instrs.last()`, because a folded `.cold`
    // partition (appended, and routinely at a *lower* address than `start`)
    // would otherwise report an `end` below `start`. `end` stays the primary
    // extent so the range consumers that read `addr < cfg.end` keep working; a
    // cold partition is reached only through an intra-function edge, never by
    // being inside `[start, end)`.
    let mut end_ip = start.0;
    // A jump table's bytes are the function's, and no gap in it.
    let past_tables = |at: u64| tables.iter().fold(at, |at, &(from, to)| if from <= at && at < to { to } else { at });
    for ins in instrs {
        end_ip = past_tables(end_ip);
        if ins.va.0 != end_ip {
            break; // the first address gap ends the primary run.
        }
        end_ip = ins.va.0 + ins.len as u64;
    }
    end_ip = past_tables(end_ip);
    let valid: BTreeSet<u64> = instrs.iter().map(|i| i.va.0).collect();
    let mut leaders = compute_leaders(instrs, &valid);
    // A landing pad is entered by the unwinder, never by a branch, so nothing in
    // `compute_leaders` would ever start a block there — it would be swallowed
    // into whatever block precedes it (ROADMAP Phase 10, priority 0).
    let eh_regions: &[crate::EhRegion] = ctx.eh.unwrap_or(&[]);
    for r in eh_regions {
        if valid.contains(&r.landing_pad.0) {
            leaders.insert(r.landing_pad.0);
        }
    }
    // What comes back from a call that may throw into a pad starts a block, so that the
    // pad's edge leaves from the call and carries what the registers held there.
    let throws = ThrowingCalls::of(ctx, instrs, &valid);
    if let Some(throws) = &throws {
        leaders.extend(throws.pads.keys().map(|(_, back)| *back).filter(|back| valid.contains(back)));
    }

    // A case target starts a block exactly the way a branch target does, so the
    // tables are read **before** the blocks are cut. Resolving them inside the block
    // loop, as this used to, left every case pointing into the *middle* of whatever
    // block happened to contain it — an edge no consumer can follow, and a malformed
    // graph.
    for c in switches_at.values().flat_map(|r| &r.cases) {
        if valid.contains(&c.0) {
            leaders.insert(c.0);
        }
    }
    let mut blocks: Vec<CfgBlock> = Vec::new();
    let mut callsites: Vec<Callsite> = Vec::new();
    let mut switches: Vec<ResolvedSwitch> = Vec::new();
    let mut stats = CfgStats::default();

    let mut i = 0usize;
    while i < instrs.len() {
        let block_start_ip = instrs[i].va.0;
        // A block's id is its position in `blocks`. This makes id == index a
        // structural fact rather than a coincidence of address order, and it is
        // what keeps the **entry** — the block at `start`, which `build` emits
        // first because `instrs` begins there — at both index 0 and id 0. The
        // SSA pass (`rename_block(0)`, dominators rooted at index 0) and the
        // emulator (`by_id.get(&0)` for the entry, and `defsites` keyed on
        // `id` but indexed as a block position) both depend on that. A
        // discontiguous function whose `.cold` partition sits below `start`
        // would, under the old address-sorted id, have given id 0 to the cold
        // block and pointed both at the wrong entry.
        let block_id = blocks.len();
        let mut ir_insns: Vec<IrInsn> = Vec::new();
        let mut successors: Vec<Successor> = Vec::new();
        let mut terminator = "fall".to_string();
        // reg -> (index-in-block, defining address)
        let mut last_def: HashMap<String, (usize, u64)> = HashMap::new();

        loop {
            let ins = &instrs[i];
            let mut access = ctx.arch.reg_access(ins);
            // A `call` architecturally writes only `rsp`, and that is what
            // `reg_access` answers, because whether `rax` changes is an ABI
            // fact about the callee rather than a property of the instruction.
            // Def-use analysis needs the ABI fact, in two directions:
            //
            //  - the value a call *produces* must have a definition, or a
            //    backward slice of it stops at the `mov` that copied it out of
            //    the return register without ever naming the call (measured on
            //    `middle(v) + leaf_a(v)`: the slice reported the three register
            //    moves and neither call); and
            //  - the values a call *destroys* must stop reaching forward, or a
            //    post-call read of a caller-saved register links back to a def
            //    that preceded the call — asserting the value survived a call
            //    the ABI says clobbered it.
            //
            // Both are the same fact: a call defines every caller-saved
            // register. `volatile_registers` is the single source of that set
            // (shared with `function summary`), and the return register is one
            // of its members, so recording the whole set subsumes the old
            // return-register-only write. The names must be normalized to the
            // spelling def-use records reads and writes under (`xmm0` -> the
            // widest `zmm0`), or the added writes silently fail to match the
            // later reads and the clobber is a no-op.
            if ins.kind == InsnKind::Call {
                for name in volatile_registers(ctx) {
                    let reg = ctx.arch.normalize_reg(name);
                    if !access.writes.contains(&reg) {
                        access.writes.push(reg);
                    }
                }
            }

            let mut def_use = Vec::new();
            for r in &access.reads {
                if let Some((idx, addr)) = last_def.get(r) {
                    def_use.push(DefUse {
                        reg: r.clone(),
                        def_index: *idx,
                        def_addr: Va(*addr),
                    });
                }
            }

            // Resolve the target's name via the symbol seam (direct operand
            // first, IAT slot second) — see `resolved_target_name`.
            let target_name = resolved_target_name(ctx, ins);

            // A direct `jmp` whose target is not an instruction of this function
            // is a tail call. Membership is `valid` — the set of decoded
            // instruction starts — the **one** fact about "does this address
            // belong to this function", shared with the `cjmp` and switch-case
            // arms below. A range test on `[start, end_ip)` was a second, weaker
            // definition of the same fact: it broke on a discontiguous function,
            // whose folded `.cold` partition sits outside that range yet is very
            // much part of the function (a branch into it is an internal edge).
            let is_direct_tail = ins.kind == InsnKind::Jump
                && ins.target.map(|t| !valid.contains(&t.0)).unwrap_or(false);
            // So is an **import thunk** — `jmp qword ptr [rip+disp]` through an
            // IAT slot, the single most common tail-call shape in a real PE
            // (every `__imp_` forwarder is one). The branch is indirect, but
            // the callee is known *by name*, so classifying it as an
            // unrecoverable `ijmp` throws away information we hold: a resolved
            // IAT name here is treated as a tail call, not a dead end
            // (ROADMAP Phase 10, priority 0). `target_name` can only have come
            // from the `iat_slot` arm when there is no direct target.
            let is_thunk_tail =
                ins.kind == InsnKind::Jump && ins.target.is_none() && target_name.is_some();
            let is_tail = is_direct_tail || is_thunk_tail;

            let cur_index = ir_insns.len();
            ir_insns.push(IrInsn {
                va: ins.va,
                len: ins.len,
                mnemonic: ins.mnemonic.clone(),
                text: ins.text.clone(),
                flow: ins.kind,
                target: ins.target,
                target_name: target_name.clone(),
                reads: access.reads.clone(),
                writes: access.writes.clone(),
                def_use,
                cond: ins.cond.clone(),
                stack_adjust: ins.stack_adjust,
            });
            for w in &access.writes {
                last_def.insert(w.clone(), (cur_index, ins.va.0));
            }

            // A trap (`ud2`, `brk`, a user-mode `hlt`) does not fall through: the
            // path ends there and does not come back. It fell into the next block,
            // and a `.cold` part that is one `ud2`, or `_start`'s `call; hlt`, was
            // read as returning (audit 2026-11-06, row 7, the one no-return rule).
            if ctx.arch.is_trap(ins) {
                terminator = "trap".into();
                i += 1;
                break;
            }
            match ins.kind {
                InsnKind::Ret => {
                    stats.returns += 1;
                    terminator = "ret".into();
                    i += 1;
                    break;
                }
                InsnKind::Int => {
                    terminator = "int".into();
                    i += 1;
                    break;
                }
                InsnKind::Jump => {
                    if is_tail {
                        stats.tail_calls += 1;
                        terminator = "tail-call".into();
                        callsites.push(Callsite {
                            from: ins.va,
                            kind: "tail".into(),
                            target: ins.target,
                            target_name,
                            via_slot: memory_slot(ctx.arch, ins),
                        });
                    } else if let Some(t) = ins.target {
                        terminator = "jmp".into();
                        successors.push(Successor {
                            to: t,
                            kind: "jmp".into(),
                            confidence: edge_confidence("jmp"),
                        });
                    } else {
                        stats.indirect_branches += 1;
                        terminator = "ijmp".into();
                        // Try to recognize a jump-table dispatch and resolve its
                        // cases from memory, closing the CFG for the switch.
                        // The bound check that says how many cases a table has
                        // (`cmp $0x1c,%edx` / `ja default`) ends its own basic
                        // block, so it is in the *predecessor*, not here.
                        // Passing only this block hid it, the walk fell back to
                        // an unbounded probe, and it ran on through whatever
                        // followed — in a densely packed jump-table region that
                        // is the neighbouring tables, whose entries are code
                        // addresses too and so pass every check. One Qt
                        // function came out with 229 cases where the guard says
                        // 29. Every instruction decoded for this function so
                        // far is offered instead, so the guard is in view.
                        if let Some(resolved) = switches_at.remove(&ins.va.0) {
                            for case in &resolved.cases {
                                // A case must land on an instruction boundary of
                                // *this* function. A table entry that does not
                                // is not a case of this switch, and an edge to
                                // it is invented control flow — the CFG's worst
                                // failure, because it is indistinguishable from
                                // the real thing downstream.
                                if !valid.contains(&case.0) {
                                    continue;
                                }
                                successors.push(Successor {
                                    to: *case,
                                    kind: "switch-case".into(),
                                    confidence: SWITCH_CASE_CONFIDENCE,
                                });
                            }
                            switches.push(resolved);
                        }
                    }
                    i += 1;
                    break;
                }
                InsnKind::CondJump => {
                    terminator = "cjmp".into();
                    if let Some(t) = ins.target {
                        if valid.contains(&t.0) {
                            successors.push(Successor {
                                to: t,
                                kind: "cjmp-true".into(),
                                confidence: edge_confidence("cjmp-true"),
                            });
                        } else {
                            // A conditional branch out of the function is a
                            // *conditional tail call* — `je some_stub`. There is
                            // no block on the other side, so an edge to it is
                            // one no consumer can follow; 320 of them on one Qt
                            // build. The call is the fact worth keeping, and
                            // the taken side is recorded as one.
                            stats.tail_calls += 1;
                            callsites.push(Callsite {
                                from: ins.va,
                                kind: "tail".into(),
                                target: Some(t),
                                target_name: target_name.clone(),
                                via_slot: memory_slot(ctx.arch, ins),
                            });
                        }
                    }
                    // The fall-through needs the same gate as the taken side.
                    // A conditional branch as the function's *last* instruction
                    // has both sides outside it: the taken one was already
                    // recorded as a conditional tail call, and the fall-through
                    // lands on the next function's first byte. Emitting it
                    // anyway produces an edge to a block that does not exist —
                    // measured twice on one PE, against 19 437 edges, which is
                    // exactly the size at which an invented edge hides.
                    let next = ins.va.0 + ins.len as u64;
                    if valid.contains(&next) {
                        successors.push(Successor {
                            to: Va(next),
                            kind: "cjmp-false".into(),
                            confidence: edge_confidence("cjmp-false"),
                        });
                    } else {
                        stats.tail_calls += 1;
                        callsites.push(Callsite {
                            from: ins.va,
                            kind: "tail".into(),
                            target: Some(Va(next)),
                            target_name: None,
                            via_slot: None,
                        });
                    }
                    i += 1;
                    break;
                }
                InsnKind::Call => {
                    stats.calls += 1;
                    // A call to a well-known noreturn import (ExitProcess,
                    // abort, …) ends the block like a `ret`: nothing after it
                    // is reachable, so — unlike an ordinary call — it must
                    // not be treated as falling through (ROADMAP Phase 10).
                    let is_noreturn = noreturn_call(ctx, ins, &instrs[i + 1..], &|at| valid.contains(&at)).is_some();
                    callsites.push(Callsite {
                        from: ins.va,
                        kind: if target_name.is_some() { "named" } else { "direct" }.into(),
                        target: ins.target.or_else(|| slot_callee(ctx, ins)),
                        target_name,
                        via_slot: memory_slot(ctx.arch, ins),
                    });
                    if is_noreturn {
                        stats.noreturn_calls += 1;
                        terminator = "call-noreturn".into();
                        i += 1;
                        break;
                    }
                    // Otherwise: calls do not end a basic block.
                }
                _ => {}
            }

            let cur_end = ins.va.0 + ins.len as u64;
            i += 1;
            if i >= instrs.len() {
                break;
            }
            let next_ip = instrs[i].va.0;
            // Fall-through only exists between address-adjacent instructions.
            // `instrs` is now a merged stream — the primary range plus any
            // folded `.cold` partition — so the array-next instruction is not
            // always the address-next one. At a partition boundary there is no
            // fall-through; the only way across is a decoded branch, handled
            // where that branch is. Fabricating a `fall` edge across the gap
            // would invent control flow, the CFG's worst failure.
            if next_ip != cur_end {
                break;
            }
            if leaders.contains(&next_ip) {
                terminator = "fall".into();
                successors.push(Successor {
                    to: Va(next_ip),
                    kind: "fall".into(),
                    confidence: edge_confidence("fall"),
                });
                break;
            }
        }

        let block_end_ip = ir_insns
            .last()
            .map(|x| x.va.0 + x.len as u64)
            .unwrap_or(block_start_ip);
        // Exception edges. Where the convention says what a landing pad is entered with,
        // each leaves from the end of a block that ends in a call, and from nowhere else:
        // the values at its end are the ones the unwinder brings ([`ThrowingCalls`]).
        // Elsewhere (a `__try` of Windows) an exception raised anywhere inside a
        // protected range transfers to that range's landing pad, so every block
        // overlapping the range gains the edge, not just the one holding `try_start`.
        // Confidence is below a decoded branch's on purpose: the transfer is real but
        // conditional on a throw, which no instruction here expresses.
        let pads: Vec<u64> = match &throws {
            Some(throws) => ir_insns.last().and_then(|x| throws.pads.get(&(x.va.0, x.va.0 + u64::from(x.len)))).cloned().unwrap_or_default(),
            None => eh_regions
                .iter()
                .filter(|r| block_start_ip < r.try_end.0 && block_end_ip > r.try_start.0 && r.landing_pad.0 != block_start_ip)
                .map(|r| r.landing_pad.0)
                .collect(),
        };
        for pad in pads {
            if !successors.iter().any(|s| s.to.0 == pad) {
                successors.push(Successor { to: Va(pad), kind: EH_EDGE.into(), confidence: edge_confidence(EH_EDGE) });
            }
        }
        blocks.push(CfgBlock {
            id: block_id,
            start: Va(block_start_ip),
            end: Va(block_end_ip),
            terminator,
            successors,
            insns: ir_insns,
        });
    }

    Ok(CfgArtifact {
        start,
        end: Va(end_ip),
        end_by,
        block_count: blocks.len(),
        insn_count: instrs.len(),
        blocks,
        callsites,
        switches,
        frame,
        stats,
    })
}

/// The ABI's **integer return register** — where a callee leaves its result,
/// and where a `ret` is modelled as reading one from.
///
/// The convention is chosen by name (`"win64"` for a PE, `"sysv"` for an ELF)
/// and falls back to the architecture's native one, exactly as the lift picks
/// it — so the two never disagree about where a return value lands.
pub(crate) fn abi_return_register(ctx: &Ctx) -> Option<String> {
    let cc = abi_conv(ctx)?;
    ctx.arch.regs().name(cc.ret).map(str::to_string)
}

/// The **caller-saved (volatile) registers** of the target's ABI, in the ABI's
/// own spelling — the integer set (`cc.volatile`) followed by the vector set
/// (`cc.volatile_float`). A `call` clobbers exactly these and leaves the
/// callee-saved ones intact.
///
/// **The** single source of this set. `function summary`'s clobber list and
/// `ir build`'s def-use both need it, and a set defined twice is a set that will
/// eventually be two different sets — the recurring shape of every confident
/// wrong answer this pass has produced. The return register is a member of this
/// set on every convention here (rax / x0 / r0 are all caller-saved), so callers
/// that only needed "the call defines its result" get that for free.
///
/// Both halves are load-bearing: leaving the vector set out made a pure
/// `double add(double, double)` report `clobbers: []` with
/// `clobbers_complete: true` in `function summary` — a confident claim that
/// calling it destroys nothing, about a function whose one instruction writes
/// `xmm0`.
///
/// Names come out in the **ABI spelling** (`xmm0`, not the def-use `zmm0`);
/// a consumer that matches against def-use register names must
/// [`normalize_reg`](n0xis_arch::Arch::normalize_reg) each one first, or the
/// vector names silently fail to match and the clobber is a no-op.
pub(crate) fn volatile_registers(ctx: &Ctx) -> Vec<&'static str> {
    match abi_conv(ctx) {
        Some(cc) => cc
            .volatile
            .iter()
            .filter_map(|&r| ctx.arch.regs().name(r))
            .chain(cc.volatile_float.iter().copied())
            .collect(),
        None => Vec::new(),
    }
}

/// **The** calling convention of the target, and the only place that choice is
/// made: the one whose name the *source* declares (`MemorySource::abi_name` —
/// `"win64"` for a PE, `"sysv"` for an ELF), falling back to the architecture's
/// first when the name is unknown.
///
/// One function because the rule was written out four times, and a rule copied
/// four times is a rule that will eventually be four different rules. Every
/// defect this pass found had that shape: one fact derived in more than one
/// place, drifting into a confident wrong answer rather than an error.
pub(crate) fn abi_conv<'a>(ctx: &'a Ctx<'a>) -> Option<&'a n0xis_arch::CallConv> {
    ctx.arch.calling_convention(ctx.source.abi_name())
}

/// The registers a floating-point argument **arrives in**, under the source's
/// ABI — empty where the ABI passes them on the stack (i386) or the lift does
/// not model them.
///
/// The mirror of [`float_return_registers`], through the same single
/// convention lookup. It was the missing half: parameter recovery scanned the
/// integer argument registers only, so `double f(double)` read its zero
/// integer arguments and the signature stated `(void)` — a claim of no
/// parameters for a function with one.
pub(crate) fn float_arg_registers(ctx: &Ctx) -> &'static [&'static str] {
    abi_conv(ctx).map(|cc| cc.float_args).unwrap_or(&[])
}

/// Does a floating-point argument take the same positional slot as an integer
/// one under this target's ABI (Win64) or a slot of its own (System V)? See
/// [`n0xis_arch::CallConv::float_args_share_position`].
pub(crate) fn float_args_share_position(ctx: &Ctx) -> bool {
    abi_conv(ctx).is_some_and(|cc| cc.float_args_share_position)
}

/// The registers a *floating-point* result comes back in, under the source's
/// ABI — `(None, None)` where the model has none (see
/// [`n0xis_arch::CallConv::ret_float`]).
///
/// Same convention lookup as [`abi_return_register`], for the same reason: the
/// lift, the CFG and the SSA pass must not disagree about where a value lands.
/// Both registers a floating-point result can arrive in: the scalar one, and
/// the second half of a two-member floating-point struct.
pub(crate) fn float_return_registers(ctx: &Ctx) -> (Option<&'static str>, Option<&'static str>) {
    match abi_conv(ctx) {
        Some(cc) => (cc.ret_float, cc.ret_float_second),
        None => (None, None),
    }
}

/// Human-readable summary lines (`ir explain`).
pub fn explain(art: &CfgArtifact) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Function {} .. {} — {} instructions in {} blocks",
        art.start, art.end, art.insn_count, art.block_count
    ));
    lines.push(format!(
        "stats: {} returns, {} calls, {} indirect branches, {} tail calls, {} noreturn calls",
        art.stats.returns,
        art.stats.calls,
        art.stats.indirect_branches,
        art.stats.tail_calls,
        art.stats.noreturn_calls
    ));
    if art.frame.frame_size > 0 || art.frame.uses_rbp || !art.frame.spilled_regs.is_empty() {
        lines.push(format!(
            "frame: size=0x{:x} uses_rbp={} spilled=[{}]",
            art.frame.frame_size,
            art.frame.uses_rbp,
            art.frame.spilled_regs.join(",")
        ));
    }
    for b in &art.blocks {
        let succ: Vec<String> = b
            .successors
            .iter()
            .map(|s| format!("{}→{}", s.kind, s.to))
            .collect();
        lines.push(format!(
            "  block {} [{}..{}] {} ({} insns) {}",
            b.id,
            b.start,
            b.end,
            b.terminator,
            b.insns.len(),
            succ.join(" ")
        ));
    }
    if !art.callsites.is_empty() {
        lines.push(format!("callsites: {}", art.callsites.len()));
        for c in &art.callsites {
            let name = c.target_name.clone().unwrap_or_else(|| {
                c.target.map(|t| t.to_string()).unwrap_or_else(|| "?".into())
            });
            lines.push(format!("  {} {} -> {}", c.from, c.kind, name));
        }
    }
    if !art.switches.is_empty() {
        lines.push(format!("switches: {}", art.switches.len()));
        for sw in &art.switches {
            let table = sw.table.map(|t| t.to_string()).unwrap_or_else(|| "?".into());
            // The guard of the index that reaches the table, or not known: the graph's
            // own bound ([`crate::switch::resolve_switch`]), which its cases keep to.
            let bound = sw.bound().map(|b| b.to_string()).unwrap_or_else(|| "?".into());
            let cases = sw.cases.len();
            // With no guard, what held the read and why it stopped.
            let held = match (sw.index, sw.end) {
                // The guard lets more through than the table holds: the read kept the earlier stop.
                (Some(n0xis_arch::IndexBound::Guard(_)), _) => sw.short_of_its_guard().map_or(String::new(), |(lets, end)| format!(" (guard lets {lets} through, {})", end.words())),
                (_, None) => String::new(),
                (Some(n0xis_arch::IndexBound::Width(w)), Some(end)) => format!(" (width={w}, {})", end.words()),
                (None, Some(end)) => format!(" (width=?, {})", end.words()),
            };
            lines.push(format!(
                "  {} {} table={} idx={} scale={} bound={} -> {} cases{}",
                sw.at,
                sw.kind,
                table,
                sw.index_reg.clone().unwrap_or_else(|| "?".into()),
                sw.scale,
                bound,
                cases,
                held,
            ));
            for (n, case) in sw.cases.iter().take(cases).enumerate() {
                lines.push(format!("    case[{n}] -> {case}"));
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    thread_local! {
        /// Instructions decoded on this thread by [`decode_stream`]: each test
        /// runs on a thread of its own.
        pub(super) static DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn builds_cfg_with_branch_and_defuse() {
        // 0x1000 cmp rcx,0   48 83 f9 00
        // 0x1004 je 0x1009   74 03
        // 0x1006 inc rcx     48 ff c1
        // 0x1009 ret         c3
        let code = vec![
            0x48, 0x83, 0xf9, 0x00, // cmp rcx, 0
            0x74, 0x03, // je +3 -> 0x1009
            0x48, 0xff, 0xc1, // inc rcx
            0xc3, // ret
        ];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.block_count, 3, "entry / fallthrough / target blocks");
        // Entry block ends in a conditional branch with true+false edges.
        let entry = &art.blocks[0];
        assert_eq!(entry.terminator, "cjmp");
        assert_eq!(entry.successors.len(), 2);
        assert!(entry.successors.iter().any(|s| s.kind == "cjmp-true"));
        assert!(entry.successors.iter().any(|s| s.kind == "cjmp-false"));
        // Last block returns.
        assert_eq!(art.blocks.last().unwrap().terminator, "ret");
        assert_eq!(art.stats.returns, 1);
        // `inc rcx` writes rcx (def-use plumbing is populated by the arch seam).
        let wrote_rcx = art
            .blocks
            .iter()
            .flat_map(|b| &b.insns)
            .any(|i| i.writes.iter().any(|w| w == "rcx"));
        assert!(wrote_rcx, "reg_access should surface the rcx write");
    }

    #[test]
    fn a_call_clobbers_caller_saved_registers_but_not_callee_saved_ones() {
        // The x86-64 ABI (System V and Win64 both) makes rax/rcx/rdx/... and the
        // volatile vector set caller-saved: a call destroys them. Only rbx, rbp,
        // r12-r15, rsp survive. Def-use must record the call as the reaching def
        // of every caller-saved register, or a post-call read links back across
        // the call to a pre-call def — asserting a value survived a call the ABI
        // says clobbered it (the defect this test guards).
        //
        // 0x1000 mov ecx, 5          b9 05 00 00 00   -> rcx  (caller-saved)
        // 0x1005 mov ebx, 7          bb 07 00 00 00   -> rbx  (callee-saved)
        // 0x100a movsd xmm0, xmm1    f2 0f 10 c1      -> xmm0 (caller-saved vec)
        // 0x100e call 0x2000         e8 ed 0f 00 00   (external)
        // 0x1013 mov eax, ecx        89 c8            reads rcx
        // 0x1015 mov edx, ebx        89 da            reads rbx
        // 0x1017 movsd xmm2, xmm0    f2 0f 10 d0      reads xmm0
        // 0x101b ret                 c3
        let code = vec![
            0xb9, 0x05, 0x00, 0x00, 0x00, // mov ecx, 5
            0xbb, 0x07, 0x00, 0x00, 0x00, // mov ebx, 7
            0xf2, 0x0f, 0x10, 0xc1, //       movsd xmm0, xmm1
            0xe8, 0xed, 0x0f, 0x00, 0x00, // call 0x2000
            0x89, 0xc8, //                   mov eax, ecx
            0x89, 0xda, //                   mov edx, ebx
            0xf2, 0x0f, 0x10, 0xd0, //       movsd xmm2, xmm0
            0xc3, //                         ret
        ];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        let insns: Vec<&IrInsn> = art.blocks.iter().flat_map(|b| &b.insns).collect();
        // The reaching def `def_use` records for `reg` at instruction `va`.
        let def_addr = |va: u64, reg: &str| -> Option<Va> {
            insns
                .iter()
                .find(|i| i.va == Va(va))
                .unwrap_or_else(|| panic!("no instruction at {va:#x}"))
                .def_use
                .iter()
                // `reg` is matched through the arch's normalization, so the test
                // reads by the disassembly's spelling (`xmm0`) while the def-use
                // records the widest view (`zmm0`).
                .find(|d| ctx.arch.normalize_reg(&d.reg) == ctx.arch.normalize_reg(reg))
                .map(|d| d.def_addr)
        };

        const CALL: u64 = 0x100e;
        // Caller-saved: the call is the reaching def, NOT the pre-call assignment.
        assert_eq!(
            def_addr(0x1013, "rcx"),
            Some(Va(CALL)),
            "rcx is caller-saved: the read after the call must reach the call, not `mov ecx,5` @0x1000",
        );
        assert_eq!(
            def_addr(0x1017, "xmm0"),
            Some(Va(CALL)),
            "xmm0 is caller-saved: the read after the call must reach the call, not `movsd xmm0,xmm1` @0x100a",
        );
        // Callee-saved: the call does NOT clobber it — the guard against
        // over-clobbering the whole register file.
        assert_eq!(
            def_addr(0x1015, "rbx"),
            Some(Va(0x1005)),
            "rbx is callee-saved: it survives the call and still reaches `mov ebx,7` @0x1005",
        );
    }

    #[test]
    fn resolves_mem_indexed_switch_from_memory() {
        // 0x1000 cmp rax, 2                 48 83 f8 02
        // 0x1004 jmp [rax*8 + 0x2000]       ff 24 c5 00 20 00 00
        // Absolute-pointer table at 0x2000 → cases 0x1500 / 0x1600 / 0x1700.
        // The case targets are inside the function, which is where a compiler
        // puts them — and a CFG edge to an address this function has no block
        // for is not an edge at all. The `ja` past the switch body is what
        // keeps the decode going far enough to cover them, exactly as the
        // guard/default pair does in real code.
        let mut code = vec![
            0x48, 0x83, 0xf8, 0x02, // 0x1000 cmp rax, 2  (bound = 2 → 3 cases)
            0x77, 0x28, //             0x1004 ja  +0x28 → 0x102e (the default)
            0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00, // 0x1006 jmp qword [rax*8 + 0x2000]
        ];
        code.resize(0x2f, 0x90); // bodies at 0x1010/0x1018/0x1020, default 0x102e
        code[0x2e] = 0xc3; // ret
        let mut table = Vec::new();
        for case in [0x1010u64, 0x1018, 0x1020] {
            table.extend_from_slice(&case.to_le_bytes());
        }
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), table).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.stats.indirect_branches, 1, "the jmp is indirect");
        assert_eq!(art.switches.len(), 1, "one switch dispatch recognized");
        let sw = &art.switches[0];
        assert_eq!(sw.kind, "mem-indexed");
        assert_eq!(sw.table, Some(Va(0x2000)));
        assert_eq!(sw.bound(), Some(2));
        assert_eq!(sw.entry_size, 8);
        assert!(sw.resolved, "cases came from memory");
        assert_eq!(sw.cases, vec![Va(0x1010), Va(0x1018), Va(0x1020)]);

        // The resolved cases become CFG edges — the switch is no longer a dead end.
        let edges: Vec<Va> = art
            .blocks
            .iter()
            .flat_map(|b| &b.successors)
            .filter(|s| s.kind == "switch-case")
            .map(|s| s.to)
            .collect();
        assert_eq!(edges, vec![Va(0x1010), Va(0x1018), Va(0x1020)]);
    }

    #[test]
    fn recognizes_a_standard_msvc_prolog() {
        // 0x1000 push rbx          53
        // 0x1001 sub rsp, 0x20     48 83 ec 20
        // 0x1005 mov rbp, rsp      48 8b ec
        // 0x1008 mov [rsp+8], rcx  48 89 4c 24 08  (home-space store)
        // 0x100d nop                90  (ends the prolog)
        // 0x100e ret                c3
        let code = vec![
            0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xec, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x90,
            0xc3,
        ];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.frame.frame_size, 0x20);
        assert!(art.frame.uses_rbp);
        assert_eq!(art.frame.spilled_regs, vec!["rbx".to_string()]);
        assert_eq!(
            art.frame.prolog,
            vec![Va(0x1000), Va(0x1001), Va(0x1005), Va(0x1008)],
            "the nop ends the prolog scan"
        );
    }

    #[test]
    fn call_to_known_noreturn_ends_the_block_with_no_successors() {
        // 0x1000 call 0x2000        e8 fb 0f 00 00   (direct near call)
        // 0x1005 mov rax, 1         48 c7 c0 01 00 00 00   -- dead, unreachable
        // 0x100c ret                c3                     -- dead, unreachable
        let code = vec![
            0xe8, 0xfb, 0x0f, 0x00, 0x00, // call 0x2000
            0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00, // mov rax, 1 (dead)
            0xc3, // ret (dead)
        ];
        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .symbol(n0xis_contracts::Symbol {
                va: Va(0x2000),
                module: "kernel32".into(),
                name: "ExitProcess".into(),
                kind: n0xis_contracts::SymKind::Export,
            })
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        let entry = &art.blocks[0];
        assert_eq!(entry.terminator, "call-noreturn");
        assert!(
            entry.successors.is_empty(),
            "a noreturn call must not get a fall-through successor"
        );
        assert_eq!(art.stats.noreturn_calls, 1);
    }

    #[test]
    fn iat_call_to_known_noreturn_ends_the_block() {
        // call qword ptr [rip+disp] -> an IAT slot at 0x3000, holding ExitProcess.
        let insn_va = 0x1000i64;
        let insn_len = 6i64; // ff 15 + disp32
        let slot_va = 0x3000i64;
        let disp = (slot_va - (insn_va + insn_len)) as i32;
        let mut code = vec![0xff, 0x15];
        code.extend_from_slice(&disp.to_le_bytes());

        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .iat_symbol(
                Va(0x3000),
                n0xis_contracts::Symbol {
                    va: Va(0x3000),
                    module: "kernel32".into(),
                    name: "ExitProcess".into(),
                    kind: n0xis_contracts::SymKind::Import,
                },
            )
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(
            art.blocks[0].terminator, "call-noreturn",
            "the rip_target/iat_slot fallback must resolve the IAT call's name"
        );
        assert_eq!(art.stats.noreturn_calls, 1);
    }

    /// A 32-bit machine names a slot by its absolute address: `call _abort` goes to a
    /// stub `jmp dword ptr [0x3000]` (a PE32 import thunk, an i386 PLT stub of a fixed
    /// image). Only `[rip+disp]` was read as a slot, so the stub had no name and a
    /// function ending in a call to it was said to return (audit 2026-11-06, row 7).
    #[test]
    fn a_call_to_an_i386_stub_through_an_absolute_slot_to_abort_ends_the_block() {
        // 0x1000: call 0x1010 ; 0x1005: ret ; 0x1010: jmp dword ptr [0x3000]. Code after
        // the call, not a trap: a trap there ends the block with no name needed.
        let mut code = vec![0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x10, 0xCC);
        code.extend_from_slice(&[0xFF, 0x25, 0x00, 0x30, 0x00, 0x00]);
        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .iat_symbol(
                Va(0x3000),
                n0xis_contracts::Symbol { va: Va(0x3000), module: "msvcrt".into(), name: "abort".into(), kind: n0xis_contracts::SymKind::Import },
            )
            .build();
        let arch = X64::x86();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);
        let art = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).expect("cfg builds");
        assert_eq!(art.blocks[0].terminator, "call-noreturn", "{:?}", art.blocks[0]);
    }

    #[test]
    fn import_thunk_jmp_is_a_tail_call_not_an_unrecovered_indirect_branch() {
        // jmp qword ptr [rip+disp] -> an IAT slot at 0x3000 holding CloseHandle:
        // the classic `__imp_` forwarder thunk. The branch is indirect, but the
        // callee is known by name, so it must not degrade to `ijmp`.
        let insn_va = 0x1000i64;
        let insn_len = 6i64; // ff 25 + disp32
        let slot_va = 0x3000i64;
        let disp = (slot_va - (insn_va + insn_len)) as i32;
        let mut code = vec![0xff, 0x25];
        code.extend_from_slice(&disp.to_le_bytes());

        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .iat_symbol(
                Va(0x3000),
                n0xis_contracts::Symbol {
                    va: Va(0x3000),
                    module: "kernel32".into(),
                    name: "CloseHandle".into(),
                    kind: n0xis_contracts::SymKind::Import,
                },
            )
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.blocks[0].terminator, "tail-call");
        assert_eq!(art.stats.tail_calls, 1);
        assert_eq!(
            art.stats.indirect_branches, 0,
            "a resolved thunk is a call, not an unrecovered indirect branch"
        );
        let site = art
            .callsites
            .iter()
            .find(|c| c.kind == "tail")
            .expect("the thunk should be recorded as a tail callsite");
        assert_eq!(site.target_name.as_deref(), Some("kernel32!CloseHandle"));
    }

    #[test]
    fn an_unresolvable_indirect_jmp_stays_an_indirect_branch() {
        // jmp rax — no symbol, no table: the honest answer is still `ijmp`.
        let snap = Snapshot::builder().region(Va(0x1000), vec![0xff, 0xe0]).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.blocks[0].terminator, "ijmp");
        assert_eq!(art.stats.tail_calls, 0);
        assert_eq!(art.stats.indirect_branches, 1);
    }

    #[test]
    fn function_end_stops_after_a_noreturn_call() {
        // call ExitProcess, then bytes that belong to whatever follows. With
        // the callee known not to return, the function ends at the call — the
        // trailing bytes must not be decoded as part of it.
        let mut code = vec![0xe8, 0xfb, 0x0f, 0x00, 0x00]; // call 0x2000
        code.extend_from_slice(&[0x48, 0xff, 0xc1, 0x48, 0xff, 0xc1, 0xc3]); // inc rcx; inc rcx; ret

        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .symbol(n0xis_contracts::Symbol {
                va: Va(0x2000),
                module: "kernel32".into(),
                name: "ExitProcess".into(),
                kind: n0xis_contracts::SymKind::Export,
            })
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.insn_count, 1, "only the call itself belongs to the function");
        assert_eq!(art.end, Va(0x1005));
        assert_eq!(art.blocks.len(), 1);
        assert_eq!(art.blocks[0].terminator, "call-noreturn");
    }

    #[test]
    fn call_to_a_non_noreturn_named_function_does_not_end_the_block() {
        // call to CloseHandle (named, but not noreturn), then ret — must stay reachable.
        let code = vec![
            0xe8, 0xfb, 0x0f, 0x00, 0x00, // call 0x2000 (CloseHandle)
            0xc3, // ret
        ];
        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .symbol(n0xis_contracts::Symbol {
                va: Va(0x2000),
                module: "kernel32".into(),
                name: "CloseHandle".into(),
                kind: n0xis_contracts::SymKind::Export,
            })
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);

        let art = CfgPass
            .run(&ctx, CfgInput::new(Va(0x1000), 64))
            .expect("cfg builds");

        assert_eq!(art.block_count, 1, "call+ret should be a single fallthrough block");
        assert_eq!(art.blocks[0].terminator, "ret");
        assert_eq!(art.stats.noreturn_calls, 0);
    }

    /// A start the image declares twice — once with an extent (an FDE, a
    /// `.pdata` entry) and once without (an export) — is two entries with one
    /// start in `Ctx::functions`, and a lookup by start may land on either.
    /// Landing on the one without an extent would drop the stated end and hand
    /// the function to the heuristic. Checked on every placement of the pair
    /// among other functions, since where a binary search lands depends on
    /// the list around it.
    #[test]
    fn a_start_declared_with_and_without_an_extent_keeps_the_extent() {
        let mut code = vec![0x90u8; 0x200];
        code[0x10] = 0xC3; // a `ret` past the declared end: the heuristic's cut
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        for before in 0..12u64 {
            for after in 0..12u64 {
                let mut all = Vec::new();
                for i in 0..before {
                    all.push(crate::StatedFunction::new(Va(0x800 + i * 8), Va(0x804 + i * 8), crate::StatedBy::EhFrame));
                }
                all.push(crate::StatedFunction::new(Va(0x1000), Va(0x1008), crate::StatedBy::EhFrame));
                all.push(crate::StatedFunction::new(
                    Va(0x1000),
                    Va(0x1000),
                    crate::StatedBy::Image(n0xis_sources::StartReason::Export),
                ));
                for i in 0..after {
                    all.push(crate::StatedFunction::new(Va(0x1100 + i * 8), Va(0x1104 + i * 8), crate::StatedBy::EhFrame));
                }
                let stated = crate::StatedFunction::merged(all);
                let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
                let art = CfgPass.run(&ctx, CfgInput { start: Va(0x1000), max_bytes: 0x20, auto_end: true }).unwrap();
                assert_eq!(art.end, Va(0x1008), "{before} functions before the pair, {after} after: the stated end was dropped");
            }
        }
    }

    #[test]
    fn an_unwind_declared_extent_cuts_the_function_when_no_symbol_does() {
        // A stripped or partially-symbolized image still carries unwind
        // information. Without reading it the heuristic ran on every function
        // the symbol table is silent about and stretched an 82-byte function to
        // the whole decode window.
        let mut code = vec![0x90u8; 0x20];
        code[0x10] = 0xC3; // a `ret` well past the declared end
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1008))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = CfgPass
            .run(&ctx, CfgInput { start: Va(0x1000), max_bytes: 0x20, auto_end: true })
            .unwrap();
        assert_eq!(art.end, Va(0x1008), "the declared extent wins over the heuristic");
    }
    /// A conditional branch as the function's *last* instruction has both sides
    /// outside it, and neither may be an edge.
    ///
    /// The taken side was already recorded as a conditional tail call. The
    /// fall-through was not: it was emitted as a `cjmp-false` edge to the next
    /// function's first byte — a block that does not exist in this graph. Two
    /// of them on one PE against 19 437 edges, four on a 4 000-function slice
    /// of a very large ELF: the size at which an invented edge is invisible.
    #[test]
    fn a_conditional_branch_at_the_end_of_a_function_invents_no_edge() {
        let arch = X64::new();
        // 0x1000: 48 85 c9        test rcx,rcx
        // 0x1003: 0f 82 f7 00 00 00  jb 0x1100   (out of the function)
        // 0x1009 is the end: the fall-through leaves the function too.
        let code = vec![0x48, 0x85, 0xc9, 0x0f, 0x82, 0xf7, 0x00, 0x00, 0x00];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let ctx = Ctx::new(&snap, &arch);
        // A stated extent that stops right after the branch.
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1009))]);
        let ctx = ctx.with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 9)).expect("cfg builds");

        let blocks: std::collections::BTreeSet<u64> = art.blocks.iter().map(|b| b.start.0).collect();
        for b in &art.blocks {
            for s in &b.successors {
                assert!(
                    blocks.contains(&s.to.0),
                    "edge {} -> {} lands on no block in this graph",
                    b.start,
                    s.to
                );
            }
        }
        // Both sides are recorded as leaving, not dropped in silence.
        assert_eq!(art.stats.tail_calls, 2, "the taken branch and the fall-through both leave");
    }


    /// A function whose extent the image states is read to that end, past the 8 192
    /// instructions every graph stopped at: one of 0xf38c bytes ended at 0xf434 by its
    /// own symbol table, and every answer read that as the whole function.
    #[test]
    fn a_stated_extent_is_read_to_its_end() {
        let n = 9000usize;
        let code: Vec<u8> = std::iter::repeat_n(0x90u8, n).chain([0xc3]).collect();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = [crate::StatedFunction::new(Va(0x1000), Va(0x1000 + n as u64 + 1), crate::StatedBy::EhFrame)];
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 4096)).unwrap();
        assert_eq!(cfg.insn_count, n + 1, "every instruction of the stated extent");
        assert_eq!(cfg.end, Va(0x1000 + n as u64 + 1));
        assert_eq!(cfg.end_by, GraphEnd::Stated);
    }

    /// A graph whose end the image states decodes no further than it keeps. The
    /// whole window was decoded and then cut: on a .NET image, 1 306
    /// instructions decoded per function to keep 33. The instruction that
    /// starts before the end and runs past it is kept, as it always was, and
    /// only what holds it is decoded further.
    #[test]
    fn a_stated_end_is_decoded_no_further_than_kept() {
        let arch = X64::new();
        // 0x1000: 31 c0  xor eax,eax / 0x1002: c3  ret, stated to end at 0x1003,
        // and a window of filler past it.
        let stub: Vec<u8> = [0x31, 0xc0, 0xc3].into_iter().chain(std::iter::repeat_n(0x90, 0x1000)).collect();
        // 0x1000: b8 01 00 00 00  mov eax,1, stated to end inside it, at 0x1002.
        let straddle: Vec<u8> = [0xb8, 1, 0, 0, 0].into_iter().chain(std::iter::repeat_n(0x90, 0x1000)).collect();
        for (code, end, kept, slack) in [(stub, 0x1003u64, 2usize, 0usize), (straddle, 0x1002, 1, crate::sweep::SWEEP_OVERLAP as usize)] {
            let snap = Snapshot::builder().region(Va(0x1000), code).build();
            let stated = crate::origin::fdes(&[(Va(0x1000), Va(end))]);
            let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            DECODED.with(|n| n.set(0));
            let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 0x1000)).unwrap();
            let decoded = DECODED.with(|n| n.get());
            assert_eq!((cfg.insn_count, cfg.end_by), (kept, GraphEnd::Stated), "the instructions that start before the stated end {end:#x}");
            assert!(
                decoded <= kept + 1 + slack,
                "a graph with a stated end decoded past it: {decoded} instructions decoded to keep {kept}"
            );
        }
    }

    /// The decode to a stated end keeps exactly what the whole window's decode
    /// keeps: on bytes no compiler wrote, which end inside instructions, do not
    /// decode, and (in Thumb) carry an `IT` block across the end, for every end
    /// in the first 48 bytes, on each instruction set whose decoder walks bytes.
    #[test]
    fn a_stated_end_keeps_what_the_whole_window_keeps() {
        let arches: [(&str, &dyn n0xis_arch::Arch); 5] = [
            ("x64", &X64::new()),
            ("x86", &X64::x86()),
            ("arm64", &n0xis_arch::Arm64::new()),
            ("a32", &n0xis_arch::Arm32::a32()),
            ("thumb", &n0xis_arch::Arm32::thumb()),
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for (name, arch) in arches {
            for round in 0..200 {
                let mut bytes: Vec<u8> = (0..96)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        (state >> 24) as u8
                    })
                    .collect();
                // Half the rounds in code a decoder reads far into: `nop`s, A64
                // `nop`s, and Thumb `it eq` blocks.
                if round % 2 == 0 {
                    let unit: &[u8] = match name {
                        "x64" | "x86" => &[0x90, 0x48, 0x89, 0xc8],
                        "arm64" => &[0x1f, 0x20, 0x03, 0xd5],
                        "a32" => &[0x00, 0xf0, 0x20, 0xe3],
                        _ => &[0x08, 0xbf, 0x00, 0xbf],
                    };
                    for (i, b) in bytes.iter_mut().take(64).enumerate() {
                        if (i / 4) % 3 != 2 {
                            *b = unit[i % 4];
                        }
                    }
                }
                let snap = Snapshot::builder().region(Va(0x1000), bytes.clone()).build();
                let ctx = Ctx::new(&snap, arch);
                let whole = arch.decode_stream(&bytes, Va(0x1000), bytes.len());
                for end in 0x1001..0x1030u64 {
                    // `DecodedInsn` has no equality; its debug form shows every field.
                    let want = format!("{:?}", whole.iter().take_while(|i| i.va.0 < end).collect::<Vec<_>>());
                    let got = format!("{:?}", decode_to_stated_end(&ctx, &bytes, Va(0x1000), end, bytes.len()).iter().collect::<Vec<_>>());
                    assert_eq!(got, want, "{name}, round {round}: the decode to {end:#x} keeps other instructions than the whole window's");
                }
            }
        }
    }

    /// Where no extent is stated the instruction limit stays, and the graph says it
    /// stopped there.
    #[test]
    fn the_instruction_limit_is_said_where_it_binds() {
        let code: Vec<u8> = std::iter::repeat_n(0x90u8, 9000).chain([0xc3]).collect();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 9001)).unwrap();
        assert_eq!(cfg.end_by, GraphEnd::InstructionCap { read: DEFAULT_MAX_INSNS, stated: None });
        assert!(cfg.cut().is_some_and(|c| c.words.contains("instruction limit")));
    }

    /// A kept graph from before `end_by` is no graph: read back without it, it fails,
    /// and the cache reads a failure as a miss, never as a graph that ended by itself.
    #[test]
    fn a_kept_graph_without_its_end_is_not_read() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0xc3]).build();
        let arch = X64::new();
        let cfg = CfgPass.run(&Ctx::new(&snap, &arch), CfgInput::new(Va(0x1000), 16)).unwrap();
        let json = serde_json::to_value(&cfg).unwrap();
        let mut old = json.clone();
        old.as_object_mut().unwrap().remove("end_by");
        assert!(serde_json::from_value::<CfgArtifact>(json).is_ok());
        assert!(serde_json::from_value::<CfgArtifact>(old).is_err());
    }

    /// A jump table inside its function's extent is no code of the graph: the case
    /// after it starts where it does, the function still ends where the image says, and
    /// each case is an edge.
    #[test]
    fn a_jump_table_in_the_code_is_no_code_of_the_graph() {
        use crate::switch::planted_in_code;
        let (snap, arch) = (planted_in_code::image(&[]), X64::new());
        let stated = planted_in_code::stated(&[(0x1000, 0x103c), (0x1040, 0x1085), (0x10c0, 0x10f8)]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let graph = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 4096)).expect("a graph");
        let starts: Vec<u64> = graph.blocks.iter().flat_map(|b| &b.insns).map(|i| i.va.0).collect();
        assert_eq!(starts.iter().filter(|a| (0x102c..0x1038).contains(*a)).count(), 0, "read out of the table: {starts:x?}");
        assert!(starts.ends_with(&[0x102b, 0x1038, 0x103b]), "the code after the table: {starts:x?}");
        assert_eq!((graph.end, graph.end_by), (Va(0x103c), GraphEnd::Stated));
        let to = |kind: &str| graph.blocks.iter().flat_map(|b| &b.successors).filter(|s| s.kind == kind).map(|s| s.to.0).collect::<Vec<_>>();
        assert_eq!(to("switch-case"), [0x101a, 0x1026, 0x1020]);
        assert_eq!(to("cjmp-true"), [0x1038], "the guard's jump over the table");
        // At the function's end, and past an exit: nothing but the table is lost.
        for (start, end, last) in [(0x1040, 0x1085, 0x1073), (0x10c0, 0x10f8, 0x10ed)] {
            let graph = CfgPass.run(&ctx, CfgInput::new(Va(start), 4096)).expect("a graph");
            assert_eq!(graph.end, Va(end));
            assert_eq!(graph.blocks.iter().flat_map(|b| &b.insns).map(|i| i.va.0).max(), Some(last), "the last instruction of {start:#x}");
        }
    }

    /// Tables in one row after their function's code are all taken out of it, and at once: with
    /// one taken out for each reading of the function, a graph cost the square of their number.
    #[test]
    fn tables_in_a_row_are_taken_out_at_once() {
        use crate::switch::planted_in_code::{Counted, stated, tables_in_a_row};
        let bytes_read = |count: u64| {
            let code = tables_in_a_row(count);
            let (tables, end) = (0x1000 + count * 0x30, 0x1000 + code.len() as u64);
            let (source, arch, stated) = (Counted::of(code), X64::new(), stated(&[(0x1000, end)]));
            let ctx = Ctx::new(&source, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            let graph = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 4096)).expect("a graph");
            assert_eq!(graph.end, Va(end));
            let last = graph.blocks.iter().flat_map(|b| &b.insns).map(|i| i.va.0).max();
            assert_eq!(last, Some(tables - 1), "code up to the first table, and none in it");
            let cases: Vec<u64> = graph.blocks.iter().flat_map(|b| &b.successors).filter(|s| s.kind == "switch-case").map(|s| s.to.0).collect();
            assert_eq!(cases, (0..count).flat_map(|n| [0x101a, 0x1026, 0x1020].map(|c| c + n * 0x30)).collect::<Vec<u64>>());
            source.1.get()
        };
        let (few, many) = (bytes_read(16), bytes_read(64));
        assert!(many < 6 * few, "four times the tables, read {few} bytes of and then {many}");
    }

    /// `f` at 0x1000 in an image without names, and code of another entry of its unwind
    /// table at 0x800 that a branch of it goes to. The body goes on there, wherever in it the
    /// branch lands, when the table states a frame at that entry's start or its code comes
    /// back into `f`; else it is a function, and the branch leaves.
    #[test]
    fn a_part_placed_apart_is_found_without_a_name() {
        // 1000: test edi,edi; js T; xor eax,eax; ret
        let f = |to: u64| [&[0x85, 0xff, 0x0f, 0x88][..], &((to as i64 - 0x1008) as i32).to_le_bytes(), &[0x31, 0xc0, 0xc3]].concat();
        let blocks_in_the_part = |to: u64, part: &[u8], begins_in_a_frame: bool| {
            let source = Snapshot::builder().region(Va(0x800), part.to_vec()).region(Va(0x1000), f(to)).build();
            let entry = |start: u64, len: usize, begins_in_a_frame| {
                let f = crate::EhFunction { start: Va(start), end: Va(start + len as u64), detached: Vec::new(), begins_in_a_frame, regions: Vec::new() };
                crate::StatedFunction::of_unwind(&f, crate::StatedBy::EhFrame)
            };
            let stated = [entry(0x800, part.len(), begins_in_a_frame), entry(0x1000, f(to).len(), false)];
            let arch = X64::new();
            let ctx = Ctx::new(&source, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).expect("a graph");
            assert_eq!(cfg.blocks[0].start, Va(0x1000), "the entry is first");
            cfg.blocks.iter().filter(|b| b.start.0 < 0x1000).count()
        };
        let returns = [0x90, 0xb8, 1, 0, 0, 0, 0xc3]; // nop; mov eax,1; ret
        assert_eq!(blocks_in_the_part(0x800, &returns, true), 1);
        assert_eq!(blocks_in_the_part(0x801, &returns, true), 2, "the branch lands past its first byte");
        assert_eq!(blocks_in_the_part(0x800, &returns, false), 0, "a function");
        // mov eax,1; jmp 0x100a, the `ret`.
        let back = [&[0xb8, 1, 0, 0, 0, 0xe9][..], &(0x100a_i32 - 0x80a).to_le_bytes()].concat();
        assert_eq!(blocks_in_the_part(0x800, &back, false), 1);
        // jmp 0x1000: a call of `f` in the tail of another function.
        let calls = [&[0xe9][..], &(0x1000_i32 - 0x805).to_le_bytes()].concat();
        assert_eq!(blocks_in_the_part(0x800, &calls, false), 0);
    }

    /// A landing pad in another entry's code is this function's all the same: the function's
    /// own table says its exceptions go there.
    #[test]
    fn a_part_that_only_an_exception_enters_is_found() {
        // 1000: sub rsp,8; call 0x2000; add rsp,8; ret    800: nop; mov rdi,rax; ud2
        let code = [0x48, 0x83, 0xec, 8, 0xe8, 0xf7, 0x0f, 0, 0, 0x48, 0x83, 0xc4, 8, 0xc3];
        let source = Snapshot::builder().region(Va(0x800), vec![0x90, 0x48, 0x89, 0xc7, 0x0f, 0x0b]).region(Va(0x1000), code.to_vec()).build();
        let stated = [(0x800, 0x806), (0x1000, 0x100e)].map(|(s, e)| crate::StatedFunction::new(Va(s), Va(e), crate::StatedBy::EhFrame));
        let region = crate::EhRegion { try_start: Va(0x1004), try_end: Va(0x1009), landing_pad: Va(0x801), pushed_arguments: false, entered: crate::PadEntry::WithTheException };
        let arch = X64::new();
        let ctx = Ctx::new(&source, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let pads = |eh: &[crate::EhRegion]| CfgPass.run(&ctx.with_eh(eh), CfgInput::new(Va(0x1000), 64)).expect("a graph").blocks.iter().filter(|b| b.start == Va(0x801)).count();
        assert_eq!((pads(std::slice::from_ref(&region)), pads(&[])), (1, 0));
        // The table of the function that calls this one, read in its context.
        let of_a_caller = crate::EhRegion { try_start: Va(0x3000), try_end: Va(0x3005), ..region };
        assert_eq!(pads(&[of_a_caller]), 0);
    }
}
