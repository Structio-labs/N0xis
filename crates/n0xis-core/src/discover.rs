// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`DiscoverPass`] — heuristic function discovery by prologue scanning.
//!
//! Scans a code range for the ISA's function-entry byte patterns (supplied by
//! [`Arch::prologues`](n0xis_arch::Arch::prologues), never hardcoded here) and
//! emits `sub_<addr>` candidates. Ported from v0's `.text` prolog scan, refit
//! to read through the [`MemorySource`](n0xis_sources::MemorySource) seam so it
//! works the same on a live module and a static image.

use n0xis_sources::MemorySource;
use n0xis_arch::{DecodedInsn, InsnKind};
use n0xis_contracts::Va;
use serde::Serialize;

use crate::origin::{EndFrom, Sources, StartSource, StatedBy};
use crate::{Ctx, CoreError, Pass};
use std::collections::{BTreeMap, BTreeSet};

/// Where and how much to scan.
#[derive(Clone, Copy, Debug)]
pub struct DiscoverInput {
    /// Start of the code range (usually `.text`).
    pub start: Va,
    /// Bytes to scan from `start`.
    pub size: usize,
    /// Cap on the number of candidates; `0` = unlimited (the prologue scan is
    /// bounded by the range anyway, so "no cap" is a sane default).
    pub limit: usize,
    /// How many matches to skip before collecting — pagination over a range
    /// too big to return at once. Skipped matches are still *found* (the scan
    /// is sequential), just not carried, so the cost is the scan, not the
    /// payload.
    pub offset: usize,
}

/// A discovered function candidate.
#[derive(Clone, Debug, Serialize)]
pub struct FunctionCandidate {
    pub name: String,
    pub va: Va,
    /// Exclusive end address, when known (only the `.pdata` discovery has it;
    /// the prologue scan can't know a function's extent). Lets a caller pass
    /// an exact `--size` to `decomp`/`ir` instead of guessing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<Va>,
    /// The function's index, beside its position, on an image whose functions
    /// are identified by index (a WebAssembly module: `call 3` names function
    /// 3). Absent on a native image, whose functions are their addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    /// The function's code that does not continue `[va, end)`: an x64 unwind
    /// continuation placed elsewhere, part of this function and no start of
    /// another. Absent where there is none, which is every image but a PE
    /// whose table splits a function apart.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub detached: Vec<n0xis_sources::FunctionPart>,
    /// This is no function: the image's unwind table states a frame at its first
    /// instruction ([`crate::StatedFunction::is_a_part`]), so it is a part of one, placed
    /// apart from it, that a jump or an exception enters. Listed, for the table lists it
    /// like the functions and does not say whose it is.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub part_of_a_function: bool,
}

/// Authoritative function discovery from the PE exception directory (the
/// `.pdata` `RUNTIME_FUNCTION` table): **every** function that has unwind info,
/// with an exact start *and* end, no prologue heuristic and no cap. x64-only —
/// the table only exists on exception-handling architectures. Reads the PE
/// headers through the [`MemorySource`] seam, so it behaves identically on a
/// [`ImageSource`](n0xis_sources::ImageSource) and a live module. Returns an empty
/// list (not an error) when the image has no exception directory.
///
/// ⚠️ Takes a bare [`MemorySource`], not a [`Ctx`], so it has no symbol seam to
/// consult: its candidates are always `sub_<addr>`. The prologue scan below
/// names its own through [`crate::function_name`]. Closing this asymmetry means giving the
/// CLI's hand-written `--pdata` handler a symbol-carrying context, which it
/// does not build today — a known gap, stated here rather than left to be
/// discovered as "why does `--pdata` lose the names".
pub fn discover_pdata(source: &dyn MemorySource, module_base: Va) -> Result<Vec<FunctionCandidate>, CoreError> {
    let hdr = source.read(module_base, 0x400)?;
    let rd_u32 = |off: usize| -> Option<u32> { hdr.get(off..off + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())) };
    let rd_u16 = |off: usize| -> Option<u16> { hdr.get(off..off + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap())) };
    let e_lfanew = rd_u32(0x3c).ok_or_else(|| CoreError::Other("truncated PE header at module base".into()))? as usize;
    if hdr.get(e_lfanew..e_lfanew + 4) != Some(&b"PE\0\0"[..]) {
        return Err(CoreError::Other("no PE signature at module base (not a mapped PE image?)".into()));
    }
    // IMAGE_NT_HEADERS: sig(4) + IMAGE_FILE_HEADER(20) → optional header at
    // e_lfanew+24; entry [3] of the DataDirectory is
    // IMAGE_DIRECTORY_ENTRY_EXCEPTION.
    //
    // **The directory does not sit at the same offset in both PE flavours**:
    // 96 in a PE32 optional header, 112 in a PE32+. Reading a PE32 at 112
    // lands 16 bytes past the directory, inside the section table, and the
    // bytes there parse as a perfectly plausible RVA and size — which is how a
    // 32-bit image with no exception directory at all answered with 50
    // "functions", the first of them ending before it began.
    let magic = rd_u16(e_lfanew + 24).unwrap_or(0x20b);
    let exc_off = e_lfanew + 24 + if magic == 0x10b { 96 } else { 112 } + 3 * 8;
    let exc_rva = rd_u32(exc_off).ok_or_else(|| CoreError::Other("PE optional header too short for the exception directory".into()))?;
    let exc_size = rd_u32(exc_off + 4).unwrap_or(0);
    if exc_rva == 0 || exc_size == 0 {
        // Not an empty answer — no answer, and the caller asked this table a
        // question. A 32-bit image has no x64 unwind table to hold one, and
        // reporting that as "0 functions" reads like a finding rather than
        // like the wrong question.
        return Err(CoreError::Other(format!(
            "this image declares no exception directory, so there is no `.pdata` table to discover from ({})",
            if magic == 0x10b { "PE32 — x64 unwind tables are a PE32+ structure" } else { "PE32+ with the directory empty or stripped" }
        )));
    }
    // `exc_size` is a length read out of the image's own header, so it is
    // untrusted: it bounds the read, it never sizes an allocation on its own.
    //
    // One function per root entry, each continuation a part of it
    // ([`n0xis_sources::read_unwind_table`]): a continuation listed as a
    // function was a start in the middle of another one, and its root's end
    // cut that function short.
    let isa = n0xis_sources::pe_isa(source, module_base);
    let table = n0xis_sources::read_unwind_table(source, module_base, module_base.offset(exc_rva as u64), exc_size as usize, isa)?;
    Ok(table
        .functions
        .iter()
        .map(|f| FunctionCandidate {
            name: crate::unnamed_function_name(crate::UnnamedFunction::Address(f.start())),
            va: f.start(),
            end: Some(f.contiguous_end()),
            index: None,
            detached: f.detached(),
            part_of_a_function: isa == n0xis_sources::Isa::X64 && crate::eh::pe_frame_from_the_first(source, module_base, u64::from(f.unwind_rva())),
        })
        .collect())
}

/// The name to report for a function starting at `va`.
///
/// **Only an exact hit counts.** A provider that attributes a whole function
/// span answers for any address inside it, so accepting a near miss would name
/// a discovered function after whichever one precedes it — the same
/// sound-over-complete rule `decomp`'s own-name resolution follows. With no
/// symbol source, or no exact hit, the address stands in exactly as it always
/// did.
///
/// This is what makes the managed layer visible in triage: on an IL2CPP target
/// with an imported index, `ir manifest` ranks *named C# methods* instead of a
/// wall of `sub_`, which is the difference between a browsable index and a list
/// of numbers.
/// A run of zero bytes is a section's fill, not code — on any ISA whose zero
/// encoding is degenerate, which is every one this targets (`add [rax], al` on
/// x86, `udf #0` on AArch64). A function does not begin by dereferencing a
/// register the ABI never set.
///
/// Byte-level rather than decoder-level on purpose: the decoder happily turns
/// `00 00` into an instruction, which is exactly the trap — a synthetic image
/// whose `.text` is zero-filled had two functions invented in it.
fn zero_fill(bytes: &[u8], off: usize) -> bool {
    bytes.get(off).is_some_and(|&b| b == 0)
}

/// Alignment filler rather than a function's first instruction.
///
/// Asked of the architecture ([`n0xis_arch::Arch::is_padding`]) rather than
/// matched as bytes or as mnemonics here: `90`, `cc`, the whole family of
/// multi-byte `nop`s (`66 66 0f 1f 84 00 …`) and i386's `lea 0x0(%esi),%esi`
/// are one question to the instruction set and a list of magic strings to
/// anything else. The list this used to be, `nop` and `int3`, did not know
/// the i386 `lea` filler, and every run of it after a declared end was listed
/// as a function (1 146 wrong starts on the rule-accuracy corpus).
fn is_filler(ctx: &Ctx, ins: &DecodedInsn) -> bool {
    ctx.arch.is_padding(ins)
}

/// The first real instruction after each declared function's end — the next
/// function, when the compiler laid them out back to back.
///
/// Stops at the first thing that is neither filler nor decodable: a gap that
/// holds data rather than code produces nothing rather than a guess.
fn after_declared_ends(ctx: &Ctx, bytes: &[u8], start: Va, declared: &[(u64, u64)]) -> BTreeSet<u64> {
    let lo = start.0;
    let hi = lo.saturating_add(bytes.len() as u64);
    let mut out = BTreeSet::new();
    for &(_, end) in declared {
        let mut va = end;
        while va >= lo && va < hi {
            if zero_fill(bytes, (va - lo) as usize) {
                va += 1;
                continue;
            }
            let Ok(ins) = ctx.arch.decode(&bytes[(va - lo) as usize..], Va(va)) else { break };
            if !is_filler(ctx, &ins) {
                out.insert(va);
                break;
            }
            va = va.saturating_add(u64::from(ins.len));
        }
    }
    out
}

/// Linear sweep of the code **between** declared functions, emitting a start
/// wherever one function has ended and the next has not been declared.
///
/// Bounded to the gaps on purpose: inside a declared extent the table already
/// answers the question, and past the last declared function there is no
/// bracket to stop at. That also bounds the cost to the part of the image the
/// image itself does not describe.
///
/// The hard part is a jump, and the error goes both ways. A jump can leave the
/// function, in which case what follows is the next one, or stay in it, in
/// which case what follows is the same function: a forward tail jump silenced
/// the sweep for the rest of its gap (2088 of one release PE's 2160 missed
/// functions lay after one), and a `match` through a jump table read as many
/// functions (the largest class of wrong starts). Not arming after a `jmp` at
/// all was measured and refused: 225 wrong starts gone, 225 true ones with them.
/// The rules below tell the two apart, and each states what it was measured to
/// do, in true starts (T) and wrong ones (W) against DWARF on x86-64, i686 and
/// PE, each number the step that rule made with the rules before it on. All
/// together: 4725 true starts gained, 3 wrong gained, 84 true lost, 2385 wrong
/// removed.
///
/// Measured and refused on top of those: a far jump not counting as leaving
/// once any dispatch has been seen in the gap (362 true starts lost for 3
/// wrong); filler required after a jump back into the current function (701
/// true for 215 wrong); an entry pattern closing a dispatch (4 true for 3
/// wrong, fitted to the table).
///
/// **All but one hold only where the architecture recognizes jump tables**
/// ([`Arch::recognizes_jump_tables`](n0xis_arch::Arch::recognizes_jump_tables)).
/// They read a stay-inside jump as "a table explained it, or something branches
/// back over it": with no recognizer a table's cases are indistinguishable from
/// functions and the jump leaving is not evidence of anything, so the sweep
/// keeps its one older answer, that a forward jump covers what it jumps over.
fn sweep_declared_gaps(ctx: &Ctx, bytes: &[u8], start: Va, declared: &[(u64, u64)], calls: &BTreeMap<u64, Va>) -> BTreeSet<u64> {
    let tables = ctx.arch.recognizes_jump_tables();
    let entry_alignment = ctx.arch.entry_alignment().max(1);
    let lo = start.0;
    let hi = lo.saturating_add(bytes.len() as u64);
    let mut out = BTreeSet::new();
    let table_starts = crate::switch::Starts::default();
    let at = |va: u64| -> Option<DecodedInsn> {
        (va >= lo && va < hi).then(|| ctx.arch.decode(&bytes[(va - lo) as usize..], Va(va)).ok())?
    };
    // The window's start brackets the code before its first declared function,
    // as a declared end does: a section begins with code. A window nothing is
    // declared in is left out, or every stub of a PLT section would be swept.
    let before_first = declared.iter().find(|(s, _)| *s >= lo && *s < hi).map(|&(s, _)| [(lo, lo), (s, s)]);
    for pair in declared.windows(2).chain(before_first.iter().map(|p| p.as_slice())) {
        // **Clip the gap to what was actually read.** The declared table
        // describes the whole image; `bytes` is one section of it, so a
        // declared function can end before the window starts and the next one
        // begin after it ends. Walking from an address below `lo` computes
        // `va - lo` on unsigned addresses: a release build wraps it, and the
        // walk then crawls one byte at a time from a nonsense offset up to the
        // window (the right answer, arrived at slowly); a debug build panics
        // outright, which is how this was found — on a real C library, through
        // the test that compares the function list with the linker's exports.
        let (gap_lo, gap_hi) = (pair[0].1.max(lo), pair[1].0.min(hi));
        if gap_hi <= gap_lo {
            continue;
        }
        let mut va = gap_lo;
        let mut armed = true;
        let mut reach = gap_lo;
        let mut targets: BTreeSet<u64> = BTreeSet::new();
        // A branch landed in the filler just walked: what follows the filler
        // is that branch's code going on, not a start. gcc `-O0` writes `jmp
        // 1f; nop; 1: nop; leave; ret` inside a function, and on the
        // rule-accuracy corpus that `leave` was listed.
        let mut filler_targeted = false;
        let mut filler_seen = false;
        let mut after_jump = false;
        let mut after_far_jump = false;
        // An indirect jump through a register that no table explained, and no
        // filler or call target since. Open dispatch.
        let mut open_dispatch = false;
        // The instructions since the last start: what a dispatch's bound check
        // and table base are looked for in.
        let mut walked: Vec<DecodedInsn> = Vec::new();
        // Each conditional branch back within this gap, `(from, to)`.
        let mut backs: Vec<(u64, u64)> = Vec::new();
        let mut gap_out: BTreeSet<u64> = BTreeSet::new();
        while va < gap_hi {
            // Rule B, on every architecture: step by what the instruction set
            // says, for filler as for what does not decode. A byte-wise step
            // left the word boundary on AArch64 and read made-up instructions
            // from inside words, which is where its odd addresses came from;
            // on x86 the step is one byte, as it always was.
            let off = (va - lo) as usize;
            let step = ctx.arch.resync_step(&bytes[off..]).get();
            if bytes[off..].iter().take(step).all(|b| *b == 0) {
                va += step as u64;
                continue;
            }
            let Some(ins) = at(va) else {
                va += step as u64;
                continue;
            };
            if is_filler(ctx, &ins) {
                filler_seen = true;
                filler_targeted |= targets.contains(&va);
                va = va.saturating_add(u64::from(ins.len));
                continue;
            }
            // Rule I, open dispatch. After an indirect jump through a register
            // no table explained, the code that follows directly is the rest
            // of that dispatch until filler or a call target shows otherwise.
            // Direct jumps inside it stay in it too. T-64, T+ 11 fewer, W-1531,
            // W+ 13 fewer: the rule that removes the most wrong starts.
            if filler_seen || calls.contains_key(&va) {
                open_dispatch = false;
            }
            // Rule C. Code after a far jump with no filler between is a cold
            // part of the same function far more often than a new one, and a
            // compiler aligns what it enters. T+ 49 fewer, W+ 82 fewer.
            let cold_part = after_far_jump && !va.is_multiple_of(entry_alignment);
            if armed && va >= reach && !targets.contains(&va) && !filler_targeted && !cold_part && !(open_dispatch && after_jump) {
                gap_out.insert(va);
                walked.clear();
            }
            filler_targeted = false;
            if matches!(ins.kind, InsnKind::Jump | InsnKind::CondJump)
                && let Some(t) = ins.target
            {
                // Rule A. A jump past the gap's end has left the function: the
                // gap ends where the next declared function begins, so nothing
                // of this function lies there. It says nothing about the rest
                // of the gap. T+4785, W+131, alone.
                if t.0 > va && !(tables && t.0 >= gap_hi) {
                    reach = reach.max(t.0);
                    targets.insert(t.0);
                }
                if tables && ins.kind == InsnKind::CondJump && t.0 <= va && t.0 >= gap_lo {
                    backs.push((va, t.0));
                }
            }
            let indirect = ins.kind == InsnKind::Jump && ins.target.is_none();
            if tables {
                walked.push(ins.clone());
            }
            if tables && indirect {
                // Rule E. A jump table's cases are exactly where this function
                // goes on: not starts, and only they (the older form, which
                // covered everything up to the last case, cost T-1996 for
                // W-1469 and this one T-19 for W-453). Only a whole table, with
                // a bound and as many cases as it says, and none of them a
                // call target, which is a table of functions.
                let block_start = walked[..walked.len() - 1]
                    .iter()
                    .rposition(|i| matches!(i.kind, InsnKind::CondJump | InsnKind::Jump | InsnKind::Ret | InsnKind::Int | InsnKind::Call))
                    .map_or(0, |p| p + 1);
                if let Some(dispatch) = crate::switch::Dispatch::at(ctx, &walked, block_start, || crate::xref::function_dispatches(ctx, ins.va).remove(&ins.va.0)) {
                    let bases = crate::switch::TableBases::for_graph(ctx, &walked, [&dispatch.disp]);
                    let switch = dispatch.resolve(ctx, &bases, &table_starts);
                    let whole = switch.bound().is_some_and(|b| switch.cases.len() as u64 == b + 1);
                    if switch.resolved && whole && !switch.cases.iter().any(|c| calls.contains_key(&c.0)) {
                        for case in &switch.cases {
                            targets.insert(case.0);
                            gap_out.remove(&case.0);
                        }
                    }
                }
                // What the jump reads decides whether this opens a dispatch: a
                // jump through a memory slot alone is a thunk.
                let regs = ctx.arch.regs();
                open_dispatch |= ctx.arch.reg_access(&ins).reads.iter().any(|r| {
                    let r = ctx.arch.normalize_reg(r);
                    regs.by_name(&r).is_some() && Some(r.as_str()) != ctx.arch.stack_pointer()
                });
            }
            let next = va.saturating_add(u64::from(ins.len));
            armed = match ins.kind {
                // A function ends at a `ret` only when filler follows it —
                // otherwise it is an early return and the function goes on.
                InsnKind::Ret => at(next).is_some_and(|n| is_filler(ctx, &n)),
                InsnKind::Jump => true,
                _ => false,
            };
            filler_seen = false;
            after_jump = ins.kind == InsnKind::Jump;
            after_far_jump = tables && after_jump && ins.target.is_some_and(|t| t.0 >= gap_hi);
            va = next;
        }
        if tables {
            // Rule H. T-1, W-189, W+ 5 fewer.
            gap_out.retain(|&c| !enters_mid_function(ctx, bytes, lo, hi, c));
            // Rule F. A conditional branch back joins everything between it
            // and its target into one function: a loop does not span two. Not
            // back to a call target, which is a function of its own, and not
            // an unconditional jump, which a tail call to an earlier function
            // in the same gap also is. W-212 at no cost in true starts.
            for &(from, to) in &backs {
                // `to == from`, a branch to itself, spans nothing. As a range
                // from `to + 1` it panicked, in the first measurement of this.
                if to >= from || calls.contains_key(&to) {
                    continue;
                }
                let joined: Vec<u64> = gap_out.range(to..=from).copied().collect();
                for c in joined {
                    gap_out.remove(&c);
                }
            }
        }
        out.extend(gap_out);
    }
    out
}

/// Rule H of the gap sweep: code that uses what no function entry has. Reads a
/// callee-saved register it never wrote, other than to save it, or gives back
/// stack it never took. Looks at the straight line from `va`, up to 16
/// instructions.
fn enters_mid_function(ctx: &Ctx, bytes: &[u8], lo: u64, hi: u64, va: u64) -> bool {
    /// Far enough to pass any prologue; what is past it says nothing of the entry.
    const LOOK_AHEAD: usize = 16;
    let abi = n0xis_sources::MemorySource::abi_name(ctx.source);
    let (Some(conv), Some(sp)) = (ctx.arch.calling_convention(abi), ctx.arch.stack_pointer()) else {
        return false;
    };
    let regs = ctx.arch.regs();
    let callee_saved = |r: &str| r != sp && regs.by_name(r).is_some_and(|id| !conv.volatile.contains(&id));
    let mut written: BTreeSet<String> = BTreeSet::new();
    let mut at = va;
    let mut took_stack = false;
    for _ in 0..LOOK_AHEAD {
        if at < lo || at >= hi {
            return false;
        }
        let Ok(ins) = ctx.arch.decode(&bytes[(at - lo) as usize..], Va(at)) else {
            return false;
        };
        let mut access = ctx.arch.reg_access(&ins);
        for r in access.reads.iter_mut().chain(access.writes.iter_mut()) {
            *r = ctx.arch.normalize_reg(r);
        }
        if access.writes.iter().any(|r| r == sp) {
            if !ctx.arch.gives_back_stack(&ins) {
                took_stack = true;
            } else if !took_stack {
                return true;
            }
        }
        // An instruction that uses the stack pointer is saving or restoring;
        // padding reads a register only to encode its length.
        if !access.reads.iter().any(|r| r == sp) && !is_filler(ctx, &ins) && access.reads.iter().any(|r| callee_saved(r) && !written.contains(r) && !access.writes.contains(r)) {
            return true;
        }
        written.extend(access.writes);
        if matches!(ins.kind, InsnKind::Ret | InsnKind::Jump | InsnKind::Int) {
            return false;
        }
        at = at.saturating_add(u64::from(ins.len.max(1)));
    }
    false
}

/// What one sweep of the code says to discovery ([`sweep_calls_and_fallthroughs`]).
struct SweptCode {
    /// Each target of a direct `call`, with the first call to it.
    call_targets: BTreeMap<u64, Va>,
    /// The candidates the code before runs on into.
    fallen_into: BTreeSet<u64>,
    /// The jump tables passed over, `(from, to)` in address order.
    tables: Vec<(u64, u64)>,
}

/// Every address a direct `call` in `bytes` names, each with the first call
/// that names it (in address order) — the instruction `n0xis why` cites.
///
/// The sweep is linear and resynchronizing ([`Arch::decode_range`]) — data in a
/// code section decodes as nonsense, and nonsense that happens to look like
/// `call rel32` names an address. That risk is why the caller still refuses a
/// target a declared extent already claims, and it is bounded in practice: on
/// the image this was measured against, the sweep produced no target that was
/// not a function entry.
///
/// Swept ([`crate::sweep`]) rather than decoded all at once: a 10 MB code section is
/// millions of instructions, and only the handful of call targets is kept.
///
/// The same sweep answers, for each address in `candidates`, whether the
/// instruction that ends there runs on into it ([`runs_on`]), which only a
/// linear decode of what comes before can say; `fallen_into` holds those
/// candidates. Fixed-width code answers exactly; on x86 it is the sweep's
/// reading, and where the sweep has no instruction ending at a candidate it
/// says nothing.
///
/// And it says where the jump tables are that it passed over: MSVC
/// puts one after its function's last instruction, and often after the end its unwind
/// entry states, where the next function was looked for.
fn sweep_calls_and_fallthroughs(ctx: &Ctx, bytes: &[u8], start: Va, candidates: &BTreeSet<u64>) -> SweptCode {
    let mut out = BTreeMap::new();
    let mut fallen_into = BTreeSet::new();
    // Both come in address order.
    let mut candidates = candidates.iter().copied().peekable();
    let passed = crate::sweep::sweep_bare(ctx, start, bytes.len() as u64, crate::sweep::SWEEP_CHUNK, |ins| {
        let end = ins.va.0.saturating_add(u64::from(ins.len));
        if ins.kind == n0xis_arch::InsnKind::Call
            && let Some(t) = ins.target
            && !reads_its_own_address(ctx, bytes, start, end, t)
        {
            out.entry(t.0).or_insert(ins.va);
        }
        while candidates.next_if(|&c| c < end).is_some() {}
        if candidates.peek() == Some(&end) && ctx.arch.decode(ins.bytes, ins.va).is_ok_and(|ins| runs_on(ctx, &ins)) {
            fallen_into.insert(end);
        }
        std::ops::ControlFlow::Continue(())
    });
    // Only the first read of a sweep can fail, and `bytes` is what that one gives.
    SweptCode { call_targets: out, fallen_into, tables: passed.unwrap_or_default().tables.into_iter().collect() }
}

/// Whether control certainly goes on to the next address after `ins`: an
/// ordinary instruction, or a conditional branch not taken. Then what follows
/// is the same function going on, because a function does not end by falling
/// into the next. Not padding, nor a section's zero fill, which precede
/// functions and which control never reaches; not a `call`, which may not
/// return; not what does not decode.
fn runs_on(ctx: &Ctx, ins: &DecodedInsn) -> bool {
    matches!(ins.kind, InsnKind::Seq | InsnKind::Other | InsnKind::CondJump) && !is_filler(ctx, ins) && !ins.bytes.iter().all(|b| *b == 0)
}

/// Whether the call that ends at `next` (whose direct target is `target`) is the get-PC idiom of
/// position-independent i386 code: a call to the instruction right after
/// itself, which pops the address the call pushed (clang's `call .L0$pb;
/// .L0$pb: pop %eax`). It reads the code's own address and enters no function;
/// taken as a call, every i686 clang build listed the `pop` as one — 4 223
/// wrong starts on the rule-accuracy corpus without unwind tables
/// (docs/VERIFICATION.md).
///
/// Both halves are needed. A call to the next instruction that does not pop is
/// kept: a function that ends in a call to a `noreturn` one the compiler laid
/// out right after it is the same shape, and there the target is a function.
/// A function does not begin by popping its own return address. A call to
/// `__x86.get_pc_thunk.*` (gcc's form of the idiom) names a real function
/// elsewhere and is not this.
fn reads_its_own_address(ctx: &Ctx, bytes: &[u8], start: Va, next: u64, target: Va) -> bool {
    if target.0 != next {
        return false;
    }
    let Some(rest) = next.checked_sub(start.0).and_then(|off| bytes.get(usize::try_from(off).ok()?..)) else { return false };
    ctx.arch.decode(rest, target).is_ok_and(|ins| ins.mnemonic == "pop")
}

/// The discovery artifact (`n0xis.function.discover.v1`).
#[derive(Clone, Debug, Serialize)]
pub struct DiscoverArtifact {
    pub start: Va,
    pub scanned_bytes: usize,
    /// How many candidates `functions` carries (**not** how many exist — see
    /// `meta.total`/`meta.truncated` on the envelope).
    pub count: usize,
    pub functions: Vec<FunctionCandidate>,
    /// `true` when the scan stopped at `limit` with bytes left unscanned, so
    /// more candidates exist beyond what is returned. The exact remaining count
    /// is deliberately not computed — finishing the scan is the work the cap
    /// exists to avoid.
    pub truncated: bool,
}

/// Function discovery pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscoverPass;

impl Pass for DiscoverPass {
    type In = DiscoverInput;
    type Out = DiscoverArtifact;

    fn name(&self) -> &'static str {
        "function.discover"
    }

    fn run(&self, ctx: &Ctx, input: DiscoverInput) -> Result<DiscoverArtifact, CoreError> {
        Ok(discover_entries(ctx, input.start, input.size)?.page(ctx, input.offset, input.limit))
    }
}

/// Every function start discovery finds in `[start, start + size)`, in address
/// order, each with the extent a declaration states and every source that
/// found it. This is the expensive half of discovery, and it reads only bytes,
/// the architecture and the declared functions, never a name; so it can be kept
/// for an image that cannot change and paged with names attached per page
/// ([`Discovered::page`]).
///
/// Also the format of the kept list on disk: its key carries a format tag, so a
/// list kept before the sources were recorded misses rather than misreads.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct Discovered {
    pub start: Va,
    pub scanned_bytes: usize,
    pub entries: Vec<DiscoveredStart>,
}

/// One function start, as discovery found it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct DiscoveredStart {
    pub va: Va,
    /// The extent a declaration states, when one does.
    pub stated_end: Option<StatedEnd>,
    /// Every declaration and every rule that produced this start, in the order
    /// discovery ran them — never only the first.
    pub sources: Sources<StartSource>,
}

/// An exclusive end a declaration states, and what states it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct StatedEnd {
    pub end: Va,
    pub by: Sources<StatedBy>,
    /// The function's parts that do not continue `[start, end)`
    /// ([`crate::StatedFunction::detached`]), as the same declaration states
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detached: Vec<n0xis_sources::FunctionPart>,
}

impl Discovered {
    /// The end the function list gives `entry`, and where it came from.
    ///
    /// A stated size (ELF `st_size`, a PE `.pdata` entry) makes `end` a fact —
    /// so a scanned image gets exact extents instead of leaving every consumer
    /// to infer one. The symbol seam's length is asked first, then the extent a
    /// declaration handed to discovery states. The one rule for both
    /// [`Self::page`] and `n0xis why`, so the two cannot give one function two
    /// ends. `None`: nothing states one.
    pub fn end_of(ctx: &Ctx, entry: &DiscoveredStart) -> Option<(Va, EndFrom)> {
        let va = entry.va;
        ctx.symbols
            .and_then(|s| s.symbol_size(va))
            .and_then(|n| va.0.checked_add(n))
            .map(|end| (Va(end), EndFrom::SymbolSize))
            .or_else(|| entry.stated_end.as_ref().map(|s| (s.end, EndFrom::Stated(s.by.clone()))))
    }

    /// How many functions were found, all pages together.
    pub fn total(&self) -> usize {
        self.entries.len()
    }

    /// Entries `offset..offset + limit` (`limit` 0: all from `offset`), named
    /// and sized by `ctx`'s symbols as they are now. Page N is the same set of
    /// addresses however it was reached.
    pub fn page(&self, ctx: &Ctx, offset: usize, limit: usize) -> DiscoverArtifact {
        let unlimited = limit == 0;
        let mut functions = Vec::new();
        let mut hit_limit = false;
        for entry in self.entries.iter().skip(offset) {
            if !unlimited && functions.len() >= limit {
                hit_limit = true;
                break;
            }
            let va = entry.va;
            let end = Self::end_of(ctx, entry).map(|(end, _)| end);
            functions.push(FunctionCandidate {
                name: crate::function_name(ctx, va),
                va,
                end,
                index: function_index(ctx, va),
                detached: entry.stated_end.as_ref().map(|s| s.detached.clone()).unwrap_or_default(),
                part_of_a_function: ctx.function_holding(va).is_some_and(|f| f.start == va && f.is_a_part()),
            });
        }
        DiscoverArtifact {
            start: self.start,
            scanned_bytes: self.scanned_bytes,
            count: functions.len(),
            functions,
            truncated: hit_limit,
        }
    }
}

/// The index of the function that starts at `va`, on an image whose functions
/// are identified by index (a WebAssembly module); `None` on a native image.
/// What the function list gives beside each start, and `why` beside its one.
pub fn function_index(ctx: &Ctx, va: Va) -> Option<u32> {
    ctx.arch.indexed_function(va).filter(|f| f.body == va).map(|f| f.index)
}

/// Find every function start in `[start, start + size)`. See [`Discovered`].
pub fn discover_entries(ctx: &Ctx, start: Va, size: usize) -> Result<Discovered, CoreError> {
    let input = DiscoverInput { start, size, limit: 0, offset: 0 };
    {
        let bytes = ctx.source.read(input.start, input.size)?;
        let prologues = ctx.arch.prologues(n0xis_sources::MemorySource::abi_name(ctx.source));
        let range = input.start.0..input.start.0.saturating_add(bytes.len() as u64);

        // Facts first. A start the image declares is not a guess, and it comes
        // with an authoritative extent (see `Ctx::functions`).
        //
        // Every rule below **adds** its source to a start it finds, including
        // one already found: a start keeps everything that found it, never
        // only the first (docs/design/WHY.md §3).
        let mut found: BTreeMap<u64, Found> = BTreeMap::new();
        let mut declared: Vec<(u64, u64)> = Vec::new();
        // The parts of declared functions that do not continue their first
        // range (an x64 unwind continuation placed elsewhere): code of a
        // function, never the start of one, wherever a rule below lands.
        let mut parts: Vec<(u64, u64)> = Vec::new();
        let every = ctx.functions.is_some_and(|f| f.coverage == n0xis_sources::StartCoverage::Every);
        for f in ctx.functions.map_or(&[][..], |f| f.extents) {
            let (s, e) = (f.start, f.end);
            // `end <= start` is a declared *start* with no stated length — a PE
            // export, say, on an image with no `.pdata` to give extents. It
            // seeds the start and leaves the extent to be inferred; it must not
            // overwrite a real extent already recorded for the same address.
            let extent = (e.0 > s.0).then(|| StatedEnd { end: e, by: f.stated_by.clone(), detached: f.detached().to_vec() });
            // A function of no bytes at the window's end — a corrupted
            // module's last body of size 0, which starts where the code
            // section ends — holds no byte of any window and is in this one,
            // where the image declares every function: left out, it was a
            // declared function no list showed.
            let at_end = every && extent.is_none() && s.0 == range.end;
            if range.contains(&s.0) || at_end {
                for by in f.stated_by.iter() {
                    record(&mut found, s.0, StartSource::Stated(*by));
                }
                let slot = found.get_mut(&s.0).expect("recorded just above");
                if slot.stated_end.is_none() {
                    slot.stated_end = extent;
                }
            }
            if e.0 > s.0 {
                declared.push((s.0, e.0));
            }
            parts.extend(f.detached().iter().map(|p| (p.start.0, p.end.0)));
        }
        declared.sort_unstable();
        parts.sort_unstable();
        // Where the image declares every function it has, with its extent (a
        // WebAssembly module: one body per defined function, and between the
        // bodies only their sizes), the declarations are the answer. Every rule
        // below exists to find a function nothing declares, and here there is
        // none to find: the instruction after a body's end is the next body's
        // size, decoded as code, and each would invent a function a few bytes
        // before a real one (the lead's DECISIONS item 10).
        if every {
            return Ok(Discovered { start: input.start, scanned_bytes: bytes.len(), entries: entries(found) });
        }

        // A declared extent settles every address inside it: whatever the scan
        // matches there is part of *that* function, not the start of another
        // one. This is the same rule as trusting a declared start, applied to
        // the rest of the range it claims.
        // The declared function `va` lies strictly inside, if any.
        let declared_around = |va: u64| -> Option<(u64, u64)> {
            match declared.binary_search_by(|(s, _)| s.cmp(&va)) {
                Ok(_) => None, // the start itself, already carried above
                Err(0) => None,
                Err(i) => {
                    let (s, e) = declared[i - 1];
                    (va > s && va < e).then_some((s, e))
                }
            }
        };
        // The part of a declared function `va` lies in, its first byte
        // included: a part's start is no function's start.
        let part_around = |va: u64| -> Option<(u64, u64)> {
            let i = parts.partition_point(|(s, _)| *s <= va);
            parts[..i].iter().rev().find(|(_, e)| va < *e).copied()
        };
        let inside_a_declared_function = |va: u64| declared_around(va).is_some() || part_around(va).is_some();
        // Whether the instruction that ends exactly at `va`, decoding from the
        // declared start `from`, is a `call`: then `va` is where that call
        // returns, inside the same function. `None` when the walk cannot reach
        // `va` (the start lies outside the window, or the decode drifts past it).
        let after_a_call = |from: u64, va: u64| -> Option<bool> {
            let lo = input.start.0;
            if from < lo {
                return None;
            }
            let mut at = from;
            let mut last = None;
            while at < va {
                let ins = ctx.arch.decode(bytes.get((at - lo) as usize..)?, Va(at)).ok()?;
                if ins.len == 0 {
                    return None;
                }
                last = Some(ins.kind);
                at += u64::from(ins.len);
            }
            (at == va).then_some(last == Some(InsnKind::Call))
        };

        // The scan's matches, and the one sweep of the code: its call targets, which of
        // the matches the code before runs on into, and its jump tables.
        let align = ctx.arch.entry_alignment().max(1);
        let markers = ctx.arch.entry_markers();
        let max_pat = prologues.iter().map(|p| p.len()).max().unwrap_or(0);
        let mut matches: Vec<(u64, bool)> = Vec::new();
        let mut i = 0usize;
        while i + max_pat <= bytes.len() {
            if prologues.iter().any(|p| bytes[i..].starts_with(p)) {
                matches.push((input.start.0 + i as u64, markers.iter().any(|p| bytes[i..].starts_with(p))));
                // Skip ahead so overlapping patterns in one prologue count once.
                i += 8;
                continue;
            }
            i += 1;
        }
        let weak: BTreeSet<u64> =
            matches.iter().filter(|(va, marker)| !marker && va.is_multiple_of(align) && !inside_a_declared_function(*va)).map(|(va, _)| *va).collect();
        let SweptCode { call_targets, fallen_into, tables } = sweep_calls_and_fallthroughs(ctx, &bytes, input.start, &weak);
        // What brackets a gap: a declared function's range, a part of one, and a
        // jump table that lies in neither. The instruction after the end of any of
        // them begins whatever comes next. A table was read as code before: the
        // first of its words after the end its function's unwind entry states was
        // listed as the next function's start.
        // One outside the code (some lie among the constants) brackets nothing of it.
        let in_a_gap = tables.iter().filter(|(from, _)| range.contains(from) && !inside_a_declared_function(*from));
        let mut brackets: Vec<(u64, u64)> = declared.iter().chain(&parts).chain(in_a_gap).copied().collect();
        brackets.sort_unstable();
        let in_a_table = |va: u64| {
            let i = tables.partition_point(|(from, _)| *from <= va);
            i > 0 && va < tables[i - 1].1
        };
        // The code that begins where a known function ends.
        //
        // A compiler emits functions back to back with alignment padding
        // between them, so the first instruction after a function's declared
        // end is, overwhelmingly, the next function — and the small leaf
        // helpers this misses have no prologue and no unwind record, so nothing
        // else can see them. Measured against an independent function table on
        // a real C++ DLL: 353 addresses this produces that the exception table
        // does not already state, of which **343 are function entries there and
        // none is interior to a known function**.
        //
        // It needs an extent to start from, which is why it is a rule about
        // *declared* functions: a start with no stated length says nothing
        // about where the next one begins.
        for va in after_declared_ends(ctx, &bytes, input.start, &brackets) {
            if range.contains(&va) && !inside_a_declared_function(va) && !in_a_table(va) {
                record(&mut found, va, StartSource::AfterDeclaredEnd);
            }
        }

        // …and then the rest of that gap. A run of small helpers is emitted back
        // to back with no filler between them, so "the instruction after a
        // declared end" finds only the first of each run. Sweeping the whole
        // gap linearly finds the rest.
        //
        // Two tests keep it from cutting a real function in half, and both were
        // added because measuring showed the damage they prevent:
        //
        // - a `ret` only ends a function when **filler follows it**; a bare
        //   `ret` in the middle of a run of code is an early return. Without
        //   this, 43 of 274 candidates landed inside a known function.
        // - a candidate may not be a place anything **already branches to**,
        //   nor lie before the furthest forward branch target seen. A function
        //   with a forward jump over its own tail otherwise reads as two.
        //
        // Measured on a real C++ DLL: 233 addresses the other sources do not
        // have, 226 of them function entries per an independent function table
        // and 5 interior to one. That takes the functions that table has and
        // n0xis did not from 478 to 5.
        //
        // The call sweep runs first because the gap sweep reads its targets. The
        // scan's candidates before both, so the one sweep can say what runs into
        // each of them: the matches at an entry-aligned address with no
        // declared extent around them, and only the patterns that are no
        // marker (an architecture-required landing pad is its own evidence).
        for va in sweep_declared_gaps(ctx, &bytes, input.start, &brackets, &call_targets) {
            if range.contains(&va) && !inside_a_declared_function(va) {
                record(&mut found, va, StartSource::GapSweep);
            }
        }

        // A direct `call` names its callee. Unlike a prologue pattern this is
        // not a guess about what the bytes look like — it is how control
        // reaches the function at all, and a compiler cannot withhold it.
        //
        // It matters because the two existing sources both miss the same kind
        // of function: a small leaf helper sets up no frame (no prologue to
        // match) and needs no unwind data (no entry in the exception table).
        // Measured against an independent function table on a real C++ DLL: of
        // 494 distinct direct-call targets in the image, every single one was a
        // function entry there and none pointed into the middle of one — and 47
        // of them were functions neither of the other two sources had.
        //
        // A declared extent still wins: an address a function table places
        // *inside* a function is not a second function, whatever branches at it.
        for (va, from) in call_targets {
            if range.contains(&va) && !inside_a_declared_function(va) && !in_a_table(va) {
                record(&mut found, va, StartSource::CallTarget { from });
            }
        }

        // Then the scan, for the gaps the declarations leave. A pattern match
        // that no declaration confirms must be **entry-aligned**: the scan
        // walks every byte offset, so a short pattern also matches inside a
        // longer instruction, and a compiler aligns what it enters. On one Qt
        // build that rule dropped 3 978 of 4 483 unconfirmed candidates — an
        // independent function table calls 4 461 of them the middle of another
        // function — while costing 13 of 13 934 real starts.
        //
        // And not where the code before runs on into it: `push %rbx; sub
        // $8,%rsp` on a 16-byte boundary, an AArch64 `cbz` over a frame set up
        // late, are the middle of a function whatever the bytes look like.
        // The declared ranges with a marker inside that jump through a
        // computed address ([`jumps_through_a_computed_address`]), each decoded
        // once.
        let mut computed: BTreeMap<(u64, u64), bool> = BTreeMap::new();
        matches.retain(|(va, _)| !in_a_table(*va));
        for &(va, marker) in &matches {
            if let Some(range) = part_around(va).or_else(|| declared_around(va)).filter(|_| marker) {
                computed.entry(range).or_insert_with(|| jumps_through_a_computed_address(ctx, &bytes, input.start, range));
            }
        }
        for (va, marker) in matches {
            // Inside a declared extent only the marker counts, and not where
            // a call returns: code after a `setjmp` carries `endbr64` too,
            // since `longjmp` comes back to it indirectly, and it goes on
            // with the same function (found on a Qt build, the one false
            // start of its 5 with no unwind entry).
            //
            // Nor in a range that jumps through a computed address: a
            // `goto *` lands on labels of its own function, and the compiler
            // marks each landing with `endbr64` as it marks an entry. glibc's
            // printf does it, and on a static executable without symbols 24
            // labels of two functions were listed as functions, 24 of the 25
            // markers kept inside an unwind range; the one entry among them
            // (`_dl_tlsdesc_undefweak`, in an FDE begun in the padding before
            // it) is in a range with no such jump (2026-11-15, against `nm`
            // of the unstripped twin; on the shared C library and a Python
            // runtime, 103 and 6 markers in such ranges, none a symbol's
            // start).
            //
            // Nor where the range's exception table has a landing pad: the unwinder
            // comes to it by an indirect jump, and the compiler marks it. (A C++
            // runtime and a Qt library built with the marks: 90 and 249 pads listed
            // as functions, all but none of their starts inside a stated range.)
            let a_pad = ctx.function_holding(Va(va)).is_some_and(|f| f.has_a_pad_at(Va(va)));
            let inside = |(from, end): (u64, u64)| {
                marker && !a_pad && after_a_call(from, va) != Some(true) && computed.get(&(from, end)) != Some(&true)
            };
            let entry = match (part_around(va), declared_around(va)) {
                (Some(range), _) => range.0 != va && inside(range),
                (None, None) => !fallen_into.contains(&va),
                (None, Some(range)) => inside(range),
            };
            if va.is_multiple_of(align) && entry {
                record(&mut found, va, StartSource::Prologue);
            }
        }

        Ok(Discovered { start: input.start, scanned_bytes: bytes.len(), entries: entries(found) })
    }
}

/// Whether the code of `range` holds a jump to an address it computes (`jmp
/// rax`, `jmp [table + rax*8]`): a computed `goto`, a jump table, a call
/// through a pointer in tail position. `false` where the range is not in the
/// window `bytes` (at `base`) holds, which is no evidence either way.
fn jumps_through_a_computed_address(ctx: &Ctx, bytes: &[u8], base: Va, (from, end): (u64, u64)) -> bool {
    let Some(code) = from.checked_sub(base.0).and_then(|lo| bytes.get(lo as usize..(end - base.0) as usize)) else {
        return false;
    };
    ctx.arch.decode_range(code, Va(from), code.len()).iter().any(|i| i.kind == InsnKind::Jump && i.target.is_none())
}

/// A start while discovery runs: what the declarations state about its end,
/// and everything that found it so far.
struct Found {
    stated_end: Option<StatedEnd>,
    sources: Sources<StartSource>,
}

/// Record that `source` found a start at `va` — the one way any rule adds a
/// start, so none can add one without naming its category.
fn record(found: &mut BTreeMap<u64, Found>, va: u64, source: StartSource) {
    match found.entry(va) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(Found { stated_end: None, sources: Sources::one(source) });
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => slot.get_mut().sources.add(source),
    }
}

fn entries(found: BTreeMap<u64, Found>) -> Vec<DiscoveredStart> {
    found.into_iter().map(|(va, f)| DiscoveredStart { va: Va(va), stated_end: f.stated_end, sources: f.sources }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::StatedFunction;
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    /// A blob whose prologues sit on 16-byte boundaries, the way a compiler
    /// emits them — an unaligned match is no longer a candidate on its own, see
    /// `an_unaligned_prologue_match_is_not_a_candidate`.
    fn two_prologues() -> Vec<u8> {
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC]; // 0x1000 push rbp; mov rbp,rsp
        code.resize(0x10, 0x90); // padding to the next entry
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20, 0xC3]); // 0x1010 sub rsp,0x20
        code
    }

    /// A minimal PE image: header at `base`, one exception-directory entry
    /// written at the offset `magic` puts it, and a RUNTIME_FUNCTION table at
    /// RVA 0x200. `stray` is written at the *other* flavour's directory offset,
    /// standing in for the section-table bytes a wrong-flavour read lands on.
    fn synthetic_pe(magic: u16, dir: Option<(u32, u32)>, stray: Option<(u32, u32)>, table: &[(u32, u32, u32)]) -> Vec<u8> {
        const E_LFANEW: usize = 0x80;
        let mut img = vec![0u8; 0x400];
        img[..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());
        img[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
        let opt = E_LFANEW + 24;
        img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let (mine, theirs) = if magic == 0x10b { (96, 112) } else { (112, 96) };
        for (off, val) in [(opt + mine + 3 * 8, dir), (opt + theirs + 3 * 8, stray)] {
            if let Some((rva, size)) = val {
                img[off..off + 4].copy_from_slice(&rva.to_le_bytes());
                img[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
            }
        }
        for (i, (begin, end, unwind)) in table.iter().enumerate() {
            let at = 0x200 + i * 12;
            img[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            img[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            img[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
        }
        img
    }

    /// PE32 puts the data directory 16 bytes earlier than PE32+ does, and the
    /// bytes at the PE32+ offset in a PE32 belong to the section table. They
    /// parse as an RVA and a size like any other four bytes, so reading them
    /// does not fail — it answers. Measured on a 32-bit build with no
    /// exception directory at all: 50 "functions", the first ending before it
    /// began.
    #[test]
    fn a_32_bit_image_is_not_read_at_the_64_bit_directory_offset() {
        let img = synthetic_pe(
            0x10b,
            None,                             // PE32: no exception directory, which is the norm
            Some((0x200, 24)),                // section-table bytes that read as one
            &[(0x1000, 0x1010, 0x3000), (0x1020, 0x1030, 0x3000)],
        );
        let snap = Snapshot::builder().region(Va(0x400000), img).build();
        let err = discover_pdata(&snap, Va(0x400000)).expect_err("a PE32 has no x64 unwind table to discover from");
        assert!(
            format!("{err}").contains("PE32"),
            "the refusal must say which flavour it is, so the caller knows it asked the wrong question: {err}"
        );
    }

    /// The same header written as a PE32+ still answers, so the test above is
    /// measuring the offset and not merely a refusal to read anything.
    #[test]
    fn a_64_bit_image_is_still_read_at_its_own_directory_offset() {
        let img = synthetic_pe(0x20b, Some((0x200, 24)), None, &[(0x1000, 0x1010, 0x3000), (0x1020, 0x1030, 0x3000)]);
        let snap = Snapshot::builder().region(Va(0x140000000), img).build();
        let out = discover_pdata(&snap, Va(0x140000000)).expect("a PE32+ exception directory is readable");
        assert_eq!(out.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x140001000), Va(0x140001020)]);
        assert_eq!(out[0].end, Some(Va(0x140001010)), "the table's extent is a fact, not a heuristic");
    }

    /// A record whose end does not follow its start describes no function.
    /// Reporting it puts a function at an address that holds none, which is a
    /// misparse presented as a finding.
    #[test]
    fn a_runtime_function_that_ends_before_it_begins_is_not_a_function() {
        let img = synthetic_pe(0x20b, Some((0x200, 36)), None, &[(0x1000, 0x1010, 0x3000), (0x2000, 0x1000, 0x3000), (0x1020, 0x1030, 0x3000)]);
        let snap = Snapshot::builder().region(Va(0x140000000), img).build();
        let out = discover_pdata(&snap, Va(0x140000000)).expect("readable");
        assert_eq!(out.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x140001000), Va(0x140001020)]);
    }

    #[test]
    fn finds_prologues_in_a_code_blob() {
        let code = two_prologues();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.count, 2);
        assert!(!art.truncated);
        assert_eq!(art.functions[0].va, Va(0x1000));
        assert_eq!(art.functions[0].name, "sub_1000");
        assert_eq!(art.functions[1].va, Va(0x1010));
    }

    /// The function that begins where the last one ended.
    ///
    /// A compiler lays functions out back to back with alignment filler
    /// between them, so the first real instruction after a declared extent is
    /// the next function. Measured against an independent function table on a
    /// real C++ DLL: 353 addresses this produces that the exception table does
    /// not already state, 343 of them function entries there and none interior
    /// to a known function.
    #[test]
    fn the_first_instruction_after_a_declared_end_is_the_next_function() {
        // 0x1000: mov rax,[rdi] ; ret     — declared, extent stated
        // 0x1004: twelve int3 of alignment filler
        // 0x1010: mov rax,[rdi+8] ; ret   — no prologue, no unwind record
        let mut code = vec![0x48, 0x8B, 0x07, 0xC3];
        code.resize(0x10, 0xCC);
        code.extend_from_slice(&[0x48, 0x8B, 0x47, 0x08, 0xC3]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1004))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 0x15, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000), Va(0x1010)]);
    }

    /// A zero-filled code section holds no functions.
    ///
    /// The decoder turns `00 00` into `add byte ptr [rax], al` quite happily,
    /// so a gap of section fill read as code and a function was invented in it —
    /// caught by a synthetic image whose `.text` is all zeros, which is what
    /// the tail of a real section often is too.
    #[test]
    fn a_gap_of_zero_fill_holds_no_functions() {
        let mut code = vec![0x48, 0x8B, 0x07, 0xC3];
        code.resize(0x40, 0x00);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1004)), (Va(0x1030), Va(0x1034))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 0x40, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(
            art.functions.iter().map(|f| f.va).collect::<Vec<_>>(),
            vec![Va(0x1000), Va(0x1030)],
            "only the two the table declares"
        );
    }

    /// Filler all the way to the end of the range is not a function.
    #[test]
    fn a_gap_that_is_only_padding_produces_no_candidate() {
        let mut code = vec![0x48, 0x8B, 0x07, 0xC3];
        code.resize(0x20, 0xCC);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1004))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 0x20, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000)]);
    }

    /// The function a compiler gives no prologue and no unwind data.
    ///
    /// A small leaf helper sets up no frame and needs nothing unwound, so
    /// neither of the other two sources can see it; the only trace it leaves is
    /// the `call` that reaches it. Measured against an independent function
    /// table on a real C++ DLL, that trace was worth 47 functions the other two
    /// sources between them had missed, with nothing wrong added.
    #[test]
    fn a_function_with_no_prologue_is_still_found_by_the_call_that_reaches_it() {
        // 0x1000: push rbp ; mov rbp,rsp ; call 0x1020 ; ret
        // 0x1020: mov rax,[rdi] ; ret   — no prologue, nothing to unwind
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC, 0xE8, 0x17, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0x48, 0x8B, 0x07, 0xC3]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 0x24, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000), Va(0x1020)]);
    }

    /// …but a declared extent still settles it. A `call` that lands inside a
    /// function a table already delimits is a second entry point into that
    /// function, not a second function.
    #[test]
    fn a_call_into_a_declared_function_does_not_split_it_in_two() {
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC, 0xE8, 0x17, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0x48, 0x8B, 0x07, 0xC3]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1024))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 0x24, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000)]);
    }

    #[test]
    fn an_unaligned_prologue_match_is_not_a_candidate() {
        // The same two prologues, the second moved off a 16-byte boundary. The
        // scan walks every byte offset, so a short pattern matches inside a
        // longer instruction as readily as at an entry; on one Qt build,
        // requiring alignment dropped 3 978 of 4 483 unconfirmed candidates
        // that an independent function table calls the middle of a function.
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC];
        code.resize(0x18, 0x90);
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20, 0xC3]); // 0x1018 — unaligned
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000)]);
    }

    #[test]
    fn a_prologue_inside_a_declared_function_is_not_a_second_function() {
        // The canary store, the epilogue's stack adjustment, a byte pattern
        // that happens to fall inside a longer instruction — all of them match
        // a prologue mid-function. A declared extent settles them: 499 of the
        // 502 candidates left on a Qt build after the alignment rule were
        // inside a function `.eh_frame` already delimits.
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC]; // 0x1000, a real entry
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]); // 0x1020, aligned but inside
        code.resize(0x40, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1030))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000)]);

        // …and with nothing declared, the same match is still a candidate: the
        // rule only ever spends a fact it has.
        let ctx = Ctx::new(&snap, &arch);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000), Va(0x1020)]);
    }

    #[test]
    fn an_entry_marker_survives_inside_a_declared_extent() {
        // Several entry points can share one unwind range — glibc's `tlsdesc`
        // helpers do, and `_dl_tlsdesc_undefweak` sits inside the FDE of the
        // one before it. `endbr64` is required by the architecture at any
        // indirectly-reachable entry, so it is evidence the weak patterns are
        // not, and it is trusted there.
        let mut code = vec![0xF3, 0x0F, 0x1E, 0xFA]; // 0x1000 endbr64
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // 0x1020 endbr64, inside
        code.resize(0x30, 0x90);
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]); // 0x1030 weak, inside
        code.resize(0x40, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1040))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(
            art.functions.iter().map(|f| f.va).collect::<Vec<_>>(),
            vec![Va(0x1000), Va(0x1020)],
            "the marker is kept, the stack-adjust idiom is not",
        );
    }

    #[test]
    fn a_marker_a_computed_goto_lands_on_is_not_an_entry() {
        // `goto *` lands on labels of its own function, and with CET each
        // carries `endbr64`: glibc's printf, 24 labels listed as functions on
        // a static executable without symbols. The same marker in a range with
        // no such jump is still an entry (`an_entry_marker_survives_…`).
        let mut code = vec![0xF3, 0x0F, 0x1E, 0xFA]; // 0x1000 endbr64, the declared start
        code.extend_from_slice(&[0xFF, 0xE2]); // 0x1004 jmp rdx
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // 0x1020 endbr64: a label
        code.extend_from_slice(&[0xFF, 0xE2]); // 0x1024 jmp rdx
        code.resize(0x40, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1040))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.iter().map(|f| f.va).collect::<Vec<_>>(), vec![Va(0x1000)], "the label is not a function");
    }

    #[test]
    fn a_marker_an_exception_comes_to_is_not_an_entry() {
        let mut code = vec![0xF3, 0x0F, 0x1E, 0xFA]; // 0x1000 endbr64, the stated start
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // 0x1020 endbr64
        code.resize(0x40, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let starts = |regions: Vec<crate::EhRegion>| {
            let f = crate::EhFunction { start: Va(0x1000), end: Va(0x1040), detached: Vec::new(), begins_in_a_frame: false, regions };
            let stated = [StatedFunction::of_unwind(&f, crate::StatedBy::EhFrame)];
            let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            let art = DiscoverPass.run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 }).unwrap();
            art.functions.iter().map(|f| f.va.0).collect::<Vec<_>>()
        };
        let pad = crate::EhRegion { try_start: Va(0x1008), try_end: Va(0x100d), landing_pad: Va(0x1020), pushed_arguments: false, entered: crate::PadEntry::WithTheException };
        assert_eq!(starts(vec![pad]), [0x1000]);
        assert_eq!(starts(Vec::new()), [0x1000, 0x1020], "with no table the marker is an entry");
    }

    #[test]
    fn a_marker_where_a_call_returns_is_not_an_entry() {
        // `call setjmp` then `endbr64`: `longjmp` returns there indirectly, so
        // the compiler marks it, but it is the same function going on.
        let mut code = vec![0xF3, 0x0F, 0x1E, 0xFA]; // 0x1000 endbr64, the declared start
        code.resize(0x1B, 0x90);
        code.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // 0x101b call 0x1020
        code.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // 0x1020 endbr64: a return site
        code.resize(0x2F, 0x90);
        code.push(0xC3); // 0x102f ret
        code.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // 0x1030 endbr64: a second entry
        code.resize(0x40, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1040))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(
            art.functions.iter().map(|f| f.va).collect::<Vec<_>>(),
            vec![Va(0x1000), Va(0x1030)],
            "the return site is not an entry; the marker after a `ret` still is",
        );
    }

    #[test]
    fn a_stated_start_is_a_fact_and_needs_no_prologue() {
        // What the image declares wins over what the scan can pattern-match:
        // an unaligned start with no recognised prologue is still a function
        // when `.eh_frame` or `.pdata` says so, and it arrives with its extent.
        let code = vec![0x90; 0x40];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1023), Va(0x1030))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 })
            .unwrap();
        assert_eq!(art.functions.len(), 1);
        assert_eq!(art.functions[0].va, Va(0x1023));
        assert_eq!(art.functions[0].end, Some(Va(0x1030)), "a declared extent is carried through");
    }

    #[test]
    fn a_symbol_on_a_function_start_names_the_candidate() {
        use n0xis_contracts::{SymKind, Symbol};
        let snap = Snapshot::builder()
            .region(Va(0x1000), two_prologues())
            .symbol(Symbol { va: Va(0x1000), name: "PlayerHealth$$ApplyDamage".into(), kind: SymKind::Function, module: String::new() })
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(&snap);
        let art = DiscoverPass.run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 100, offset: 0 }).unwrap();
        assert!(art.functions[0].name.contains("PlayerHealth"), "a named function start must carry its name, got {}", art.functions[0].name);
        assert_eq!(art.functions[1].name, "sub_1010", "a function with no symbol keeps the address placeholder");
        // The *near-miss* half of the rule cannot be proved here: `Snapshot`
        // resolves symbols by exact address, so it can never return a covering
        // one. It is asserted where a span-attributing provider actually exists
        // — `phase12_il2cpp.rs`, against a real imported index.
    }

    // ---- Where each start came from (docs/design/WHY.md §4, rung 1) ----
    //
    // Each image below is planted so that exactly one rule can produce the
    // start asked about — the answer is known before the question — and the
    // sources are asserted whole, not as "contains": a rule that also fired
    // where it cannot have is as wrong as one that did not fire.

    /// Every source discovery recorded for the start at `va`.
    fn sources_at(found: &Discovered, va: u64) -> Vec<StartSource> {
        let entry = found.entries.iter().find(|e| e.va.0 == va).unwrap_or_else(|| panic!("no start at {va:#x}"));
        entry.sources.iter().copied().collect()
    }

    /// A start only the unwind table declares: nothing calls it, it matches no
    /// prologue, no declared function ends before it.
    #[test]
    fn a_start_only_the_unwind_table_states_has_that_one_source() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x90; 0x40]).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1023), Va(0x1030))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x40).unwrap();
        assert_eq!(sources_at(&found, 0x1023), vec![StartSource::Stated(StatedBy::EhFrame)]);
        assert_eq!(found.entries[0].stated_end, Some(StatedEnd { end: Va(0x1030), by: Sources::one(StatedBy::EhFrame), detached: Vec::new() }));
    }

    /// A start only a call reaches: no prologue, no declaration.
    #[test]
    fn a_start_only_a_call_reaches_names_the_call() {
        // 0x1000: push rbp ; mov rbp,rsp ; call 0x1020 ; ret
        // 0x1020: mov rax,[rdi] ; ret
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC, 0xE8, 0x17, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0x48, 0x8B, 0x07, 0xC3]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let found = discover_entries(&Ctx::new(&snap, &arch), Va(0x1000), 0x24).unwrap();
        assert_eq!(sources_at(&found, 0x1020), vec![StartSource::CallTarget { from: Va(0x1004) }]);
        assert_eq!(sources_at(&found, 0x1000), vec![StartSource::Prologue]);
    }

    /// The call cited is the first one in address order, wherever the others
    /// are.
    #[test]
    fn a_call_target_cites_its_first_caller() {
        // 0x1000: call 0x1020 ; call 0x1020 ; ret     0x1020: ret
        let mut code = vec![0xE8, 0x1B, 0x00, 0x00, 0x00, 0xE8, 0x16, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0x90);
        code.push(0xC3);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let found = discover_entries(&Ctx::new(&snap, &arch), Va(0x1000), 0x21).unwrap();
        assert_eq!(sources_at(&found, 0x1020), vec![StartSource::CallTarget { from: Va(0x1000) }]);
    }

    /// A start only a prologue pattern matches.
    #[test]
    fn a_start_only_a_prologue_matches_says_prologue() {
        let snap = Snapshot::builder().region(Va(0x1000), two_prologues()).build();
        let arch = X64::new();
        let found = discover_entries(&Ctx::new(&snap, &arch), Va(0x1000), 0x15).unwrap();
        assert_eq!(sources_at(&found, 0x1000), vec![StartSource::Prologue]);
        assert_eq!(sources_at(&found, 0x1010), vec![StartSource::Prologue]);
    }

    /// The first instruction after a declared end, with no declared function
    /// after it — so no gap to sweep.
    #[test]
    fn a_start_only_after_a_declared_end_says_so() {
        // 0x1000: mov rax,[rdi] ; ret   (declared)   0x1010: mov rax,[rdi+8] ; ret
        let mut code = vec![0x48, 0x8B, 0x07, 0xC3];
        code.resize(0x10, 0xCC);
        code.extend_from_slice(&[0x48, 0x8B, 0x47, 0x08, 0xC3]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1004))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x15).unwrap();
        assert_eq!(sources_at(&found, 0x1010), vec![StartSource::AfterDeclaredEnd]);
        assert_eq!(found.entries[1].stated_end, None, "nothing states its end");
    }

    /// A start only the gap sweep finds: the second helper of a run between
    /// two declared functions. The first is also the instruction after a
    /// declared end, so it has both sources.
    #[test]
    fn a_start_only_the_gap_sweep_finds_says_gap_sweep() {
        // A snapshot's convention is Win64, so these read `rcx`: its `rdi` is
        // callee-saved, and code reading it unwritten is no entry.
        // 0x1000 declared: mov rax,[rcx] ; ret ; filler
        // 0x1010: mov rax,[rcx+8] ; ret ; filler     first after the end
        // 0x1020: mov rax,[rcx+16] ; ret ; filler    only the sweep reaches it
        // 0x1040 declared: ret
        let mut code = vec![0x48, 0x8B, 0x01, 0xC3];
        code.resize(0x10, 0xCC);
        code.extend_from_slice(&[0x48, 0x8B, 0x41, 0x08, 0xC3]);
        code.resize(0x20, 0xCC);
        code.extend_from_slice(&[0x48, 0x8B, 0x41, 0x10, 0xC3]);
        code.resize(0x40, 0xCC);
        code.push(0xC3);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1004)), (Va(0x1040), Va(0x1041))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x41).unwrap();
        assert_eq!(sources_at(&found, 0x1020), vec![StartSource::GapSweep]);
        assert_eq!(sources_at(&found, 0x1010), vec![StartSource::AfterDeclaredEnd, StartSource::GapSweep]);
        assert_eq!(found.entries.iter().map(|e| e.va.0).collect::<Vec<_>>(), vec![0x1000, 0x1010, 0x1020, 0x1040]);
    }

    /// A start several sources find keeps every one of them, in the order
    /// discovery ran: the declarations (sorted by extent), then each rule.
    /// Before, the first to reach a start was its only record.
    #[test]
    fn a_start_several_sources_find_keeps_them_all() {
        // 0x1000: push rbp ; mov rbp,rsp ; call 0x1000 (itself) ; ret
        let mut code = vec![0x55, 0x48, 0x8B, 0xEC, 0xE8, 0xF7, 0xFF, 0xFF, 0xFF, 0xC3];
        code.resize(0x20, 0x90);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let stated = StatedFunction::merged(vec![
            StatedFunction::new(Va(0x1000), Va(0x100A), StatedBy::EhFrame),
            StatedFunction::new(Va(0x1000), Va(0x1000), StatedBy::Image(n0xis_sources::StartReason::Export)),
            StatedFunction::new(Va(0x1000), Va(0x1000), StatedBy::Pdb),
        ]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x20).unwrap();
        assert_eq!(
            sources_at(&found, 0x1000),
            vec![
                StartSource::Stated(StatedBy::Image(n0xis_sources::StartReason::Export)),
                StartSource::Stated(StatedBy::Pdb),
                StartSource::Stated(StatedBy::EhFrame),
                StartSource::CallTarget { from: Va(0x1004) },
                StartSource::Prologue,
            ]
        );
        assert_eq!(found.entries[0].stated_end, Some(StatedEnd { end: Va(0x100A), by: Sources::one(StatedBy::EhFrame), detached: Vec::new() }));
    }

    /// A function list kept on disk before the sources were recorded — bare
    /// `(start, end)` pairs — does not load as one with sources: a miss, never
    /// a list whose starts were found by nothing. (Its key misses too, under
    /// another format tag; this holds even where a key would not.)
    #[test]
    fn a_list_kept_in_the_earlier_format_does_not_load() {
        let earlier = r#"{"start":"0x1000","scanned_bytes":64,"entries":[["0x1000",null],["0x1010","0x1020"]]}"#;
        assert!(serde_json::from_str::<Discovered>(earlier).is_err(), "an earlier list must miss, not misread");
        let snap = Snapshot::builder().region(Va(0x1000), two_prologues()).build();
        let arch = X64::new();
        let now = discover_entries(&Ctx::new(&snap, &arch), Va(0x1000), 0x15).unwrap();
        let kept: Discovered = serde_json::from_str(&serde_json::to_string(&now).unwrap()).expect("this format loads");
        assert_eq!(kept.entries, now.entries);
    }

    /// The end the list gives and its source are one rule: the symbol seam's
    /// stated length first, then a declaration's extent.
    #[test]
    fn the_end_says_whether_a_length_or_a_declaration_gave_it() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x90; 0x40]).build();
        let arch = X64::new();
        let stated = crate::origin::fdes(&[(Va(0x1000), Va(0x1010))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x40).unwrap();
        assert_eq!(Discovered::end_of(&ctx, &found.entries[0]), Some((Va(0x1010), EndFrom::Stated(Sources::one(StatedBy::EhFrame)))));
    }

    /// The blob from the test above, three prologues instead of two, so a
    /// limit/offset pair has something to slice.
    fn three_prologue_ctx() -> Snapshot {
        let mut code = two_prologues();
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20, 0xC3]); // 0x1020
        Snapshot::builder().region(Va(0x1000), code).build()
    }

    #[test]
    fn limit_caps_the_result_and_says_so() {
        let snap = three_prologue_ctx();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 2, offset: 0 })
            .unwrap();
        assert_eq!(art.count, 2, "capped");
        assert!(art.truncated, "a capped scan must admit that more exist");
        assert_eq!(art.functions[0].va, Va(0x1000));
        assert_eq!(art.functions[1].va, Va(0x1010));
    }

    #[test]
    fn offset_pages_from_the_start_of_the_range() {
        let snap = three_prologue_ctx();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let page2 = DiscoverPass
            .run(&ctx, DiscoverInput { start: Va(0x1000), size: 64, limit: 2, offset: 2 })
            .unwrap();
        // Page 1 was [0x1000, 0x1010]; page 2 continues at the third match and
        // runs out of range rather than being cut off.
        assert_eq!(page2.count, 1);
        assert_eq!(page2.functions[0].va, Va(0x1020));
        assert!(!page2.truncated, "the range ended; nothing was withheld");
    }

    /// A function whose unwind entry ends before its jump table: the table is not the
    /// next function, and what follows it is looked at as what follows a function.
    #[test]
    fn a_jump_table_after_a_declared_end_is_no_function() {
        use crate::switch::planted_in_code;
        // After the second function's table, `cc` to 0x1090 and then `xor eax,eax; ret`,
        // which nothing declares.
        let (snap, arch) = (planted_in_code::image(&[(0x1090, &[0x31, 0xc0, 0xc3])]), X64::new());
        let stated = planted_in_code::stated(&[(0x1000, 0x103c), (0x1040, 0x1074), (0x10c0, 0x10f8)]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x100).unwrap();
        let starts: Vec<u64> = found.entries.iter().map(|e| e.va.0).collect();
        assert_eq!(starts, [0x1000, 0x1040, 0x1090, 0x10c0], "the starts listed: {starts:x?}");
    }

    /// The word after a table's known part is no function where it is a table's still:
    /// one entry more than the guard lets through, and the whole of a table whose
    /// entries no guard counts. What comes after the words is looked at.
    #[test]
    fn a_word_of_a_jump_table_past_what_its_guard_counts_is_no_function() {
        use crate::switch::planted_in_code;
        let (snap, arch) = (
            planted_in_code::image(&[
                // The first function's `ja` gone: nothing counts the three words at 0x102c.
                (0x1003, &[0x90, 0x90]),
                // A third word of the last table, 0x10e6 again, and `xor eax,eax; ret`.
                (0x10f8, &[0xe6, 0x0c, 0x00, 0x00, 0x31, 0xc0, 0xc3]),
            ]),
            X64::new(),
        );
        let stated = planted_in_code::stated(&[(0x1000, 0x102c), (0x1040, 0x1074), (0x10c0, 0x10f0)]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let found = discover_entries(&ctx, Va(0x1000), 0x100).unwrap();
        let starts: Vec<u64> = found.entries.iter().map(|e| e.va.0).collect();
        assert_eq!(starts, [0x1000, 0x1038, 0x1040, 0x10c0, 0x10fc], "the starts listed: {starts:x?}");
    }
}
