// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! # n0xis-arch — the ISA seam
//!
//! Abstracts an instruction-set architecture behind [`Arch`]. The analysis in
//! `n0xis-core` depends only on this trait, never on a concrete ISA — so all
//! x64/Win64 knowledge (register model, calling conventions, flag semantics)
//! is confined here. That confinement is the whole point: in v0, x64 facts
//! leaked into the passes and made a second architecture impossible. This seam
//! makes ARM64 a matter of adding an `impl Arch`, not a rewrite.
//!
//! Phase 1 shipped the [`X64`] decoder (real, via `iced-x86`) and the register
//! / calling-convention model. Phase 3 fills in [`Arch::lift`] with a real
//! typed micro-IR ([`MicroStmt`] / [`MicroExpr`]) and adds
//! [`Arch::branch_condition`], the seam that turns a `Jcc` + the dataflow
//! value reaching it into an exact condition expression.

mod arm32;
mod arm64;
mod arm64_lift;
mod flags;
mod frame;
mod insn;
mod lanes;
mod microir;
mod switch;
mod x64;
mod x64_lift;

pub use arm32::{Arm32, arm32reg};
pub use arm64::{Arm64, arm64reg};
pub use flags::FloatRelation;
pub use frame::FrameInfo;
pub use insn::{BareInsn, DecodeError, DecodedInsn, IndexedTarget, InsnKind, ser_hex_bytes};
pub use lanes::{joins_two, lane_merge, low_half, scalar_result, vector_reads};
pub use microir::{
    BinOp, Bits, CALL_CLOBBER, CallTarget, CmpKind, FLAGS_VAR, JUMP_TARGET_VAR, MemEffect, OLD_MEMORY_VAR,
    MicroExpr, MicroStmt, Repeated, Shift, UnOp, UnliftedReads,
};
pub use switch::{IndexBound, IndexTable, Label, Leaves, SwitchDispatch, SwitchKind, Widened};
pub use x64::{X64, x64reg};
pub use x64_lift::DIV_TEMP;

use std::num::NonZeroUsize;

use n0xis_contracts::{Reg, Va};

/// Registers an instruction reads and writes, normalized to full-width names
/// (e.g. `eax`/`al` → `rax`). Names, not [`Reg`] ids, because def-use tracking
/// spans more than the 16 GPRs (flags, xmm, segment) and the typed [`Reg`]
/// model is reserved for the SSA IR (Phase 3). Produced by the arch so the
/// passes never touch an ISA decoder.
#[derive(Clone, Debug, Default)]
pub struct RegAccess {
    pub reads: Vec<String>,
    pub writes: Vec<String>,
}

/// A direct call or jump, as [`Arch::transfers_by_bytes`] gives it: where it is, where it
/// goes, and which of the two it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub at: Va,
    pub to: Va,
    pub call: bool,
}

/// A function of a code space that identifies functions by index
/// ([`Arch::indexed_function`]): its index, and where its body starts and
/// ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexedFunction {
    /// Its index in the module's function index space.
    pub index: u32,
    /// Where its body starts: its position.
    pub body: Va,
    /// Where its body ends, exclusive: the last instruction of the body ends
    /// here, and what follows is the next body's size.
    pub end: Va,
}

/// Whether an [`Arch`] lifts what it decodes ([`Arch::lifting`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifting {
    /// Every instruction it decodes has a lift (an instruction it does not
    /// model lifts to `MicroStmt::Unlifted`, which the passes report as such).
    Lifts,
    /// It decodes, and lifts nothing yet: `why` is what a command that needs
    /// the lift says when it refuses.
    DecodeOnly { why: &'static str },
}

/// One register description: its interned id, canonical name, and width.
#[derive(Clone, Copy, Debug)]
pub struct RegDesc {
    pub id: Reg,
    pub name: &'static str,
    pub size_bits: u16,
}

/// The register model of an architecture: the id↔name mapping the passes are
/// forbidden from hardcoding.
#[derive(Clone, Copy, Debug)]
pub struct RegisterFile {
    regs: &'static [RegDesc],
}

impl RegisterFile {
    pub const fn new(regs: &'static [RegDesc]) -> Self {
        RegisterFile { regs }
    }
    pub fn all(&self) -> &'static [RegDesc] {
        self.regs
    }
    pub fn name(&self, r: Reg) -> Option<&'static str> {
        self.regs.iter().find(|d| d.id == r).map(|d| d.name)
    }
    pub fn by_name(&self, name: &str) -> Option<Reg> {
        self.regs
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
            .map(|d| d.id)
    }
}

/// A calling convention: how arguments and returns map to registers. Used by
/// signature recovery (Phase 4) — kept in the arch, never in the passes.
#[derive(Clone, Copy, Debug)]
pub struct CallConv {
    pub name: &'static str,
    /// Integer/pointer argument registers, in order.
    pub int_args: &'static [Reg],
    /// Integer return register.
    pub ret: Reg,
    /// Caller-saved (volatile) registers.
    pub volatile: &'static [Reg],
    /// The register a floating-point result comes back in, when the ABI has one
    /// separate from [`ret`](CallConv::ret) (`xmm0` on both x86-64 conventions).
    ///
    /// A **name**, not a [`Reg`]: the vector registers are not in any
    /// [`RegisterFile`] — the lift names them from the decoder — so there is no
    /// id to reference. `None` says *this model has no float return register
    /// here*, which is the honest answer for an ABI that returns floats on the
    /// x87 stack (i386) and for an architecture whose lift does not yet run.
    pub ret_float: Option<&'static str>,
    /// Caller-saved vector registers, by name — the other half of the ABI's
    /// clobber set. Empty where the lift does not model them.
    pub volatile_float: &'static [&'static str],
    /// The **second** register a floating-point result can come back in. A
    /// struct of two floating-point members (`{double x, y}`) is returned in
    /// `xmm0` *and* `xmm1` under both x86-64 conventions — one value in two
    /// registers, which this IR has no single name for. Knowing the pair is
    /// what lets the answer say so instead of quietly naming one half.
    pub ret_float_second: Option<&'static str>,
    /// The vector registers **floating-point arguments arrive in**, in order.
    ///
    /// The mirror of [`ret_float`](CallConv::ret_float), and it was the missing
    /// half: the convention knew where a floating-point result comes *back*
    /// and not where one goes *in*, so parameter recovery — which scans the
    /// argument registers a function reads at entry — could only ever see the
    /// integer ones. A function whose parameters are all floating-point read
    /// zero of them, and the signature then said `(void)`: `double f(double)`
    /// was reported as `double f(void)` on both x86-64 ABIs.
    ///
    /// Names, not [`Reg`]s, for the same reason as `ret_float`. Empty where
    /// the ABI passes floating-point arguments on the stack (i386 cdecl) or
    /// the lift does not model them.
    pub float_args: &'static [&'static str],
    /// Does a floating-point argument consume the same *positional* slot as an
    /// integer one?
    ///
    /// **Win64: yes.** Argument *position* picks the register in both files —
    /// `f(int, double)` passes in `rcx` and `xmm1`, and `xmm0` stays unused.
    /// The count is therefore the highest position used in either file.
    ///
    /// **System V: no.** The two files are consumed by independent counters —
    /// `f(int, double)` passes in `rdi` and `xmm0` — so the count is the sum.
    ///
    /// Getting this backwards miscounts every mixed signature, which is why it
    /// is per-convention data rather than a rule written once in the pass.
    pub float_args_share_position: bool,
    /// Where the unwinder hands an exception landing pad what it caught.
    ///
    /// The Itanium C++ ABI has the personality routine set two registers before it
    /// enters a pad, which gcc calls `__builtin_eh_return_data_regno(0)` and `(1)`:
    /// neither is a result of the call that threw. On Win64 a function GCC built is
    /// entered so too; MSVC's `__except` block is given the exception's code in the first
    /// of them, and its `catch` is a function with a frame of its own. Which it is, the
    /// table of the function says. `None` where no table is read.
    pub landing_pad: Option<LandingPad>,
}

/// The two registers a landing pad is entered with ([`CallConv::landing_pad`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandingPad {
    /// The exception object, which `__cxa_begin_catch` and `_Unwind_Resume` take.
    pub object: Reg,
    /// Which of the handlers it is for, or that only a cleanup is asked for.
    pub selector: Reg,
}

impl CallConv {
    /// The argument registers **by name**, in order — exactly the list a lift
    /// puts into `MicroStmt::Call::args`, so position *i* of that list is this
    /// register. Anything that has to map an argument back to the register it
    /// arrived in reads it from here instead of keeping a second copy of the
    /// ABI, because the two copies drift silently: the optimizer may move an
    /// argument out of its register and into the call statement, after which
    /// only this mapping says where it belonged.
    pub fn int_arg_names(&self, regs: &RegisterFile) -> Vec<&'static str> {
        self.int_args.iter().filter_map(|&r| regs.name(r)).collect()
    }

    /// The convention's integer return register, by name. `None` only for a
    /// convention whose return register is not in the architecture's file.
    pub(crate) fn ret_name(&self, regs: &RegisterFile) -> Option<&'static str> {
        regs.name(self.ret)
    }

    /// Every register a call may destroy, by name: the volatile integer set
    /// **minus the return register** — the call statement already assigns that
    /// one precisely — plus the volatile vector set.
    ///
    /// Each name gets an `Unknown` def at a call site so a later read cannot
    /// silently reuse the *pre-call* value. Leaving the vector half out let a
    /// value in the float return register survive a call in the model when the
    /// hardware had already overwritten it.
    ///
    /// One rule, one place: two lifters ask this question and the answer is a
    /// property of the convention, not of the instruction set asking.
    pub(crate) fn clobbered_names(&self, regs: &RegisterFile) -> Vec<String> {
        self.volatile
            .iter()
            .filter(|&&r| r != self.ret)
            .filter_map(|&r| regs.name(r))
            .map(str::to_string)
            .chain(self.volatile_float.iter().map(|s| (*s).to_string()))
            .collect()
    }
}

/// What [`Arch::pic_relative`] knows of the registers at an instruction: which hold
/// an address of the image, and a thunk's call it has seen and not the `add` after it.
#[derive(Clone, Debug, Default)]
pub struct PicState {
    pub(crate) known: Vec<(String, u64)>,
    pub(crate) pending: Option<PicPending>,
}

#[derive(Clone, Debug)]
pub(crate) enum PicPending {
    /// `call` to the next instruction, whose `pop` takes the address pushed.
    PopNext(u64),
    /// A register holds this address, and the `add` that makes it the GOT's follows.
    Holds(String, u64),
}

impl PicState {
    /// Nothing known: where a function starts.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// The ISA abstraction the analysis core is written against.
///
/// **Boundary rule:** implementors may touch `iced-x86` or any ISA library;
/// they must not touch the OS, I/O, or a memory source. Bytes come *in*;
/// decoded/lifted structure comes *out*.
pub trait Arch {
    /// Short stable id, e.g. `"x86-64"`.
    fn name(&self) -> &'static str;

    /// The decoder's full identity, for anything that must not confuse two
    /// decoders — a cache key above all.
    ///
    /// [`name`](Arch::name) is not enough on its own: the 64-bit and 32-bit x86
    /// decoders are one type with a `bitness` field and both answer `"x86-64"`.
    /// A content-addressed cache keyed on bytes and that name alone returns one
    /// decoder's answer to the other's question, which is exactly what happened
    /// to the IR cache: the same ARM64 image analysed as x64 and then as arm64
    /// got the first answer both times, silently.
    fn decoder_id(&self) -> String {
        match self.pointer_size() {
            Some(bytes) => format!("{}/{bytes}", self.name()),
            None => self.name().to_string(),
        }
    }

    /// The native pointer's width in bytes: what the lift and the passes over
    /// it take a machine word and a code pointer to be.
    ///
    /// `None` for an architecture whose code has no one pointer width. A
    /// WebAssembly module addresses each linear memory with that memory's own
    /// index type (`i32`, or `i64` under memory64, side by side in one module),
    /// and its code is no address space at all (docs/design/WASM.md §5
    /// decisions 1 and 2); a number here would be a width the module never
    /// states. Required, with no default: the default of 8 this had would have
    /// answered for a new architecture without its knowing.
    fn pointer_size(&self) -> Option<u8>;

    /// Whether this architecture lifts what it decodes (docs/design/WASM.md §5
    /// decision 5). Required, with no default: every architecture says, and an
    /// architecture that only decodes says why, so a command that needs the
    /// lift refuses with that reason instead of running the lift's default —
    /// one `MicroStmt::Unlifted` per instruction, which reads as `ok: true`.
    fn lifting(&self) -> Lifting;

    /// The function whose body holds `va`, by its index and its body's start,
    /// for an architecture whose code space identifies a function by its index
    /// rather than its address — a WebAssembly module, whose `call 3` names
    /// function 3 (docs/design/WASM.md §5 decision 1: every answer carries the
    /// index beside the position). `None` outside every body, and everywhere
    /// on an architecture whose functions are their addresses.
    ///
    /// One question, not two: "which function starts here" is this answer
    /// with `body == va`, so the index of an entry and the index of an
    /// instruction inside it cannot come from two rules.
    ///
    /// On the architecture, not the symbol seam, because the architecture is
    /// the one seam every `Ctx` has: a WebAssembly architecture is built from
    /// its module, so a context built without symbols still names a function
    /// by its index (`n0xis_core::unnamed_at`).
    fn indexed_function(&self, va: Va) -> Option<IndexedFunction>;

    /// Re-encode the instructions in `bytes` — decoded as if they began at
    /// `from` — so that they execute **identically** when placed at `to`.
    ///
    /// Moving code is not copying bytes. On x86-64 a great many instructions
    /// are position-dependent: `mov [rip+disp], rcx`, `call rel32`, every
    /// short branch. Copied verbatim to another address they still decode, so
    /// nothing looks wrong, and they read and write the wrong memory.
    ///
    /// This exists because a detour did exactly that. The ten bytes displaced
    /// from a real hook site were `mov rax,rcx; mov [rip+0xcf5ee],rcx` — a
    /// store to a global — and copied into a code cave 64 KiB away, the same
    /// encoding stored somewhere else entirely. The target died on the next
    /// call, and the only reason it had never been seen is that the cave used
    /// to be allocated too far away for the hook to be installed at all.
    ///
    /// The default refuses rather than guessing: an ISA with no relocator can
    /// only honestly say so.
    fn relocate(&self, bytes: &[u8], from: Va, to: Va) -> Result<Vec<u8>, String> {
        if from == to {
            return Ok(bytes.to_vec());
        }
        Err(format!("{} has no instruction relocator, so code cannot be moved from {from} to {to}", self.name()))
    }

    /// Decode exactly one instruction at `va` from the front of `bytes`.
    fn decode(&self, bytes: &[u8], va: Va) -> Result<DecodedInsn, DecodeError>;

    /// Decode a linear run of up to `max` instructions starting at `va`. Stops
    /// at the end of `bytes` or on the first invalid instruction (which is
    /// still emitted, marked [`InsnKind::Invalid`], so nothing is dropped).
    ///
    /// ⚠️ **Stopping is right for a function and wrong for a section.** Use
    /// [`decode_range`](Arch::decode_range) to sweep a whole code range.
    fn decode_stream(&self, bytes: &[u8], va: Va, max: usize) -> Vec<DecodedInsn>;

    /// Sweep a whole code **range**, resynchronizing past bytes that do not
    /// decode instead of stopping at them.
    ///
    /// A compiled section is not a pure instruction stream: it carries jump
    /// tables, alignment padding, string blobs and data islands between
    /// functions. [`decode_stream`](Arch::decode_stream) stops at the first of
    /// those, which is correct when the caller is walking one function — an
    /// undecodable byte means the function ended — and **catastrophic** when the
    /// caller is scanning a section, because everything past that byte silently
    /// disappears from the result.
    ///
    /// That is not hypothetical. On an IL2CPP target whose code lives in a
    /// 61 MB section, the section-wide passes were reporting a *fraction* of the
    /// real references and it looked like a property of the binary rather than
    /// of the sweep: three builds returned 43 %, 4 % and 0 % of their icall
    /// sites, which reads as three codegen variants and is really three places
    /// where one sweep happened to die.
    ///
    /// Default: repeatedly `decode_stream`, keep every instruction of the run
    /// but an invalid one that ends it, and try again
    /// [`resync_step`](Arch::resync_step) bytes past where the run stopped —
    /// one rule, whether the invalid instruction ends a run of good ones or is
    /// the first thing the run met.
    ///
    /// It used to be two rules. The step was one byte after a run of good
    /// instructions and two when a run *began* on an invalid one (the kept
    /// length was raised to one before the step was added), so two invalid
    /// positions in a row jumped over the byte after them; and one byte was
    /// the step on every instruction set. On AArch64, whose instructions are
    /// 4-byte words on 4-byte boundaries, one undefined word put the sweep one
    /// byte into the next word, where it read made-up `fnmsub`/`fmadd` from
    /// the bytes of real instructions, off the word boundary until three more
    /// decodes had failed (found 2026-10-23 on planted bytes).
    ///
    /// An ISA whose code space is not a byte stream to resynchronize in can
    /// override this with something exact (WebAssembly decodes each body from
    /// its start).
    fn decode_range(&self, bytes: &[u8], va: Va, max: usize) -> Vec<DecodedInsn> {
        let mut out: Vec<DecodedInsn> = Vec::new();
        let mut at = 0usize;
        while at < bytes.len() && out.len() < max {
            let mut run = self.decode_stream(&bytes[at..], Va(va.0 + at as u64), max - out.len());
            let ended_invalid = run.last().is_some_and(|i| i.kind == InsnKind::Invalid);
            if ended_invalid {
                run.pop();
            }
            let kept: usize = run.iter().map(|i| i.len as usize).sum();
            out.extend(run);
            at += kept;
            // Nothing decoded here (an invalid instruction, or bytes too few
            // for one): step to where the next instruction may begin. A run
            // that kept nothing steps too, so the sweep always moves.
            if ended_invalid || kept == 0 {
                at += self.resync_step(&bytes[at..]).get();
            }
        }
        out
    }

    /// Hand `visit` every instruction [`decode_range`](Arch::decode_range) gives over
    /// all of `bytes`, in the same order, without its text ([`BareInsn`]), until it
    /// breaks.
    ///
    /// Default: `decode_range` itself, each instruction's text made and dropped. An
    /// instruction set whose text costs overrides it, and must give the same
    /// instructions: x86 does, since its text is most of what a sweep costs.
    fn visit_range(&self, bytes: &[u8], va: Va, visit: &mut dyn FnMut(&BareInsn) -> std::ops::ControlFlow<()>) {
        for insn in self.decode_range(bytes, va, bytes.len()) {
            if visit(&insn.bare()).is_break() {
                return;
            }
        }
    }

    /// Every place in `bytes` where the bytes of a direct call, or of a direct jump as
    /// long as one, stand, whether or not an instruction begins there. For whoever asks
    /// which places name an address already known to be a function's: one where no
    /// instruction begins has to name all of it by chance. Much less than a decode of all
    /// the code. False, with nothing visited, where the instruction set does not answer.
    fn transfers_by_bytes(&self, _bytes: &[u8], _va: Va, _visit: &mut dyn FnMut(Transfer)) -> bool {
        false
    }

    /// How many bytes [`decode_range`](Arch::decode_range) steps past an
    /// instruction that does not decode at the front of `bytes`, before it
    /// tries again: the place the next instruction can begin, as far as the
    /// instruction set says.
    ///
    /// Required, with no default: the answer is a fact about the instruction
    /// set, and a wrong one is silent. A step that lands inside an instruction
    /// reads made-up instructions out of its bytes and loses the real ones
    /// after it, and every section-wide pass (the reverse-xref index, `xref
    /// to`, `function discover`'s call targets) answers from those. One byte
    /// was everyone's step until 2026-10-24, which on AArch64 and A32 left the
    /// word boundary (see [`decode_range`](Arch::decode_range)).
    /// `NonZeroUsize`, because a step of zero is a sweep that never ends.
    ///
    /// `bytes` starts at the instruction that did not decode and may be
    /// shorter than one instruction, or empty.
    fn resync_step(&self, bytes: &[u8]) -> NonZeroUsize;

    /// Lower one instruction to micro-IR. Default: preserves the instruction
    /// verbatim (sound, uninterpreted) — ISA impls override per-mnemonic.
    ///
    /// `abi` names the source's calling convention (e.g. `"win64"`, `"sysv"`);
    /// it selects which [`CallConv`] a `call` forwards as arguments and which
    /// registers it invalidates as caller-saved. A convention this arch does
    /// not expose falls back to its first (native default). The default `lift`
    /// emits no calls, so it ignores `abi`.
    fn lift(&self, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
        let _ = abi;
        vec![MicroStmt::unlifted_unknown(insn.va, &insn.text)]
    }

    /// Whether an instruction with this text turns the direction string instructions go in.
    /// [`Arch::lift`] sees one instruction, so a function with one in it is lifted by
    /// [`Arch::lift_going_either_way`] throughout.
    fn turns_direction(&self, _text: &str) -> bool {
        false
    }

    /// As [`Arch::lift`], where a string instruction may go down as well as up.
    fn lift_going_either_way(&self, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
        self.lift(insn, abi)
    }

    /// Lower a **tail call** — a branch the CFG determined leaves the current
    /// function (`jmp func`, or an import thunk's `jmp [iat_slot]`) — to
    /// micro-IR. Semantically it is `return f(args)`, not a branch: the callee
    /// runs on this frame and its result becomes this function's result.
    /// [`Arch::lift`] cannot make that call — it sees one instruction, not the
    /// function bounds — so the core routes the terminating instruction of a
    /// `tail-call` block here instead.
    ///
    /// Default: whatever `lift` produces, i.e. no promotion. An ISA with no
    /// override keeps the honest "structural edge only" behavior rather than
    /// synthesizing a call it has no lowering for.
    fn lift_tail_call(&self, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
        self.lift(insn, abi)
    }

    /// Lift a direct call whose callee **name** is known, for arch-specific
    /// named-call idioms — the motivating case is the i386 PIC PC-thunk
    /// `__x86.get_pc_thunk.<reg>`, whose body is `mov e<reg>,[esp]; ret` and so
    /// loads the return address into the *suffix-named* register, not the ABI
    /// return register [`Arch::lift`] would assume. Recognizing it needs both
    /// the resolved callee name (which `lift`, having no `Ctx`/symbol seam,
    /// cannot see) and ISA knowledge of what the idiom does — so the name is
    /// resolved once by the core (`resolved_target_name` in `n0xis-core`) and
    /// handed in here, keeping ISA specifics behind this seam.
    ///
    /// Default: `None` — the caller falls back to [`Arch::lift`]. This method
    /// must not re-derive the name; it only pattern-matches the one it is given.
    fn lift_named_call(&self, _insn: &DecodedInsn, _abi: &str, _callee: &str) -> Option<Vec<MicroStmt>> {
        None
    }

    /// Turn a conditional-branch mnemonic (`"je"`, `"jg"`, …) plus the
    /// dataflow value reaching it for [`FLAGS_VAR`] into an exact condition
    /// expression. Only sound when `flags_value` is the precise
    /// [`MicroExpr::Compare`] the mnemonic expects; anything else (an
    /// [`MicroExpr::OpaqueFlags`] from an intervening flag-setter with no
    /// following `cmp`/`test`) must render a placeholder, never a guess —
    /// this is the seam that fixes v0's "stale last-compare" bug structurally
    /// rather than heuristically. Default: always a placeholder (an ISA with
    /// no override has no condition-code knowledge to give).
    fn branch_condition(&self, mnemonic: &str, flags_value: &MicroExpr) -> MicroExpr {
        let _ = flags_value;
        MicroExpr::Unknown(format!("cond({mnemonic})"))
    }

    /// A flags value that `branch_condition` can answer more of, now that the
    /// instruction which set them and the definitions before it are known. `None`
    /// keeps the value as it is, and an ISA with no override always does.
    fn flags_of_operation(&self, mnemonic: &str, flags_value: &MicroExpr, def_of: &dyn Fn(&str) -> Option<MicroExpr>) -> Option<MicroExpr> {
        let _ = (mnemonic, flags_value, def_of);
        None
    }

    /// Registers read/written by an instruction, normalized to full width.
    /// Default is empty; ISA impls override. Used by def-use analysis in the
    /// core without the passes ever seeing a decoder.
    fn reg_access(&self, _insn: &DecodedInsn) -> RegAccess {
        RegAccess::default()
    }

    /// Canonicalize a register name to this ISA's full-width form, so a query
    /// for `eax`/`ax`/`al` matches a def-use recorded as `rax`. Lets analyses
    /// (e.g. the backward slice) compare a user-supplied register against the
    /// normalized names in [`RegAccess`] without knowing the ISA's aliasing.
    /// Default: trimmed + lowercased (identity for canonical names).
    fn normalize_reg(&self, reg: &str) -> String {
        reg.trim().to_ascii_lowercase()
    }

    /// Registers whose **canonical** name is not what the target calls them,
    /// as `(canonical, target)` pairs. Empty for every ISA whose canonical
    /// spelling already is the target's.
    ///
    /// [`Arch::normalize_reg`] folds inward, so one identity serves every
    /// width and every join stays honest. That identity is a *64-bit* spelling
    /// on x86 — and on a 32-bit image it is false as a claim: `rsp` and `rax`
    /// are not registers of an i386. The mismatch shipped. One `ir build`
    /// object carried `"text":"sub esp,0Ch"` beside `"reads":["rsp"]`, and
    /// `function summary` answered `clobbers:["rax"]` for a machine that has
    /// no such register.
    ///
    /// It is a *table* rather than a function so the two questions asked of it
    /// — "what does the target call this one" and "does this target rename
    /// anything at all" — read the same fact. The second is what lets the
    /// response walk cost nothing on a target that renames nothing.
    fn display_reg_map(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    /// One canonical register name spelled as the target spells it — the
    /// inverse of [`Arch::normalize_reg`], and the only place a canonical name
    /// becomes user-facing text. Reads [`Arch::display_reg_map`]; a name the
    /// table does not mention has no other spelling and passes through.
    fn display_reg(&self, canonical: &str) -> String {
        self.display_reg_map()
            .iter()
            .find(|(c, _)| *c == canonical)
            .map(|(_, target)| (*target).to_string())
            .unwrap_or_else(|| canonical.to_string())
    }

    /// Byte patterns that commonly begin a function (prologues), used by
    /// heuristic function discovery. ISA-specific, so it lives here — the
    /// discovery pass matches against these without knowing the ISA.
    ///
    /// `abi` matters because a prologue is an *ABI* idiom, not only an ISA one:
    /// the same bytes that open a Win64 function are ordinary mid-function code
    /// under System V. The pass passes the ABI it is analysing under; an
    /// implementation that does not care ignores it.
    fn prologues(&self, _abi: &str) -> &'static [&'static [u8]] {
        &[]
    }

    /// The subset of [`Arch::prologues`] that is evidence of an entry **on its
    /// own** — a byte sequence the architecture requires at an entry, not an
    /// idiom that also occurs mid-function.
    ///
    /// Discovery refuses a prologue match that falls inside a function the
    /// image already declares, because a declared extent settles what is inside
    /// it. That rule is wrong for the one case where several entry points share
    /// one unwind range — hand-written assembly usually — so a marker in this
    /// list is exempt from it. Empty = every pattern yields to a declared
    /// extent. Not in a range that jumps through a computed address: there a
    /// marker is where that jump lands, a label (discovery's rule).
    fn entry_markers(&self) -> &'static [&'static [u8]] {
        &[]
    }

    /// Byte alignment a compiler gives a function entry on this ISA.
    ///
    /// Discovery uses it to corroborate a prologue match no declaration
    /// confirms: the scan walks every byte offset, so a short pattern also
    /// matches inside a longer instruction, and an unaligned match is far more
    /// often mid-function than a real entry. `1` = no corroboration available.
    fn entry_alignment(&self) -> u64 {
        1
    }

    /// Whether `insn` is alignment padding: an instruction a toolchain emits
    /// only to fill the space before an aligned address, which does nothing
    /// and which no compiler emits as a function's first instruction.
    /// Discovery walks over it to the next function after a declared end, and
    /// the gap sweep and the boundary scan of `provenance` do too — one
    /// answer for all three.
    ///
    /// Required, with no default: which encodings an assembler pads with is a
    /// fact about the instruction set (i386 pads with `lea` of a register to
    /// itself, which no list of `nop` spellings knows), and a wrong answer is
    /// silent — padding read as code is listed as a function. Asked of the
    /// decoded instruction, never matched as bytes.
    fn is_padding(&self, insn: &DecodedInsn) -> bool;

    /// Whether `insn` is the instruction a compiler writes where control cannot
    /// arrive: `ud2`, `brk`, `udf`, and x86's `hlt`, which faults outside the
    /// kernel. Not filler (it belongs to its function), and never in the normal
    /// flow: it ends its block with no successor, and a call it follows does not
    /// come back.
    ///
    /// Required, with no default: which encoding it is is a fact about the
    /// instruction set, and `core` holds no opinion on any of them.
    fn is_trap(&self, insn: &DecodedInsn) -> bool;

    /// Recognize a switch / jump-table dispatch whose terminating **indirect
    /// branch is the last instruction of `block`**. Returns the idiom and the
    /// table base/index/bound needed to resolve the cases — but does **not**
    /// read the table (the arch never touches memory; the core resolver does).
    /// Default: no recognition. See [`SwitchDispatch`].
    /// [`Arch::detect_switch`] with the instructions *before* the dispatch
    /// block in view.
    ///
    /// The bound check a jump table is guarded by (`cmp $n, idx` / `ja
    /// default`) ends its own basic block, so it is never in the block that
    /// performs the dispatch. `insns` is everything decoded for the function up
    /// to and including the indirect branch, and `block_start` says where the
    /// dispatch block begins within it. The default forwards the dispatch block
    /// alone, which is exactly the old behaviour.
    fn detect_switch_with_context(&self, insns: &[DecodedInsn], block_start: usize) -> Option<SwitchDispatch> {
        self.detect_switch(insns.get(block_start..)?)
    }

    fn detect_switch(&self, _block: &[DecodedInsn]) -> Option<SwitchDispatch> {
        None
    }

    /// The addresses an instruction states as a value, with no register in them:
    /// a word-sized immediate (`mov edi, 0x402010`), or an absolute memory operand.
    /// What each is depends on the image: on a fixed one such a value is how code
    /// names data, and elsewhere it is a number. Required, with no default.
    fn stated_addresses(&self, insn: &BareInsn) -> Vec<Va>;

    /// The address an instruction reads through a register that holds an address of
    /// the image itself, on an instruction set whose position-independent code keeps
    /// one: i386 has no RIP-relative operand, so `call __x86.get_pc_thunk.bx; add ebx,
    /// imm` puts the GOT's address in `ebx` and `lea eax, [ebx-0x1fdb]` reaches data.
    /// `state` carries what the instructions before this one set, in address order;
    /// the caller clears it where a function starts. `read` reads the image.
    /// Required, with no default: an instruction set without such code says `None`.
    fn pic_relative(&self, state: &mut PicState, insn: &BareInsn, read: &dyn Fn(Va, usize) -> Option<Vec<u8>>) -> Option<Va>;

    /// The largest index the guard of a dispatch's index lets through, where a
    /// guard of *that index* can be read: `insns` end at the dispatching jump, and are
    /// the code before it as it lies, or one way through the function to it, where an
    /// instruction after a jump is the one it goes to.
    /// Where none is, the largest the index's width allows, where the index was
    /// widened with zeros from a narrower value on the way to the table
    /// ([`IndexBound::Width`]). `None` is "not known", and is the answer to
    /// anything less than certain.
    ///
    /// Not [`SwitchDispatch::bound`], which is the nearest comparison against a
    /// constant whatever it compares: on a loop's dispatch it can be a step limit,
    /// when the real guard compares memory and so is not one it reads.
    ///
    /// Required, with no default: an instruction set that cannot answer says so.
    fn index_guard(&self, insns: &[DecodedInsn], dispatch: &SwitchDispatch) -> Option<IndexBound>;

    /// What `insn` leaves in the register `reg`, a full-width name: for a reader that
    /// follows an address through a function's code. A call is asked about as the
    /// instruction it is; what the function called does to the register is the
    /// convention's to say ([`CallConv::volatile`]).
    ///
    /// Required, with no default: an instruction set that cannot answer says
    /// [`Leaves::Other`] of every one.
    fn leaves_in(&self, insn: &DecodedInsn, reg: &str) -> Leaves;

    /// Whether [`Arch::detect_switch`] recognizes anything on this instruction
    /// set: a `None` from it then means "no table here", where otherwise it
    /// means nothing.
    ///
    /// Required, with no default: discovery's gap sweep reads a jump differently
    /// on the strength of this. With a recognizer a table's cases are named, so
    /// a jump that nothing explains can be taken to leave the function; without
    /// one the same reading lists each case as a function.
    fn recognizes_jump_tables(&self) -> bool;

    /// Of an instruction that writes the stack pointer: whether it gives stack
    /// back rather than taking it. Function discovery's only evidence that code
    /// is the middle of a function by what it does to the stack.
    ///
    /// Asked only where [`Arch::recognizes_jump_tables`] holds. Default: no,
    /// which withholds the evidence and never invents it.
    fn gives_back_stack(&self, _insn: &DecodedInsn) -> bool {
        false
    }

    /// Recognize the function-entry prolog at the front of `instrs` (the
    /// function's linear decode, not a single block) and summarize the stack
    /// frame it sets up. Purely structural — no memory access. Default: empty
    /// (no prolog recognized).
    fn analyze_frame(&self, _instrs: &[DecodedInsn]) -> FrameInfo {
        FrameInfo::default()
    }

    /// The canonical name of this ISA's stack pointer, when it has one.
    ///
    /// Analyses that ask about *data* need to tell the stack pointer apart from
    /// a value: every call reads it, so following that dependency answers a
    /// question about a computed value with the function's prologue. Default:
    /// none, which makes such an analysis follow every edge exactly as before.
    fn stack_pointer(&self) -> Option<&'static str> {
        None
    }

    /// The register model.
    fn regs(&self) -> &RegisterFile;

    /// Known calling conventions (first is the platform default).
    fn calling_conventions(&self) -> &[CallConv];

    /// **The** convention an ABI name selects, falling back to the
    /// architecture's first when the name is unknown.
    ///
    /// One rule, one place. It was written out in the lift (which decides what
    /// a `call` forwards and invalidates) and again in the core (which decides
    /// what a parameter is), in two crates that cannot share a private helper —
    /// so it lives on the trait both of them already depend on. A second reader
    /// arriving later (an emulator, deciding what a callee sees on entry) has to
    /// get the same answer, or the two disagree about what a call *is* and the
    /// disagreement never surfaces as an error.
    fn calling_convention(&self, abi: &str) -> Option<&CallConv> {
        let ccs = self.calling_conventions();
        ccs.iter().find(|c| c.name == abi).or_else(|| ccs.first())
    }
}
