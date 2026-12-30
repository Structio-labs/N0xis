// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The micro-IR — [`Arch::lift`](crate::Arch::lift)'s typed output.
//!
//! Replaces the Phase 1 placeholder (`MicroStmt::Unlifted` only) with a real
//! expression/statement tree. Two design choices carry the correctness goal
//! of ROADMAP Phase 3 ("conditions correct under intervening flag writes"):
//!
//! - **One variable namespace.** Registers and the CPU flags share the same
//!   `Var(String)` space (flags live under the reserved name `"flags"`, which
//!   can never collide with a register name). This lets SSA construction
//!   treat both uniformly — no special-casing a "flag def" vs a "register
//!   def".
//! - **Flags are a real dataflow value, not a mutable "last compare".** Every
//!   instruction that touches the flags — not just `cmp`/`test` — writes the
//!   `"flags"` variable. `cmp`/`test` write a precise [`MicroExpr::Compare`];
//!   anything else writes [`MicroExpr::OpaqueFlags`]. A later `Jcc` reads
//!   whatever SSA value of `"flags"` reaches it: if that's a stale
//!   `OpaqueFlags` (some flag-setting instruction ran in between with no
//!   intervening `cmp`/`test`), [`Arch::branch_condition`](crate::Arch::branch_condition)
//!   can only render a placeholder — it is structurally impossible to reuse a
//!   stale compare the way a mutable "last compare" variable (v0's approach)
//!   could.

use n0xis_contracts::Va;
use serde::Serialize;

/// Bit width of a value the micro-IR operates on.
pub type Bits = u32;

/// The reserved variable name the CPU flags live under. Never a valid
/// register name, so it shares the `Var` namespace safely.
pub const FLAGS_VAR: &str = "flags";

/// The `Unknown` marker a call leaves on every register its ABI says the
/// callee may destroy. It states "this register has no value here" — not "the
/// lift failed", which is what every other `Unknown` means — and consumers
/// have to tell the two apart: the renderer hides it, the emulator leaves the
/// variable undefined so a read of it reports the ABI fact at the read.
///
/// One string, one definition. It was spelled out at four sites, which is the
/// shape every drift in this project has taken.
pub const CALL_CLOBBER: &str = "call-clobbered";

/// The reserved variable an **indirect jump** computes its destination into.
///
/// A direct jump is structural — the CFG carries the edge and the address is
/// in the instruction. An indirect one is not: `jmp *(%rdx,%rax,8)` computes an
/// address that exists nowhere else, and dropping it left the IR unable to say
/// where a switch goes. The CFG's resolved cases are a *claim* about that
/// address; this is the address itself, so the two can be compared.
///
/// Never a valid register name, so it shares the `Var` namespace safely — the
/// same arrangement `FLAGS_VAR` uses.
pub const JUMP_TARGET_VAR: &str = "__jump";

/// The value memory held before an operation wrote it, under a name of its own.
/// After the write, a re-read of the address is the new value and not the operand
/// the flags are of: `lock decq (%rax); jne` tests what was there, less one.
pub const OLD_MEMORY_VAR: &str = "old";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    UMod,
    SMod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    // Comparisons — produced by `Arch::branch_condition`, not by `lift`
    // directly, but shared here since they're ordinary binary expressions.
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
}

/// The three IR shifts — split out of [`BinOp`] so the one definition of what
/// a shift computes ([`Shift::apply`]) can be a total function of its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Shl,
    Shr,
    Sar,
}

impl BinOp {
    /// This operation as a shift, if it is one.
    pub fn as_shift(self) -> Option<Shift> {
        match self {
            BinOp::Shl => Some(Shift::Shl),
            BinOp::Shr => Some(Shift::Shr),
            BinOp::Sar => Some(Shift::Sar),
            _ => None,
        }
    }
}

impl Shift {
    /// **What an IR shift means**, for every evaluator: the emulator, the
    /// optimizer's constant fold and the value-set analysis all call this.
    ///
    /// `value` is an operand of `width` bits (1..=128; only its low `width`
    /// bits are read, and `Sar` reads them as signed). A count **at or past the
    /// width** yields 0 for `Shl`/`Shr` and the sign fill for `Sar`; the result
    /// is the low `width` bits.
    ///
    /// The count is never masked here. An ISA that masks it (x86's legacy and
    /// BMI2 shifts, AArch64's variable shifts) says so in its lift with an
    /// explicit `&`; one that does not (A32's register-shifted operands read
    /// the count's low byte, and 32..=255 really do empty the register) gets
    /// that meaning from this rule. It used to be three rules: the emulator
    /// saturated at 64, the fold and the value-set analysis wrapped the count
    /// modulo 128 — so a count of 128 shifted by nothing in two of them and
    /// emptied the value in the third.
    pub fn apply(self, value: u128, count: u128, width: Bits) -> u128 {
        let width = width.clamp(1, 128);
        let mask = if width == 128 { u128::MAX } else { (1u128 << width) - 1 };
        let v = value & mask;
        let negative = (v >> (width - 1)) & 1 == 1;
        let out = if count >= u128::from(width) {
            match self {
                Shift::Sar if negative => u128::MAX,
                _ => 0,
            }
        } else {
            let c = count as u32;
            match self {
                Shift::Shl => v << c,
                Shift::Shr => v >> c,
                Shift::Sar => (((if negative { v | !mask } else { v }) as i128) >> c) as u128,
            }
        };
        out & mask
    }
}

/// Which compare-family instruction defined a `"flags"` value. Distinguishes
/// `cmp` (result discarded, flags from `lhs - rhs`) from `test` (flags from
/// `lhs & rhs`) since they render different conditions for the same mnemonic
/// (e.g. `je` after `test reg,reg` is `reg == 0`, not `reg == reg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpKind {
    Cmp,
    Test,
    /// Flags left by an **arithmetic** op that *keeps* its result in `lhs`
    /// (`dec ecx`, `sub rax,rbx`, `add`, `neg`). Only the zero flag —
    /// `je`/`jne`, reconstructed as `lhs == 0` / `lhs != 0` — is a pure
    /// function of the stored result and therefore sound to recover; the
    /// magnitude/sign conditions depend on carry/overflow, which the result
    /// alone does not carry, so `branch_condition` leaves those opaque. `rhs`
    /// is the constant `0`.
    Result,
    /// Flags left by a **logical** op that keeps its result in `lhs`
    /// (`and`/`or`/`xor`). A logical op clears OF and CF to 0, so *every* signed
    /// and unsigned condition is a pure function of the stored result's sign and
    /// zero-ness — `branch_condition` reconstructs the whole `jcc` family (not
    /// just `je`/`jne`), exactly as for `Test`. `rhs` is the constant `0`.
    LogicalResult,
}

/// A typed expression — the arch-neutral lowering of an operand or a flags
/// computation. Every variant is sound to render even half-optimized: nothing
/// here depends on a pass having already run.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "node", content = "data", rename_all = "snake_case")]
pub enum MicroExpr {
    Const {
        value: i128,
        bits: Bits,
    },
    /// A register or the `"flags"` pseudo-variable, pre-SSA. SSA construction
    /// rewrites these into versioned names (`rax.2`) in `n0xis.ir.ssa.v1`.
    Var(String),
    Load {
        addr: Box<MicroExpr>,
        bits: Bits,
        signed: bool,
    },
    Unary(UnOp, Box<MicroExpr>),
    Binary(BinOp, Box<MicroExpr>, Box<MicroExpr>),
    Cast {
        signed: bool,
        bits: Bits,
        expr: Box<MicroExpr>,
    },
    /// An absolute address (from a `lea`/RIP-relative target) used as a value
    /// rather than dereferenced.
    AddrOf(Box<MicroExpr>),
    /// Flags after `cmp lhs,rhs` or `test lhs,rhs` — precise enough for
    /// `Arch::branch_condition` to synthesize an exact condition.
    Compare {
        kind: CmpKind,
        lhs: Box<MicroExpr>,
        rhs: Box<MicroExpr>,
    },
    /// Flags changed by `mnemonic` in a way this lifter does not model
    /// precisely. A `Jcc` reading this (instead of a `Compare`) renders a
    /// placeholder — sound-but-vague beats silently wrong (CONCEPT §3 rule 6).
    OpaqueFlags {
        mnemonic: String,
    },
    /// A call used as a value — never produced by `lift` (a call is always a
    /// [`MicroStmt::Call`] statement there); this is what the optimizer's
    /// expression-propagation pass builds when it inlines a single-use call
    /// result into its sole consumer (the `rax=f(); x=*(rax+8)` →
    /// `x=*(f()+8)` collapse CONCEPT §6 calls out). The original `Call`
    /// statement is removed when this happens, so the call still executes
    /// exactly once — just at this expression's position instead.
    Call {
        target: CallTarget,
        args: Vec<MicroExpr>,
    },
    /// A ternary select — `cond ? a : b`. The lowering of `cmovcc` (`dst =
    /// cond ? src : dst`), and the node Rung 6's `?:`/`&&`/`||` recovery builds
    /// on. `cond` is a boolean expression; for a freshly-lifted `cmovcc` it is a
    /// `setcc:<jcc>` flag marker the SSA builder resolves against the reaching
    /// flags, exactly as it does for a bare `setcc`.
    Select {
        cond: Box<MicroExpr>,
        a: Box<MicroExpr>,
        b: Box<MicroExpr>,
    },
    /// Preserves an unlifted operand/expression verbatim so no semantics are
    /// silently dropped.
    Unknown(String),
}

impl MicroExpr {
    pub const fn constant(value: i128, bits: Bits) -> Self {
        MicroExpr::Const { value, bits }
    }
    pub fn var(name: impl Into<String>) -> Self {
        MicroExpr::Var(name.into())
    }
    pub fn flags() -> Self {
        MicroExpr::Var(FLAGS_VAR.to_string())
    }
    pub fn load(addr: MicroExpr, bits: Bits, signed: bool) -> Self {
        MicroExpr::Load { addr: Box::new(addr), bits, signed }
    }
    pub fn binary(op: BinOp, lhs: MicroExpr, rhs: MicroExpr) -> Self {
        MicroExpr::Binary(op, Box::new(lhs), Box::new(rhs))
    }
    pub fn unary(op: UnOp, v: MicroExpr) -> Self {
        MicroExpr::Unary(op, Box::new(v))
    }
    pub fn compare(kind: CmpKind, lhs: MicroExpr, rhs: MicroExpr) -> Self {
        MicroExpr::Compare { kind, lhs: Box::new(lhs), rhs: Box::new(rhs) }
    }
    pub fn select(cond: MicroExpr, a: MicroExpr, b: MicroExpr) -> Self {
        MicroExpr::Select { cond: Box::new(cond), a: Box::new(a), b: Box::new(b) }
    }
    /// A pure intrinsic call value, e.g. `__tzcnt(src)`. See
    /// [`CallTarget::Intrinsic`].
    pub fn intrinsic(name: impl Into<String>, args: Vec<MicroExpr>) -> Self {
        MicroExpr::Call { target: CallTarget::Intrinsic(name.into()), args }
    }
}

/// A direct or indirect call target. Direct calls carry only the address —
/// name resolution goes through the symbol seam, which `lift` (no `Ctx`
/// access) cannot reach; the core lift pass / renderer resolves it against
/// `n0xis-core`'s `CfgArtifact::callsites`, which already carries the name.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum CallTarget {
    Direct { va: Va },
    // Boxed: `MicroExpr::Call` embeds a `CallTarget`, so an unboxed
    // `MicroExpr` here would make the type infinitely recursive.
    Indirect(Box<MicroExpr>),
    /// A compiler *intrinsic* — a named pure operation the ISA exposes as one
    /// instruction with no callable address (`__tzcnt`, `__popcnt`, `__pmovmskb`,
    /// `__addsd`, …). Modelled as a call-shaped value so the whole expression
    /// machinery (renaming, propagation, rendering) handles its operands for
    /// free, but it resolves to no symbol and reads as `name(args)`.
    Intrinsic(String),
}

impl CallTarget {
    /// An intrinsic that only tells the processor something, `__pause` or a prefetch: it
    /// reads and writes no memory, and the address it is given goes nowhere.
    pub fn is_a_hint(&self) -> bool {
        matches!(self, CallTarget::Intrinsic(name) if name == "__pause" || name.starts_with("__prefetch"))
    }
}

/// A string instruction under `rep`: `__rep_movsd(to, from, count)` or
/// `__rep_stosb(to, value, count)`, one element after another, upwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Repeated {
    /// Whether it copies; otherwise it fills.
    pub copies: bool,
    /// The width of an element.
    pub bits: Bits,
}

impl Repeated {
    const LETTERS: [(char, Bits); 4] = [('b', 8), ('w', 16), ('d', 32), ('q', 64)];

    /// The name of the intrinsic that says so.
    pub fn name(self) -> String {
        let letter = Self::LETTERS.iter().find(|(_, bits)| *bits == self.bits).map_or('b', |(letter, _)| *letter);
        format!("__rep_{}{letter}", if self.copies { "movs" } else { "stos" })
    }

    /// What `target` is, if it is one of these.
    pub fn of(target: &CallTarget) -> Option<Repeated> {
        let CallTarget::Intrinsic(name) = target else { return None };
        let verb = name.strip_prefix("__rep_")?;
        let (copies, letter) = match verb.strip_prefix("movs") {
            Some(letter) => (true, letter),
            None => (false, verb.strip_prefix("stos")?),
        };
        Self::LETTERS.iter().find(|(l, _)| letter.chars().eq([*l])).map(|(_, bits)| Repeated { copies, bits: *bits })
    }
}

/// One micro-IR statement — the arch-neutral lowering of one machine
/// instruction (an instruction may lower to zero, one, or several statements,
/// e.g. `cmp` lowers to one `"flags"` assign; a plain `jmp` lowers to none —
/// the branch itself is structural, carried by the CFG, not a statement).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "op", content = "data", rename_all = "snake_case")]
pub enum MicroStmt {
    Assign {
        dst: String,
        value: MicroExpr,
    },
    Store {
        addr: MicroExpr,
        value: MicroExpr,
        bits: Bits,
    },
    Call {
        target: CallTarget,
        args: Vec<MicroExpr>,
        /// The variable the call's result is bound to (`"rax"` by Win64
        /// convention), if the caller is expected to consume it.
        ret: Option<String>,
    },
    Return(Option<MicroExpr>),
    Nop,
    /// Explicit "not yet lowered" — preserves the instruction verbatim so no
    /// semantics are silently lost (CONCEPT §3 rule 6).
    ///
    /// **And it states what it consumes.** The register *writes* of an
    /// instruction this statement stands for are separate `Assign … = Unknown`
    /// statements beside it; its reads and its memory effect have nowhere else
    /// to live, so they are here, and every lift has to answer both. Without
    /// them the statement read nothing and touched no memory: a definition only
    /// it consumed was dead (A32 `mov r8, r3; strb r8, [r1]` lost `r8 = r3`, and
    /// with it two parameters), and a store it performed was invisible, so a
    /// later load was forwarded the value from before it (`str r3, [r1]; strb
    /// r2, [r1]; ldr r0, [r1]` returned `r3`).
    Unlifted { va: Va, text: String, reads: UnliftedReads, mem: MemEffect },
}

/// The registers an [`MicroStmt::Unlifted`] instruction reads, normalized the
/// way [`RegAccess`](crate::RegAccess) normalizes them and spelled the way the
/// lift names them. After SSA construction each name is the version that
/// reaches the instruction (`r8.1`).
///
/// Three variants because the three answers mean different things, and a
/// list alone cannot say which it is:
///
/// - [`Exact`](UnliftedReads::Exact) — the decoder named the registers, and
///   the instruction reads each of them. Each one is a real use: it keeps its
///   definition alive, and an entry version in it is evidence of a parameter.
/// - [`Bound`](UnliftedReads::Bound) — registers the instruction **may** read,
///   which is not the same as reads it: the calling convention's reads rather
///   than the encoding's (a call left as `asm` consumes whichever argument
///   registers its callee takes). Dead-code elimination and liveness honour
///   it, so they stay sound; nothing may read it as evidence that any one of
///   them is read — counted as such, every function with one conditional call
///   claimed the convention's whole argument list.
/// - [`Unknown`](UnliftedReads::Unknown) — the decoder could not say (a byte
///   that does not decode, an encoding class the arch's access model does not
///   cover, a trap into code that is not here). It may read any register. No
///   list is written down, because no list the lift could write is wide enough:
///   a register the architecture's conventions never mention can still hold a
///   value this function computed. The SSA builder states it as a
///   [`Bound`](UnliftedReads::Bound) of every variable the function names,
///   which is every register that has a definition to keep alive.
///
/// The register names are pinned to the instruction text: `strb r8, [r1]`
/// reads `r8`, so no pass may substitute a copy's source for the version it
/// names — that would leave the text pointing at a register nothing shows a
/// value for.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "regs", rename_all = "snake_case")]
pub enum UnliftedReads {
    Exact(Vec<String>),
    Bound(Vec<String>),
    Unknown,
}

impl UnliftedReads {
    /// The names, whichever kind of answer they are — none for
    /// [`Unknown`](UnliftedReads::Unknown), which only exists before SSA.
    pub fn regs(&self) -> &[String] {
        match self {
            UnliftedReads::Exact(r) | UnliftedReads::Bound(r) => r,
            UnliftedReads::Unknown => &[],
        }
    }

    /// The names when the decoder stated them — `None` otherwise. The only
    /// accessor that may feed a claim about the program (a parameter).
    pub fn exact(&self) -> Option<&[String]> {
        match self {
            UnliftedReads::Exact(r) => Some(r),
            UnliftedReads::Bound(_) | UnliftedReads::Unknown => None,
        }
    }

    /// The same kind of answer with every name rewritten — the SSA renamer's
    /// entry point. [`Unknown`](UnliftedReads::Unknown) has no names and stays
    /// what it is; the renamer expands it itself.
    pub fn map_names(&self, mut f: impl FnMut(&str) -> String) -> UnliftedReads {
        let go = |r: &[String], f: &mut dyn FnMut(&str) -> String| r.iter().map(|n| f(n)).collect();
        match self {
            UnliftedReads::Exact(r) => UnliftedReads::Exact(go(r, &mut f)),
            UnliftedReads::Bound(r) => UnliftedReads::Bound(go(r, &mut f)),
            UnliftedReads::Unknown => UnliftedReads::Unknown,
        }
    }
}

impl MicroStmt {
    /// The [`MicroStmt::Unlifted`] for an instruction nothing could be learned
    /// about — bytes that did not decode, or an arch with no lift: it may read
    /// any register and may read and write any memory. One construction, so
    /// the meaning of "unknown" is written once.
    pub fn unlifted_unknown(va: Va, text: &str) -> MicroStmt {
        MicroStmt::Unlifted { va, text: text.to_string(), reads: UnliftedReads::Unknown, mem: MemEffect::Unknown }
    }
}

/// What an [`MicroStmt::Unlifted`] instruction does to memory, as far as its
/// decoder can tell.
///
/// The consumers ask two questions — [`may_read`](MemEffect::may_read) and
/// [`may_write`](MemEffect::may_write) — and the address is never known (the
/// instruction was not lowered, so neither was its operand). A write is
/// therefore a store to unknown memory that may alias everything, and a read a
/// load that may observe any earlier store.
///
/// [`NoAccess`](MemEffect::NoAccess) is a claim and must be earned: only where
/// the decoder shows no memory operand **and** no implicit access (a stack
/// push, a string instruction, a trap into code that may write anything).
/// Where it cannot show that, the answer is [`Unknown`](MemEffect::Unknown),
/// which every consumer treats exactly as [`ReadWrite`](MemEffect::ReadWrite);
/// the two are kept apart so the record says whether the decoder knew.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemEffect {
    NoAccess,
    Read,
    Write,
    ReadWrite,
    Unknown,
}

impl MemEffect {
    /// Read and write folded into one answer, for an instruction whose
    /// accesses are counted one at a time (`movs` reads one operand and writes
    /// the other).
    pub fn from_access(read: bool, write: bool) -> MemEffect {
        match (read, write) {
            (false, false) => MemEffect::NoAccess,
            (true, false) => MemEffect::Read,
            (false, true) => MemEffect::Write,
            (true, true) => MemEffect::ReadWrite,
        }
    }

    pub fn may_read(self) -> bool {
        matches!(self, MemEffect::Read | MemEffect::ReadWrite | MemEffect::Unknown)
    }

    pub fn may_write(self) -> bool {
        matches!(self, MemEffect::Write | MemEffect::ReadWrite | MemEffect::Unknown)
    }
}
