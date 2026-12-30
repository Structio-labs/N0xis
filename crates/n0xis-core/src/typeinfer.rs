// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`TypeInferPass`] — ROADMAP Phase 4: kill the blanket `uint64_t` /
//! `local_XX` / fixed 4-arg `void sub_X(...)` signature.
//!
//! Three independent recoveries, all driven off the same optimized SSA
//! blocks (a function's `OptArtifact::blocks` or plain `SsaArtifact::blocks`
//! — this pass doesn't care which, it just needs the same block shape
//! `crate::structure` already consumes):
//!
//! - **Stack-slot coalescing**: every `Load`/`Store` address that reduces to
//!   `rsp`/`rbp` ± a constant names one [`LocalVar`], sized/signed from the
//!   union of accesses at that offset.
//! - **Struct/field recovery**: every `Load`/`Store` address that reduces to
//!   *some other* named SSA value ± a constant becomes a [`RecoveredType`] —
//!   `base->field_0x68` instead of `*(uint32_t*)(rax.1+0x68)`. This only
//!   fires on a bare `Var + Const` address shape, which is exactly what
//!   survives `OptimizePass` when a pointer is dereferenced *more than
//!   once* (a single-use pointer gets inlined into its sole consumer
//!   instead — see `optimize.rs`), so it lines up precisely with the case a
//!   human would actually call a "struct pointer".
//! - **Signature recovery**: real arity (which of `rcx.0`/`rdx.0`/`r8.0`/
//!   `r9.0` are ever read — Win64 argument registers are used positionally,
//!   so the highest used one determines arity) and return type (`void`
//!   unless some `Return` carries a value other than the untouched entry
//!   `rax.0`).
//!
//! Register-passed args only — recovering stack-passed args 5+ would need
//! precise `rsp` delta tracking through `push`/`sub rsp,N` prologues, which
//! Phase 3's lift deliberately doesn't model (no stack memory-SSA yet); that
//! stays a documented follow-on rather than a guess (CONCEPT §3 rule 6).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{BinOp, Bits, CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;
use serde::Serialize;

use crate::ir::CfgArtifact;
use crate::frame::SlotNames;
use crate::signatures::KnownSignature;
use crate::ssa::SsaBlock;
use crate::{Ctx, CoreError, Pass};

/// A display type: either a generic width/signedness or a known name (e.g.
/// `"HANDLE"` from the signature library) — this library only needs to be
/// *readable*, not drive further structural inference.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CType {
    pub bits: Bits,
    pub signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl CType {
    fn generic(bits: Bits, signed: bool) -> Self {
        CType { bits, signed, name: None }
    }
    pub fn named(name: impl Into<String>) -> Self {
        CType { bits: 64, signed: false, name: Some(name.into()) }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LocalVar {
    pub offset: i64,
    pub name: String,
    pub size_bits: Bits,
    pub signed: bool,
    /// What is in it is a floating-point number ([`crate::floats`]), and it is declared as
    /// one: a `double` of 64 bits, a `float` of 32.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floating: bool,
    pub access_count: usize,
    /// A user-asserted C type for this local (`annotate vartype`), rendered in the
    /// declaration verbatim over the inferred width type. `None` = use the inferred
    /// `c_type(size_bits, signed)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_override: Option<String>,
    /// More than one place in this many bytes from `offset` is accessed, and they are one
    /// variable ([`crate::parts`]): an array of this many of the type above. `None` = the
    /// one slot at `offset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elements: Option<u32>,
    /// An index that nothing bounds goes into it: `elements` is what the frame has room for,
    /// and no loop or access says that it is that many.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unbounded: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct FieldAccess {
    pub offset: i64,
    pub size_bits: Bits,
    pub signed: bool,
    pub access_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredType {
    /// The exact SSA name of the base pointer (e.g. `"rax.1"`).
    pub base_var: String,
    /// A synthetic anonymous type name — no debug info/headers to recover a
    /// real one from; still strictly more readable than repeating raw
    /// pointer arithmetic at every access.
    pub type_name: String,
    pub fields: Vec<FieldAccess>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ParamInfo {
    pub reg: &'static str,
    pub name: String,
    pub ty: CType,
}

/// What a function gives back — **three states, because there are three.**
///
/// `Option<CType>` had two, and `None` carried both "returns nothing" and
/// "nothing here could tell". They are not the same claim and the second one
/// shipped as the first: on i386 a `double` comes back on the **x87 stack**,
/// which this lift does not model at all, so `eax` is never written and
/// `double f(double)` was reported as returning `void` — a statement that the
/// function produces no result, about a function that visibly computes one.
///
/// The rule that separates them is not an x87 special case. **When part of a
/// function was not modelled, an unwritten return register is not evidence of
/// an absent return value** — it is evidence of an incomplete model, and the
/// answer is `Unknown`.
#[derive(Clone, Debug, PartialEq)]
pub enum ReturnType {
    /// The return register is never redefined: the function returns nothing.
    Void,
    /// Recovered.
    Known(CType),
    /// Not determined here. Distinguished from [`Void`](ReturnType::Void) so a
    /// caller can tell a measurement from a gap.
    Unknown,
}

impl ReturnType {
    /// The recovered type, if there is one. `None` for both `Void` and
    /// `Unknown` — for callers that genuinely do not care which.
    pub fn ctype(&self) -> Option<&CType> {
        match self {
            ReturnType::Known(t) => Some(t),
            _ => None,
        }
    }

    /// Does the function return nothing? **Only `Void`** — an unknown return is
    /// not a void one, and treating it as such is the defect this type exists
    /// to prevent.
    pub fn is_void(&self) -> bool {
        matches!(self, ReturnType::Void)
    }
}

/// Legacy wire shape: `null` for a function that returns nothing, the type for
/// a recovered one, and `{"unknown": true}` for a gap. Additive — a consumer
/// reading `ret` as "the type or null" behaves exactly as before, and one that
/// wants the distinction now has it.
impl Serialize for ReturnType {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ReturnType::Void => s.serialize_none(),
            ReturnType::Known(t) => t.serialize(s),
            ReturnType::Unknown => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("unknown", &true)?;
                m.end()
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredSignature {
    pub params: Vec<ParamInfo>,
    /// What it gives back — and whether that is a measurement. See
    /// [`ReturnType`].
    pub ret: ReturnType,
    /// The registers the result arrives in, when it takes **more than one** —
    /// a struct of two floating-point members comes back in `xmm0` and `xmm1`
    /// under both x86-64 conventions. Empty for every ordinary return.
    ///
    /// `ret` then names the type of the *first* half, which is the only half
    /// this IR can express. Saying which registers carry the value is what
    /// keeps that from being read as the whole of it — the alternative was
    /// inventing a name for an aggregate the source never gave one to, which
    /// is a different wrong answer rather than a smaller one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ret_registers: Vec<String>,
    /// Whether the parameter list is a **measurement** or the absence of one.
    ///
    /// An empty `params` used to render `(void)`, which in C is the claim that
    /// the function takes no arguments. On a stack-argument ABI with a plain
    /// `ret` there is nothing to measure — no argument register to scan, no
    /// callee cleanup to read — and the honest rendering is `()`, C's own
    /// notation for "unspecified". Eight of ten functions on a purpose-built
    /// 32-bit target were told they take nothing; seven of them take between
    /// one and three arguments.
    #[serde(default)]
    pub params_known: bool,
    /// It keeps arguments past `params` for `va_arg` to find, as many as each call passes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub variadic: bool,
    /// The number the first parameter on the stack goes by: none on a stack convention, and
    /// after the registers' on another.
    #[serde(skip)]
    pub stack_from: usize,
}

impl RecoveredSignature {
    /// Each parameter with the name its value has at entry in the body: `rdi.0` for
    /// one in a register, and for one on the stack the slot's own entry value,
    /// [`crate::stack_args::arg_entry`]. The one place a parameter is keyed so: a
    /// stack parameter has no register, and keyed by an empty one every stack
    /// parameter was `.0`, the same name, and none of them was a parameter to the body.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (String, &ParamInfo)> {
        let mut stack = self.stack_from;
        self.params.iter().map(move |p| {
            if p.reg.is_empty() {
                stack += 1;
                (crate::stack_args::arg_entry(stack - 1), p)
            } else {
                (format!("{}.0", p.reg), p)
            }
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TypeArtifact {
    pub locals: Vec<LocalVar>,
    pub structs: Vec<RecoveredType>,
    pub signature: RecoveredSignature,
}

pub struct TypeInferInput {
    pub cfg: CfgArtifact,
    pub blocks: Vec<SsaBlock>,
    /// [`SsaArtifact::float_return`](crate::ssa::SsaArtifact::float_return) —
    /// the result comes back in the ABI's floating-point register. Carried in
    /// because the optimizer folds the register name out of the returned
    /// expression, and a 64-bit value out of `xmm0` is a `double`, not a
    /// `uint64_t`.
    pub float_return: bool,
    /// The result spans both vector return registers — a two-member
    /// floating-point struct. Recorded on the signature rather than guessed at
    /// a name the source never had.
    pub float_return_pair: bool,
    /// [`SsaArtifact::raw_flow`](crate::ssa::SsaArtifact::raw_flow): what the
    /// blocks here no longer show of the values the function received.
    pub raw_flow: crate::ssa::RawFlow,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TypeInferPass;

impl Pass for TypeInferPass {
    type In = TypeInferInput;
    type Out = TypeArtifact;

    fn name(&self) -> &'static str {
        "type.infer"
    }

    fn run(&self, ctx: &Ctx, input: TypeInferInput) -> Result<TypeArtifact, CoreError> {
        // Every default width below is the target's word ([`word_bits`]); an
        // architecture with none has no default to give, so it is refused
        // here, the one door into the inference, rather than given one.
        if ctx.arch.pointer_size().is_none() {
            return Err(CoreError::Other(format!(
                "{} has no native pointer width, and type recovery takes its default widths from one",
                ctx.arch.name()
            )));
        }
        Ok(infer(ctx, &input.cfg, &input.blocks, input.float_return, input.float_return_pair, &input.raw_flow))
    }
}

/// The integer argument registers of the target's ABI, in order — the fact a
/// pass must never bake in. It comes from the arch's [`CallConv`] list, and the
/// **source** declares which convention applies (`MemorySource::abi_name`:
/// `"win64"` for PE, `"sysv"` for ELF), so an ELF's parameters recover from
/// `rdi`/`rsi`/… instead of the Win64 `rcx`/`rdx`/…. Falls back to the arch's
/// first convention if the ABI name isn't found (e.g. AArch64 has only its own).
pub fn abi_arg_registers(ctx: &Ctx) -> Vec<&'static str> {
    abi_arg_regs(ctx)
}

pub(crate) fn abi_arg_regs(ctx: &Ctx) -> Vec<&'static str> {
    match crate::ir::abi_conv(ctx) {
        Some(cc) => cc.int_arg_names(ctx.arch.regs()),
        None => Vec::new(),
    }
}

fn root(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

/// The versions of the frame register that this function set from its stack
/// pointer. `rbp` is a general register as often as a frame: on one C library 74 of
/// 678 functions printed `cmpq $0,0x18(%rbp)`, a field of a heap object, as a local,
/// and a store through it that nothing here read looked removable. So a version
/// counts only if its value comes from the stack pointer, through copies and
/// constant offsets; the entry value is the caller's and is not one.
pub(crate) fn frame_versions(blocks: &[SsaBlock]) -> BTreeSet<String> {
    let mut from_sp: BTreeSet<String> = BTreeSet::new();
    let derived = |e: &MicroExpr, known: &BTreeSet<String>| -> bool {
        fn walk(e: &MicroExpr, known: &BTreeSet<String>) -> bool {
            match e {
                MicroExpr::Var(v) => root(v) == "rsp" || known.contains(v),
                MicroExpr::AddrOf(x) => walk(x, known),
                MicroExpr::Binary(BinOp::Add | BinOp::Sub, l, r) => matches!(r.as_ref(), MicroExpr::Const { .. }) && walk(l, known),
                _ => false,
            }
        }
        walk(e, known)
    };
    // Each round adds at least one version or ends, and a version is added once.
    loop {
        let before = from_sp.len();
        for b in blocks {
            for s in &b.stmts {
                if let MicroStmt::Assign { dst, value } = &s.stmt
                    && derived(value, &from_sp)
                {
                    from_sp.insert(dst.clone());
                }
            }
            for p in &b.phis {
                let known = |v: &String| *v == p.dst || root(v) == "rsp" || from_sp.contains(v);
                if !p.inputs.is_empty() && p.inputs.iter().all(|i| known(&i.value)) {
                    from_sp.insert(p.dst.clone());
                }
            }
        }
        if from_sp.len() == before {
            break;
        }
    }
    from_sp.retain(|v| root(v) == "rbp");
    from_sp
}

/// Does `base + off` print as a stack slot of this function? The one answer the
/// declarations here and the renderer's `local_*` text both read. Which slot it is, the
/// optimizer asks [`crate::frame::FrameView`]. `frames` is [`frame_versions`] of the
/// same function.
pub(crate) fn is_stack_base(base: &str, frames: &BTreeSet<String>) -> bool {
    root(base) == "rsp" || frames.contains(base)
}

/// The name of the stack slot `offset` bytes from the stack or frame register
/// its address is formed from — the **one** place it is computed. The
/// declarations (`recover_locals`) and every use in the body
/// (`render::Place::of`) both call this, because when they computed
/// it separately the two could disagree, and the scheme both copies shared
/// could not tell a slot from its mirror.
///
/// The offset is signed and the name has to be too: `local_{:x}` of the
/// magnitude gave `rsp + 8` and `rsp - 8` the same name, and 322 of 2 323
/// functions of one C library declared a local twice. Non-negative offsets keep
/// `local_<hex>`; negative ones are `local_neg_<hex>`, the spelling a negative
/// struct-field offset already has (`field_neg_0x8`).
///
/// The sign is relative to the **register the address used**, not to the
/// function's entry stack pointer: `rsp + 0x20` after `sub rsp, 0x28` is a slot
/// below the entry `sp`, and `rbp - 4` is one too. Neither name claims which
/// side of the entry frame a slot lies on, because nothing here knows it. Of a slot
/// two registers reach, [`crate::frame::SlotNames`] says whose offset it is named by.
pub(crate) fn stack_local_name(offset: i64) -> String {
    let (prefix, magnitude) = if offset < 0 { ("local_neg_", offset.unsigned_abs()) } else { ("local_", offset.unsigned_abs()) };
    format!("{prefix}{magnitude:x}")
}

/// Is `key` spelled as [`stack_local_name`] spells a slot, or as the naming before it
/// did? A parameter debug info calls `local_time` is no slot, whatever it starts with.
pub fn is_stack_local_name(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("local_") else { return false };
    let hex = rest.strip_prefix("neg_").unwrap_or(rest);
    u64::from_str_radix(hex, 16).is_ok_and(|magnitude| format!("{magnitude:x}") == hex)
}

/// Every slot a key spelled by the **earlier** stack-local naming could mean,
/// by the name [`stack_local_name`] gives it now — `None` for a key that naming
/// never produced.
///
/// That naming was `local_{:x}` of the offset's magnitude, so `local_8` was
/// both `+8` and `-8` and is now either `local_8` or `local_neg_8`. A user's
/// rename stored under it before the split cannot say which it meant; the
/// project store keeps the naming each key was written under and asks here what
/// the candidates are. `local_0` has one candidate (zero has no sign), and so
/// does the magnitude `2^63`, which only a negative offset reaches. Anything the
/// earlier rule could not have printed — `local_neg_8`, `local_08`, `local_A` —
/// is not one of its keys, and answers `None`.
///
/// It lives beside [`stack_local_name`] because it is the same fact, one
/// version older: the spelling rule is stated here and nowhere else.
pub fn earlier_stack_local_slots(key: &str) -> Option<Vec<String>> {
    let hex = key.strip_prefix("local_")?;
    let magnitude = u64::from_str_radix(hex, 16).ok()?;
    // `from_str_radix` also takes `+8`, `08` and `A`; the earlier rule printed
    // none of them.
    if format!("{magnitude:x}") != hex {
        return None;
    }
    let mut slots: Vec<String> = [i64::try_from(magnitude).ok(), i64::try_from(-i128::from(magnitude)).ok()]
        .into_iter()
        .flatten()
        .map(stack_local_name)
        .collect();
    slots.dedup();
    // A magnitude past `2^63` is no `i64` offset's: the earlier rule never
    // printed one.
    (!slots.is_empty()).then_some(slots)
}

/// Recognize `Var(base) + Const(offset)` (either operand order) or a bare
/// `Var(base)` (offset 0) — the one address shape both locals and struct
/// fields key off. Anything else (a nested/compound address — e.g. a call
/// inlined directly into the address by `OptimizePass`) is left alone: sound
/// to render generically, nothing meaningful to name it after.
fn as_base_offset(addr: &MicroExpr) -> Option<(String, i64)> {
    match addr {
        MicroExpr::Var(name) => Some((name.clone(), 0)),
        MicroExpr::Binary(n0xis_arch::BinOp::Add, l, r) => match (l.as_ref(), r.as_ref()) {
            (MicroExpr::Var(name), MicroExpr::Const { value, .. }) => Some((name.clone(), *value as i64)),
            (MicroExpr::Const { value, .. }, MicroExpr::Var(name)) => Some((name.clone(), *value as i64)),
            _ => None,
        },
        _ => None,
    }
}

struct MemAccess {
    base: String,
    offset: i64,
    bits: Bits,
    signed: bool,
    /// The access is `base + offset` stepped by a computed index, `base[k]`, not
    /// the slot itself. A frame slot so indexed is named by the text (`&local_0`
    /// is what the subscript steps from) and is declared with it; a pointer so
    /// indexed says nothing about a field at that offset of what it points at.
    indexed: bool,
}

/// `base + offset` of an access `addr` makes at a computed index: the render's
/// own subscript shape, so what is declared is what is printed.
fn indexed_base(addr: &MicroExpr, bits: Bits) -> Option<(String, i64)> {
    crate::render::as_array_index(addr, bits).and_then(|(base, _)| as_base_offset(base))
}

/// Find every `Load` anywhere in `e`'s expression tree — not just a
/// top-level `Assign.value`. After `OptimizePass` collapses a chain, a
/// `Load` routinely ends up nested inside a `Return`/`Binary`/`Call` arg
/// (e.g. `return *(f()+0x6c) - *(f()+0x68);`), so this has to walk the whole
/// tree, not pattern-match one shape.
fn walk_loads(e: &MicroExpr, out: &mut Vec<MemAccess>) {
    match e {
        MicroExpr::Load { addr, bits, signed } => {
            if let Some((base, offset)) = as_base_offset(addr) {
                out.push(MemAccess { base, offset, bits: *bits, signed: *signed, indexed: false });
            } else if let Some((base, offset)) = indexed_base(addr, *bits) {
                out.push(MemAccess { base, offset, bits: *bits, signed: *signed, indexed: true });
            }
            walk_loads(addr, out); // a computed address may itself contain a load
        }
        MicroExpr::Unary(_, v) => walk_loads(v, out),
        MicroExpr::Binary(_, l, r) => {
            walk_loads(l, out);
            walk_loads(r, out);
        }
        MicroExpr::Cast { expr, .. } => walk_loads(expr, out),
        MicroExpr::AddrOf(inner) => walk_loads(inner, out),
        MicroExpr::Compare { lhs, rhs, .. } => {
            walk_loads(lhs, out);
            walk_loads(rhs, out);
        }
        MicroExpr::Select { cond, a, b } => {
            walk_loads(cond, out);
            walk_loads(a, out);
            walk_loads(b, out);
        }
        MicroExpr::Call { target, args } => {
            if let CallTarget::Indirect(t) = target {
                walk_loads(t, out);
            }
            for a in args {
                walk_loads(a, out);
            }
        }
        MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
    }
}

fn collect_mem_accesses(blocks: &[SsaBlock]) -> Vec<MemAccess> {
    let mut out = Vec::new();
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => walk_loads(value, &mut out),
                MicroStmt::Store { addr, value, bits } => {
                    // The store's own address is itself a write access.
                    if let Some((base, offset)) = as_base_offset(addr) {
                        out.push(MemAccess { base, offset, bits: *bits, signed: false, indexed: false });
                    } else if let Some((base, offset)) = indexed_base(addr, *bits) {
                        out.push(MemAccess { base, offset, bits: *bits, signed: false, indexed: true });
                    }
                    walk_loads(addr, &mut out);
                    walk_loads(value, &mut out);
                }
                MicroStmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(t) = target {
                        walk_loads(t, &mut out);
                    }
                    for a in args {
                        walk_loads(a, &mut out);
                    }
                }
                MicroStmt::Return(Some(e)) => walk_loads(e, &mut out),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            walk_loads(c, &mut out);
        }
    }
    out
}

/// A binary operator whose operands the ISA treats as **signed** — a signed
/// comparison (`jl`/`jg`-family), signed division/modulo, or an arithmetic
/// (sign-propagating) right shift. A value flowing into one of these is signed,
/// which is evidence the per-access `movsx`/`movzx` encoding alone does not
/// carry (a plain `mov` load reveals nothing, but comparing that value with
/// `jl` does).
fn is_signed_use(op: BinOp) -> bool {
    matches!(op, BinOp::Slt | BinOp::Sle | BinOp::Sgt | BinOp::Sge | BinOp::SDiv | BinOp::SMod | BinOp::Sar)
}

/// Collect every stack-slot offset whose `Load` appears anywhere in `e`.
fn harvest_stack_loads(e: &MicroExpr, frames: &BTreeSet<String>, slots: &SlotNames, out: &mut BTreeSet<i64>) {
    if let MicroExpr::Load { addr, .. } = e
        && let Some((base, off)) = as_base_offset(addr)
        && is_stack_base(&base, frames)
        && let Some(slot) = slots.offset(&base, off)
    {
        out.insert(slot);
    }
    for child in expr_children(e) {
        harvest_stack_loads(child, frames, slots, out);
    }
}

/// The immediate sub-expressions of `e`, for a generic recursive walk. Every pass walks
/// every expression, some of them many times, so the walk asks for no memory.
pub(crate) fn expr_children(e: &MicroExpr) -> impl Iterator<Item = &MicroExpr> {
    let (few, args): ([Option<&MicroExpr>; 3], &[MicroExpr]) = match e {
        MicroExpr::Load { addr, .. } => ([Some(addr), None, None], &[]),
        MicroExpr::Unary(_, v) | MicroExpr::Cast { expr: v, .. } | MicroExpr::AddrOf(v) => ([Some(v), None, None], &[]),
        MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => ([Some(l), Some(r), None], &[]),
        MicroExpr::Select { cond, a, b } => ([Some(cond), Some(a), Some(b)], &[]),
        MicroExpr::Call { args, .. } => ([None; 3], args),
        MicroExpr::Const { .. } | MicroExpr::Var(_) | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => ([None; 3], &[]),
    };
    few.into_iter().flatten().chain(args)
}

/// Mark, in `signed`, the stack-slot offsets of any `Load` used as an operand of
/// a signed operator anywhere in `e` (Rung 3/5 — signedness inferred from use).
fn mark_signed_uses(e: &MicroExpr, frames: &BTreeSet<String>, slots: &SlotNames, signed: &mut BTreeSet<i64>) {
    if let MicroExpr::Binary(op, l, r) = e
        && is_signed_use(*op)
    {
        harvest_stack_loads(l, frames, slots, signed);
        harvest_stack_loads(r, frames, slots, signed);
    }
    for child in expr_children(e) {
        mark_signed_uses(child, frames, slots, signed);
    }
}

/// Every stack-slot offset that a signed operator consumes — the "signed by
/// use" evidence that complements the per-access load encoding. Affects only
/// the *displayed* type of the local (the IR ops are already correctly
/// signed/unsigned), so this is a readability inference, never a soundness one.
fn collect_signed_uses(blocks: &[SsaBlock], slots: &SlotNames) -> BTreeSet<i64> {
    let frames = frame_versions(blocks);
    let mut signed = BTreeSet::new();
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => mark_signed_uses(value, &frames, slots, &mut signed),
                MicroStmt::Store { addr, value, .. } => {
                    mark_signed_uses(addr, &frames, slots, &mut signed);
                    mark_signed_uses(value, &frames, slots, &mut signed);
                }
                MicroStmt::Call { args, .. } => args.iter().for_each(|a| mark_signed_uses(a, &frames, slots, &mut signed)),
                MicroStmt::Return(Some(e)) => mark_signed_uses(e, &frames, slots, &mut signed),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            mark_signed_uses(c, &frames, slots, &mut signed);
        }
    }
    signed
}

#[cfg(test)]
fn collect_signed_use_offsets(blocks: &[SsaBlock]) -> BTreeSet<i64> {
    collect_signed_uses(blocks, &SlotNames::default())
}

fn recover_locals(accesses: &[MemAccess], signed_use: &BTreeSet<i64>, frames: &BTreeSet<String>) -> Vec<LocalVar> {
    let mut by_offset: BTreeMap<i64, (Bits, bool, usize)> = BTreeMap::new();
    for a in accesses {
        if !is_stack_base(&a.base, frames) {
            continue;
        }
        let entry = by_offset.entry(a.offset).or_insert((a.bits, a.signed, 0));
        entry.0 = entry.0.max(a.bits);
        entry.1 |= a.signed;
        entry.2 += 1;
    }
    by_offset
        .into_iter()
        .map(|(offset, (bits, signed, count))| LocalVar {
            offset,
            name: stack_local_name(offset),
            size_bits: bits,
            // A signed use (compared with `jl`, divided with `idiv`, …) is
            // evidence the load encoding alone misses.
            signed: signed || signed_use.contains(&offset),
            floating: false,
            access_count: count,
            type_override: None,
            elements: None,
            unbounded: false,
        })
        .collect()
}

fn recover_structs(accesses: &[MemAccess], frames: &BTreeSet<String>) -> Vec<RecoveredType> {
    let mut by_base: BTreeMap<String, BTreeMap<i64, (Bits, bool, usize)>> = BTreeMap::new();
    for a in accesses {
        if is_stack_base(&a.base, frames) || a.indexed {
            continue;
        }
        let fields = by_base.entry(a.base.clone()).or_default();
        let entry = fields.entry(a.offset).or_insert((a.bits, a.signed, 0));
        entry.0 = entry.0.max(a.bits);
        entry.1 |= a.signed;
        entry.2 += 1;
    }
    by_base
        .into_iter()
        .map(|(base_var, fields)| {
            let type_name = format!("struct_{}", base_var.replace('.', "_"));
            let fields = fields
                .into_iter()
                .map(|(offset, (bits, signed, count))| FieldAccess { offset, size_bits: bits, signed, access_count: count })
                .collect();
            RecoveredType { base_var, type_name, fields }
        })
        .collect()
}

/// Registers (as `<reg>.0`) used in a position that *proves* they're a real
/// incoming parameter — any use that is **not** a bare pass-through argument
/// in a call's argument list.
///
/// The lift emits all four Win64 register slots (`rcx`/`rdx`/`r8`/`r9`) as
/// arguments at *every* call, regardless of the callee's real arity — it can't
/// know the callee takes fewer. So a register that appears *only* as a bare
/// `Var` call argument is indistinguishable from that injected noise, and
/// counting it would peg every calling function at arity 4 (measured on a real
/// x64 PE: nearly every function reported 4 args, real arity 1–2). Such a register is therefore left out of the arity signal — the same
/// trimming the renderer already applies to the call *display*
/// (`render.rs::render_call`). A register used even once in a non-argument
/// position (an address base, arithmetic, a branch condition, a return, a
/// store value, or *nested* inside a call argument like `g(*rcx.0)`) is a
/// definite parameter and is counted.
///
/// The rule is about **injected ABI slots**, so it applies to a real call and
/// not to an [`CallTarget::Intrinsic`]: an intrinsic's arguments are the
/// instruction's own operands, one per operand, invented by nobody. Treating
/// them as pass-through noise is what hid every floating-point parameter —
/// scalar FP arithmetic lifts to `__addsd(xmm0.0, xmm1.0)`, whose operands are
/// exactly the evidence — and `double f(double)` reported `(void)` on both
/// x86-64 ABIs as a result.
///
/// A bare argument that does say something is [`crate::callee::params_read`]'s to
/// count: one a copy put there, and one the callee is known to take.
/// `a @ a` for the two operations that yield zero from equal operands — the
/// dependency-breaking `xor`/`sub` idiom. Equality is on the *SSA name*, so it
/// only fires when both operands are the identical version (`xmm0.0 ^ xmm0.0`);
/// `rax.2 - rax.1` is a genuine subtraction and is left alone.
fn self_annihilates(op: BinOp, l: &MicroExpr, r: &MicroExpr) -> bool {
    matches!(op, BinOp::Xor | BinOp::Sub)
        && matches!((l, r), (MicroExpr::Var(a), MicroExpr::Var(b)) if a == b)
}

pub(crate) fn collect_definite_param_regs(blocks: &[SsaBlock], flow: &crate::ssa::RawFlow) -> BTreeSet<String> {
    fn walk(e: &MicroExpr, out: &mut BTreeSet<String>) {
        match e {
            MicroExpr::Var(n) => {
                out.insert(n.clone());
            }
            MicroExpr::Load { addr, .. } => walk(addr, out),
            MicroExpr::Unary(_, v) => walk(v, out),
            // A self-annihilating idiom — `xmm0 ^ xmm0`, `rax - rax` — is a
            // dependency-breaking *zero*, not a read of its operand: the value
            // is `0` before anything the register held is consulted, so the
            // entry-version operand is not evidence of a live-in parameter.
            // The lift already collapses the general-register form
            // (`xor edx,edx`) to `Const(0)` (`x64_lift.rs`, the `Mnemonic::Xor`
            // arm), which is why a GP self-xor produces no phantom integer
            // param; but the packed/VEX vector form (`vpxor xmm0,xmm0,xmm0`,
            // `pxor`) is lifted as an exact `Binary(Xor, …)` and reaches this
            // seam intact. Counting its operand pinned an AVX reduction —
            // `int isum(const int*, int)` summing through `vpxor`-seeded
            // accumulators — at four `double` parameters it then zeroes before
            // reading. This is the same fact the return-register seam leans on
            // (`ssa.rs`): a value nothing computed for the caller is none of
            // the caller's business.
            MicroExpr::Binary(op, l, r) if self_annihilates(*op, l, r) => {}
            MicroExpr::Binary(_, l, r) => {
                walk(l, out);
                walk(r, out);
            }
            MicroExpr::Cast { expr, .. } => walk(expr, out),
            MicroExpr::AddrOf(inner) => walk(inner, out),
            MicroExpr::Compare { lhs, rhs, .. } => {
                walk(lhs, out);
                walk(rhs, out);
            }
            MicroExpr::Select { cond, a, b } => {
                walk(cond, out);
                walk(a, out);
                walk(b, out);
            }
            MicroExpr::Call { target, args } => {
                if let CallTarget::Indirect(t) = target {
                    walk(t, out);
                }
                let injected = !matches!(target, CallTarget::Intrinsic(_));
                for a in args {
                    // A bare `Var` argument to a *real* call is an ambiguous
                    // pass-through (see the doc above) — skip it. An
                    // intrinsic's arguments are the instruction's operands, so
                    // every one of them is a genuine use. Any *computed*
                    // argument uses its inner vars for real either way.
                    if !injected || !matches!(a, MicroExpr::Var(_)) {
                        walk(a, out);
                    }
                }
            }
            MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }
    let mut out = BTreeSet::new();
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => walk(value, &mut out),
                // A register pushed and popped back says nothing of what it held.
                MicroStmt::Store { addr, value: MicroExpr::Var(v), .. } if flow.saved.contains(v) => walk(addr, &mut out),
                MicroStmt::Store { addr, value, .. } => {
                    walk(addr, &mut out);
                    walk(value, &mut out);
                }
                MicroStmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(t) = target {
                        walk(t, &mut out);
                    }
                    let injected = !matches!(target, CallTarget::Intrinsic(_));
                    for a in args {
                        // Same pass-through rule as the expression walker, and
                        // the same exemption: an intrinsic's arguments are
                        // operands, not injected ABI slots.
                        if !injected || !matches!(a, MicroExpr::Var(_)) {
                            walk(a, &mut out);
                        }
                    }
                }
                MicroStmt::Return(Some(e)) => walk(e, &mut out),
                // An unlifted instruction's operands are its own, like an
                // intrinsic's — when the decoder named them. A bound names
                // every register the architecture has, and counting it would
                // give the function the convention's whole argument list.
                MicroStmt::Unlifted { reads, .. } => out.extend(reads.exact().unwrap_or_default().iter().cloned()),
                MicroStmt::Return(None) | MicroStmt::Nop => {}
            }
        }
        if let Some(c) = &b.condition {
            walk(c, &mut out);
        }
    }
    // A phi input reaches back to whatever flowed in on that edge — but only
    // *transitively*: it is evidence of a use exactly when the phi's own result
    // is used. Counting every phi input unconditionally made the SSA's
    // bookkeeping look like a program. A call clobbers the ABI's volatile
    // registers, so on any function with a branch and a call the merge produces
    // `phi(xmm3.0, xmm3.1)` for a register nothing touched — and once the
    // floating-point argument registers were consulted at all, a destructor
    // with no vector instruction in it claimed **eight** `double` parameters.
    //
    // Iterated to a fixpoint because phis chain: a loop header's phi feeds the
    // latch's phi feeds the header's again.
    loop {
        let before = out.len();
        for b in blocks {
            for phi in &b.phis {
                if out.contains(&phi.dst) {
                    for input in &phi.inputs {
                        out.insert(input.value.clone());
                    }
                }
            }
        }
        if out.len() == before {
            break;
        }
    }
    out
}

/// Arity = the highest **positional** argument register (in the ABI's order)
/// whose entry version is used, since argument registers are filled positionally
/// (using the 3rd implies the 1st and 2nd are real slots even if unread).
fn recover_arity(used: &BTreeSet<String>, arg_regs: &[&str]) -> usize {
    arg_regs
        .iter()
        .enumerate()
        .filter(|(_, reg)| used.contains(&format!("{reg}.0")))
        .map(|(i, _)| i + 1)
        .max()
        .unwrap_or(0)
}

/// How many stack arguments the function's own returns declare.
///
/// `ret imm16` pops `imm16` bytes of arguments on the way out, so on a
/// stack-argument ABI it states the argument size exactly. Every return that
/// says anything must say the *same* thing — a function with two returns
/// cleaning different amounts is not one this can read, and answering `None`
/// there is the honest result. A plain `ret` with no operand says nothing at
/// all, which is caller-cleanup (`cdecl`) and equally unreadable.
fn callee_cleanup_arity(ctx: &Ctx, cfg: &CfgArtifact) -> Option<usize> {
    let mut stated: Option<u16> = None;
    for b in &cfg.blocks {
        for i in &b.insns {
            let Some(adj) = i.stack_adjust else { continue };
            match stated {
                None => stated = Some(adj),
                Some(prev) if prev == adj => {}
                Some(_) => return None,
            }
        }
    }
    let bytes = stated?;
    // No native word (an architecture that does not lift), no slot count.
    let word = u16::from(ctx.arch.pointer_size()?);
    // A cleanup that is not a whole number of argument slots is something this
    // does not understand; refusing beats rounding.
    (bytes > 0 && word > 0 && bytes % word == 0).then(|| (bytes / word) as usize)
}

/// The scalar floating-point families whose x86 mnemonic carries its operand
/// type in the last two letters: `…sd` is one `double`, `…ss` is one `float`.
///
/// A stem list, not a bare suffix test, because the suffix alone is not the
/// signal: `pabsd`, `vpmaxsd` and `vpminsd` are packed **integer** operations
/// that happen to end in `sd`, and `vbroadcastsd` produces a packed vector from
/// a scalar, not a scalar. Getting a type wrong is worse than not having one.
///
/// These are the moves and conversions; the arithmetic is [`crate::floats::ARITHMETIC`].
const SCALAR_FP_STEMS: &[&str] = &["mov", "cvtsi2", "cvtsd2", "cvtss2"];

/// The C type an SSE intrinsic's result has, or `None` if it is not a scalar
/// floating-point operation. The intrinsic name comes from the mnemonic itself
/// (`x64_lift::mnemonic_intrinsic`), so this reads the ISA's own encoding of the
/// operand type rather than guessing from context.
fn scalar_fp_type(name: &str) -> Option<CType> {
    let m = name.strip_prefix("__")?;
    let m = m.strip_prefix('v').unwrap_or(m);
    let (stem, suffix) = m.split_at(m.len().checked_sub(2)?);
    if !SCALAR_FP_STEMS.contains(&stem) && !crate::floats::ARITHMETIC.contains(&stem) {
        return None;
    }
    match suffix {
        "sd" => Some(CType { bits: 64, signed: true, name: Some("double".to_string()) }),
        "ss" => Some(CType { bits: 32, signed: true, name: Some("float".to_string()) }),
        _ => None,
    }
}

/// The width of a floating-point **parameter**, from the scalar FP operation
/// that consumes it: `subss xmm0,xmm1` says `float`, `addsd` says `double`.
///
/// What an operation reads its operands as is [`crate::floats::operand_bits`]'s to say: of
/// a comparison, `comiss` alone in a body, as of arithmetic, and of a conversion the type
/// it is *from*. A move is named after the width it moves ([`scalar_fp_type`]).
///
/// `None` when nothing in the body says so: the argument register names the
/// ABI slot, not the width, and the caller falls back rather than inventing.
pub(crate) fn float_param_bits(blocks: &[SsaBlock], entry_var: &str) -> Option<Bits> {
    read_as(blocks, &HashSet::from([entry_var])).or_else(|| read_as(blocks, &carried(blocks, entry_var)))
}

/// `name` and all that holds its value on some way: what it is copied to, and the merges it
/// comes to. `x` of `while (n--) x += x;` is read by nothing but as what the loop merges.
fn carried<'b>(blocks: &'b [SsaBlock], name: &'b str) -> HashSet<&'b str> {
    let mut to: HashMap<&str, Vec<&str>> = HashMap::new();
    for b in blocks {
        for p in &b.phis {
            p.inputs.iter().for_each(|i| to.entry(&i.value).or_default().push(&p.dst));
        }
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && let Some(from) = crate::ssa::copied_var(value)
            {
                to.entry(from).or_default().push(dst);
            }
        }
    }
    let (mut all, mut left) = (HashSet::from([name]), vec![name]);
    while let Some(v) = left.pop() {
        left.extend(to.get(v).into_iter().flatten().copied().filter(|v| all.insert(v)));
    }
    all
}

/// The width the first operation that reads one of `names` reads it as.
fn read_as(blocks: &[SsaBlock], names: &HashSet<&str>) -> Option<Bits> {
    fn scan(e: &MicroExpr, names: &HashSet<&str>, out: &mut Option<Bits>) {
        match e {
            MicroExpr::Call { target, args } => {
                if let CallTarget::Intrinsic(name) = target {
                    let bare = name.trim_start_matches('_').trim_start_matches('v');
                    let reads = args.iter().any(|a| crate::ssa::copied_var(a).is_some_and(|v| names.contains(v)));
                    if reads && out.is_none() {
                        let converts = bare.starts_with("cvt");
                        let moved = || if converts { None } else { scalar_fp_type(name).map(|t| t.bits) };
                        // Two `float`s of one structure go through `addps` together.
                        let packed = !converts && (bare.ends_with("ps") || bare.ends_with("pd"));
                        *out = if packed { None } else { crate::floats::operand_bits(name).or_else(moved) };
                    }
                }
                if let CallTarget::Indirect(t) = target {
                    scan(t, names, out);
                }
                args.iter().for_each(|a| scan(a, names, out));
            }
            MicroExpr::Load { addr, .. } => scan(addr, names, out),
            MicroExpr::Unary(_, v) | MicroExpr::Cast { expr: v, .. } | MicroExpr::AddrOf(v) => scan(v, names, out),
            MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => {
                scan(l, names, out);
                scan(r, names, out);
            }
            MicroExpr::Select { cond, a, b } => {
                scan(cond, names, out);
                scan(a, names, out);
                scan(b, names, out);
            }
            MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }
    let mut found = None;
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => scan(value, names, &mut found),
                MicroStmt::Store { addr, value, .. } => {
                    scan(addr, names, &mut found);
                    scan(value, names, &mut found);
                }
                MicroStmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(t) = target {
                        scan(t, names, &mut found);
                    }
                    args.iter().for_each(|a| scan(a, names, &mut found));
                }
                MicroStmt::Return(Some(e)) => scan(e, names, &mut found),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        // `if (limit > x)` may be all that is done with it.
        b.condition.iter().for_each(|c| scan(c, names, &mut found));
    }
    found
}

/// The width of a floating-point **parameter** that is only stored: `movss [rdi],xmm0` takes
/// four bytes of the register, and nothing takes another. Two `float`s passed in one register
/// are taken out of it by a second reader, so with one this says nothing. Nor does it of a
/// store of eight: they are a `double` or those two.
pub(crate) fn float_param_stored(blocks: &[SsaBlock], entry_var: &str) -> Option<Bits> {
    fn reads(e: &MicroExpr, entry_var: &str) -> bool {
        matches!(e, MicroExpr::Var(v) if v == entry_var) || expr_children(e).any(|c| reads(c, entry_var))
    }
    let is_it = |e: &MicroExpr| reads(e, entry_var);
    let mut stored = false;
    for b in blocks {
        if b.phis.iter().flat_map(|p| &p.inputs).any(|i| i.value == entry_var) || b.condition.as_ref().is_some_and(is_it) {
            return None;
        }
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Store { value: MicroExpr::Var(v), bits: 32, .. } if v == entry_var => stored = true,
                other if crate::optimize::stmt_read_exprs(other).any(is_it) => return None,
                _ => {}
            }
        }
    }
    stored.then_some(32)
}

fn infer_expr_type(e: &MicroExpr, word: Bits) -> CType {
    match e {
        MicroExpr::Load { bits, signed, .. } => CType::generic(*bits, *signed),
        MicroExpr::Const { bits, value } => CType::generic(*bits, *value < 0),
        MicroExpr::Cast { bits, signed, .. } => CType::generic(*bits, *signed),
        MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => {
            scalar_fp_type(name).unwrap_or_else(|| CType::generic(word, false))
        }
        MicroExpr::Call { target: CallTarget::Direct { .. }, .. } => CType::generic(word, false),
        _ => CType::generic(word, false),
    }
}

/// `void` unless some `Return` carries something other than the untouched
/// entry value of `rax` — i.e. the function's lift-assumed `return rax;”
/// never got redefined, so there's nothing to return.
/// The floating-point type of a value that came back in the ABI's float return
/// register, when nothing more specific is known: the width decides, because a
/// 32-bit lane out of that register is a `float` and a 64-bit one a `double`.
fn floating(bits: Bits) -> CType {
    CType { bits, signed: true, name: Some(if bits == 32 { "float" } else { "double" }.to_string()) }
}

/// How wide the floating-point number is that a function returns in the vector register,
/// by what computed it, back through copies and joins; `double` where nothing says.
/// `given` answers for a call, and for a register as the function was given it.
pub(crate) fn float_return_bits(blocks: &[SsaBlock], given: &dyn Fn(&MicroExpr) -> Option<Bits>) -> Bits {
    let mut made: BTreeMap<&str, Vec<&MicroExpr>> = BTreeMap::new();
    let mut joined: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut work: Vec<&MicroExpr> = Vec::new();
    for b in blocks {
        for p in &b.phis {
            joined.insert(&p.dst, p.inputs.iter().map(|i| i.value.as_str()).collect());
        }
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { dst, value } => made.entry(dst).or_default().push(value),
                MicroStmt::Return(Some(e)) => work.push(e),
                _ => {}
            }
        }
    }
    let called: BTreeMap<&str, Option<Bits>> = blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.stmt {
            MicroStmt::Call { target, ret: Some(r), .. } => Some((r.as_str(), given(&MicroExpr::Call { target: target.clone(), args: Vec::new() }))),
            _ => None,
        })
        .collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    while let Some(e) = work.pop() {
        let bits = match e {
            MicroExpr::Var(v) => {
                let mut names = vec![v.as_str()];
                let mut found = None;
                while let Some(v) = names.pop() {
                    if !seen.insert(v) {
                        continue;
                    }
                    names.extend(joined.get(v).into_iter().flatten());
                    work.extend(made.get(v).into_iter().flatten());
                    found = found.or_else(|| called.get(v).copied().flatten()).or_else(|| if v.ends_with(".0") { given(&MicroExpr::Var(v.to_string())) } else { None });
                }
                found
            }
            MicroExpr::Load { bits, .. } | MicroExpr::Const { bits, .. } => Some(*bits),
            MicroExpr::Cast { bits: 32, .. } => Some(32),
            MicroExpr::Cast { expr, .. } => {
                work.push(expr);
                None
            }
            MicroExpr::Binary(BinOp::And | BinOp::Or | BinOp::Xor, l, r) | MicroExpr::Select { a: l, b: r, .. } => {
                work.extend([l.as_ref(), r.as_ref()]);
                None
            }
            MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => crate::floats::result_bits(name).or_else(|| scalar_fp_type(name).map(|t| t.bits)),
            MicroExpr::Call { .. } => given(e),
            _ => None,
        };
        if let Some(bits @ (32 | 64)) = bits {
            return bits;
        }
    }
    64
}

fn recover_return_type(
    blocks: &[SsaBlock],
    callee_ret_types: &BTreeMap<Va, CType>,
    word: Bits,
    float_return: bool,
    // `entry_ret`: SSA name of the untouched entry value of the ABI's integer
    // return register — `rax.0` on x86-64, `x0.0` on AArch64. Passed in because
    // a literal `"rax.0"` here is an x86 fact in an architecture-neutral pass:
    // on any other target it matches nothing, and every `void` function would
    // be given a return value it does not have.
    entry_ret: Option<&str>,
    gives: crate::callee::Gives,
    // How much of the return register the function defines, joined over its return
    // paths and the callees whose result it passes on (`callee::function_defines`);
    // `None` where that is not known.
    defines: Option<crate::ssa::Defines>,
) -> ReturnType {
    // Nothing else here can tell a result from what a call left in the register: the
    // lift returns the register at every `ret`, and every call defines it.
    if gives == crate::callee::Gives::Unknown {
        return ReturnType::Unknown;
    }
    for b in blocks.iter().filter(|_| gives == crate::callee::Gives::Value) {
        for s in &b.stmts {
            if let MicroStmt::Return(Some(e)) = &s.stmt {
                let is_untouched_entry = entry_ret.is_some_and(|entry| matches!(e, MicroExpr::Var(n) if n == entry));
                if !is_untouched_entry {
                    if let MicroExpr::Call { target: CallTarget::Direct { va }, .. } = e
                        && let Some(t) = callee_ret_types.get(va)
                    {
                        return ReturnType::Known(t.clone());
                    }
                    let t = infer_expr_type(e, word);
                    // A width with no name is the generic fallback; when the
                    // value came out of the float register that fallback is
                    // wrong in kind, not just in precision.
                    if float_return || t.name.is_some() {
                        return ReturnType::Known(if t.name.is_none() { floating(t.bits) } else { t });
                    }
                    // An integer's width is not this expression's to say: it is one
                    // return of several, and the register is as wide as the word
                    // whatever was written to it. `mov %dil,%al; ret` and `call f;
                    // ret` both read here as the full word, which printed `uint64_t`
                    // over 8-bit results; a width nobody could work out is said to be
                    // unknown, not 64.
                    return defines.map_or(ReturnType::Unknown, |d| ReturnType::Known(CType::generic(d.bits, d.signed)));
                }
            }
        }
    }
    // Nothing was returned — but "nothing" is only a measurement when the whole
    // function was modelled. A statement the lift could not express may have
    // left the result somewhere this pass cannot see: on i386 that is the x87
    // stack, where every `float` and `double` comes back.
    if gives == crate::callee::Gives::Value {
        return if float_return {
            ReturnType::Known(CType::generic(word, false))
        } else {
            defines.map_or(ReturnType::Unknown, |d| ReturnType::Known(CType::generic(d.bits, d.signed)))
        };
    }
    let modelled = !blocks
        .iter()
        .any(|b| b.stmts.iter().any(|s| matches!(s.stmt, MicroStmt::Unlifted { .. })));
    if modelled { ReturnType::Void } else { ReturnType::Unknown }
}

/// The return type of each called function that has one written down: by the
/// prototype table for its name, else by the image's declaration of it
/// ([`crate::declared`]).
fn callee_return_types(ctx: &Ctx, cfg: &CfgArtifact) -> BTreeMap<Va, CType> {
    cfg.callsites
        .iter()
        .filter_map(|c| {
            let target = c.target?;
            let name = c.target_name.as_deref()?;
            if let Some(sig) = crate::callee::listed_prototype(ctx, name, Some(target)) {
                return Some((target, CType::named(sig.ret?)));
            }
            let declared = crate::declared::declared_at(ctx, target)?;
            match crate::declared::return_type(&declared.ret, word_bits(ctx))? {
                ReturnType::Known(t) => Some((target, t)),
                ReturnType::Void | ReturnType::Unknown => None,
            }
        })
        .collect()
}

/// Resolve a call's known-API signature the way the renderer does
/// (`render.rs::render_call`): a direct call by target address, an indirect
/// import call by its IAT slot address (`call qword ptr [rip+disp]` lifts to
/// `Indirect(Load(Const slot))`).
fn known_sig_for_call(
    target: &CallTarget,
    by_target: &BTreeMap<u64, &'static KnownSignature>,
    by_slot: &BTreeMap<u64, &'static KnownSignature>,
) -> Option<&'static KnownSignature> {
    match target {
        CallTarget::Direct { va } => by_target.get(&va.get()).copied(),
        CallTarget::Indirect(t) => match t.as_ref() {
            MicroExpr::Load { addr, .. } => match addr.as_ref() {
                MicroExpr::Const { value, .. } => u64::try_from(*value).ok().and_then(|slot| by_slot.get(&slot).copied()),
                _ => None,
            },
            _ => None,
        },
        // Intrinsics resolve to no callable symbol.
        CallTarget::Intrinsic(_) => None,
    }
}

/// For each SSA value passed *directly* (as a bare `Var`) to a known API, the
/// parameter type that API declares for that position — the "infer types from
/// use (known-API signatures)" half of Rung 3. A value passed as
/// `CloseHandle(hObject)` is a `HANDLE`; `CreateFileW`'s first argument is an
/// `LPCWSTR`. First hit wins: this is an advisory *display* type, not a fact
/// driving further inference (sound-over-complete keeps it out of the analysis
/// substrate).
fn param_api_types(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock]) -> BTreeMap<String, &'static str> {
    let sig_by = |pick: fn(&crate::ir::Callsite) -> Option<Va>| -> BTreeMap<u64, &'static KnownSignature> {
        cfg.callsites
            .iter()
            .filter_map(|c| {
                let name = c.target_name.as_deref()?;
                Some((pick(c)?.get(), crate::callee::listed_prototype(ctx, name, c.target)?))
            })
            .collect()
    };
    let by_target = sig_by(|c| c.target);
    let by_slot = sig_by(|c| c.via_slot);

    let mut out: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut record = |target: &CallTarget, args: &[MicroExpr]| {
        if let Some(sig) = known_sig_for_call(target, &by_target, &by_slot) {
            for (i, a) in args.iter().enumerate() {
                if let (Some(p), MicroExpr::Var(name)) = (sig.params.get(i), a) {
                    out.entry(name.clone()).or_insert(p.type_name);
                }
            }
        }
    };

    fn walk(e: &MicroExpr, record: &mut impl FnMut(&CallTarget, &[MicroExpr])) {
        match e {
            MicroExpr::Call { target, args } => {
                record(target, args);
                if let CallTarget::Indirect(t) = target {
                    walk(t, record);
                }
                for a in args {
                    walk(a, record);
                }
            }
            MicroExpr::Load { addr, .. } => walk(addr, record),
            MicroExpr::Unary(_, v) => walk(v, record),
            MicroExpr::Binary(_, l, r) => {
                walk(l, record);
                walk(r, record);
            }
            MicroExpr::Cast { expr, .. } => walk(expr, record),
            MicroExpr::AddrOf(inner) => walk(inner, record),
            MicroExpr::Compare { lhs, rhs, .. } => {
                walk(lhs, record);
                walk(rhs, record);
            }
            MicroExpr::Select { cond, a, b } => {
                walk(cond, record);
                walk(a, record);
                walk(b, record);
            }
            MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }

    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => walk(value, &mut record),
                MicroStmt::Store { addr, value, .. } => {
                    walk(addr, &mut record);
                    walk(value, &mut record);
                }
                MicroStmt::Call { target, args, .. } => {
                    record(target, args);
                    if let CallTarget::Indirect(t) = target {
                        walk(t, &mut record);
                    }
                    for a in args {
                        walk(a, &mut record);
                    }
                }
                MicroStmt::Return(Some(e)) => walk(e, &mut record),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            walk(c, &mut record);
        }
    }
    out
}

/// Map an SSA var passed as **arg 0 to a C++ member function** to that method's
/// class-pointer type — whole-program `this`-type propagation:
/// a value handed to `Class::method` *is* a `Class *`. Only non-static members
/// contribute (a free function's or static member's arg 0 is not a `this`), and
/// the callee name is resolved through the same call-site table the renderer
/// uses. First hit wins (advisory display type, sound-over-complete).
fn collect_method_this_types(cfg: &CfgArtifact, blocks: &[SsaBlock]) -> BTreeMap<String, String> {
    let name_by_target: BTreeMap<u64, &str> =
        cfg.callsites.iter().filter_map(|c| Some((c.target?.get(), c.target_name.as_deref()?))).collect();
    let name_by_slot: BTreeMap<u64, &str> =
        cfg.callsites.iter().filter_map(|c| Some((c.via_slot?.get(), c.target_name.as_deref()?))).collect();
    let callee_name = move |target: &CallTarget| -> Option<&str> {
        match target {
            CallTarget::Direct { va } => name_by_target.get(&va.get()).copied(),
            CallTarget::Indirect(inner) => match inner.as_ref() {
                MicroExpr::Load { addr, .. } => match addr.as_ref() {
                    MicroExpr::Const { value, .. } => u64::try_from(*value).ok().and_then(|s| name_by_slot.get(&s).copied()),
                    _ => None,
                },
                _ => None,
            },
            CallTarget::Intrinsic(_) => None,
        }
    };

    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut record = |target: &CallTarget, args: &[MicroExpr]| {
        if let (Some(name), Some(MicroExpr::Var(a0))) = (callee_name(target), args.first()) {
            let bare = name.rsplit('!').next().unwrap_or(name);
            if let Some(class) = crate::demangle::member_function_class(bare) {
                out.entry(a0.clone()).or_insert(format!("{class} *"));
            }
        }
    };

    fn walk(e: &MicroExpr, record: &mut impl FnMut(&CallTarget, &[MicroExpr])) {
        if let MicroExpr::Call { target, args } = e {
            record(target, args);
        }
        for child in expr_children(e) {
            walk(child, record);
        }
    }
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => walk(value, &mut record),
                MicroStmt::Store { addr, value, .. } => {
                    walk(addr, &mut record);
                    walk(value, &mut record);
                }
                MicroStmt::Call { target, args, .. } => {
                    record(target, args);
                    for a in args {
                        walk(a, &mut record);
                    }
                }
                MicroStmt::Return(Some(e)) => walk(e, &mut record),
                MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        if let Some(c) = &b.condition {
            walk(c, &mut record);
        }
    }
    out
}

/// Map a register parameter's entry version (`"rcx.0"`) to the C++ class whose
/// vtable a constructor installs into `*this` — the strongest possible
/// identification of the pointer's type, and what turns `struct_rcx_0 *rcx`
/// into `icu_64::GregorianCalendar *rcx` (ROADMAP Phase 10 item 7). Detects the
/// MSVC constructor idiom `*param = &Class::vtable` in either form — the store
/// value is the vtable constant directly, or a copy of an intermediate that
/// holds it (`t = &Class::vtable; *param = t`, the shape after lifting) — using
/// the RTTI vtable→class map the frontend attached. Empty without that map.
fn constructor_vtable_params(blocks: &[SsaBlock], vtables: Option<&std::collections::HashMap<u64, String>>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(vt) = vtables else { return out };
    // A constant — bare or address-of — that equals a known vtable → its class.
    let class_of = |e: &MicroExpr| -> Option<&String> {
        let value = match e {
            MicroExpr::AddrOf(inner) => match inner.as_ref() {
                MicroExpr::Const { value, .. } => *value,
                _ => return None,
            },
            MicroExpr::Const { value, .. } => *value,
            _ => return None,
        };
        vt.get(&u64::try_from(value).ok()?)
    };
    // SSA var ← a materialized vtable address (the copied-form intermediate).
    let mut var_class: BTreeMap<&str, &String> = BTreeMap::new();
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && let Some(c) = class_of(value)
            {
                var_class.insert(dst.as_str(), c);
            }
        }
    }
    // A store of such an address to offset 0 of a parameter's *entry* version
    // (`*rcx.0 = &Class::vtable`) types that parameter as the class. Keying on
    // the `.0` version keeps it to the incoming pointer — a later, reassigned
    // version storing a vtable is a different object, not this parameter.
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Store { addr, value, .. } = &s.stmt
                && let Some((base, 0)) = as_base_offset(addr)
                && base.ends_with(".0")
            {
                let class = class_of(value).or_else(|| match value {
                    MicroExpr::Var(x) => var_class.get(x.as_str()).copied(),
                    _ => None,
                });
                if let Some(c) = class {
                    out.insert(base, c.clone());
                }
            }
        }
    }
    out
}

/// Grow `ptrs` with every SSA value that a known pointer was copied or phi'd
/// from: the source of a pointer-valued copy, and each operand of a
/// pointer-valued phi, is itself a pointer. Iterated to a fixpoint over plain
/// `dst = Var(src)` copies and `dst = phi(srcs)` phis, so pointer-ness reaches
/// back through a loop-carried copy to the parameter it came from. Only sources
/// of already-known pointers are added, so nothing unrelated is ever widened.
fn propagate_pointerness(blocks: &[SsaBlock], ptrs: &mut BTreeSet<String>) {
    // def -> its source SSA vars (copy source, or every phi operand).
    let mut sources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for b in blocks {
        for phi in &b.phis {
            sources.entry(phi.dst.clone()).or_default().extend(phi.inputs.iter().map(|i| i.value.clone()));
        }
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value: MicroExpr::Var(src) } = &s.stmt {
                sources.entry(dst.clone()).or_default().push(src.clone());
            }
        }
    }
    let mut work: Vec<String> = ptrs.iter().cloned().collect();
    while let Some(v) = work.pop() {
        if let Some(srcs) = sources.get(&v) {
            for s in srcs.clone() {
                if ptrs.insert(s.clone()) {
                    work.push(s);
                }
            }
        }
    }
}

/// The class of the function being analyzed, when its **own name** says it is a
/// member of one — so `this` is typed in an ordinary method, not only in a
/// constructor.
///
/// This is the seed the whole class model was missing. Before it, a `this`
/// pointer was typed only where the function *stored a vtable into it* (a
/// constructor) or where some callee's name identified it. An ordinary method —
/// which is where virtual calls are actually made — got `struct_rcx_0 *`.
/// Measured on the Qt desktop PE before this existed: **0 of 399** functions had a
/// class-typed parameter, while 48 of them made an indirect call, so
/// devirtualization had nothing to look a vtable up by.
///
/// The name test is [`crate::classlayout::this_class_of`] — one implementation
/// shared with the layout pass, so a class the signature claims and a class the
/// layout files fields under can never disagree. It reads the **demangled**
/// name: an ELF symbol table hands out `_ZNK7QPixmap6isNullEv`, in which no
/// `Class::method` test matches anything at all, and for a long time that left
/// this seed firing only on the names N0xis's own vtable walk had synthesized —
/// 69 of them on `libQt6Gui.so.6`, against 9 782 mangled method symbols sitting
/// unread in the same table.
///
/// On top of the name, one **ABI** fact that a name cannot give, and which
/// decides *which argument* is `this`: a function returning a large object by
/// value gets the caller's result buffer in the first argument register, and
/// `this` moves to the second. `QTextDocument::toPlainText() const` is spelled
/// exactly like an ordinary const method. So the answer is a class **and an
/// argument index** — 0 normally, 1 when the x64 ABI's marker for that hidden
/// return slot is present ([`crate::classlayout::returns_first_arg`]).
///
/// Naming the shifted argument rather than giving up is worth a population, not
/// a handful: every by-value getter — `pixmap()`, `toImage()`, `text()` — is
/// this shape, and refusing them threw the class away for the whole function,
/// including for the virtual calls it makes on `this`.
pub(crate) fn own_this_class(ctx: &Ctx, start: Va, blocks: &[SsaBlock], arg_regs: &[&str]) -> Option<(String, usize)> {
    let class = crate::classlayout::this_class_of(ctx, start)?;
    Some((class, crate::classlayout::this_arg_index(blocks, arg_regs)))
}

/// Every source of evidence about a parameter's type, gathered once per
/// function. A struct rather than nine arguments: the precedence ladder in
/// [`param_ctype`] is the interesting part, and burying it under a parameter
/// list nobody can read at a glance is how a precedence bug hides.
struct ParamEvidence<'a> {
    ctor_classes: &'a BTreeMap<String, String>,
    method_classes: &'a BTreeMap<String, String>,
    ptr_bases: &'a BTreeSet<&'a str>,
    struct_map: &'a BTreeMap<&'a str, &'a str>,
    api: &'a BTreeMap<String, String>,
    flow: &'a BTreeMap<String, String>,
    /// The class this function is a member of, when its own name says so.
    own_class: Option<&'a str>,
    /// The SSA name of the `this` parameter — the only one `own_class` types.
    this_param: &'a str,
    /// The width a parameter with no other evidence is given: the target's
    /// register width ([`word_bits`]). A field rather than a default so every
    /// construction has to state it — it was a literal 64, and every A32
    /// signature read `uint64_t r0` for a 32-bit register.
    word: Bits,
}

/// The display type of one register parameter, inferred from how it is used —
/// the "recover typed variables from use" half of Rung 3, for the signature.
/// Precedence is by strength of evidence:
/// 0. a **constructor-installed vtable class** (`*this = &Class::vtable` — the
///    definitive identity of the object, RTTI item 7),
/// 1. a **C++ member-function `this`** (passed as arg 0 to `Class::method` — the
///    class is named ground truth, and beats a synthesized `struct_`; the
///    function's own class, [`own_this_class`], ranks alongside it),
/// 2. a **recovered struct pointer** (we saw concrete field accesses through
///    it — a local proof it's a pointer-to-aggregate),
/// 3. a **known-API argument type** (`HANDLE`, `LPCWSTR`, `DWORD`, …),
/// 4. a plain **`void *`** when the value is dereferenced but no struct/API
///    evidence pins a better type,
/// 5. otherwise the generic unsigned integer of the target's register width
///    (`uint64_t` on x86-64 and AArch64, `uint32_t` on i386 and AArch32).
fn param_ctype(pname: &str, ev: &ParamEvidence<'_>) -> CType {
    let (ctor_classes, method_classes, ptr_bases, struct_map, api, flow, own_class, this_param) =
        (ev.ctor_classes, ev.method_classes, ev.ptr_bases, ev.struct_map, ev.api, ev.flow, ev.own_class, ev.this_param);
    if let Some(class) = ctor_classes.get(pname) {
        return CType::named(format!("{class} *"));
    }
    if let Some(ty) = method_classes.get(pname) {
        return CType::named(ty.clone());
    }
    // 1b. This function's OWN class, when its name says it is a member of one.
    //     Applies to the first parameter only — `this` — and ranks with the
    //     other name-derived class evidence.
    //
    //     Raising it *above* `method_classes` was tried and measured, on the
    //     base-vs-derived argument that a derived method calls its base's
    //     methods on the very same `this`. On `libQt6Gui` it moved nothing:
    //     `QRasterPlatformPixmap`'s methods already type `this` as the derived
    //     class either way. It is not in.
    if let Some(class) = own_class.filter(|_| pname == this_param) {
        return CType::named(format!("{class} *"));
    }
    if let Some(sty) = struct_map.get(pname) {
        return CType::named(format!("{sty} *"));
    }
    if let Some(t) = api.get(pname) {
        return CType::named(t.clone());
    }
    // 4. A type the WHOLE-PROGRAM pass propagated into this parameter. Ranked
    //    here on purpose: every source above is something *this* function
    //    proved about itself, and local proof outranks inference from callers.
    //    Ranked above `void *` because "a `Ui::RpWidget *`" is strictly more
    //    than "a pointer".
    if let Some(t) = flow.get(pname) {
        return CType::named(t.clone());
    }
    if ptr_bases.contains(pname) {
        return CType::named("void *");
    }
    CType::generic(ev.word, false)
}

/// The target's register width in bits — the width a value is given when
/// nothing narrower or wider is known about it: a parameter, a stack argument
/// slot, a return value.
///
/// The return width used to be hardcoded to 64, which is right on x86-64 and
/// wrong on every 32-bit target: a function that returns in `eax` was given
/// `uint64_t`, and on one 32-bit system DLL that was 330 of 400 signatures
/// stating a width the image cannot produce. The register-parameter fallback
/// kept its literal 64 after that fix, so every A32 signature still read
/// `uint64_t r0`. A default is still a default, but it has to be the target's
/// — so it is computed here, once, for all three.
///
/// An architecture with no native pointer width never gets here:
/// `TypeInferPass::run`, the one way in, refuses it first. The `0` is that
/// unreachable case, not a width.
fn word_bits(ctx: &Ctx) -> Bits {
    ctx.arch.pointer_size().map_or(0, |bytes| Bits::from(bytes) * 8)
}

/// The byte window scanned when analyzing a callee's signature — generously
/// function-sized. A larger callee just yields a less-complete signature, never
/// an error.
pub(crate) const CALLEE_SCAN_SIZE: usize = 16 * 1024;

/// Recover a called function's parameter types by analyzing it *shallowly* (no
/// further interprocedural recursion — one level deep). `None` if its bytes do
/// not form an analyzable function at `va`.
/// Process memo for [`callee_param_types`].
///
/// Decompiling ONE function analyses **every** callee — a full
/// `Cfg→Ssa→Optimize→infer` each — and the de-dup cache in
/// [`user_callee_arg_types`] is local to a single decompile. So browsing
/// re-analysed the same callees (`malloc`, Qt template helpers, …) over and over:
/// profiling a warm session showed `user_callee_arg_types` plus instruction
/// decoding dominating the per-view cost.
///
/// The result is a pure function of the callee address and the analysis context,
/// so it is cached per `(context identity, va)`. The identity folds the source
/// label, the symbol fingerprint (a rename can change a matched known signature)
/// and the vtable-map size — exactly the inputs that can move a parameter type —
/// so a stale entry can never outlive a change that would alter it. Same
/// discipline as the IR cache and the vtable memo.
type CalleeTypesMemo = Option<(String, std::collections::HashMap<u64, Option<Vec<CType>>>)>;
static CALLEE_TYPES: std::sync::Mutex<CalleeTypesMemo> = std::sync::Mutex::new(None);
/// Bound on memo entries — one per distinct callee. A ceiling keeps a
/// pathological target from growing this without limit (the OOM discipline);
/// past it we simply stop adding and keep serving what is already cached.
const CALLEE_TYPES_MAX: usize = 200_000;

/// The inputs that can change a callee's inferred parameter types, or `None`
/// for a source with no identity (a live process): its code can change, so
/// nothing about it is kept. The source's label is not an identity, since it
/// names only the file. The decoder is part of it: the same bytes read as
/// x86-64 and as AArch64 (`--arch`) are two programs, and with answers kept
/// between processes one would be handed the other's.
pub(crate) fn ctx_identity(ctx: &Ctx) -> Option<String> {
    let source = ctx.source.identity()?;
    Some(format!(
        "{source}|{}|{}|{}|{}|{}",
        ctx.arch.decoder_id(),
        ctx.symbols.map(|s| s.symbol_fingerprint()).unwrap_or_default(),
        ctx.vtables.map_or(0, |v| v.classes.len()),
        ctx.noreturn_on_demand,
        // A graph read against the image's table bases is another graph.
        ctx.table_bases.is_some(),
    ))
}

/// [`callee_param_types`] served from the process memo (see [`CALLEE_TYPES`]).
fn callee_param_types_memo(ctx: &Ctx, va: Va) -> Option<Vec<CType>> {
    let Some(id) = ctx_identity(ctx) else { return callee_param_types(ctx, None, va) };
    if let Ok(memo) = CALLEE_TYPES.lock()
        && let Some((cached_id, map)) = memo.as_ref()
        && *cached_id == id
        && let Some(hit) = map.get(&va.0)
    {
        return hit.clone();
    }
    let computed = callee_param_types(ctx, Some(&id), va);
    if let Ok(mut memo) = CALLEE_TYPES.lock() {
        match memo.as_mut() {
            // Same context: extend, up to the ceiling.
            Some((cached_id, map)) if *cached_id == id => {
                if map.len() < CALLEE_TYPES_MAX {
                    map.insert(va.0, computed.clone());
                }
            }
            // Context changed (or first use): start a fresh table.
            _ => {
                let mut map = std::collections::HashMap::new();
                map.insert(va.0, computed.clone());
                *memo = Some((id, map));
            }
        }
    }
    computed
}

fn callee_param_types(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Vec<CType>> {
    let body = crate::callee::body_of(ctx, id, va)?;
    let opt = &body.opt;
    let types = infer_with(ctx, &body.cfg, &opt.blocks, false, opt.float_return, opt.float_return_pair, &opt.raw_flow);
    Some(types.signature.params.iter().map(|p| p.ty.clone()).collect())
}

/// Whole-program propagation: for each argument this function passes to a *user*
/// callee (a direct call that is not a known API and not itself), the specific
/// (named) type that callee recovered for the matching parameter. Only named
/// types cross — a generic `uint64_t` parameter carries no information — so the
/// caller's argument is never mistyped. Each callee is analyzed once and cached.
fn user_callee_arg_types(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock]) -> BTreeMap<String, String> {
    let known_targets: BTreeSet<Va> = cfg
        .callsites
        .iter()
        .filter_map(|c| {
            crate::callee::listed_prototype(ctx, c.target_name.as_deref()?, c.target).and(c.target)
        })
        .collect();

    let mut cache: BTreeMap<Va, Option<Vec<CType>>> = BTreeMap::new();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut record = |target: &CallTarget, args: &[MicroExpr]| {
        let CallTarget::Direct { va } = target else { return };
        if *va == cfg.start || known_targets.contains(va) {
            return;
        }
        let ptypes = cache.entry(*va).or_insert_with(|| callee_param_types_memo(ctx, *va)).clone();
        let Some(ptypes) = ptypes else { return };
        for (i, a) in args.iter().enumerate() {
            if let (MicroExpr::Var(v), Some(cty)) = (a, ptypes.get(i))
                && let Some(tn) = &cty.name
            {
                // A synthesized `struct_<reg>_N` name is local to the callee's
                // own analysis and meaningless in the caller — carry only the
                // pointer-ness across as `void *`. A real class name (RTTI) or a
                // known-API type is portable and propagates verbatim.
                let ty = if tn.starts_with("struct_") { "void *".to_string() } else { tn.clone() };
                out.entry(v.clone()).or_insert(ty);
            }
        }
    };

    fn walk(e: &MicroExpr, record: &mut impl FnMut(&CallTarget, &[MicroExpr])) {
        match e {
            MicroExpr::Call { target, args } => {
                record(target, args);
                if let CallTarget::Indirect(t) = target {
                    walk(t, record);
                }
                args.iter().for_each(|a| walk(a, record));
            }
            MicroExpr::Load { addr, .. } => walk(addr, record),
            MicroExpr::Unary(_, v) | MicroExpr::Cast { expr: v, .. } | MicroExpr::AddrOf(v) => walk(v, record),
            MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => {
                walk(l, record);
                walk(r, record);
            }
            MicroExpr::Select { cond, a, b } => {
                walk(cond, record);
                walk(a, record);
                walk(b, record);
            }
            _ => {}
        }
    }

    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Call { target, args, .. } => {
                    record(target, args);
                    args.iter().for_each(|a| walk(a, &mut record));
                }
                MicroStmt::Assign { value, .. } => walk(value, &mut record),
                MicroStmt::Store { addr, value, .. } => {
                    walk(addr, &mut record);
                    walk(value, &mut record);
                }
                MicroStmt::Return(Some(e)) => walk(e, &mut record),
                _ => {}
            }
        }
    }
    out
}

fn infer(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], float_return: bool, float_return_pair: bool, flow: &crate::ssa::RawFlow) -> TypeArtifact {
    // Top-level analysis is interprocedural (`deep`): it consults the recovered
    // signatures of the user functions this one calls. A callee analyzed for that
    // purpose runs shallow (`deep = false`) so the walk never recurses.
    infer_with(ctx, cfg, blocks, true, float_return, float_return_pair, flow)
}

fn infer_with(
    ctx: &Ctx,
    cfg: &CfgArtifact,
    blocks: &[SsaBlock],
    deep: bool,
    float_return: bool,
    float_return_pair: bool,
    flow: &crate::ssa::RawFlow,
) -> TypeArtifact {
    let mut accesses = collect_mem_accesses(blocks);
    let signed_use = collect_signed_uses(blocks, &flow.slots);
    let frames = frame_versions(blocks);
    // One declaration for one slot, whichever register each access reaches it by, and
    // none for an access that names no slot.
    accesses.retain_mut(|a| {
        let slot = if is_stack_base(&a.base, &frames) { flow.slots.offset(&a.base, a.offset) } else { Some(a.offset) };
        slot.is_some_and(|offset| {
            a.offset = offset;
            true
        })
    });
    let locals = recover_locals(&accesses, &signed_use, &frames);
    let structs = recover_structs(&accesses, &frames);

    let arg_regs = abi_arg_regs(ctx);
    let used = crate::callee::params_read(ctx, cfg, blocks, flow, &arg_regs);
    // An instance method takes `this` whether its body reads it or not
    // ([`crate::declared::this_register`]): the declaration states the slot.
    let declared_this = crate::declared::this_register(ctx, cfg.start).and_then(|r| arg_regs.iter().position(|a| *a == r));
    // And a variadic one its named parameters, read or not.
    let uses = crate::callee::own_uses(ctx, cfg, blocks, flow);
    let arity = recover_arity(&used, &arg_regs).max(declared_this.map_or(0, |i| i + 1)).max(uses.taken_unread());
    // On a stack-argument ABI — i386 `cdecl`/`stdcall` — no register carries an
    // argument, so `recover_arity` can only ever answer zero and the signature
    // then *states* `(void)` for a function that plainly has parameters. A
    // callee-cleanup return says the argument size outright, and 2 361 of the
    // 3 130 returns in one 32-bit system DLL carry one.
    // Without one, the slots it reads and passes on in place ([`crate::stack_args`]):
    // reading `esp.0 + 0x8` is the second argument as surely as reading `rsi.0` is.
    let stack_arity = arg_regs
        .is_empty()
        .then(|| callee_cleanup_arity(ctx, cfg).or_else(|| crate::callee::stack_params(ctx, cfg, blocks, flow).map(|t| t.floor()).filter(|n| *n > 0)))
        .flatten();
    // The **other** argument file. A floating-point parameter never touches an
    // integer register, so scanning only those could not see one: measured on a
    // purpose-built target, `double f(double)`, `double f(double,double,double)`,
    // `float f(float,float)` and even `double f(int,double)` — which does use
    // `rdi` — all reported `(void)` on both x86-64 ABIs. Counting rule is the
    // convention's, not this pass's: Win64 shares the positional slot between
    // the two files, System V counts them independently.
    let float_arg_regs = crate::ir::float_arg_registers(ctx);
    let float_arity = recover_arity(&used, float_arg_regs);
    let shares = crate::ir::float_args_share_position(ctx);
    // Is the count a fact, or the absence of one? A callee-cleanup return
    // states it outright; a register ABI states it because both files were
    // examined. A stack-argument ABI with a plain `ret` states *nothing* — and
    // an empty list must then render `()` (C for "unspecified"), never
    // `(void)` (C for "none").
    let params_known = stack_arity.is_some() || !arg_regs.is_empty() || !float_arg_regs.is_empty();
    let struct_map: BTreeMap<&str, &str> = structs.iter().map(|s| (s.base_var.as_str(), s.type_name.as_str())).collect();
    // A dereferenced value is a pointer, and so is anything it was *copied from*.
    // Propagate that backward through plain copies and phi operands to a fixpoint,
    // so a parameter whose pointer reaches a dereference only after a copy (and,
    // through a loop, a phi) — `rbx = buf; … while … rbx->f` — is still recovered
    // as a pointer rather than a raw `uint64_t`. Sound: each step only ever marks
    // a *source* of an already-known pointer, never widens an unrelated value.
    let mut ptr_owned: BTreeSet<String> = accesses.iter().map(|a| a.base.clone()).collect();
    propagate_pointerness(blocks, &mut ptr_owned);
    let ptr_bases: BTreeSet<&str> = ptr_owned.iter().map(String::as_str).collect();
    // Known-API argument types, plus — for the interprocedural pass — the
    // parameter types of the *user* functions this one calls: whole-program type
    // propagation across the call boundary (a callee that takes a `void *` types
    // the caller's argument `void *`). A known signature wins on conflict.
    let mut api_types: BTreeMap<String, String> = param_api_types(ctx, cfg, blocks).into_iter().map(|(k, v)| (k, v.to_string())).collect();
    if deep {
        for (var, ty) in user_callee_arg_types(ctx, cfg, blocks) {
            api_types.entry(var).or_insert(ty);
        }
    }
    let ctor_classes = constructor_vtable_params(blocks, ctx.vtables.map(|v| v.classes.as_ref()));
    let method_classes = collect_method_this_types(cfg, blocks);
    // Whole-program propagated types for THIS function's parameters, keyed the
    // same way local evidence is (`rcx.0`), so `param_ctype` reads one shape.
    let flow_types: BTreeMap<String, String> = match ctx.type_flow {
        Some(f) => (0..arity)
            .filter_map(|i| {
                let reg = arg_regs.get(i)?;
                f.param(cfg.start.0, i).map(|t| (format!("{reg}.0"), t.to_string()))
            })
            .collect(),
        None => BTreeMap::new(),
    };
    // `this` is an ABI argument register — the first one, or the second when the
    // function returns a large object by value; a member function's own class
    // types that parameter and no other.
    let own = own_this_class(ctx, cfg.start, blocks, &arg_regs);
    let this_param = arg_regs.get(own.as_ref().map_or(0, |(_, i)| *i)).map(|r| format!("{r}.0")).unwrap_or_default();
    let own_class = own.map(|(c, _)| c);
    let evidence = ParamEvidence {
        ctor_classes: &ctor_classes,
        method_classes: &method_classes,
        ptr_bases: &ptr_bases,
        struct_map: &struct_map,
        api: &api_types,
        flow: &flow_types,
        own_class: own_class.as_deref(),
        this_param: &this_param,
        word: word_bits(ctx),
    };
    // What the interface says of it, and `double` where nothing does.
    let float_width = |at: usize| floating(uses.float_bits(at).unwrap_or(64));
    let params: Vec<ParamInfo> = match stack_arity {
        // Stack arguments have no register to key an SSA name on, so the type
        // stays the ABI's default width rather than being guessed from a
        // register that does not exist. The count is the fact here; claiming a
        // type on top of it would be the invention.
        Some(n) => (0..n)
            .map(|i| ParamInfo {
                reg: "",
                name: crate::stack_args::arg_name(i),
                ty: CType::generic(word_bits(ctx), false),
            })
            .collect(),
        None if shares => {
            // Win64: argument *position* picks the register in whichever file
            // the argument's type belongs to, so position `i` is one parameter
            // — integer when `rcx`/`rdx`/`r8`/`r9` at that index carries it,
            // floating-point when the matching `xmm` does. An unread position
            // below the highest keeps the integer register's name, exactly as
            // before: a gap is a parameter this pass cannot see, not a
            // parameter that is not there.
            // The position a declared `this` holds is the integer register's,
            // whatever the body reads of the float register beside it.
            // A word of the stack is the fifth position or a later one.
            (0..if uses.words > 0 { arg_regs.len() } else { arity.max(float_arity) })
                .map(|i| match float_arg_regs.get(i) {
                    Some(&f) if used.contains(&format!("{f}.0")) && declared_this != Some(i) => ParamInfo {
                        reg: f,
                        name: f.to_string(),
                        ty: float_width(i),
                    },
                    _ => {
                        let reg = arg_regs.get(i).copied().unwrap_or("");
                        ParamInfo { reg, name: reg.to_string(), ty: param_ctype(&format!("{reg}.0"), &evidence) }
                    }
                })
                .collect()
        }
        // System V: the two files are consumed by independent counters, so the
        // count is the sum. Their interleaved *source* order is not recoverable
        // — `f(int,double)` and `f(double,int)` compile to the same two
        // registers — so each parameter is listed under the register that
        // carries it, which is how a register ABI's parameters already read
        // here (`uint64_t rdi`), and integers come first.
        None => arg_regs[..arity]
            .iter()
            .map(|&reg| {
                let pname = format!("{reg}.0");
                ParamInfo { reg, name: reg.to_string(), ty: param_ctype(&pname, &evidence) }
            })
            .chain(float_arg_regs[..float_arity].iter().enumerate().map(|(i, &reg)| ParamInfo {
                reg,
                name: reg.to_string(),
                ty: float_width(i),
            }))
            .collect(),
    };

    // The words past the registers, on a convention that has both.
    let mut params = params;
    if let Some(past) = crate::stack_args::Past::of(ctx) {
        params.extend((0..uses.words).map(|k| ParamInfo {
            reg: "",
            name: crate::stack_args::arg_name(past.regs + k),
            ty: uses.word_bits(k).map_or_else(|| param_ctype(&past.entry(k), &evidence), floating),
        }));
    }

    let callee_rets = callee_return_types(ctx, cfg);
    let entry_ret = crate::ir::abi_return_register(ctx).map(|r| format!("{r}.0"));
    let gives = if float_return { crate::callee::Gives::Value } else { crate::callee::function_gives(ctx, cfg, flow) };
    let defines = if float_return { None } else { crate::callee::function_defines(ctx, cfg, flow) };
    let float_return_width = || {
        float_return_bits(blocks, &|e| match e {
            MicroExpr::Call { target, .. } => crate::callee::float_result(ctx, cfg, target),
            MicroExpr::Var(v) => float_arg_regs.iter().position(|r| v.strip_suffix(".0") == Some(*r)).and_then(|i| uses.float_bits(i)),
            _ => None,
        })
    };
    let ret = recover_return_type(blocks, &callee_rets, word_bits(ctx), float_return, entry_ret.as_deref(), gives, defines);
    let passed_on = if float_return { None } else { crate::callee::passes_on_a_float(ctx, cfg, flow) };
    let ret = passed_on.or_else(|| float_return.then(float_return_width)).map_or(ret, |bits| ReturnType::Known(floating(bits)));
    // What the image declares for this function outranks what its returns show
    // (`crate::declared`); a type it gives no width for leaves the code's answer.
    let ret = crate::declared::declared_at(ctx, cfg.start)
        .and_then(|d| crate::declared::return_type(&d.ret, word_bits(ctx)))
        .unwrap_or(ret);
    // When the result spans both vector return registers, the type above names
    // its FIRST half. Naming the registers is what keeps that from reading as
    // the whole answer — this model has no name for a two-register aggregate,
    // and inventing one would be a different wrong answer.
    let ret_registers = if float_return_pair {
        crate::ir::float_return_registers(ctx).0.into_iter().chain(crate::ir::float_return_registers(ctx).1).map(str::to_string).collect()
    } else {
        Vec::new()
    };

    TypeArtifact { locals, structs, signature: RecoveredSignature { params, ret, ret_registers, params_known, variadic: uses.variadic, stack_from: arg_regs.len() } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssa::{Phi, PhiInput, SsaStmt};
    use crate::{CfgInput, CfgPass, OptimizePass, SsaPass};
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    /// The same pipeline on a 32-bit target, where arguments live on the stack.
    fn infer_code_x86(code: Vec<u8>) -> TypeArtifact {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::x86();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg.clone()).unwrap();
        let opt = OptimizePass.run(&ctx, ssa).unwrap();
        TypeInferPass.run(&ctx, TypeInferInput { cfg, blocks: opt.blocks, float_return: opt.float_return, float_return_pair: opt.float_return_pair, raw_flow: opt.raw_flow.clone() }).unwrap()
    }

    /// A stack-argument ABI states its arity in the return, and it was ignored.
    ///
    /// On i386 nothing is passed in a register, so the register scan can only
    /// ever answer zero — and the signature then said `(void)`, which is not
    /// "unknown", it is a claim that the function takes nothing. `ret 8` says
    /// two dword arguments outright, and 2 361 of 3 130 returns in one 32-bit
    /// system DLL carry such a number.
    #[test]
    fn a_callee_cleanup_return_states_the_arity_a_register_scan_cannot_see() {
        // 8b 45 08   mov eax,[ebp+8]
        // c2 08 00   ret 8
        let art = infer_code_x86(vec![0x8b, 0x45, 0x08, 0xc2, 0x08, 0x00]);
        assert_eq!(art.signature.params.len(), 2, "ret 8 = two 4-byte arguments");
        assert_eq!(art.signature.params[0].name, "arg0");
        assert_eq!(art.signature.params[0].ty.bits, 32, "a 32-bit target's argument slot is 32 bits");

        // A plain `ret` says nothing, and inventing arguments would be worse
        // than the `(void)` it produces.
        let art = infer_code_x86(vec![0x8b, 0x45, 0x08, 0xc3]);
        assert!(art.signature.params.is_empty(), "caller cleanup states no arity");
    }

    /// A register parameter's width is the target's, not 64 by assumption.
    ///
    /// AArch32 registers are 32 bits; the fallback for a parameter with no
    /// other evidence was a literal 64, so `add r0, r0, r1; bx lr` was
    /// `uint32_t sub_1000(uint64_t r0, uint64_t r1)`.
    #[test]
    fn an_a32_register_parameter_is_32_bits_wide() {
        // e0800001  llvm-mc: `add r0, r0, r1`;  e12fff1e  `bx lr`
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1]).build();
        let arch = n0xis_arch::Arm32::a32();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg.clone()).unwrap();
        let opt = OptimizePass.run(&ctx, ssa).unwrap();
        let art = TypeInferPass
            .run(&ctx, TypeInferInput { cfg, blocks: opt.blocks, float_return: opt.float_return, float_return_pair: opt.float_return_pair, raw_flow: opt.raw_flow.clone() })
            .unwrap();
        let params: Vec<(&str, Bits)> = art.signature.params.iter().map(|p| (p.name.as_str(), p.ty.bits)).collect();
        assert_eq!(params, vec![("r0", 32), ("r1", 32)], "AArch32 registers are 32 bits wide");
        // The x86-64 fallback stays 64: `mov rax, rcx; ret` (48 89 c8 c3).
        let art = infer_code(vec![0x48, 0x89, 0xc8, 0xc3]);
        assert_eq!(art.signature.params.iter().map(|p| p.ty.bits).collect::<Vec<_>>(), vec![64], "an x86-64 register parameter is 64 bits");
    }

    /// The return width has to be the target's, not 64 by assumption.
    ///
    /// A 32-bit function returns in `eax`. The fallback was hardcoded to 64
    /// bits, so 330 of 400 signatures on one 32-bit DLL claimed `uint64_t` —
    /// a width that image cannot produce.
    #[test]
    fn a_32_bit_target_does_not_return_a_64_bit_value_by_default() {
        // 8b 45 08   mov eax,[ebp+8]     ; redefines the return register
        // c3         ret
        let art = infer_code_x86(vec![0x8b, 0x45, 0x08, 0xc3]);
        let ret = art.signature.ret.ctype().cloned().expect("a redefined return register is a return value");
        assert_eq!(ret.bits, 32, "on i386 the return value is 32 bits wide");
    }

    /// A `double` is not a `uint64_t` that happens to be 64 bits wide.
    ///
    /// The width is the same and the meaning is not: printed as an integer, the
    /// bit pattern of `3.5` reads as 4 615 063 718 147 915 776. The kind comes
    /// from two independent facts — the register file the value came back in,
    /// and the `sd`/`ss` the ISA writes into the mnemonic of every scalar FP
    /// instruction.
    #[test]
    fn a_value_returned_in_the_float_register_is_a_float_not_an_integer() {
        // f2 0f 58 c1   addsd xmm0, xmm1
        // c3            ret
        let art = infer_code(vec![0xF2, 0x0F, 0x58, 0xC1, 0xC3]);
        let ret = art.signature.ret.ctype().cloned().expect("a computed float result is a return value");
        assert_eq!(ret.name.as_deref(), Some("double"));

        // f3 0f 59 c1   mulss xmm0, xmm1  — the single-precision spelling of the
        // same instruction, and a `float` return.
        let art = infer_code(vec![0xF3, 0x0F, 0x59, 0xC1, 0xC3]);
        let ret = art.signature.ret.ctype().cloned().expect("a computed float result is a return value");
        assert_eq!(ret.name.as_deref(), Some("float"));
        assert_eq!(ret.bits, 32);

        // f2 0f 10 47 08   movsd xmm0, [rdi+8]   — no arithmetic to read a
        // suffix off; the register it came back in still settles the kind, and
        // the load width settles double vs float.
        let art = infer_code(vec![0xF2, 0x0F, 0x10, 0x47, 0x08, 0xC3]);
        let ret = art.signature.ret.ctype().cloned().expect("a loaded float result is a return value");
        assert_eq!(ret.name.as_deref(), Some("double"));
    }

    /// The mnemonic suffix is not on its own a float signal: `vpmaxsd` and
    /// `pabsd` are packed **integer** operations whose names end in `sd`.
    #[test]
    fn a_packed_integer_mnemonic_ending_in_sd_is_not_a_double() {
        assert_eq!(scalar_fp_type("__addsd").and_then(|t| t.name), Some("double".to_string()));
        assert_eq!(scalar_fp_type("__vaddss").and_then(|t| t.name), Some("float".to_string()));
        assert_eq!(scalar_fp_type("__cvtsd2ss").and_then(|t| t.name), Some("float".to_string()));
        assert!(scalar_fp_type("__vpmaxsd").is_none());
        assert!(scalar_fp_type("__pabsd").is_none());
        assert!(scalar_fp_type("__vbroadcastsd").is_none());
    }

    /// A floating-point parameter arrives in a *vector* register, and the
    /// convention only listed the integer ones — so a function whose arguments
    /// are all floating-point read zero argument registers and the signature
    /// said `(void)`. Measured on a purpose-built target before the fix:
    /// `double f(double)`, `double f(double,double,double)`, `float f(float,float)`
    /// and `double f(int,double)` all reported no parameters on both x86-64 ABIs.
    #[test]
    fn a_floating_point_parameter_is_a_parameter() {
        // f2 0f 58 c1   addsd xmm0,xmm1
        // c3            ret
        let art = infer_code(vec![0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
        let regs: Vec<&str> = art.signature.params.iter().map(|p| p.reg).collect();
        assert_eq!(regs, vec!["xmm0", "xmm1"], "{:#?}", art.signature.params);
        assert_eq!(art.signature.params[0].ty.name.as_deref(), Some("double"));
    }

    /// The width comes from the operation that consumes it: `ss` is a `float`,
    /// `sd` a `double`. The argument register names the ABI slot, not the type.
    #[test]
    fn the_width_of_a_floating_point_parameter_comes_from_its_operation() {
        // f3 0f 5c c1   subss xmm0,xmm1
        // c3            ret
        let art = infer_code(vec![0xf3, 0x0f, 0x5c, 0xc1, 0xc3]);
        assert_eq!(art.signature.params[0].ty.name.as_deref(), Some("float"), "{:#?}", art.signature.params);
        assert_eq!(art.signature.params[0].ty.bits, 32);
    }

    /// What a branch compares is in no statement of its block.
    #[test]
    fn a_float_that_is_only_compared_in_a_condition_is_a_float() {
        // 0f 2f c1         comiss xmm0,xmm1
        // 76 03            jbe +3
        // 31 c0 c3         xor eax,eax; ret
        // b8 01 00 00 00   mov eax,1
        // c3               ret
        let art = infer_code(vec![0x0f, 0x2f, 0xc1, 0x76, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
        let types: Vec<_> = art.signature.params.iter().map(|p| (p.reg, p.ty.name.as_deref())).collect();
        assert_eq!(types, vec![("xmm0", Some("float")), ("xmm1", Some("float"))]);
    }

    /// **Win64 shares the positional slot between the two register files.**
    /// Argument 0 in `rcx` and argument 1 as a `double` in `xmm1` is two
    /// parameters, not three — `xmm0` is skipped by the ABI, not missing.
    /// Counting the files independently (the System V rule) would say three.
    #[test]
    fn win64_counts_one_parameter_per_position_across_both_register_files() {
        // 48 89 01         mov [rcx],rax     ; rcx is an address base — a real use
        // f2 0f 59 c9      mulsd xmm1,xmm1
        // 66 0f 28 c1      movapd xmm0,xmm1  ; into the float return register
        // c3               ret
        let art = infer_code(vec![0x48, 0x89, 0x01, 0xf2, 0x0f, 0x59, 0xc9, 0x66, 0x0f, 0x28, 0xc1, 0xc3]);
        let regs: Vec<&str> = art.signature.params.iter().map(|p| p.reg).collect();
        assert_eq!(regs, vec!["rcx", "xmm1"], "{:#?}", art.signature.params);
    }

    /// **A phi is bookkeeping, not a program.** A call clobbers the ABI's
    /// volatile registers, so a branch around a call joins into
    /// `phi(xmm3.0, xmm3.1)` for a register nothing in the function touched.
    /// Counting every phi input as a use made that look like a parameter: on
    /// one shared library it inflated 161 of 500 signatures, and a destructor
    /// with no vector instruction in it claimed **eight** `double` arguments.
    ///
    /// A phi input is evidence exactly when the phi's own result is used — so
    /// this asserts both halves on one graph, or it would pass by counting
    /// nothing at all.
    /// An unlifted instruction's operands are evidence of a parameter when the
    /// decoder named them, and not when the list is a bound — every register
    /// the architecture has, or the argument registers a call may consume.
    /// Both halves on one block, or the test passes by counting nothing.
    #[test]
    fn an_unlifted_read_is_parameter_evidence_only_when_it_is_exact() {
        let unlifted = |reads: n0xis_arch::UnliftedReads| SsaStmt {
            va: Va(0x1000),
            stmt: MicroStmt::Unlifted { va: Va(0x1000), text: "asm".into(), reads, mem: n0xis_arch::MemEffect::NoAccess },
        };
        let block = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1008),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![
                unlifted(n0xis_arch::UnliftedReads::Exact(vec!["r1.0".into()])),
                unlifted(n0xis_arch::UnliftedReads::Bound(vec!["r2.0".into(), "r3.0".into()])),
            ],
            condition: None,
        };
        let used = collect_definite_param_regs(std::slice::from_ref(&block), &crate::ssa::RawFlow::default());
        assert!(used.contains("r1.0"), "a register the instruction names is read: {used:?}");
        assert!(!used.contains("r2.0") && !used.contains("r3.0"), "a bound is not evidence: {used:?}");
    }

    #[test]
    fn a_phi_input_counts_only_when_the_phi_itself_is_used() {
        fn phi(var: &str) -> Phi {
            Phi {
                var: var.to_string(),
                dst: format!("{var}.2"),
                inputs: vec![
                    PhiInput { from_block: Some(0), value: format!("{var}.0") },
                    PhiInput { from_block: Some(1), value: format!("{var}.1") },
                ],
            }
        }
        let join = SsaBlock {
            id: 2,
            start: Va(0x100a),
            end: Va(0x100b),
            terminator: "ret".into(),
            successors: vec![],
            // `rcx` is read after the join; `xmm3` is only what the call
            // clobbered on one edge and nothing reads it.
            phis: vec![phi("rcx"), phi("xmm3")],
            stmts: vec![SsaStmt {
                va: Va(0x100a),
                stmt: MicroStmt::Return(Some(MicroExpr::var("rcx.2"))),
            }],
            condition: None,
        };
        let used = collect_definite_param_regs(std::slice::from_ref(&join), &crate::ssa::RawFlow::default());
        assert!(used.contains("rcx.0"), "the phi's result is returned, so its inputs are real: {used:?}");
        assert!(!used.contains("xmm3.0"), "nothing reads this phi — it is the SSA's bookkeeping: {used:?}");
    }

    /// **An unwritten return register is only evidence when the whole function
    /// was modelled.** i386 hands a `double` back on the x87 stack, which this
    /// lift does not express at all — so `eax` is never written, and the rule
    /// concluded `void`: a claim that the function produces nothing, about one
    /// that visibly computes a result.
    ///
    /// The fix is a type with three states rather than two, so the case cannot
    /// be forgotten. Adding it made the compiler name four other places that
    /// had collapsed the same two facts — including `function summary`, which
    /// published every function whose type inference *failed* as returning
    /// nothing at all.
    #[test]
    fn an_unmodelled_body_makes_the_return_unknown_not_void() {
        // d9 45 08   fld qword ptr [ebp+8]   (x87 — not modelled)
        // c3         ret
        let art = infer_code_x86(vec![0xd9, 0x45, 0x08, 0xc3]);
        assert_eq!(art.signature.ret, ReturnType::Unknown, "an unlifted body cannot prove a void return");
        // …and a fully modelled function that returns nothing still says so.
        // 8b 44 24 04   mov eax,[esp+4]
        // 31 c0         xor eax,eax
        // c3            ret
        let void = infer_code_x86(vec![0x8b, 0x44, 0x24, 0x04, 0x31, 0xc0, 0xc3]);
        assert!(!matches!(void.signature.ret, ReturnType::Unknown), "{:?}", void.signature.ret);
    }

    /// `(void)` is C for "takes nothing"; `()` is C for "unspecified". On a
    /// stack-argument ABI with a plain `ret` there is no argument register to
    /// scan and no callee cleanup to read: a function that reads no slot of its
    /// own says nothing of its count, and the signature must not claim one. One
    /// that reads `[esp+4]` takes that argument ([`crate::stack_args`]).
    #[test]
    fn a_caller_cleanup_return_leaves_the_arity_unknown_not_zero() {
        // b8 01 00 00 00   mov eax,1
        // c3               ret            (cdecl: the caller cleans up)
        let art = infer_code_x86(vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
        assert!(art.signature.params.is_empty(), "nothing is recovered here");
        assert!(!art.signature.params_known, "and the emptiness is ignorance, not a measurement");
        // 8b 44 24 04   mov eax,[esp+4]
        // c3            ret
        let art = infer_code_x86(vec![0x8b, 0x44, 0x24, 0x04, 0xc3]);
        assert_eq!(art.signature.params.len(), 1, "the slot it reads is its first argument");
    }

    fn infer_code(code: Vec<u8>) -> TypeArtifact {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg.clone()).unwrap();
        let opt = OptimizePass.run(&ctx, ssa).unwrap();
        TypeInferPass.run(&ctx, TypeInferInput { cfg, blocks: opt.blocks, float_return: opt.float_return, float_return_pair: opt.float_return_pair, raw_flow: opt.raw_flow.clone() }).unwrap()
    }

    #[test]
    fn a_parameter_inherits_its_pointer_type_from_the_user_callee_it_is_passed_to() {
        // Caller @0x1000 reads rcx (arg0), guards it, and passes it to a callee
        // that dereferences it — so the callee recovers a pointer parameter, and
        // whole-program propagation must type the caller's own rcx a pointer even
        // though the caller never dereferences it itself.
        let code = vec![
            0x48, 0x85, 0xC9, // 0x1000 test rcx, rcx      (rcx is read → a parameter)
            0x74, 0x05, // 0x1003 jz 0x100A
            0xE8, 0x01, 0x00, 0x00, 0x00, // 0x1005 call 0x100B (the callee)
            0xC3, // 0x100A ret
            0x48, 0x8B, 0x01, // 0x100B mov rax, [rcx]     (callee dereferences rcx)
            0xC3, // 0x100E ret
        ];
        let types = infer_code(code);
        assert_eq!(
            types.signature.params.first().and_then(|p| p.ty.name.as_deref()),
            Some("void *"),
            "the caller's rcx must inherit the callee's pointer parameter type: {:?}",
            types.signature.params,
        );
    }

    /// An AVX-seeded accumulator is not a floating-point parameter.
    ///
    /// A vectorised integer reduction opens each accumulator with the
    /// dependency-breaking `vpxor xmm,xmm,xmm` idiom — the register is set to
    /// zero *before* anything it held is read, so its entry version is no
    /// live-in. Counting it made `int isum(const int*, int)` — which sums
    /// through such accumulators — report phantom `double` parameters it then
    /// zeroes. The general-register form (`xor edx,edx`) is collapsed to a
    /// constant by the lift and never showed this; the packed/VEX form reaches
    /// type inference as an exact `Binary(Xor, …)`.
    ///
    /// Bytes verified with `objdump` (they are the exact prefix of a
    /// `-O3 -mavx2` reduction):
    ///   c5 f9 ef c0   vpxor  xmm0,xmm0,xmm0
    ///   c5 f9 fe 07   vpaddd xmm0,xmm0,[rdi]   ; the seed is *used*, not dead
    ///   c5 f9 7e c0   vmovd  eax,xmm0
    ///   c3            ret
    #[test]
    fn a_self_xor_zeroed_avx_accumulator_is_not_a_float_parameter() {
        let art = infer_code(vec![0xC5, 0xF9, 0xEF, 0xC0, 0xC5, 0xF9, 0xFE, 0x07, 0xC5, 0xF9, 0x7E, 0xC0, 0xC3]);
        assert!(
            art.signature.params.iter().all(|p| !p.reg.starts_with("xmm")),
            "a vpxor-zeroed accumulator must not be counted as a float parameter: {:#?}",
            art.signature.params,
        );

        // Calibration in the other direction — the fix is narrow. A genuine
        // live-in vector register (`addsd xmm0,xmm1` reads xmm0 before writing
        // it) is still a parameter.
        let real = infer_code(vec![0xF2, 0x0F, 0x58, 0xC1, 0xC3]);
        assert!(
            real.signature.params.iter().any(|p| p.reg.starts_with("xmm")),
            "a genuine xmm argument is still a parameter: {:#?}",
            real.signature.params,
        );
    }

    #[test]
    fn pointerness_flows_back_through_a_copy_and_a_phi_to_the_parameter() {
        use crate::ssa::{Phi, PhiInput, SsaBlock, SsaStmt};
        use n0xis_arch::{MicroExpr, MicroStmt};
        let blk = |id, stmts, phis| SsaBlock {
            id,
            start: Va(0x1000 + id as u64 * 0x10),
            end: Va(0x1000 + id as u64 * 0x10 + 0x8),
            terminator: "ret".into(),
            successors: Vec::new(),
            phis,
            stmts,
            condition: None,
        };
        let assign = |dst: &str, src: &str| SsaStmt {
            va: Va(0x1000),
            stmt: MicroStmt::Assign { dst: dst.into(), value: MicroExpr::var(src) },
        };
        // rbx.2 = rsi.0 ; rbx.9 = φ(rbx.2, rbx.3) ; *(rbx.9) accessed → rbx.9 is
        // the pointer base. Pointer-ness must reach rbx.2 (phi operand) then
        // rsi.0 (copy source).
        let blocks = vec![
            blk(0, vec![assign("rbx.2", "rsi.0")], vec![]),
            blk(1, vec![], vec![Phi { var: "rbx".into(), dst: "rbx.9".into(), inputs: vec![PhiInput { from_block: Some(0), value: "rbx.2".into() }, PhiInput { from_block: Some(1), value: "rbx.3".into() }] }]),
        ];
        let mut ptrs: BTreeSet<String> = ["rbx.9".to_string()].into_iter().collect();
        propagate_pointerness(&blocks, &mut ptrs);
        assert!(ptrs.contains("rbx.2"), "pointer-ness must reach the phi operand");
        assert!(ptrs.contains("rsi.0"), "and back through the copy to the parameter");
        // A value unrelated to the pointer chain is never marked.
        assert!(!ptrs.contains("rdx.0"));
    }

    fn block_with(stmts: Vec<MicroStmt>) -> SsaBlock {
        SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1010),
            terminator: "ret".to_string(),
            successors: vec![],
            phis: vec![],
            stmts: stmts.into_iter().map(|stmt| crate::ssa::SsaStmt { va: Va(0x1000), stmt }).collect(),
            condition: None,
        }
    }

    #[test]
    fn a_constructor_vtable_store_types_this_as_the_class() {
        // Both idiom forms: inlined (`*rcx.0 = &Class::vtable`) and copied
        // (`t = &Class::vtable; *rdx.0 = t`), plus the copied form for the
        // AddrOf-wrapped constant the lift actually produces for a `lea`.
        let mut vt = std::collections::HashMap::new();
        vt.insert(0x180021548u64, "std::exception".to_string());
        vt.insert(0x147ccc5f8u64, "icu_64::GregorianCalendar".to_string());

        let inlined = block_with(vec![MicroStmt::Store {
            addr: MicroExpr::var("rcx.0"),
            value: MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x180021548, 64))),
            bits: 64,
        }]);
        let copied = block_with(vec![
            MicroStmt::Assign { dst: "rax.2".into(), value: MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x147ccc5f8, 64))) },
            MicroStmt::Store { addr: MicroExpr::var("rdx.0"), value: MicroExpr::var("rax.2"), bits: 64 },
        ]);

        let m = constructor_vtable_params(&[inlined, copied], Some(&vt));
        assert_eq!(m.get("rcx.0").map(String::as_str), Some("std::exception"));
        assert_eq!(m.get("rdx.0").map(String::as_str), Some("icu_64::GregorianCalendar"));
        // Precedence: the ctor class beats a recovered `struct_rcx_0`.
        let struct_map: BTreeMap<&str, &str> = [("rcx.0", "struct_rcx_0")].into_iter().collect();
        let (no_map, no_set) = (BTreeMap::new(), BTreeSet::new());
        let ty = param_ctype(
            "rcx.0",
            &ParamEvidence {
                ctor_classes: &m,
                method_classes: &no_map,
                ptr_bases: &no_set,
                struct_map: &struct_map,
                api: &no_map,
                flow: &no_map,
                own_class: None,
                this_param: "rcx.0",
                word: 64,
            },
        );
        assert_eq!(ty.name.as_deref(), Some("std::exception *"));
    }

    #[test]
    fn a_stack_local_compared_signed_is_inferred_signed() {
        // A local at [rsp+8] loaded and compared with a signed `<` (`jl`). Even
        // with an unsigned load encoding, the signed comparison makes it signed.
        let load = || MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(8, 64)), 32, false);
        let mut blk = block_with(vec![]);
        blk.condition = Some(MicroExpr::binary(BinOp::Slt, load(), MicroExpr::constant(0, 32)));
        let signed = collect_signed_use_offsets(std::slice::from_ref(&blk));
        assert!(signed.contains(&8), "offset 8 should be flagged signed by its `<` use: {signed:?}");
        // An *unsigned* comparison of a different slot must not flag it.
        let mut ublk = block_with(vec![]);
        ublk.condition = Some(MicroExpr::binary(
            BinOp::Ult,
            MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x10, 64)), 32, false),
            MicroExpr::constant(0, 32),
        ));
        assert!(collect_signed_use_offsets(std::slice::from_ref(&ublk)).is_empty());
        // recover_locals honors the signed-use set even for an unsigned access.
        let acc = vec![MemAccess { base: "rsp".into(), offset: 8, bits: 32, signed: false, indexed: false }];
        let locals = recover_locals(&acc, &signed, &BTreeSet::new());
        assert_eq!(locals.len(), 1);
        assert!(locals[0].signed, "the compared-signed local should render signed");
    }

    /// Two slots at `+8` and `-8` from the stack pointer are two declarations
    /// under two names. Both were `local_8`.
    #[test]
    fn a_slot_and_its_mirror_are_declared_under_two_names() {
        let acc = |offset| MemAccess { base: "rsp.1".into(), offset, bits: 64, signed: false, indexed: false };
        let locals = recover_locals(&[acc(8), acc(-8)], &BTreeSet::new(), &BTreeSet::new());
        let mut names: Vec<&str> = locals.iter().map(|l| l.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["local_8", "local_neg_8"]);
    }

    /// A key the earlier naming wrote stands for every slot that naming gave
    /// it, spelled as slots are spelled now — and a key it never wrote stands
    /// for nothing, so it is never reinterpreted.
    #[test]
    fn an_earlier_stack_local_key_names_the_slots_it_could_have_meant() {
        assert_eq!(earlier_stack_local_slots("local_8"), Some(vec![stack_local_name(8), stack_local_name(-8)]));
        assert_eq!(earlier_stack_local_slots("local_1f0"), Some(vec![stack_local_name(0x1f0), stack_local_name(-0x1f0)]));
        for slot in ["local_0", "local_8", "local_neg_8", "local_1f0", "local_8000000000000000"] {
            assert!(is_stack_local_name(slot), "{slot}");
        }
        for other in ["local_time", "local_neg_", "local_", "local_08", "local_A", "rcx", "v3", "@return"] {
            assert!(!is_stack_local_name(other), "{other}");
        }
        assert_eq!(earlier_stack_local_slots("local_0"), Some(vec![stack_local_name(0)]), "zero has no sign");
        assert_eq!(earlier_stack_local_slots("local_8000000000000000"), Some(vec![stack_local_name(i64::MIN)]));
        for never in ["local_neg_8", "local_08", "local_A", "local_+8", "local_", "local_8000000000000001", "rcx", "v3", "@return"] {
            assert_eq!(earlier_stack_local_slots(never), None, "{never}");
        }
    }

    #[test]
    fn a_non_vtable_store_and_a_missing_map_leave_the_type_untouched() {
        // Soundness: a store of an ordinary constant, or no RTTI map at all,
        // yields no class typing — the parameter types exactly as before.
        let mut vt = std::collections::HashMap::new();
        vt.insert(0x180021548u64, "std::exception".to_string());
        // A store to `*rcx.0` of a value that is NOT a vtable.
        let non_vtable = block_with(vec![MicroStmt::Store {
            addr: MicroExpr::var("rcx.0"),
            value: MicroExpr::constant(0x1234, 64),
            bits: 64,
        }]);
        assert!(constructor_vtable_params(std::slice::from_ref(&non_vtable), Some(&vt)).is_empty());
        // A real vtable store but with no map attached → still empty.
        let vtable_store = block_with(vec![MicroStmt::Store {
            addr: MicroExpr::var("rcx.0"),
            value: MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x180021548, 64))),
            bits: 64,
        }]);
        assert!(constructor_vtable_params(&[vtable_store], None).is_empty());
    }

    #[test]
    fn coalesces_two_accesses_at_the_same_stack_offset_into_one_local() {
        // A store (8-byte) then a differently-sized load (4-byte) of the same
        // slot: mov [rsp+0x8], rcx ; mov eax, [rsp+0x8] ; ret
        // The width mismatch means the reload cannot be store-to-load forwarded
        // (so the load survives and the store stays live — not dead-eliminated),
        // giving two observable accesses at offset 8 to coalesce into one local.
        // (A same-width spill/reload is now fully forwarded and dead-eliminated,
        // which is the intended Memory-SSA behaviour — it is no longer a local.)
        let code = vec![
            0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], rcx
            0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
            0xc3,
        ];
        let art = infer_code(code);
        assert_eq!(art.locals.len(), 1, "{:#?}", art.locals);
        assert_eq!(art.locals[0].offset, 8);
        assert_eq!(art.locals[0].access_count, 2);
    }

    #[test]
    fn recovers_a_struct_pointer_with_two_fields() {
        // call +0 ; mov rdx,[rax+0x68] ; mov rcx,[rax+0x6c] ; sub rcx,rdx ; mov rax,rcx ; ret
        let code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x50, 0x68, 0x48, 0x8B, 0x48, 0x6C, 0x48, 0x29, 0xD1, 0x48, 0x89, 0xC8, 0xC3,
        ];
        let art = infer_code(code);
        assert_eq!(art.structs.len(), 1, "{:#?}", art.structs);
        let s = &art.structs[0];
        assert_eq!(s.base_var, "rax.1");
        let offsets: Vec<i64> = s.fields.iter().map(|f| f.offset).collect();
        assert!(offsets.contains(&0x68) && offsets.contains(&0x6c), "{offsets:?}");
    }

    #[test]
    fn recovers_real_arity_from_which_arg_registers_are_read() {
        // Only rcx and r8 are ever read (rdx is skipped, r9 unused) -> arity
        // must still be 3 (r8 is the 3rd Win64 int arg; ABI can't "skip" rdx).
        // mov rax, rcx ; add rax, r8 ; ret
        let code = vec![0x48, 0x89, 0xC8, 0x4C, 0x01, 0xC0, 0xC3];
        let art = infer_code(code);
        assert_eq!(art.signature.params.len(), 3, "{:#?}", art.signature.params);
    }

    /// `setae r8b` keeps the rest of `r8`, and only a reader of the rest makes that a
    /// read of what the caller left there.
    #[test]
    fn a_byte_written_into_a_register_reads_it_only_where_the_rest_is_looked_at() {
        let arity = |tail: &[u8]| {
            // cmp ecx, edx ; setae r8b
            let mut code = vec![0x39, 0xD1, 0x41, 0x0F, 0x93, 0xC0];
            code.extend_from_slice(tail);
            infer_code(code).signature.params.len()
        };
        // movzx eax, r8b ; ret
        assert_eq!(arity(&[0x41, 0x0F, 0xB6, 0xC0, 0xC3]), 2, "only the byte written is used");
        // test r8b, r8b ; je +3 ; mov eax, ecx ; ret ; mov eax, edx ; ret
        assert_eq!(arity(&[0x45, 0x84, 0xC0, 0x74, 0x03, 0x89, 0xC8, 0xC3, 0x89, 0xD0, 0xC3]), 2, "a branch on the byte");
        // mov rax, r8 ; ret
        assert_eq!(arity(&[0x4C, 0x89, 0xC0, 0xC3]), 3, "the whole register is returned");
        // mov eax, r8d ; shr eax, 8 ; ret
        assert_eq!(arity(&[0x44, 0x89, 0xC0, 0xC1, 0xE8, 0x08, 0xC3]), 3, "only what was kept is used");
        // or r8d, -1 ; mov eax, r8d ; ret: nothing reads what the compare said either.
        assert_eq!(arity(&[0x41, 0x83, 0xC8, 0xFF, 0x44, 0x89, 0xC0, 0xC3]), 0, "all ones, whatever it held");
    }

    #[test]
    fn a_register_only_forwarded_as_a_call_argument_is_not_a_parameter() {
        // mov rdx, [rcx] ; call +0 ; ret
        // `rcx` is a real pointer parameter (dereferenced, and the loaded value
        // survives as a *computed* call argument, so it isn't DCE'd). The lift
        // forwards all four Win64 arg registers (rcx/rdx/r8/r9) into the call as
        // bare pass-throughs, but only rcx's dereference is a real use — the
        // rest are the fixed 4-register call convention's injected noise, not
        // real parameters. Arity must be 1, not the old fixed 4.
        let code = vec![
            0x48, 0x8B, 0x11, // mov rdx, [rcx]
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0
            0xC3, // ret
        ];
        let art = infer_code(code);
        assert_eq!(art.signature.params.len(), 1, "{:#?}", art.signature.params);
        assert_eq!(art.signature.params[0].reg, "rcx");
    }

    #[test]
    fn a_register_used_in_a_real_position_is_counted_even_when_also_forwarded() {
        // and rcx, 1 ; mov rax, rcx ; call +0 ; ret
        // rcx is used in real arithmetic *and* forwarded as a call arg — the
        // real use must win, keeping it a parameter.
        let code = vec![
            0x48, 0x83, 0xE1, 0x01, // and rcx, 1
            0x48, 0x89, 0xC8, // mov rax, rcx
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0
            0xC3, // ret
        ];
        let art = infer_code(code);
        assert!(!art.signature.params.is_empty(), "rcx used in real arithmetic must stay a param: {:#?}", art.signature.params);
        assert_eq!(art.signature.params[0].reg, "rcx");
    }

    #[test]
    fn a_dereferenced_pointer_parameter_is_typed_as_a_struct_pointer() {
        // mov rdx, [rcx+8] ; mov rax, [rcx+0x10] ; add rax, rdx ; ret
        // rcx is dereferenced at two offsets -> a recovered struct, and it is
        // the first parameter, so its signature type is `struct_rcx_0 *`, not
        // the generic `uint64_t`.
        let code = vec![
            0x48, 0x8B, 0x51, 0x08, // mov rdx, [rcx+8]
            0x48, 0x8B, 0x41, 0x10, // mov rax, [rcx+0x10]
            0x48, 0x01, 0xD0, // add rax, rdx
            0xC3, // ret
        ];
        let art = infer_code(code);
        assert_eq!(art.signature.params[0].reg, "rcx");
        assert_eq!(art.signature.params[0].ty.name.as_deref(), Some("struct_rcx_0 *"), "{:#?}", art.signature.params[0].ty);
    }

    #[test]
    fn param_type_precedence_prefers_struct_then_api_then_flow_then_void_pointer() {
        // Unit-level check of the evidence precedence in `param_ctype`, so the
        // known-API-argument path (which needs a real import table to fire
        // end-to-end, hence not exercised by the byte-level tests above) is
        // still covered: struct evidence > known-API type > a WHOLE-PROGRAM
        // propagated type > bare `void *` dereference > generic `uint64_t`.
        //
        // The propagated type sits below every local source deliberately: those
        // are things this function proved about *itself*, while a propagated
        // type is inferred from its callers.
        let structs: BTreeMap<&str, &str> = [("rcx.0", "struct_rcx_0")].into_iter().collect();
        let api: BTreeMap<String, String> = [("rdx.0".to_string(), "HANDLE".to_string()), ("rcx.0".to_string(), "LPVOID".to_string())].into_iter().collect();
        let flow: BTreeMap<String, String> =
            [("rcx.0".to_string(), "Widget *".to_string()), ("rdx.0".to_string(), "Button *".to_string()), ("r8.0".to_string(), "QImage *".to_string())]
                .into_iter()
                .collect();
        let ptr: BTreeSet<&str> = ["rcx.0", "r8.0"].into_iter().collect();
        let no_ctor = BTreeMap::new();
        let no_method = BTreeMap::new();
        // rcx: deref'd struct *and* an API hit *and* a propagated type -> struct wins.
        assert_eq!(param_ctype("rcx.0", &ParamEvidence { ctor_classes: &no_ctor, method_classes: &no_method, ptr_bases: &ptr, struct_map: &structs, api: &api, flow: &flow, own_class: None, this_param: "rcx.0", word: 64 }).name.as_deref(), Some("struct_rcx_0 *"));
        // rdx: an API hit outranks a propagated type.
        assert_eq!(param_ctype("rdx.0", &ParamEvidence { ctor_classes: &no_ctor, method_classes: &no_method, ptr_bases: &ptr, struct_map: &structs, api: &api, flow: &flow, own_class: None, this_param: "rcx.0", word: 64 }).name.as_deref(), Some("HANDLE"));
        // r8: dereferenced, no local name — the propagated class beats `void *`,
        // because "a QImage *" is strictly more than "a pointer".
        assert_eq!(param_ctype("r8.0", &ParamEvidence { ctor_classes: &no_ctor, method_classes: &no_method, ptr_bases: &ptr, struct_map: &structs, api: &api, flow: &flow, own_class: None, this_param: "rcx.0", word: 64 }).name.as_deref(), Some("QImage *"));
        // …and with nothing propagated it is still `void *`.
        assert_eq!(param_ctype("r8.0", &ParamEvidence { ctor_classes: &no_ctor, method_classes: &no_method, ptr_bases: &ptr, struct_map: &structs, api: &api, flow: &BTreeMap::new(), own_class: None, this_param: "rcx.0", word: 64 }).name.as_deref(), Some("void *"));
        // r9: no evidence at all -> generic (name None, renders uint64_t).
        assert_eq!(param_ctype("r9.0", &ParamEvidence { ctor_classes: &no_ctor, method_classes: &no_method, ptr_bases: &ptr, struct_map: &structs, api: &api, flow: &flow, own_class: None, this_param: "rcx.0", word: 64 }).name, None);
    }

    #[test]
    fn a_function_that_never_touches_rax_is_void() {
        // mov [rsp+8], rcx ; ret  -- writes a local, never assigns rax.
        let code = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0xc3];
        let art = infer_code(code);
        assert!(art.signature.ret.is_void(), "{:#?}", art.signature.ret);
    }

    #[test]
    fn a_function_that_computes_rax_has_a_typed_return() {
        let code = vec![
            0x48, 0x83, 0xc0, 0x03, // add rax, 3   (writes rax from the entry value)
            0xc3,
        ];
        let art = infer_code(code);
        assert!(art.signature.ret.ctype().is_some(), "{:#?}", art.signature.ret);
    }
}
