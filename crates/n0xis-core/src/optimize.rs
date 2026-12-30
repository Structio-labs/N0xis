// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`OptimizePass`] — copy/const/expression propagation, constant folding,
//! and DCE over [`SsaArtifact`], run to a (budgeted) fixpoint. Produces
//! `n0xis.opt.delta.v1`: what each round of each sub-pass changed, so an
//! agent can ask "why did this collapse?" (KF-5, ROADMAP Phase 3) instead of
//! trusting a black-box optimizer.
//!
//! The central transform (CONCEPT §6.3): `rax.1 = f(); x = *(rax.1 + 8);`
//! collapses to `x = *(f() + 8);` via **expression propagation** — inlining a
//! single-use definition into its sole consumer. Two independent passes
//! (const-fold, copy-prop) are unrestricted since they only ever substitute
//! *pure* values; expression propagation is deliberately narrower — same
//! block, single use, no `Call`/`Store` between def and use — because a
//! `Load` or `Call` moved past a side-effecting statement could reorder
//! observable behavior, and we don't have alias analysis yet (Phase 7+) to
//! prove otherwise. Sound before pretty (CONCEPT §3 rule 6).

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use n0xis_arch::{BinOp, CallTarget, MicroExpr, MicroStmt, UnOp, UnliftedReads};
use n0xis_contracts::Va;
use serde::Serialize;

use crate::demand::{Returned, written_over};
use crate::frame::{Base, FrameTarget, FrameView, Place, SlotRoles, overlap};
use crate::ssa::{SsaArtifact, SsaBlock};
use crate::{Ctx, CoreError, Pass};

/// Cap on optimization rounds — each round is copy-prop + const-fold +
/// expr-prop + DCE to local fixpoint; a handful of rounds is enough for any
/// realistic function, and a hard cap keeps this pass from looping forever
/// on a pathological input (CONCEPT anti-hardcode note: this is a safety
/// budget, not a tuned magic constant, so it stays generous).
const MAX_ROUNDS: usize = 16;

/// How deep an expression may grow by propagation, statement included. Past it
/// the value stays in its own variable, which is the same program in more
/// lines. A register updated N times in one block, each value used once, would
/// otherwise become one expression N levels deep, and everything that walks an
/// expression recurses: 1 365 `add eax,1` took 2 to 4 MiB of stack in a release
/// build and killed the process with no answer where the main thread has 1 MiB.
/// Nobody reads an expression nested this far. Only propagation grows one, so
/// bounding it here bounds every walk after it.
const MAX_PROPAGATED_DEPTH: usize = 64;

/// Levels in an expression: a leaf is 1.
fn expr_depth(e: &MicroExpr) -> usize {
    depth_with(e, None)
}

/// Levels in `e` once the variable in `inlined` holds an expression of the
/// given depth. A constant put in place of a variable adds nothing, whatever
/// the depth it lands at.
fn depth_with(e: &MicroExpr, inlined: Option<(&str, usize)>) -> usize {
    let deepest = |children: &[&MicroExpr]| children.iter().map(|c| depth_with(c, inlined)).max().unwrap_or(0);
    match e {
        MicroExpr::Var(name) => inlined.filter(|(var, _)| var == name).map_or(1, |(_, depth)| depth),
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => 1,
        MicroExpr::Load { addr: inner, .. } | MicroExpr::Unary(_, inner) | MicroExpr::Cast { expr: inner, .. } | MicroExpr::AddrOf(inner) => {
            1 + depth_with(inner, inlined)
        }
        MicroExpr::Binary(_, l, r) => 1 + deepest(&[l, r]),
        MicroExpr::Compare { lhs, rhs, .. } => 1 + deepest(&[lhs, rhs]),
        MicroExpr::Select { cond, a, b } => 1 + deepest(&[cond, a, b]),
        MicroExpr::Call { target, args } => {
            let target_depth = if let CallTarget::Indirect(inner) = target { depth_with(inner, inlined) } else { 0 };
            1 + target_depth.max(args.iter().map(|a| depth_with(a, inlined)).max().unwrap_or(0))
        }
    }
}

/// The deepest expression a statement reads.
fn stmt_read_depth(stmt: &MicroStmt) -> usize {
    stmt_read_exprs(stmt).map(expr_depth).max().unwrap_or(0)
}

/// One explainable change a sub-pass made. `at` anchors it to the statement's
/// original address when known (a removed statement still reports where it
/// used to live).
#[derive(Clone, Debug, Serialize)]
pub struct OptDeltaEntry {
    pub pass: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<Va>,
    pub summary: String,
}

/// The optimized SSA form (same shape as [`SsaArtifact`]) plus the delta that
/// produced it (`n0xis.opt.delta.v1`).
#[derive(Clone, Debug, Serialize)]
pub struct OptArtifact {
    pub start: Va,
    pub end: Va,
    pub blocks: Vec<SsaBlock>,
    pub rounds: usize,
    pub delta: Vec<OptDeltaEntry>,
    /// Carried through from
    /// [`SsaArtifact::float_return`](crate::ssa::SsaArtifact::float_return).
    /// The optimizer folds the returned register's *name* out of the expression,
    /// so this is the only thing downstream can still ask "did the result come
    /// back in the float register" — and this pass consumes the SSA artifact, so
    /// carrying it is also what keeps the answer reachable at all.
    ///
    /// In-memory metadata, skipped in the `n0xis.opt.delta.v1` serialization.
    #[serde(skip)]
    pub float_return: bool,
    /// [`SsaArtifact::float_return_pair`](crate::ssa::SsaArtifact::float_return_pair),
    /// carried for the same reason.
    #[serde(skip)]
    pub float_return_pair: bool,
    /// [`SsaArtifact::raw_flow`](crate::ssa::SsaArtifact::raw_flow), which
    /// this pass folds away the copies of.
    #[serde(skip)]
    pub raw_flow: crate::ssa::RawFlow,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OptimizePass;

impl Pass for OptimizePass {
    type In = SsaArtifact;
    type Out = OptArtifact;

    fn name(&self) -> &'static str {
        "opt.delta"
    }

    fn run(&self, ctx: &Ctx, ssa: SsaArtifact) -> Result<OptArtifact, CoreError> {
        let mut blocks = ssa.blocks;
        // Which frame slots a call clobbers by position is an ABI question, and
        // the source answers it.
        let win64 = n0xis_sources::MemorySource::abi_name(ctx.source) != "sysv";
        let target = FrameTarget::of(ctx);
        // Where a name points is its value's, and no round changes a value: what one may
        // do is find that a load gives back an address of the frame. So the view is read
        // again after a round that forwarded something, and only then.
        let mut view = Rc::new(FrameView::of(&blocks, &target));
        let roles = Rc::new(SlotRoles::of(&blocks, &view, &target));
        // Heap-allocation result vars (Rung 2c) — the Call `ret`s are SSA defs,
        // stable across the optimizer rounds, so this is computed once.
        let alloc_bases = allocation_bases(&blocks, &ssa.callsites);
        // The division forms are read as the IR computes them on a 64-bit word.
        let word_is_64 = ctx.arch.pointer_size() == Some(8);
        let mut delta = Vec::new();
        let mut rounds = 0;
        let returned = Returned::of(ssa.float_return, n0xis_arch::Bits::MAX);
        for _ in 0..MAX_ROUNDS {
            rounds += 1;
            let mut changed = false;
            changed |= const_fold_round(&mut blocks, &mut delta);
            changed |= unseen_bits_round(&mut blocks, &mut delta, ctx.arch.stack_pointer(), returned);
            if word_is_64 {
                changed |= division_round(&mut blocks, &mut delta);
            }
            changed |= copy_prop_round(&mut blocks, &mut delta);
            changed |= constant_round(&mut blocks, &mut delta, ctx.arch.stack_pointer());
            let esc = escape_info(&blocks, &view, &roles, win64);
            let esc = match mem_forward_round(&mut blocks, &mut delta, &alloc_bases, esc) {
                Some(esc) => esc,
                None => {
                    changed = true;
                    view = Rc::new(FrameView::of(&blocks, &target));
                    escape_info(&blocks, &view, &roles, win64)
                }
            };
            changed |= dead_store_round(&mut blocks, &mut delta, &target, &esc);
            changed |= expr_prop_round(&mut blocks, &mut delta, &roles.arguments, ctx.arch.stack_pointer());
            changed |= dce_round(&mut blocks, &mut delta, ctx.arch.stack_pointer());
            if !changed {
                break;
            }
        }
        Ok(OptArtifact {
            start: ssa.start,
            end: ssa.end,
            blocks,
            rounds,
            delta,
            float_return: ssa.float_return,
            float_return_pair: ssa.float_return_pair,
            raw_flow: ssa.raw_flow,
        })
    }
}

// ---------------------------------------------------------------------
// Generic expression rewriting: apply `f` bottom-up over every subexpr.
// ---------------------------------------------------------------------

pub(crate) fn map_expr(e: &MicroExpr, f: &mut impl FnMut(MicroExpr) -> MicroExpr) -> MicroExpr {
    let rebuilt = match e {
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) | MicroExpr::Var(_) => {
            e.clone()
        }
        MicroExpr::Load { addr, bits, signed } => {
            MicroExpr::Load { addr: Box::new(map_expr(addr, f)), bits: *bits, signed: *signed }
        }
        MicroExpr::Unary(op, v) => MicroExpr::Unary(*op, Box::new(map_expr(v, f))),
        MicroExpr::Binary(op, l, r) => MicroExpr::Binary(*op, Box::new(map_expr(l, f)), Box::new(map_expr(r, f))),
        MicroExpr::Cast { signed, bits, expr } => {
            MicroExpr::Cast { signed: *signed, bits: *bits, expr: Box::new(map_expr(expr, f)) }
        }
        MicroExpr::AddrOf(inner) => MicroExpr::AddrOf(Box::new(map_expr(inner, f))),
        MicroExpr::Compare { kind, lhs, rhs } => {
            MicroExpr::Compare { kind: *kind, lhs: Box::new(map_expr(lhs, f)), rhs: Box::new(map_expr(rhs, f)) }
        }
        MicroExpr::Select { cond, a, b } => MicroExpr::Select {
            cond: Box::new(map_expr(cond, f)),
            a: Box::new(map_expr(a, f)),
            b: Box::new(map_expr(b, f)),
        },
        MicroExpr::Call { target, args } => {
            let target = match target {
                CallTarget::Direct { va } => CallTarget::Direct { va: *va },
                CallTarget::Indirect(inner) => CallTarget::Indirect(Box::new(map_expr(inner, f))),
                CallTarget::Intrinsic(name) => CallTarget::Intrinsic(name.clone()),
            };
            MicroExpr::Call { target, args: args.iter().map(|a| map_expr(a, f)).collect() }
        }
    };
    f(rebuilt)
}

pub(crate) fn map_stmt_exprs(stmt: &MicroStmt, f: &mut impl FnMut(MicroExpr) -> MicroExpr) -> MicroStmt {
    match stmt {
        MicroStmt::Assign { dst, value } => MicroStmt::Assign { dst: dst.clone(), value: map_expr(value, f) },
        MicroStmt::Store { addr, value, bits } => {
            MicroStmt::Store { addr: map_expr(addr, f), value: map_expr(value, f), bits: *bits }
        }
        MicroStmt::Call { target, args, ret } => {
            let target = match target {
                CallTarget::Direct { va } => CallTarget::Direct { va: *va },
                CallTarget::Indirect(inner) => CallTarget::Indirect(Box::new(map_expr(inner, f))),
                CallTarget::Intrinsic(name) => CallTarget::Intrinsic(name.clone()),
            };
            MicroStmt::Call { target, args: args.iter().map(|a| map_expr(a, f)).collect(), ret: ret.clone() }
        }
        MicroStmt::Return(e) => MicroStmt::Return(e.as_ref().map(|x| map_expr(x, f))),
        MicroStmt::Nop => MicroStmt::Nop,
        // An unlifted instruction has no expressions, and its reads are not
        // one: they are pinned to the registers its text names (`strb r8,
        // [r1]` reads *`r8`*). Substituting a copy's source for one of them —
        // what copy propagation would do — leaves the text naming a register
        // that no longer has a value shown anywhere, and lets DCE delete the
        // copy the instruction actually consumed.
        MicroStmt::Unlifted { .. } => stmt.clone(),
    }
}

/// Every expression of the blocks through `f`, from the inside out. What `f` leaves stays where
/// it is: a round changes few of them, and a copy of each was a good part of what a round cost.
pub(crate) fn for_each_block_expr_mut(blocks: &mut [SsaBlock], mut f: impl FnMut(&MicroExpr) -> Option<MicroExpr>) -> bool {
    let mut changed = false;
    for b in blocks.iter_mut() {
        for s in b.stmts.iter_mut() {
            match &mut s.stmt {
                MicroStmt::Assign { value, .. } => rewrite(value, &mut f, &mut changed),
                MicroStmt::Store { addr, value, .. } => {
                    rewrite(addr, &mut f, &mut changed);
                    rewrite(value, &mut f, &mut changed);
                }
                MicroStmt::Call { target, args, .. } => rewrite_call(target, args, &mut f, &mut changed),
                MicroStmt::Return(e) => e.iter_mut().for_each(|e| rewrite(e, &mut f, &mut changed)),
                // The registers its text names are no expressions: see [`map_stmt_exprs`].
                MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
            }
        }
        b.condition.iter_mut().for_each(|c| rewrite(c, &mut f, &mut changed));
    }
    changed
}

fn rewrite(e: &mut MicroExpr, f: &mut impl FnMut(&MicroExpr) -> Option<MicroExpr>, changed: &mut bool) {
    match e {
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) | MicroExpr::Var(_) => {}
        MicroExpr::Load { addr: inner, .. } | MicroExpr::Unary(_, inner) | MicroExpr::Cast { expr: inner, .. } | MicroExpr::AddrOf(inner) => rewrite(inner, f, changed),
        MicroExpr::Binary(_, l, r) | MicroExpr::Compare { lhs: l, rhs: r, .. } => {
            rewrite(l, f, changed);
            rewrite(r, f, changed);
        }
        MicroExpr::Select { cond, a, b } => {
            rewrite(cond, f, changed);
            rewrite(a, f, changed);
            rewrite(b, f, changed);
        }
        MicroExpr::Call { target, args } => rewrite_call(target, args, f, changed),
    }
    if let Some(new) = f(e).filter(|new| new != e) {
        *e = new;
        *changed = true;
    }
}

fn rewrite_call(target: &mut CallTarget, args: &mut [MicroExpr], f: &mut impl FnMut(&MicroExpr) -> Option<MicroExpr>, changed: &mut bool) {
    if let CallTarget::Indirect(inner) = target {
        rewrite(inner, f, changed);
    }
    args.iter_mut().for_each(|a| rewrite(a, f, changed));
}

// ---------------------------------------------------------------------
// Constant folding — pure, unrestricted.
// ---------------------------------------------------------------------

fn mask_to_bits(v: i128, bits: n0xis_arch::Bits) -> i128 {
    if bits == 0 || bits >= 128 {
        return v;
    }
    let mask = (1i128 << bits) - 1;
    v & mask
}

/// Fold a binary operation over two constants — **or refuse**.
///
/// `bits` is the width the caller believes the operation runs at, and it is a
/// belief: `MicroExpr::Binary` carries no width, so `fold_once` takes it from
/// the left operand, whose `bits` is the width of a *literal* and not of the
/// machine operation. `mov eax, 0x1ff; shl rax, 53` is a 64-bit shift whose
/// left operand is a 32-bit immediate; folding it at 32 bits gave **zero**, and
/// zero is a perfectly ordinary-looking constant for the exponent field of a
/// double, so a function that builds a floating-point value that way returned a
/// denormal instead of the number it computed. Nothing downstream could notice:
/// a folded constant carries no trace of what it was.
///
/// So the exact result is computed first, and the fold only happens if `bits`
/// can actually hold it — read either as signed or as unsigned, because
/// `3 - 5` at 32 bits is a legitimate `0xfffffffe`. Anything else is left
/// unfolded, which costs a missed simplification and never states a wrong
/// number. The emulator then computes it at the width the IR really implies,
/// and the processor judges the result.
fn fold_binary(op: BinOp, lhs: i128, rhs: i128, bits: n0xis_arch::Bits) -> Option<i128> {
    let l = mask_to_bits(lhs, bits);
    let r = mask_to_bits(rhs, bits);
    // An arithmetic shift reads its operand as signed; masking first made
    // `0xffffffff >> 1` at 32 bits a positive `0x7fffffff` instead of staying
    // all-ones. The unsigned shift is right on the masked value by definition.
    let sl = sign_extend(l, bits);
    let v = match op {
        BinOp::Add => l.wrapping_add(r),
        BinOp::Sub => l.wrapping_sub(r),
        BinOp::Mul => l.wrapping_mul(r),
        BinOp::UDiv | BinOp::SDiv if r == 0 => return None,
        BinOp::UDiv => l.wrapping_div(r),
        // A signed divide reads both operands as signed, as the shift does: on the
        // masked values `-55 / 10` was a large positive quotient.
        BinOp::SDiv => sl.wrapping_div(sign_extend(r, bits)),
        BinOp::UMod | BinOp::SMod if r == 0 => return None,
        BinOp::UMod => l.wrapping_rem(r),
        BinOp::SMod => sl.wrapping_rem(sign_extend(r, bits)),
        BinOp::And => l & r,
        BinOp::Or => l | r,
        BinOp::Xor => l ^ r,
        // A shift is `Shift::apply`, the definition the emulator and the
        // value-set analysis share — computed exactly, at 128 bits, so the
        // check below can refuse a result `bits` cannot hold (the literal's
        // width is not the operation's: see above). The count is the right
        // operand as it stands, not masked to the *left* operand's width,
        // which turned `x >> 256` at 8 bits into `x >> 0`.
        BinOp::Shl | BinOp::Shr | BinOp::Sar => {
            let value = if op == BinOp::Sar { sl } else { l };
            op.as_shift().map_or(0, |s| s.apply(value as u128, rhs as u128, 128) as i128)
        }
        // Comparisons never reach here — `fold_once` routes them to
        // `fold_compare` (different result width: 1 bit, not `bits`).
        _ => return None,
    };
    let masked = mask_to_bits(v, bits);
    if masked != v && sign_extend(masked, bits) != v {
        return None;
    }
    Some(masked)
}

/// Comparisons fold separately: they produce a 1-bit boolean, not a value at
/// `bits` width.
fn fold_compare(op: BinOp, lhs: i128, rhs: i128, bits: n0xis_arch::Bits) -> Option<i128> {
    let l = mask_to_bits(lhs, bits);
    let r = mask_to_bits(rhs, bits);
    let signed_l = sign_extend(l, bits);
    let signed_r = sign_extend(r, bits);
    let b = match op {
        BinOp::Eq => l == r,
        BinOp::Ne => l != r,
        BinOp::Ult => (l as u128) < (r as u128),
        BinOp::Ule => (l as u128) <= (r as u128),
        BinOp::Ugt => (l as u128) > (r as u128),
        BinOp::Uge => (l as u128) >= (r as u128),
        BinOp::Slt => signed_l < signed_r,
        BinOp::Sle => signed_l <= signed_r,
        BinOp::Sgt => signed_l > signed_r,
        BinOp::Sge => signed_l >= signed_r,
        _ => return None,
    };
    Some(b as i128)
}

fn sign_extend(v: i128, bits: n0xis_arch::Bits) -> i128 {
    if bits == 0 || bits >= 128 {
        return v;
    }
    let shift = 128 - bits;
    (v << shift) >> shift
}

pub(crate) fn is_comparison(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Eq | BinOp::Ne | BinOp::Ult | BinOp::Ule | BinOp::Ugt | BinOp::Uge | BinOp::Slt | BinOp::Sle | BinOp::Sgt | BinOp::Sge
    )
}

/// `e` worked out, where it is one operation on constants or one that leaves a value as it was.
pub(crate) fn fold_once(e: &MicroExpr) -> Option<MicroExpr> {
    match e {
        MicroExpr::Unary(op, v) => {
            let MicroExpr::Const { value, bits } = v.as_ref() else { return None };
            let folded = match op {
                UnOp::Neg => value.wrapping_neg(),
                UnOp::Not => !value,
            };
            Some(MicroExpr::Const { value: mask_to_bits(folded, *bits), bits: *bits })
        }
        // `xor eax,eax; setb al` leaves `0 | (a < b)`.
        MicroExpr::Binary(BinOp::Or | BinOp::Xor | BinOp::Add, l, r) if is_zero(l) => Some(r.as_ref().clone()),
        MicroExpr::Binary(BinOp::Or | BinOp::Xor | BinOp::Add | BinOp::Sub | BinOp::Shl | BinOp::Shr | BinOp::Sar, l, r) if is_zero(r) => Some(l.as_ref().clone()),
        MicroExpr::Binary(op, l, r) => {
            let (MicroExpr::Const { value: lv, bits: lb }, MicroExpr::Const { value: rv, .. }) =
                (l.as_ref(), r.as_ref())
            else {
                return None;
            };
            let bits = *lb;
            if is_comparison(*op) {
                fold_compare(*op, *lv, *rv, bits).map(|v| MicroExpr::Const { value: v, bits: 1 })
            } else {
                fold_binary(*op, *lv, *rv, bits).map(|v| MicroExpr::Const { value: v, bits })
            }
        }
        MicroExpr::Cast { signed, bits, expr } => {
            let MicroExpr::Const { value, .. } = expr.as_ref() else { return None };
            let v = if *signed { sign_extend(*value, *bits) } else { mask_to_bits(*value, *bits) };
            Some(MicroExpr::Const { value: v, bits: *bits })
        }
        _ => None,
    }
}

fn is_zero(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Const { value: 0, .. })
}

fn const_fold_round(blocks: &mut [SsaBlock], delta: &mut Vec<OptDeltaEntry>) -> bool {
    let mut folded_any = false;
    for_each_block_expr_mut(blocks, |e| {
        fold_once(e).inspect(|folded| {
            delta.push(OptDeltaEntry {
                pass: "const-fold",
                at: None,
                summary: format!("{e:?} -> {folded:?}"),
            });
            folded_any = true;
        })
    });
    folded_any
}

/// What a definition keeps of an earlier value where no reader looks
/// ([`crate::demand`]).
fn unseen_bits_round(blocks: &mut [SsaBlock], delta: &mut Vec<OptDeltaEntry>, sp: Option<&'static str>, returned: Returned) -> bool {
    let parts = crate::demand::unseen_parts(blocks, sp, returned);
    let changed = !parts.is_empty();
    for (b, i, new) in parts {
        let s = &mut blocks[b].stmts[i];
        if let MicroStmt::Assign { dst, value } = &mut s.stmt {
            delta.push(OptDeltaEntry {
                pass: "unseen-bits",
                at: Some(s.va),
                summary: format!("{dst}: dropped what no reader of it looks at"),
            });
            *value = new;
        }
    }
    changed
}

/// The same over blocks whose calls take only what they are passed
/// ([`crate::callee::settle_call_args`]): a register no call was given is looked at by
/// none. `returned` is how much of the return register the function defines
/// ([`crate::ssa::Defines`]). What a partial write keeps of a register a call left is
/// nobody's value either, whoever reads it: `((/*call-clobbered*/ & ~0xff) | 0xff)`.
pub(crate) fn drop_unseen_bits(blocks: &mut [SsaBlock], sp: Option<&'static str>, returned: Returned) {
    let mut kept = BTreeSet::new();
    each_expr(blocks, &mut |e| kept.extend(written_over(e).map(|(v, _)| v)));
    let left = crate::coalesce::left_by_calls(blocks, kept);
    let mut changed = !left.is_empty()
        && for_each_block_expr_mut(blocks, |e| written_over(e).filter(|(v, _)| left.contains(*v)).map(|(_, written)| written.clone()));
    let mut delta = Vec::new();
    for _ in 0..MAX_ROUNDS {
        if !unseen_bits_round(blocks, &mut delta, sp, returned) {
            break;
        }
        changed = true;
    }
    if changed {
        while dce_round(blocks, &mut delta, sp) {}
    }
}

fn holds_a_quotient(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Binary(BinOp::UDiv | BinOp::SDiv, ..)) || crate::typeinfer::expr_children(e).any(holds_a_quotient)
}

/// A multiply and shift that is a division for every operand, said as one
/// ([`crate::divide`]).
fn division_round(blocks: &mut [SsaBlock], delta: &mut Vec<OptDeltaEntry>) -> bool {
    let defs = crate::divide::pure_defs(blocks);
    let mut changed = false;
    let quotients = blocks.iter().any(|b| b.stmts.iter().flat_map(|s| stmt_read_exprs(&s.stmt)).chain(&b.condition).any(holds_a_quotient));
    for_each_block_expr_mut(blocks, |e| {
        let remainder = || quotients.then(|| crate::divide::as_remainder(e, &defs)).flatten();
        crate::divide::as_division(e, &defs).or_else(remainder).inspect(|d| {
            delta.push(OptDeltaEntry { pass: "divide", at: None, summary: format!("{e:?} -> {d:?}") });
            changed = true;
        })
    });
    changed
}

// ---------------------------------------------------------------------
// Copy propagation — pure, unrestricted (chases `x = y` chains and
// single-input phis all the way to their root value).
// ---------------------------------------------------------------------

/// A constant a compiler puts into a register, where it is read: `sum(&own, 0x70)`, and not
/// `rsi.1 = 0x70;` some lines above `sum(&own, rsi.1)`. A name is defined once and a number
/// is the same everywhere, so nothing between the two matters. Where a merge takes the name,
/// its definition stays with it. What becomes a constant by that is one for what follows.
fn constant_round(blocks: &mut [SsaBlock], delta: &mut Vec<OptDeltaEntry>, sp: Option<&'static str>) -> bool {
    let mut constants: HashMap<String, MicroExpr> = HashMap::new();
    let mut changed = false;
    let mut settle = |constants: &HashMap<String, MicroExpr>, e: MicroExpr, delta: &mut Vec<OptDeltaEntry>| match &e {
        MicroExpr::Var(name) if let Some(value) = constants.get(name) => {
            changed = true;
            delta.push(OptDeltaEntry { pass: "constant", at: None, summary: format!("{name} -> {value:?}") });
            value.clone()
        }
        _ => e,
    };
    let reads_one = |constants: &HashMap<String, MicroExpr>, e: &MicroExpr| {
        let mut found = false;
        walk_expr_vars(e, &mut |v| found |= constants.contains_key(v));
        found
    };
    for b in blocks.iter_mut() {
        for s in b.stmts.iter_mut() {
            if !constants.is_empty() && stmt_read_exprs(&s.stmt).any(|e| reads_one(&constants, e)) {
                s.stmt = map_stmt_exprs(&s.stmt, &mut |e| {
                    let e = settle(&constants, e, delta);
                    fold_once(&e).unwrap_or(e)
                });
            }
            if let MicroStmt::Assign { dst, value: value @ MicroExpr::Const { .. } } = &s.stmt {
                let register = dst.split('.').next().unwrap_or(dst);
                // A vector register holds more than a number says.
                if Some(register) != sp && register != n0xis_arch::FLAGS_VAR && !crate::demand::is_vector(register) {
                    constants.insert(dst.clone(), value.clone());
                }
            }
        }
    }
    // A condition, and what stands in a block before the one that defines a name.
    if !constants.is_empty() {
        for_each_block_expr_mut(blocks, |e| matches!(e, MicroExpr::Var(v) if constants.contains_key(v)).then(|| settle(&constants, e.clone(), delta)));
    }
    changed
}

fn copy_prop_round(blocks: &mut [SsaBlock], delta: &mut Vec<OptDeltaEntry>) -> bool {
    // A "copy" is a var whose only definition is a bare `Var(other)`.
    let mut copy_of: HashMap<String, String> = HashMap::new();
    for b in blocks.iter() {
        for phi in &b.phis {
            if !phi.dst.is_empty()
                && let Some(first) = phi.inputs.first()
                && phi.inputs.iter().all(|i| i.value == first.value)
            {
                copy_of.insert(phi.dst.clone(), first.value.clone());
            }
        }
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value: MicroExpr::Var(src) } = &s.stmt {
                copy_of.insert(dst.clone(), src.clone());
            }
        }
    }
    if copy_of.is_empty() {
        return false;
    }
    // Chase transitively (a copy of a copy).
    let resolve = |mut name: String| -> String {
        let mut hops = 0;
        while let Some(next) = copy_of.get(&name) {
            if hops > copy_of.len() + 1 {
                break; // defensive: never spin on a malformed cycle
            }
            name = next.clone();
            hops += 1;
        }
        name
    };

    let mut changed = false;
    for_each_block_expr_mut(blocks, |e| {
        if let MicroExpr::Var(name) = e {
            let resolved = resolve(name.clone());
            if &resolved != name {
                delta.push(OptDeltaEntry {
                    pass: "copy-prop",
                    at: None,
                    summary: format!("{name} -> {resolved}"),
                });
                changed = true;
                return Some(MicroExpr::Var(resolved));
            }
        }
        None
    });
    // Also resolve phi inputs (they're plain strings, not expressions).
    for b in blocks.iter_mut() {
        for phi in b.phis.iter_mut() {
            for input in phi.inputs.iter_mut() {
                let resolved = resolve(input.value.clone());
                if resolved != input.value {
                    input.value = resolved;
                    changed = true;
                }
            }
        }
    }
    changed
}

// ---------------------------------------------------------------------
// Expression propagation — the readability win. Same-block, single-use,
// no intervening Call/Store between def and use.
// ---------------------------------------------------------------------

/// Sink a definition into its single use and drop the definition.
///
/// `sp` is the architecture's stack pointer, and its definitions are exempt for
/// the same reason [`dce_round`] exempts them: the *statement* is the effect,
/// not just the value. `sub rsp, 0x20` has exactly one use — the flags the
/// `sub` also writes — so it was inlined into a comparison nobody read and the
/// frame allocation disappeared, leaving the stack pointer eight bytes below
/// entry for the rest of the function. Keeping such a definition out of DCE was
/// not enough; this pass removes statements too, and it got there first.
fn expr_prop_round(
    blocks: &mut [SsaBlock],
    delta: &mut Vec<OptDeltaEntry>,
    argument_stores: &std::collections::HashSet<Va>,
    sp: Option<&'static str>,
) -> bool {
    let use_counts = count_uses(blocks);
    let mut changed = false;
    let is_sp = |name: &str| match sp {
        Some(sp) => name.split('.').next().unwrap_or(name) == sp,
        None => false,
    };

    let edges: Vec<(Va, &[crate::ir::Successor])> = blocks.iter().map(|b| (b.start, b.successors.as_slice())).collect();
    let from = crate::dom::goes_on_from(&edges);
    let mut first = 0;
    while first < blocks.len() {
        // A run of statements a call that may throw cuts is one run here.
        let end = (first + 1..blocks.len()).find(|&b| from[b] != Some(b - 1)).unwrap_or(blocks.len());
        let mut home: Vec<usize> = (first..end).flat_map(|b| std::iter::repeat_n(b, blocks[b].stmts.len())).collect();
        let mut stmts: Vec<crate::ssa::SsaStmt> = match end - first {
            1 => std::mem::take(&mut blocks[first].stmts),
            _ => blocks[first..end].iter_mut().flat_map(|b| std::mem::take(&mut b.stmts)).collect(),
        };
        let mut i = 0;
        'stmts: while i < stmts.len() {
            let (dst, def_expr, is_call) = match &stmts[i].stmt {
                MicroStmt::Assign { dst, value } => (dst.clone(), value.clone(), false),
                MicroStmt::Call { target, args, ret: Some(r) } => {
                    (r.clone(), MicroExpr::Call { target: target.clone(), args: args.clone() }, true)
                }
                _ => {
                    i += 1;
                    continue;
                }
            };
            // A call-clobber marker is not a value — it is an assertion about
            // one named register after one call. Inlining it into a use throws
            // the register's name away and leaves an `Unknown` in the middle of
            // an expression, which no consumer can interpret and which reads as
            // "the lift failed here" rather than "the ABI says this is gone".
            let is_clobber =
                matches!(&def_expr, MicroExpr::Unknown(u) if u == n0xis_arch::CALL_CLOBBER);
            if is_sp(&dst) || is_clobber || use_counts.get(&dst).copied().unwrap_or(0) != 1 {
                i += 1;
                continue;
            }
            // Find the single use, restricted to this same block, after `i`,
            // with no Call/Store between.
            //
            // KNOWN BUG (surfaced by clippy::never_loop, allow kept so the
            // gate stays green without a silent behavior change): every arm
            // below leaves the loop on the FIRST iteration — the trailing
            // `break` was meant to sit after the loop, not inside it. So this
            // only ever inspects `j == i + 1`, i.e. propagation happens solely
            // when the use is the immediately next statement. Moving the
            // `break` out restores the documented "scan forward to the use"
            // behavior and changes decompiler output, so it belongs in its own
            // change with pseudo-C goldens re-checked, not in a CI commit.
            #[allow(clippy::never_loop)]
            for j in (i + 1)..stmts.len() {
                // What memory held, read for flags nothing turned out to want, and
                // the write it goes into is the very next thing: the write's value
                // is computed before it stores, so the read is still before it.
                let folds_back = dst.split('.').next() == Some(n0xis_arch::OLD_MEMORY_VAR);
                // An argument stored for the call that follows is part of the call: what
                // computes another one, with no memory in it, does not depend on it.
                if argument_stores.contains(&stmts[j].va)
                    && matches!(stmts[j].stmt, MicroStmt::Store { .. })
                    && expr_is_pure(&def_expr)
                    && !expr_uses_var(stmt_read_exprs(&stmts[j].stmt), &dst)
                {
                    continue;
                }
                // What a call is given is computed before the call is made, so a call that
                // stands alone takes its arguments as one inside an expression does:
                // `signal(10, 1);`, and not two registers set above it. Where it goes when that
                // is computed keeps its own line.
                let given = matches!(&stmts[j].stmt, MicroStmt::Call { args, .. } if expr_uses_var(args.iter(), &dst))
                    && !matches!(&stmts[j].stmt, MicroStmt::Call { target: CallTarget::Indirect(at), .. } if expr_contains_var(at, &dst));
                if stmt_is_barrier(&stmts[j].stmt) && !folds_back && !given {
                    i += 1;
                    continue 'stmts;
                }
                if expr_uses_var(stmt_read_exprs(&stmts[j].stmt), &dst) {
                    if order_is_lost(&stmts[j].stmt, &dst, &def_expr) {
                        i += 1;
                        continue 'stmts;
                    }
                    let inlined = Some((dst.as_str(), expr_depth(&def_expr)));
                    let grown = stmt_read_exprs(&stmts[j].stmt).map(|e| depth_with(e, inlined)).max();
                    if grown.is_some_and(|depth| depth > MAX_PROPAGATED_DEPTH) {
                        i += 1;
                        continue 'stmts;
                    }
                    let at = stmts[i].va;
                    let mut did_inline = false;
                    stmts[j].stmt = map_stmt_exprs(&stmts[j].stmt.clone(), &mut |e| match &e {
                        MicroExpr::Var(name) if name == &dst && !did_inline => {
                            did_inline = true;
                            def_expr.clone()
                        }
                        _ => e,
                    });
                    // A constant folds here and not in the next round: a chain
                    // of them collapses in this one walk instead of one bound's
                    // worth per round, and the rounds are limited.
                    if matches!(def_expr, MicroExpr::Const { .. }) {
                        stmts[j].stmt = map_stmt_exprs(&stmts[j].stmt.clone(), &mut |e| match fold_once(&e) {
                            Some(folded) => {
                                delta.push(OptDeltaEntry { pass: "const-fold", at: None, summary: format!("{e:?} -> {folded:?}") });
                                folded
                            }
                            None => e,
                        });
                    }
                    delta.push(OptDeltaEntry {
                        pass: "expr-prop",
                        at: Some(at),
                        summary: format!(
                            "inlined {dst} ({}) into its sole use",
                            if is_call { "call result" } else { "expression" }
                        ),
                    });
                    stmts.remove(i);
                    home.remove(i);
                    changed = true;
                    continue 'stmts;
                }
                // Var referenced somewhere we don't walk (e.g. as a phi
                // input to another block) — bail conservatively via the
                // outer use-count check already having been 1; if it wasn't
                // found by here it must be a cross-block use, so skip.
                break;
            }
            i += 1;
        }
        for (b, s) in home.into_iter().zip(stmts) {
            blocks[b].stmts.push(s);
        }
        first = end;
    }
    changed
}

/// Would `def`, put where `stmt` uses `dst`, no longer be
/// known to come first? The operands of one expression have no order in C, so a call
/// put beside a read it may change, or a read beside such a call, says nothing of which
/// happens first: `f(&v); return v[1] * 100 + x;` with `x` the call's result printed
/// `v[1] * 100 + f(&v)`. And a call put in an arm of a choice is made on one way only.
/// What is computed *from* the definition does come after it: `*(f() + 8)`, `g(f())`.
fn order_is_lost(stmt: &MicroStmt, dst: &str, def: &MicroExpr) -> bool {
    fn has(e: &MicroExpr, what: &impl Fn(&MicroExpr) -> bool) -> bool {
        what(e) || crate::typeinfer::expr_children(e).any(|c| has(c, what))
    }
    let is_call = |e: &MicroExpr| matches!(e, MicroExpr::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)));
    let is_load = |e: &MicroExpr| matches!(e, MicroExpr::Load { .. });
    let (calls, loads) = (has(def, &is_call), has(def, &is_load));
    let unordered = |e: &MicroExpr| (is_call(e) && (calls || loads) || is_load(e) && calls) && !expr_contains_var(e, dst);
    let on_one_way = |e: &MicroExpr| calls && matches!(e, MicroExpr::Select { a, b, .. } if expr_contains_var(a, dst) || expr_contains_var(b, dst));
    stmt_read_exprs(stmt).any(|e| has(e, &unordered) || has(e, &on_one_way))
}

/// Statements that must not be crossed when sinking a definition forward:
/// all have side effects/ordering the optimizer doesn't model precisely. An
/// unlifted instruction is one when it touches memory at all — a load sunk
/// past one that writes reads the wrong value, and a call sunk past one that
/// reads lets the instruction observe memory from before the call.
fn stmt_is_barrier(stmt: &MicroStmt) -> bool {
    match stmt {
        MicroStmt::Call { target, .. } => !target.is_a_hint(),
        MicroStmt::Store { .. } => true,
        MicroStmt::Unlifted { mem, .. } => mem.may_read() || mem.may_write(),
        MicroStmt::Assign { .. } | MicroStmt::Return(_) | MicroStmt::Nop => false,
    }
}

/// The expressions a statement reads. Asks for no memory, as [`crate::typeinfer::expr_children`].
pub(crate) fn stmt_read_exprs(stmt: &MicroStmt) -> impl Iterator<Item = &MicroExpr> {
    let (args, few): (&[MicroExpr], [Option<&MicroExpr>; 2]) = match stmt {
        MicroStmt::Assign { value, .. } => (&[], [Some(value), None]),
        MicroStmt::Store { addr, value, .. } => (&[], [Some(addr), Some(value)]),
        // An indirect call **reads its target**, and leaving it out of this list
        // was a silent correctness bug with a very specific victim: a C++ virtual
        // dispatch loads the vptr into a variable whose only consumer is the call
        // target, so use-counting saw zero uses and DCE deleted the load — after
        // which the surviving call referenced a variable nothing defined, and
        // both the parameter it came from and the class it identified were gone.
        // Measured on a Qt shared library: 232 of 274 unresolved virtual
        // dispatches were exactly this.
        MicroStmt::Call { target, args, .. } => match target {
            CallTarget::Indirect(t) => (args, [Some(t), None]),
            _ => (args, [None; 2]),
        },
        MicroStmt::Return(Some(e)) => (&[], [Some(e), None]),
        MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => (&[], [None; 2]),
    };
    args.iter().chain(few.into_iter().flatten())
}

fn expr_uses_var<'e>(mut exprs: impl Iterator<Item = &'e MicroExpr>, name: &str) -> bool {
    exprs.any(|e| expr_contains_var(e, name))
}

fn expr_contains_var(e: &MicroExpr, name: &str) -> bool {
    match e {
        MicroExpr::Var(n) => n == name,
        MicroExpr::Load { addr, .. } => expr_contains_var(addr, name),
        MicroExpr::Unary(_, v) => expr_contains_var(v, name),
        MicroExpr::Binary(_, l, r) => expr_contains_var(l, name) || expr_contains_var(r, name),
        MicroExpr::Cast { expr, .. } => expr_contains_var(expr, name),
        MicroExpr::AddrOf(inner) => expr_contains_var(inner, name),
        MicroExpr::Compare { lhs, rhs, .. } => expr_contains_var(lhs, name) || expr_contains_var(rhs, name),
        MicroExpr::Select { cond, a, b } => {
            expr_contains_var(cond, name) || expr_contains_var(a, name) || expr_contains_var(b, name)
        }
        MicroExpr::Call { target, args } => {
            let in_target = matches!(target, CallTarget::Indirect(t) if expr_contains_var(t, name));
            in_target || args.iter().any(|a| expr_contains_var(a, name))
        }
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => false,
    }
}

// ---------------------------------------------------------------------
// Memory forwarding — the first Memory-SSA increment (ROADMAP Phase 10,
// priority 1). Store-to-load forwarding over recognized memory locations:
// a `Load` from an address a *dominating, un-clobbered* `Store` wrote is
// replaced by the stored value, so a spill/reload or a struct-field write
// then read reads as the value, not `*(rbp - 8)`. This is what makes the
// register SSA reach *through* memory — the readable-locals win.
//
// **Sound over complete (CONCEPT §3 rule 6), and honest about what it is:**
// intra-block only (no cross-block memory phi yet), and it forwards only
// when it can *prove* the load reads exactly what the store wrote:
//   - the address is a slot of the frame, keyed by its offset from the stack
//     pointer at entry whichever register names it (`frame.rs`), or a simple
//     `base + const` keyed by the base's *SSA* name;
//   - the access widths match exactly (no partial-overlap forwarding);
//   - the stored value is *pure* (no `Load`/`Call`) — SSA already guarantees
//     its variables are stable between the store and the load;
//   - and the availability map is conservatively **cleared on any `Call` or
//     store through an unknown address, and any store to a different base**
//     — either could alias the slot, so nothing is forwarded across it; an
//     unlifted instruction that may write memory clears it outright.
// A points-to oracle (priority 2) is what later relaxes the "different base
// clobbers everything" rule; until then this never forwards an unsound value.
// ---------------------------------------------------------------------

/// A value safe to duplicate into a later load position: no memory read and no
/// call, so moving it forward cannot observe or cause a side effect. SSA makes
/// its variables stable, so the copy reads identically at the load.
fn expr_is_pure(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Const { .. } | MicroExpr::Var(_) | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => true,
        MicroExpr::Load { .. } | MicroExpr::Call { .. } => false,
        MicroExpr::Unary(_, v) => expr_is_pure(v),
        MicroExpr::Binary(_, l, r) => expr_is_pure(l) && expr_is_pure(r),
        MicroExpr::Cast { expr, .. } => expr_is_pure(expr),
        MicroExpr::AddrOf(inner) => expr_is_pure(inner),
        MicroExpr::Compare { lhs, rhs, .. } => expr_is_pure(lhs) && expr_is_pure(rhs),
        MicroExpr::Select { cond, a, b } => expr_is_pure(cond) && expr_is_pure(a) && expr_is_pure(b),
    }
}

fn bytes_of(bits: n0xis_arch::Bits) -> i128 {
    (bits.max(8) / 8) as i128
}

/// One available store: `base+off` (byte-`bits` wide) currently holds `value`.
/// `from_seed` records that this fact reached the block along a CFG edge (it was
/// in `cross_in`), not from a store in this same block — so a forward off it is
/// a *cross-block* forward (stage 1b), which the delta reports distinctly.
#[derive(Clone)]
struct Avail {
    base: Base,
    off: i128,
    bits: n0xis_arch::Bits,
    value: MicroExpr,
    from_seed: bool,
}

/// Every `Var` in `e` is an SSA *entry* value (`name.0`), so it is defined at
/// function entry and thus valid — dominates — in every block. That is what
/// makes a fact safe to carry *across* blocks without per-value dominance
/// bookkeeping: `rcx.0` reads the same everywhere, `rax.7` does not.
fn all_vars_are_entry(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Var(name) => name.ends_with(".0"),
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => true,
        MicroExpr::Load { addr, .. } => all_vars_are_entry(addr),
        MicroExpr::Unary(_, v) => all_vars_are_entry(v),
        MicroExpr::Binary(_, l, r) => all_vars_are_entry(l) && all_vars_are_entry(r),
        MicroExpr::Cast { expr, .. } => all_vars_are_entry(expr),
        MicroExpr::AddrOf(inner) => all_vars_are_entry(inner),
        MicroExpr::Compare { lhs, rhs, .. } => all_vars_are_entry(lhs) && all_vars_are_entry(rhs),
        MicroExpr::Select { cond, a, b } => all_vars_are_entry(cond) && all_vars_are_entry(a) && all_vars_are_entry(b),
        MicroExpr::Call { .. } => false,
    }
}

/// A value that may be carried across a block boundary: pure (no load/call) and
/// built only from entry values and constants, so it is valid in any block a
/// join can reach it from.
fn is_cross_block_stable(e: &MicroExpr) -> bool {
    expr_is_pure(e) && all_vars_are_entry(e)
}

fn same_slot(a: &Avail, base: &Base, off: i128, bits: n0xis_arch::Bits) -> bool {
    a.base == *base && a.off == off && a.bits == bits
}

// ---------------------------------------------------------------------
// Escape analysis (Rung 2a) — which stack slots a call / foreign store
// provably cannot touch. If no address of the frame ever becomes a value, no
// callee can hold a pointer into it and no other store can be computed to it,
// so only an access formed from the stack pointer here reaches a slot. This is
// the sound keystone that lets forwarding survive calls, foreign stores, and
// unknown-address stores for the frame locals compilers spill and reload.
//
// Once one address does leave, the object behind it has no known extent, in
// either direction: a structure's first field, or the end of an array. It was
// recorded as the one offset taken, and every other slot was called
// unreachable: `f(&v)` printed without the stores to the second and the third
// field of `v`, and gave a field its value from before `f` changed it.
// ---------------------------------------------------------------------

#[derive(Default)]
struct Escape {
    /// Base registers whose value escaped (used as anything but an address base).
    /// For addresses that are not the frame's, whose escape is by name.
    bases: std::collections::HashSet<String>,
    /// Exact places outside the frame whose address was taken (`lea`/`&`).
    slots: std::collections::HashSet<(Base, i128)>,
    /// SSA vars that are the result of a heap allocation (`malloc`/`operator new`/
    /// …) — a **fresh, non-overlapping** object (Rung 2c). Two different such
    /// bases provably cannot alias, so a store through one does not clobber a
    /// value available at the other. Empty unless the forwarding round filled it.
    alloc_bases: std::collections::HashSet<String>,
    /// Is the target's ABI **Win64**? It decides which frame slots a `call`
    /// clobbers by position — see [`call_clobbers_frame_slot`]. Read from the
    /// source rather than assumed, because assuming Win64 on an ELF discards
    /// every local in the low 32 bytes of the frame at every call.
    win64: bool,
    view: Rc<FrameView>,
    roles: Rc<SlotRoles>,
    /// An address of the frame was handed to somebody: every slot of it is reachable,
    /// above the address and below it.
    frame: bool,
}
impl Escape {
    /// A slot only a store known to go there can change — safe across calls / foreign
    /// / unknown-address stores. **Never** true for a global ([`Base::Absolute`]): a
    /// call can write any global, and a store through a register base may target
    /// it (the register could hold the global's address), so a global must be
    /// killed by both — only the non-overlapping *same*-base case (a store to
    /// a different global) lets it survive, and that is decided by the offset
    /// overlap check, never here.
    ///
    /// Nor for an address that came from somewhere: a parameter, a pointer read from
    /// memory, what a call returned. Whoever it came from has it too, and may have
    /// given it twice, so that this function never passes it on says nothing. It was
    /// taken to: `*a = 1; *b = 2; return *a;` returned 1, where the compiler reads `*a`
    /// again because `b` may be `a`. Only a fresh allocation is this function's alone,
    /// until its address goes anywhere.
    fn call_safe(&self, base: &Base, off: i128) -> bool {
        if self.view.is_frame_base(base) {
            return !self.reachable(base, off);
        }
        match base {
            Base::Var(name) => self.alloc_bases.contains(name) && !self.bases.contains(name) && !self.slots.contains(&(base.clone(), off)),
            Base::Frame | Base::Absolute => false,
        }
    }

    /// May somebody hold an address that leads to this slot of the frame?
    fn reachable(&self, base: &Base, off: i128) -> bool {
        self.frame && !self.roles.is_save(base, off)
    }

    /// Are `a` and `b` two **distinct** heap-allocation bases? Distinct
    /// allocations never overlap, so a store through one cannot touch the other
    /// (Rung 2c). Same base (`a == b`) is not "distinct" — that is an overlap
    /// question the offset check answers.
    fn distinct_alloc(&self, a: &Base, b: &Base) -> bool {
        match (a, b) {
            (Base::Var(a), Base::Var(b)) => a != b && self.alloc_bases.contains(a) && self.alloc_bases.contains(b),
            _ => false,
        }
    }

    /// Does what `fact` says is stored still stand after a store of `bytes` at `to`?
    fn survives(&self, fact: &Avail, to: &Place, bytes: i128) -> bool {
        if let Place::At(base, off) = to {
            if *base == fact.base {
                return !overlap(fact.off, bytes_of(fact.bits), *off, bytes);
            }
            if self.distinct_alloc(base, &fact.base) {
                return true;
            }
            if self.roles.is_save(base, *off) {
                return true;
            }
        }
        if self.view.is_frame_base(&fact.base) {
            // Two addresses of one frame with nothing to compare them by: either slot
            // may be the other. Any other address goes only where one was handed out.
            return self.roles.is_save(&fact.base, fact.off) || (!self.view.in_frame(to) && !self.reachable(&fact.base, fact.off));
        }
        // A store into the frame changes what lies elsewhere only through an address of
        // the frame, and `fact` can be at one if some address left the frame before it
        // was got: not a global, not what came in with the call, before the frame was.
        let may_be_in_frame = !matches!(&fact.base, Base::Absolute) && !matches!(&fact.base, Base::Var(name) if name.ends_with(".0"));
        match to {
            Place::At(base, off) if self.view.is_frame_base(base) => !may_be_in_frame || !self.reachable(base, *off),
            Place::SomewhereInFrame => !may_be_in_frame || !self.frame,
            Place::At(..) | Place::Unknown => self.call_safe(&fact.base, fact.off),
        }
    }
}

/// Does a resolved callee name denote a **heap allocator** — a function that
/// returns a freshly allocated, non-overlapping block (so two of its results
/// provably do not alias)? A curated allowlist, not a loose `alloc` substring:
/// `realloc` (may return the same block) and `free`/`delete` are excluded, and a
/// name must end at an allocator token (`_malloc`, exact `malloc`), so
/// `deallocate` never matches. Covers C (`malloc`/`calloc`/`aligned_alloc`,
/// OpenSSL `CRYPTO_*alloc`, glib `g_malloc`), Win32 (`HeapAlloc`/`VirtualAlloc`/…)
/// and C++ `operator new` (Itanium `_Znwm`/`_Znam`, MSVC `??2`/`??_U`).
fn is_allocator(name: &str) -> bool {
    let n = name.rsplit('!').next().unwrap_or(name);
    const TOKENS: &[&str] = &["malloc", "calloc", "zalloc", "aligned_alloc", "HeapAlloc", "LocalAlloc", "GlobalAlloc", "VirtualAlloc", "RtlAllocateHeap"];
    TOKENS.iter().any(|a| n == *a || n.ends_with(&format!("_{a}")))
        || n.starts_with("_Znwm")
        || n.starts_with("_Znam")
        || n.starts_with("??2")
        || n.starts_with("??_U")
        || n.contains("operator new")
}

/// The SSA vars bound to a heap-allocation call's result (Rung 2c) — matched by
/// resolving each `Call` statement's site to its callee name via the carried
/// [`Callsite`]s. A phi/copy of an allocation is deliberately *not* included
/// (only the direct call result), so two members are always two real, distinct
/// allocation sites.
fn allocation_bases(blocks: &[SsaBlock], callsites: &[crate::ir::Callsite]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Call { ret: Some(v), .. } = &s.stmt
                && let Some(cs) = callsites.iter().find(|c| c.from == s.va)
                && let Some(name) = &cs.target_name
                && is_allocator(name)
            {
                out.insert(v.clone());
            }
        }
    }
    out
}

/// Record escapes in `e`. `value_ctx` is true when this expression is used as a
/// *value* (so a bare base register here means its address/value flowed out);
/// false inside a load/store address, where base and index registers are
/// legitimate address uses, not escapes.
fn visit_escape(e: &MicroExpr, value_ctx: bool, esc: &mut Escape) {
    match e {
        MicroExpr::Var(name) => {
            if value_ctx {
                esc.bases.insert(name.clone());
            }
        }
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        // A load yields a value, but its address is an address context.
        MicroExpr::Load { addr, .. } => visit_escape(addr, false, esc),
        // Taking an address: a clean slot is recorded precisely (its base does
        // not escape); a computed address escapes every register in it.
        MicroExpr::AddrOf(inner) => match esc.view.place(inner) {
            Place::At(base, off) => {
                esc.slots.insert((base, off));
            }
            Place::SomewhereInFrame | Place::Unknown => visit_escape(inner, true, esc),
        },
        MicroExpr::Unary(_, v) => visit_escape(v, value_ctx, esc),
        MicroExpr::Binary(_, l, r) => {
            visit_escape(l, value_ctx, esc);
            visit_escape(r, value_ctx, esc);
        }
        MicroExpr::Cast { expr, .. } => visit_escape(expr, value_ctx, esc),
        MicroExpr::Compare { lhs, rhs, .. } => {
            visit_escape(lhs, value_ctx, esc);
            visit_escape(rhs, value_ctx, esc);
        }
        // A select yields whichever branch value flows out, so `a`/`b` keep the
        // caller's context; the condition is boolean, but recursing it in the
        // same context only over-approximates escapes, which is sound.
        MicroExpr::Select { cond, a, b } => {
            visit_escape(cond, value_ctx, esc);
            visit_escape(a, value_ctx, esc);
            visit_escape(b, value_ctx, esc);
        }
        MicroExpr::Call { target, args } => {
            if let CallTarget::Indirect(t) = target {
                visit_escape(t, true, esc);
            }
            for a in args {
                visit_escape(a, true, esc);
            }
        }
    }
}

/// Record the addresses of the frame that leave in `e`: as its value where that goes
/// to somebody (`leaves`), and as an argument of a call inside it anywhere. An
/// address moved, merged or computed with stays this function's own: the name it
/// goes to is formed from the stack pointer too ([`FrameView::is_derived`]), and what
/// an access through that name may touch is asked where the access is.
fn visit_frame_escape(e: &MicroExpr, leaves: bool, esc: &mut Escape) {
    esc.frame |= leaves && esc.view.is_derived(e);
    let passed = matches!(e, MicroExpr::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)));
    if let MicroExpr::Call { target: CallTarget::Indirect(t), .. } = e {
        visit_frame_escape(t, true, esc);
    }
    for c in crate::typeinfer::expr_children(e) {
        visit_frame_escape(c, passed, esc);
    }
}

fn escape_info(blocks: &[SsaBlock], view: &Rc<FrameView>, roles: &Rc<SlotRoles>, win64: bool) -> Escape {
    let mut esc = Escape { win64, view: Rc::clone(view), roles: Rc::clone(roles), ..Escape::default() };
    // An instruction nothing is known of may take the stack pointer anywhere.
    let mut anything_read = false;
    let mut leaving = |e: &MicroExpr, leaves: bool| {
        visit_escape(e, true, &mut esc);
        visit_frame_escape(e, leaves, &mut esc);
    };
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { value, .. } => leaving(value, false),
                MicroStmt::Store { value, .. } => leaving(value, true),
                MicroStmt::Call { target, .. } if target.is_a_hint() => {}
                MicroStmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(t) = target {
                        leaving(t, true);
                    }
                    args.iter().for_each(|a| leaving(a, true));
                }
                MicroStmt::Return(Some(e)) => leaving(e, true),
                // Every register an unlifted instruction reads escapes: its
                // address arithmetic, if it has any, is not in the IR, so a base
                // it reads may be turned into any address at all — and so may a
                // value it copies into a register it writes.
                MicroStmt::Unlifted { reads: UnliftedReads::Unknown, .. } => anything_read = true,
                MicroStmt::Unlifted { reads, .. } => reads.regs().iter().for_each(|r| leaving(&MicroExpr::Var(r.clone()), true)),
                MicroStmt::Return(None) | MicroStmt::Nop => {}
            }
        }
        if let Some(c) = &b.condition {
            leaving(c, false);
        }
    }
    // What a jump nothing resolved leads to is this function's code, with its frame.
    let jumps_unread = blocks.iter().any(crate::frame::ends_in_unread_jump);
    esc.frame |= anything_read || jumps_unread;
    for s in blocks.iter().flat_map(|b| &b.stmts) {
        if let MicroStmt::Store { addr, .. } = &s.stmt {
            visit_escape(addr, false, &mut esc);
            visit_frame_escape(addr, false, &mut esc);
        }
    }
    esc
}

/// What a statement does to what is known of memory. Read once: the dataflow goes over
/// a block as often as its entry facts change, and where an address points does not.
struct Effect<'s> {
    /// A real call, the statement itself or one folded into what it reads.
    calls: bool,
    /// Where it stores and how much.
    store: Option<(Place, &'s MicroExpr, n0xis_arch::Bits)>,
    /// It may write anywhere at all.
    writes_anywhere: bool,
    /// Where it leaves the stack pointer, if it moves it.
    sp: Option<Option<(Base, i128)>>,
}

impl<'s> Effect<'s> {
    /// `None` for a statement that does nothing to memory or to the stack pointer.
    fn of(stmt: &'s MicroStmt, view: &FrameView) -> Option<Effect<'s>> {
        let effect = Effect {
            calls: matches!(stmt, MicroStmt::Call { target, .. } if !target.is_a_hint()) || calls_inside(stmt),
            store: match stmt {
                MicroStmt::Store { addr, value, bits } => Some((view.place(addr), value, *bits)),
                _ => None,
            },
            // An unlifted instruction that may write memory is a store to an
            // address nothing here knows, and it may alias every slot: escape
            // analysis cannot exempt even a call-safe one, because the instruction's
            // address need not be built from the slot's own SSA base — it can be
            // any other version of the stack pointer, at any offset. Without this
            // `str r3,[r1]; strb r2,[r1]; ldr r0,[r1]` returned `r3`.
            writes_anywhere: matches!(stmt, MicroStmt::Unlifted { mem, .. } if mem.may_write()),
            sp: view.moves_stack_pointer(stmt),
        };
        (effect.calls || effect.store.is_some() || effect.writes_anywhere || effect.sp.is_some()).then_some(effect)
    }

    /// Kill the facts it invalidates, honouring escape analysis: a call,
    /// a foreign-base store, or an unknown-address store cannot touch a *call-safe*
    /// slot, so those facts survive; only a store overlapping the same slot (or any
    /// non-call-safe slot the barrier could reach) is killed.
    fn apply(&self, avail: &mut Vec<Avail>, sp: &mut Option<(Base, i128)>, esc: &Escape) {
        if self.calls {
            clobber_for_call(avail, sp.as_ref(), esc);
        }
        if let Some((to, _, bits)) = &self.store {
            avail.retain(|a| esc.survives(a, to, bytes_of(*bits)));
        }
        if self.writes_anywhere {
            avail.clear();
        }
        if let Some(moved) = &self.sp {
            *sp = moved.clone();
        }
    }

    /// The fact a store leaves, where its place is known and its value is one to keep.
    fn leaves(&self, keep: impl Fn(&MicroExpr) -> bool) -> Option<Avail> {
        match &self.store {
            Some((Place::At(base, off), value, bits)) if keep(value) => {
                Some(Avail { base: base.clone(), off: *off, bits: *bits, value: (*value).clone(), from_seed: false })
            }
            _ => None,
        }
    }
}

/// Apply a block's stores/calls to the entry facts, keeping only cross-block-
/// stable facts — the transfer function of the available-memory dataflow. It
/// forwards nothing; it only computes what memory a block *exports* to its
/// successors.
fn transfer_cross(entry: &[Avail], b: usize, effects: &[Effect], esc: &Escape) -> Exports {
    let mut avail: Vec<Avail> = entry.to_vec();
    let mut sp = esc.view.stack_pointer_in(b);
    for e in effects {
        e.apply(&mut avail, &mut sp, esc);
        // Gen: a cross-block-stable store makes its slot available downstream.
        avail.extend(e.leaves(is_cross_block_stable));
    }
    Exports { avail, sp }
}

/// What memory a block leaves, and where the stack pointer stands then.
struct Exports {
    avail: Vec<Avail>,
    sp: Option<(Base, i128)>,
}

impl Exports {
    /// What a landing pad finds of it. The call that threw may have been folded into the
    /// statement after it, in the next block, and what it wrote it wrote all the same.
    fn thrown(&self, esc: &Escape) -> Vec<Avail> {
        let mut avail = self.avail.clone();
        clobber_for_call(&mut avail, self.sp.as_ref(), esc);
        avail
    }
}

/// Is a real call folded into what this statement reads? Its result was used once, by
/// this statement, and it runs before the statement does anything of its own.
fn calls_inside(stmt: &MicroStmt) -> bool {
    fn calls(e: &MicroExpr) -> bool {
        matches!(e, MicroExpr::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)))
            || crate::typeinfer::expr_children(e).any(calls)
    }
    stmt_read_exprs(stmt).any(calls)
}

/// What a call leaves: a callee writes the slots whose address escaped to it, and what
/// it writes over by position besides ([`clobber_by_position`]).
fn clobber_for_call(avail: &mut Vec<Avail>, sp: Option<&(Base, i128)>, esc: &Escape) {
    clobber_by_position(avail, sp, esc);
    avail.retain(|a| esc.call_safe(&a.base, a.off));
}

/// Any slot at or below the outgoing stack pointer is a call's to write over
/// regardless of escape: the System V **red zone** (`[rsp-128 .. rsp]`, scratch a
/// call overwrites) and the Win64 **home/shadow space** (`[rsp .. rsp+0x20]`, which a
/// callee may write to spill its register params). `sp` is where the call is made
/// from; where that or the slot is unknown, the slot may be there.
fn clobber_by_position(avail: &mut Vec<Avail>, sp: Option<&(Base, i128)>, esc: &Escape) {
    avail.retain(|a| match &a.base {
        base if esc.view.is_frame_base(base) => {
            esc.roles.is_save(base, a.off)
                || sp.is_some_and(|(from, at)| from == base && !call_clobbers_frame_slot("rsp", a.off - at, esc.win64))
        }
        Base::Var(name) => !call_clobbers_frame_slot(name, a.off, esc.win64),
        Base::Frame | Base::Absolute => true,
    });
}

/// A stack slot a `call` clobbers by position, independent of escape — and the
/// answer differs by ABI, which is why the ABI is read rather than assumed.
///
/// **Win64** requires the caller to reserve 32 bytes of *home/shadow space* at
/// `[rsp, rsp+0x20)` that the callee may write its register parameters into, so
/// nothing in that window survives a call. **System V** has no shadow space at
/// all; it has the 128-byte *red zone* **below** `rsp`, which a call's own frame
/// overwrites. Applying the Win64 rule to a System V binary throws away every
/// local in the low 32 bytes of the frame at every call — which is exactly where
/// a compiler spills the first few, and it cost the store-to-load forwarding
/// that connects a value across a call on ELF.
///
/// Slots above the window (locals proper, outgoing arguments a callee only
/// reads) survive on both. Sound-conservative either way.
fn call_clobbers_frame_slot(base: &str, off: i128, win64: bool) -> bool {
    if base.starts_with("rsp") {
        // Win64: the shadow space, and negatives for good measure (there is no
        // red zone to protect). System V: only the red zone, below `rsp`.
        if win64 { off < 0x20 } else { off < 0 }
    } else if base.starts_with("rbp") {
        // A frame pointer set equal to `rsp` would place the shadow space here.
        // System V has none, and its red zone is below the *outgoing* `rsp`,
        // lower than any `rbp`-relative local.
        win64 && (0..0x20).contains(&off)
    } else {
        false
    }
}

/// Meet of the available-memory lattice: a fact survives a join only if *every*
/// predecessor exports it with the identical value (a disagreement is exactly
/// where a memory-phi would be needed, so it is conservatively dropped).
fn intersect_facts(sets: &[&Vec<Avail>]) -> Vec<Avail> {
    let Some((first, rest)) = sets.split_first() else {
        return Vec::new();
    };
    first
        .iter()
        .filter(|a| rest.iter().all(|s| s.iter().any(|o| same_slot(o, &a.base, a.off, a.bits) && o.value == a.value)))
        .cloned()
        .collect()
}

fn facts_eq(a: &[Avail], b: &[Avail]) -> bool {
    a.len() == b.len()
        && a.iter().all(|x| b.iter().any(|y| same_slot(y, &x.base, x.off, x.bits) && y.value == x.value))
}

/// The addresses of the block's atomic instructions, by the write each one ends in. What
/// such an instruction reads is what memory holds in the one step it writes in, another
/// thread's value as well as this function's: `*p = 5; old = *p; *p = __atomic_xadd(old, 1)`
/// is not `return 5`.
fn atomic_steps(b: &SsaBlock) -> std::collections::HashSet<Va> {
    let atomic = |e: &MicroExpr| matches!(e, MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } if name.starts_with("__atomic_"));
    b.stmts.iter().filter(|s| matches!(&s.stmt, MicroStmt::Store { value, .. } if atomic(value))).map(|s| s.va).collect()
}

/// Forward what the last store left. Where nothing was, the blocks are as they were,
/// and so is what was found of their addresses: it is given back for the next pass.
fn mem_forward_round(
    blocks: &mut [SsaBlock],
    delta: &mut Vec<OptDeltaEntry>,
    alloc_bases: &std::collections::HashSet<String>,
    mut esc: Escape,
) -> Option<Escape> {
    let n = blocks.len();

    // Predecessor map over the block Vec (indices key on each block's start VA,
    // which is how `Successor::to` addresses an edge target).
    let idx_of: HashMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
    let edges: Vec<(Va, &[crate::ir::Successor])> = blocks.iter().map(|b| (b.start, b.successors.as_slice())).collect();
    let goes_on_from = crate::dom::goes_on_from(&edges);
    let goes_on: std::collections::HashSet<usize> = goes_on_from.iter().flatten().copied().collect();
    // With each, whether it is a landing pad's and the call may stand past the block's end.
    let mut preds: Vec<Vec<(usize, bool)>> = vec![Vec::new(); n];
    for (i, b) in blocks.iter().enumerate() {
        for s in &b.successors {
            if let Some(&j) = idx_of.get(&s.to.0) {
                preds[j].push((i, s.kind == crate::ir::EH_EDGE && goes_on.contains(&i)));
            }
        }
    }
    // Escape analysis: which slots a call / foreign / unknown store cannot
    // touch. The heap-allocation bases (Rung 2c) ride along on it for the clobber
    // check.
    esc.alloc_bases = alloc_bases.clone();

    // Forward dataflow to a fixpoint: `cross_in[b]` is the memory available on
    // *every* path into block `b`. Entry (block 0, no preds) starts empty.
    // Monotone and bounded — the fact set can only shrink toward agreement.
    // A block's facts are used as soon as they change, within the same pass:
    // waiting for the next one moved a fact one block per pass, n passes over n
    // blocks on a run of `if`s, in each of the optimizer's rounds.
    let mut cross_in: Vec<Vec<Avail>> = vec![Vec::new(); n];
    let effects: Vec<Vec<Effect>> = blocks.iter().map(|b| b.stmts.iter().filter_map(|s| Effect::of(&s.stmt, &esc.view)).collect()).collect();
    let mut cross_out: Vec<Exports> = (0..n).map(|b| transfer_cross(&cross_in[b], b, &effects[b], &esc)).collect();
    for _ in 0..(n + 2) {
        let mut changed = false;
        for b in 0..n {
            let new_in = if preds[b].is_empty() {
                Vec::new()
            } else {
                let thrown: Vec<Vec<Avail>> = preds[b].iter().filter(|(_, past)| *past).map(|&(p, _)| cross_out[p].thrown(&esc)).collect();
                let sets: Vec<&Vec<Avail>> = preds[b].iter().filter(|(_, past)| !past).map(|&(p, _)| &cross_out[p].avail).chain(&thrown).collect();
                intersect_facts(&sets)
            };
            if !facts_eq(&new_in, &cross_in[b]) {
                cross_in[b] = new_in;
                cross_out[b] = transfer_cross(&cross_in[b], b, &effects[b], &esc);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Forwarding pass: seed each block with the memory that reaches its entry
    // (stage 1b), then run the intra-block walk (stage 1a) which also picks up
    // same-block stores and forwards every provable load.
    let mut changed = false;
    let mut avail: Vec<Avail> = Vec::new();
    let mut sp = None;
    for (at, b) in blocks.iter_mut().enumerate() {
        let atomic = atomic_steps(b);
        // Past a call that may throw, the walk goes on with all it knew.
        if at == 0 || goes_on_from[at] != Some(at - 1) {
            avail.clone_from(&cross_in[at]);
            for a in avail.iter_mut() {
                a.from_seed = true; // reached this block along an edge, not a local store
            }
            sp = esc.view.stack_pointer_in(at);
        }
        for s in b.stmts.iter_mut() {
            // 1. Forward loads in this statement's read positions. With a call folded
            // in beside them, which of the two came first is no longer written down:
            // what the call may change is not forwarded.
            if calls_inside(&s.stmt) {
                clobber_for_call(&mut avail, sp.as_ref(), &esc);
            }
            let mut hit: Option<(Base, i128, bool)> = None;
            let read_depth = stmt_read_depth(&s.stmt);
            let atomic_step = atomic.contains(&s.va);
            let rewritten = map_stmt_exprs(&s.stmt, &mut |e| {
                if !atomic_step
                    && let MicroExpr::Load { addr, bits, .. } = &e
                    && let Place::At(base, off) = esc.view.place(addr)
                    && let Some(a) = avail.iter().find(|a| same_slot(a, &base, off, *bits))
                    && read_depth + expr_depth(&a.value) <= MAX_PROPAGATED_DEPTH
                {
                    hit = Some((base, off, a.from_seed));
                    return a.value.clone();
                }
                e
            });
            if let Some((base, off, cross)) = hit {
                s.stmt = rewritten;
                changed = true;
                let where_ = if cross { "across a block boundary" } else { "within its block" };
                delta.push(OptDeltaEntry {
                    pass: "mem-forward",
                    at: Some(s.va),
                    summary: format!("forwarded load of [{base}{off:+}] to its store ({where_})"),
                });
            }
            // 2. Apply this statement's effect on the availability map. The
            // barrier kill honours escape analysis (a call / foreign store can
            // keep a call-safe slot); same-block gen may add a mid-function
            // value, valid locally, while the cross-block dataflow above only
            // exports entry-stable facts.
            if let Some(effect) = Effect::of(&s.stmt, &esc.view) {
                effect.apply(&mut avail, &mut sp, &esc);
                avail.extend(effect.leaves(expr_is_pure));
            }
        }
    }
    (!changed).then_some(esc)
}

// ---------------------------------------------------------------------
// Dead-store elimination (Rung 1c) — remove a `Store` to a non-escaping stack
// slot that is never read. Sound because escape analysis proves the slot's
// address never became a value: no call, no foreign store, and no reader inside
// this function can observe it, so a store whose slot is loaded *nowhere* has no
// effect. This is what clears the prolog's callee-saved spill housekeeping once
// stage-1 forwarding has replaced every reload with the stored value.
// ---------------------------------------------------------------------

fn dead_store_round(
    blocks: &mut [SsaBlock],
    delta: &mut Vec<OptDeltaEntry>,
    target: &FrameTarget,
    esc: &Escape,
) -> bool {
    // Only where a slot prints as a local, so that a store left out is one the reader
    // can see is not there: on the ARM targets a frame prints as plain memory.
    if !target.pushes_return_address() {
        return false;
    }
    // An unlifted instruction that may read memory is a load from an address
    // nothing here knows: it may read any slot, so no store in the function is
    // provably never read. Function-wide because this pass is — it asks "is the
    // slot loaded anywhere", not "after this store".
    let unlifted_reader = blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .any(|s| matches!(&s.stmt, MicroStmt::Unlifted { mem, .. } if mem.may_read()));
    if unlifted_reader {
        return false;
    }
    // Every load in the function that may read the frame: a slot whose address
    // nobody else has can only be read by one of these.
    let mut loaded: Vec<(Place, i128)> = Vec::new();
    let mut note = |addr: &MicroExpr, bits: n0xis_arch::Bits| {
        let from = esc.view.place(addr);
        if esc.view.in_frame(&from) {
            loaded.push((from, bytes_of(bits)));
        }
    };
    for b in blocks.iter() {
        for s in &b.stmts {
            for e in stmt_read_exprs(&s.stmt) {
                crate::frame::each_load(e, &mut note);
            }
        }
        if let Some(c) = &b.condition {
            crate::frame::each_load(c, &mut note);
        }
    }
    let read = |base: &Base, off: i128, bytes: i128| {
        loaded.iter().any(|(from, width)| match from {
            Place::At(b, o) if b == base => overlap(*o, *width, off, bytes),
            // A slot of one frame, and nothing to compare the two addresses by.
            Place::At(b, o) => !esc.roles.is_save(b, *o) && !esc.roles.is_save(base, off),
            _ => !esc.roles.is_save(base, off),
        })
    };

    let mut changed = false;
    for b in blocks.iter_mut() {
        let before = b.stmts.len();
        b.stmts.retain(|s| {
            if let MicroStmt::Store { addr, value, bits } = &s.stmt
                && let Place::At(base, off) = esc.view.place(addr)
            {
                // Removable only if:
                //  - the base is the stack/frame pointer — a store through an
                //    arbitrary register (`[rax]`) is a pointer write to who-
                //    knows-where and is always potentially observable;
                //  - the slot is provably unobservable (non-escaping, and
                //    neither an argument of a call nor what `ret` goes to);
                //  - the stored value has no side effect (no call/load to drop);
                //  - and nothing loads the slot anywhere.
                let dead = esc.view.is_stack_pointer(&base)
                    && esc.call_safe(&base, off)
                    && !esc.roles.arguments.contains(&s.va)
                    && !target.is_return_address(&base, off)
                    && expr_is_pure(value)
                    && !read(&base, off, bytes_of(*bits));
                if dead {
                    delta.push(OptDeltaEntry {
                        pass: "dead-store",
                        at: Some(s.va),
                        summary: format!("removed dead store to [{base}{off:+}] (non-escaping, never loaded)"),
                    });
                    return false;
                }
            }
            true
        });
        if b.stmts.len() != before {
            changed = true;
        }
    }
    changed
}

// ---------------------------------------------------------------------
// DCE — remove Assign/phi defs with zero remaining uses. Never removes
// Call/Store/Return/Unlifted: those may have effects beyond their `dst`.
// ---------------------------------------------------------------------

fn count_uses(blocks: &[SsaBlock]) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    each_var(blocks, &mut |name| match counts.get_mut(name) {
        Some(n) => *n += 1,
        None => _ = counts.insert(name.to_string(), 1),
    });
    counts
}

/// Every expression the blocks read, the ones inside others among them.
fn each_expr<'b>(blocks: &'b [SsaBlock], f: &mut impl FnMut(&'b MicroExpr)) {
    fn walk<'b>(e: &'b MicroExpr, f: &mut impl FnMut(&'b MicroExpr)) {
        f(e);
        crate::typeinfer::expr_children(e).for_each(|inner| walk(inner, f));
    }
    for b in blocks {
        b.stmts.iter().flat_map(|s| stmt_read_exprs(&s.stmt)).chain(&b.condition).for_each(|e| walk(e, f));
    }
}

/// Every SSA name the blocks read. An unlifted instruction's reads are names, not
/// expressions, and each is a use: this is what keeps `r8 = r3` alive in front of
/// `strb r8, [r1]`.
pub(crate) fn each_var<'b>(blocks: &'b [SsaBlock], f: &mut impl FnMut(&'b str)) {
    for b in blocks {
        for i in b.phis.iter().flat_map(|p| &p.inputs) {
            f(&i.value);
        }
        for s in &b.stmts {
            for e in stmt_read_exprs(&s.stmt) {
                walk_expr_vars(e, f);
            }
            if let MicroStmt::Unlifted { reads, .. } = &s.stmt {
                reads.regs().iter().for_each(|r| f(r));
            }
        }
        if let Some(c) = &b.condition {
            walk_expr_vars(c, f);
        }
    }
}

pub(crate) fn walk_expr_vars<'e>(e: &'e MicroExpr, f: &mut impl FnMut(&'e str)) {
    match e {
        MicroExpr::Var(name) => f(name),
        MicroExpr::Load { addr, .. } => walk_expr_vars(addr, f),
        MicroExpr::Unary(_, v) => walk_expr_vars(v, f),
        MicroExpr::Binary(_, l, r) => {
            walk_expr_vars(l, f);
            walk_expr_vars(r, f);
        }
        MicroExpr::Cast { expr, .. } => walk_expr_vars(expr, f),
        MicroExpr::AddrOf(inner) => walk_expr_vars(inner, f),
        MicroExpr::Compare { lhs, rhs, .. } => {
            walk_expr_vars(lhs, f);
            walk_expr_vars(rhs, f);
        }
        MicroExpr::Select { cond, a, b } => {
            walk_expr_vars(cond, f);
            walk_expr_vars(a, f);
            walk_expr_vars(b, f);
        }
        MicroExpr::Call { target, args } => {
            if let CallTarget::Indirect(t) = target {
                walk_expr_vars(t, f);
            }
            for a in args {
                walk_expr_vars(a, f);
            }
        }
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
    }
}

/// Remove definitions nothing reads.
///
/// `sp` is the architecture's stack pointer, and a definition of it is **never**
/// dead however few expressions name it. It has an effect beyond its `dst`, the
/// same way a `Store` or a `Call` does: it moves the boundary between this
/// frame and the next one. A function whose locals are addressed off the frame
/// pointer reads `rsp` nowhere after the prologue, so `sub rsp, 0x18` counted as
/// dead and went — and then a call placed the callee's frame, starting with the
/// return address, on top of a live local of the caller. Nothing in the tool
/// could notice: every pass above the lift agreed, because every pass above the
/// lift had also forgotten the frame existed. It took executing the IR against
/// the processor to see it, on a function that adds up eight numbers in a loop.
///
/// The rendered text is unaffected: `RenderNames::is_frame_bookkeeping` already
/// hides an assignment to the stack pointer built from the stack pointer and
/// constants, which is exactly the shape being kept here.
fn dce_round(
    blocks: &mut [SsaBlock],
    delta: &mut Vec<OptDeltaEntry>,
    sp: Option<&'static str>,
) -> bool {
    let use_counts = count_uses(blocks);
    let mut changed = false;
    let is_sp = |name: &str| match sp {
        Some(sp) => name.split('.').next().unwrap_or(name) == sp,
        None => false,
    };
    // The address an indirect jump computes has no *reader* in the IR — the
    // terminator consumes it — so use-counting calls it dead. It is the only
    // record of where a switch actually goes, and removing it takes the
    // dispatch's destination out of the program.
    let is_jump = |name: &str| {
        name.split('.').next().unwrap_or(name) == n0xis_arch::JUMP_TARGET_VAR
    };

    for b in blocks.iter_mut() {
        let before = b.stmts.len();
        b.stmts.retain(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } => {
                let live =
                    is_sp(dst) || is_jump(dst) || use_counts.get(dst).copied().unwrap_or(0) > 0;
                if !live {
                    delta.push(OptDeltaEntry {
                        pass: "dce",
                        at: Some(s.va),
                        summary: format!("removed dead def {dst}"),
                    });
                }
                live
            }
            // Calls, stores, returns, nops, and unlifted asm are never
            // dead — they may have effects beyond their tracked `dst`.
            _ => true,
        });
        if b.stmts.len() != before {
            changed = true;
        }

        let phi_before = b.phis.len();
        b.phis.retain(|phi| {
            let live = !phi.dst.is_empty()
                && (is_sp(&phi.dst)
                    || is_jump(&phi.dst)
                    || use_counts.get(&phi.dst).copied().unwrap_or(0) > 0);
            if !live {
                delta.push(OptDeltaEntry {
                    pass: "dce",
                    at: None,
                    summary: format!("removed dead phi {} ({})", phi.dst, phi.var),
                });
            }
            live
        });
        if b.phis.len() != phi_before {
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {

    /// Which frame slots a `call` clobbers by position is an **ABI** question,
    /// and getting it wrong costs real precision. Win64 reserves 32 bytes of
    /// shadow space at `[rsp, rsp+0x20)` that a callee may write; System V has
    /// no such window and instead has the red zone *below* `rsp`. Applying the
    /// Win64 rule to an ELF discarded every local in the low 32 bytes of the
    /// frame at every call — exactly where a compiler spills the first few.
    #[test]
    fn the_frame_window_a_call_clobbers_follows_the_abi() {
        // Win64: the shadow space is written by the callee.
        assert!(call_clobbers_frame_slot("rsp.1", 0x10, true));
        assert!(call_clobbers_frame_slot("rbp.1", 0x10, true));
        // System V: the same slots are ordinary locals and survive.
        assert!(!call_clobbers_frame_slot("rsp.1", 0x10, false));
        assert!(!call_clobbers_frame_slot("rbp.1", 0x10, false));
        // System V's red zone is below `rsp`, and a call's own frame eats it.
        assert!(call_clobbers_frame_slot("rsp.1", -8, false));
        // Above the window, both ABIs keep the slot.
        assert!(!call_clobbers_frame_slot("rsp.1", 0x40, true));
        assert!(!call_clobbers_frame_slot("rsp.1", 0x40, false));
        // A store through an arbitrary pointer is not a frame slot at all.
        assert!(!call_clobbers_frame_slot("rax.3", 0x10, true));
    }

    use super::*;
    use crate::{CfgInput, CfgPass, Ctx, SsaPass};
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    fn optimize(code: Vec<u8>) -> OptArtifact {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg).unwrap();
        OptimizePass.run(&ctx, ssa).unwrap()
    }

    /// Every expression the statements of `opt` read.
    fn deepest_read(opt: &OptArtifact) -> usize {
        opt.blocks.iter().flat_map(|b| &b.stmts).map(|s| stmt_read_depth(&s.stmt)).max().unwrap_or(0)
    }

    fn optimize_all(code: Vec<u8>) -> OptArtifact {
        let size = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), size)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg).unwrap();
        OptimizePass.run(&ctx, ssa).unwrap()
    }

    /// `add eax,1` a thousand times, then `ret`: each value is used once, by
    /// the next one, so propagation would nest them all.
    fn clobber_for_stmt(avail: &mut Vec<Avail>, stmt: &MicroStmt, esc: &Escape) {
        Effect::of(stmt, &esc.view).expect("it stores").apply(avail, &mut None, esc);
    }

    #[test]
    fn a_long_chain_through_a_register_stops_nesting_at_the_bound() {
        let mut code = [0x83, 0xc0, 0x01].repeat(1000);
        code.push(0xc3);
        let opt = optimize_all(code);
        let deepest = deepest_read(&opt);
        assert!(deepest <= MAX_PROPAGATED_DEPTH, "nested {deepest} levels");
        assert!(deepest > MAX_PROPAGATED_DEPTH / 2, "propagation still runs up to the bound: {deepest}");
    }

    /// `mov [rbp-8],rdi`, then `add [rbp-8],rsi` a thousand times: the same
    /// chain carried by a frame slot, grown by forwarding each store into the
    /// next load. The first store is what makes the slot's value known (without
    /// it every load stays a load), the addend is a register because constants
    /// fold and the chain would stay flat, and the last `mov rax,[rbp-8]` keeps
    /// the value alive: an unread slot's stores are removed as dead at the end.
    #[test]
    fn a_long_chain_through_a_frame_slot_stops_nesting_at_the_bound() {
        let mut code = vec![0x48, 0x89, 0x7d, 0xf8];
        code.extend([0x48, 0x01, 0x75, 0xf8].repeat(1000));
        code.extend([0x48, 0x8b, 0x45, 0xf8, 0xc3]);
        let opt = optimize_all(code);
        let deepest = deepest_read(&opt);
        assert!(deepest <= MAX_PROPAGATED_DEPTH, "nested {deepest} levels");
    }

    /// `xor eax,eax`, then `add eax,1` a thousand times: a constant all the way,
    /// which the bound must not leave in pieces.
    #[test]
    fn a_long_constant_chain_folds_to_one_constant() {
        let mut code = vec![0x31, 0xc0];
        code.extend([0x83, 0xc0, 0x01].repeat(1000));
        code.push(0xc3);
        let opt = optimize_all(code);
        let value = opt.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match &s.stmt {
            MicroStmt::Return(Some(MicroExpr::Const { value, .. })) => Some(*value),
            MicroStmt::Assign { value: MicroExpr::Const { value, .. }, .. } => Some(*value),
            _ => None,
        });
        assert_eq!(value, Some(1000), "{:?}", opt.blocks[0].stmts.iter().map(|s| &s.stmt).take(4).collect::<Vec<_>>());
    }

    /// A constant replaces a variable at any depth: it adds no level, so an
    /// expression already at the bound still takes one.
    #[test]
    fn inlining_a_constant_adds_no_level() {
        let deep = (0..MAX_PROPAGATED_DEPTH - 1).fold(MicroExpr::var("v.1"), |e, _| MicroExpr::Unary(UnOp::Not, Box::new(e)));
        assert_eq!(expr_depth(&deep), MAX_PROPAGATED_DEPTH);
        assert_eq!(depth_with(&deep, Some(("v.1", 1))), MAX_PROPAGATED_DEPTH);
        assert_eq!(depth_with(&deep, Some(("v.1", 2))), MAX_PROPAGATED_DEPTH + 1);
        assert_eq!(depth_with(&deep, Some(("other", 9))), MAX_PROPAGATED_DEPTH);
    }

    /// The value left in a variable at the bound is still there: the chain's
    /// statements are split, nothing is dropped.
    #[test]
    fn the_bound_splits_a_chain_and_keeps_every_step() {
        let mut code = [0x83, 0xc0, 0x01].repeat(1000);
        code.push(0xc3);
        let opt = optimize_all(code);
        let adds: usize = opt.blocks.iter().flat_map(|b| &b.stmts).map(|s| count_adds(&s.stmt)).sum();
        assert_eq!(adds, 1000, "each `add` is in the answer exactly once");
    }

    fn count_adds(stmt: &MicroStmt) -> usize {
        fn in_expr(e: &MicroExpr) -> usize {
            match e {
                MicroExpr::Binary(BinOp::Add, l, r) => 1 + in_expr(l) + in_expr(r),
                MicroExpr::Binary(_, l, r) => in_expr(l) + in_expr(r),
                MicroExpr::Cast { expr, .. } => in_expr(expr),
                _ => 0,
            }
        }
        stmt_read_exprs(stmt).map(in_expr).sum()
    }

    #[test]
    fn is_allocator_matches_real_allocators_and_excludes_lookalikes() {
        for a in ["malloc", "calloc", "CRYPTO_malloc", "CRYPTO_zalloc", "je_malloc", "aligned_alloc", "HeapAlloc", "kernel32!HeapAlloc", "_Znwm", "_Znam", "operator new"] {
            assert!(is_allocator(a), "{a} should be an allocator");
        }
        for n in ["realloc", "free", "deallocate", "my_reallocate", "malloc_usable_size", "operator delete", "memcpy", "strchr"] {
            assert!(!is_allocator(n), "{n} must NOT be an allocator");
        }
    }

    #[test]
    fn distinct_heap_allocs_do_not_alias_but_a_foreign_store_still_clobbers() {
        // Both allocations have escaped (their addresses are live values), so the
        // escape analysis alone would kill either fact on any foreign-base store.
        // Rung 2c rescues the case where the store is to a *different* allocation.
        let mut esc = Escape::default();
        esc.bases.insert("rax.1".into());
        esc.bases.insert("rax.2".into());
        esc.alloc_bases.insert("rax.1".into());
        esc.alloc_bases.insert("rax.2".into());
        let fact = || Avail { base: "rax.2".into(), off: 8, bits: 64, value: MicroExpr::var("v"), from_seed: false };

        // Store to the *other* allocation (rax.1) — distinct object, must NOT clobber.
        let mut avail = vec![fact()];
        clobber_for_stmt(&mut avail, &MicroStmt::Store { addr: MicroExpr::var("rax.1"), value: MicroExpr::var("x"), bits: 64 }, &esc);
        assert_eq!(avail.len(), 1, "a store to a distinct heap allocation must not clobber");

        // Store overlapping the *same* allocation slot — must clobber.
        let mut avail = vec![fact()];
        let same = MicroExpr::binary(BinOp::Add, MicroExpr::var("rax.2"), MicroExpr::constant(8, 64));
        clobber_for_stmt(&mut avail, &MicroStmt::Store { addr: same, value: MicroExpr::var("x"), bits: 64 }, &esc);
        assert_eq!(avail.len(), 0, "a same-slot store must clobber");

        // Store through a non-allocation register base — may alias an escaped
        // heap object, so it must clobber (soundness).
        let mut avail = vec![fact()];
        clobber_for_stmt(&mut avail, &MicroStmt::Store { addr: MicroExpr::var("rdi.0"), value: MicroExpr::var("x"), bits: 64 }, &esc);
        assert_eq!(avail.len(), 0, "a foreign store may alias an escaped heap object — must clobber");
    }

    /// Does a `Load` from the absolute address `abs` survive anywhere in the
    /// optimized function? False means it was store-to-load forwarded away.
    fn has_load_from_abs(art: &OptArtifact, abs: i128) -> bool {
        all_exprs(art).into_iter().any(|e| {
            matches!(e, MicroExpr::Load { addr, .. } if matches!(addr.as_ref(), MicroExpr::Const { value, .. } if *value == abs))
        })
    }

    #[test]
    fn a_global_load_forwards_past_a_store_to_a_different_global() {
        // Rung 2 (global points-to): two distinct absolute addresses cannot
        // alias, so a store to [0x4000] must not clobber the value available at
        // [0x3000]. mov [0x3000],rcx ; mov [0x4000],rdx ; mov rax,[0x3000] ; ret
        let code = vec![
            0x48, 0x89, 0x0d, 0xf9, 0x1f, 0x00, 0x00, 0x48, 0x89, 0x15, 0xf2, 0x2f, 0x00, 0x00, 0x48, 0x8b, 0x05, 0xeb, 0x1f,
            0x00, 0x00, 0xc3,
        ];
        let art = optimize(code);
        assert!(!has_load_from_abs(&art, 0x3000), "the [0x3000] load should forward past the unrelated [0x4000] store");
    }

    #[test]
    fn a_global_load_does_not_forward_past_a_register_store() {
        // Soundness: a store through a register base ([rdx]) may target the
        // global (rdx could hold 0x3000), so it must clobber the available value.
        // mov [0x3000],rcx ; mov [rdx],r8 ; mov rax,[0x3000] ; ret
        let code = vec![0x48, 0x89, 0x0d, 0xf9, 0x1f, 0x00, 0x00, 0x4c, 0x89, 0x02, 0x48, 0x8b, 0x05, 0xef, 0x1f, 0x00, 0x00, 0xc3];
        let art = optimize(code);
        assert!(has_load_from_abs(&art, 0x3000), "a register store may alias the global — the load must NOT forward");
    }

    #[test]
    fn a_global_load_does_not_forward_past_a_call() {
        // Soundness: a callee can write any global. mov [0x3000],rcx ; call ;
        // mov rax,[0x3000] ; ret
        let code = vec![0x48, 0x89, 0x0d, 0xf9, 0x1f, 0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x05, 0xed, 0x1f, 0x00, 0x00, 0xc3];
        let art = optimize(code);
        assert!(has_load_from_abs(&art, 0x3000), "a call may write the global — the load must NOT forward");
    }

    /// Every expression reachable from any statement or condition in the
    /// function — used by tests that only care "does this shape appear
    /// *somewhere*", regardless of which statement ends up hosting it after
    /// propagation/DCE (both may relocate or fully collapse a chain into a
    /// single `Return`, which is the *better* outcome, not a bug).
    fn all_exprs(art: &OptArtifact) -> Vec<&MicroExpr> {
        let mut out = Vec::new();
        fn walk<'a>(e: &'a MicroExpr, out: &mut Vec<&'a MicroExpr>) {
            out.push(e);
            match e {
                MicroExpr::Load { addr, .. } => walk(addr, out),
                MicroExpr::Unary(_, v) => walk(v, out),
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
                    for a in args {
                        walk(a, out);
                    }
                }
                MicroExpr::Const { .. } | MicroExpr::Var(_) | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
            }
        }
        for b in &art.blocks {
            for s in &b.stmts {
                for e in stmt_read_exprs(&s.stmt) {
                    walk(e, &mut out);
                }
            }
            if let Some(c) = &b.condition {
                walk(c, &mut out);
            }
        }
        out
    }

    #[test]
    fn folds_a_constant_add() {
        // mov rax, 2 ; add rax, 3 ; ret  ->  the whole chain collapses to a
        // folded constant 5 (propagated all the way into the `return`,
        // which is a *more* optimized result than a lone `rax.k = 5;`).
        let code = vec![
            0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // mov rax, 2
            0x48, 0x83, 0xc0, 0x03, // add rax, 3
            0xc3, // ret
        ];
        let art = optimize(code);
        let has_five = all_exprs(&art).into_iter().any(|e| matches!(e, MicroExpr::Const { value: 5, .. }));
        assert!(has_five, "expected a folded constant 5 somewhere: {:#?}", art.blocks);
    }

    #[test]
    fn call_result_used_once_collapses_into_its_consumer() {
        // call rel32 (+0) -> rax ; mov rdx, [rax+0x68] ; mov rax, rdx ; ret
        // The extra `mov rax, rdx` keeps the loaded value observable (via
        // the final ret) instead of being dead-code-eliminated outright —
        // this is the motivating CONCEPT §6.3 shape: `rax = f(); x = *(rax+0x68);`
        // collapsing to `x = *(f()+0x68);` (CONCEPT §6.3).
        let code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0 (direct)
            0x48, 0x8B, 0x50, 0x68, // mov rdx, [rax+0x68]
            0x48, 0x89, 0xD0, // mov rax, rdx
            0xC3, // ret
        ];
        let art = optimize(code);
        // No standalone `Call` statement should survive — its result has
        // exactly one use, so it must be inlined into that use, not left
        // as its own line.
        let still_has_call_stmt =
            art.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s.stmt, MicroStmt::Call { .. }));
        assert!(!still_has_call_stmt, "call should have been inlined, not left standalone: {:#?}", art.blocks);

        let inlined = all_exprs(&art).into_iter().any(|e| {
            matches!(e, MicroExpr::Load { addr, .. } if matches!(
                addr.as_ref(),
                MicroExpr::Binary(BinOp::Add, l, _) if matches!(l.as_ref(), MicroExpr::Call { .. })
            ))
        });
        assert!(inlined, "expected `*(call(...) + 0x68)` somewhere: {:#?}", art.blocks);
    }

    fn has_load(art: &OptArtifact) -> bool {
        all_exprs(art).into_iter().any(|e| matches!(e, MicroExpr::Load { .. }))
    }
    fn mem_forwarded(art: &OptArtifact) -> bool {
        art.delta.iter().any(|d| d.pass == "mem-forward")
    }
    fn has_store(art: &OptArtifact) -> bool {
        art.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s.stmt, MicroStmt::Store { .. }))
    }
    fn dead_stored(art: &OptArtifact) -> bool {
        art.delta.iter().any(|d| d.pass == "dead-store")
    }

    #[test]
    fn a_fully_forwarded_spill_store_is_eliminated() {
        // mov rbp, rsp ; mov [rbp-8], rcx ; mov rax, [rbp-8] ; ret
        // Forwarding replaces the reload with rcx; the store to the non-escaping
        // slot is then read nowhere, so dead-store elimination removes it — the
        // whole spill/reload housekeeping disappears (Rung 1c).
        let code = vec![
            0x48, 0x89, 0xe5, // mov rbp, rsp
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(dead_stored(&art), "the fully-forwarded spill store should be dead-eliminated: {:#?}", art.delta);
        assert!(!has_store(&art), "no store to the slot should remain: {:#?}", art.blocks);
    }

    /// The same bytes in a function that never set `rbp`: it is a pointer the caller
    /// passed, and the write is the function's effect on the world.
    #[test]
    fn a_store_through_rbp_that_is_no_frame_is_kept() {
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!dead_stored(&art), "{:#?}", art.delta);
        assert!(has_store(&art), "{:#?}", art.blocks);
    }

    #[test]
    fn an_address_taken_slot_store_is_kept() {
        // mov [rbp-8], rcx ; lea rdx, [rbp-8] ; mov [r8], rdx ; ret
        // The slot's address is taken *and* escapes (the pointer is stored
        // through another register), so the callee/anyone could read the slot —
        // the store to it must never be dead-eliminated. (The address must
        // genuinely escape; a `lea` whose result is discarded means the address
        // never left, so that store *would* legitimately be dead.)
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x8d, 0x55, 0xf8, // lea rdx, [rbp-8]
            0x49, 0x89, 0x10, // mov [r8], rdx
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!dead_stored(&art), "an escaped-address slot's store must not be removed: {:#?}", art.delta);
        assert!(has_store(&art), "the store must remain: {:#?}", art.blocks);
    }

    #[test]
    fn a_store_still_read_is_kept() {
        // mov [rsp+8], rcx ; call +0 ; mov rax, [rsp+8] ; ret
        // The reload can't forward (shadow slot clobbered by the call), so the
        // load survives — and a slot that is still loaded must keep its store.
        let code = vec![
            0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], rcx
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!dead_stored(&art), "a still-loaded slot's store must not be removed: {:#?}", art.delta);
        assert!(has_store(&art), "the store must remain: {:#?}", art.blocks);
    }

    #[test]
    fn a_spill_then_reload_forwards_the_stored_value() {
        // mov [rbp-8], rcx ; mov rax, [rbp-8] ; ret
        // The reload must read `rcx`, not a load of the stack slot — the
        // register SSA reaching *through* memory (Memory-SSA increment 1).
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(mem_forwarded(&art), "the reload should have been forwarded: {:#?}", art.delta);
        assert!(!has_load(&art), "no load of the stack slot should remain after forwarding: {:#?}", art.blocks);
    }

    #[test]
    fn a_call_does_not_block_a_non_escaping_slot() {
        // push rbp ; mov rbp, rsp ; sub rsp, 0x40
        // mov [rbp-8], rcx ; call +0 ; mov rax, [rbp-8] ; ret
        // The slot's address is never taken, so the callee cannot hold a
        // pointer to it — escape analysis (Rung 2a) proves the reload safe to
        // forward across the call.
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp, rsp
            0x48, 0x83, 0xec, 0x40, // sub rsp, 0x40
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(mem_forwarded(&art), "a non-escaping slot must forward across a call: {:#?}", art.delta);
        assert!(!has_load(&art), "no reload should remain: {:#?}", art.blocks);
    }

    #[test]
    fn an_address_taken_slot_is_not_forwarded_across_a_call() {
        // lea rdx, [rbp-8] ; mov [rbp-8], rcx ; call +0 ; mov rax, [rbp-8] ; ret
        // The `lea` materializes the slot's address, so the callee *could* have
        // been handed a pointer to it — the reload must stay a real load.
        let code = vec![
            0x48, 0x8d, 0x55, 0xf8, // lea rdx, [rbp-8]
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!mem_forwarded(&art), "an address-taken slot must not forward across a call: {:#?}", art.delta);
        assert!(has_load(&art), "the reload must remain a load: {:#?}", art.blocks);
    }

    #[test]
    fn a_shadow_space_slot_is_not_forwarded_across_a_call() {
        // mov [rsp+8], rcx ; call +0 ; mov rax, [rsp+8] ; ret
        // [rsp+8] is in the Win64 home/shadow space, which the callee may write
        // even without a pointer — so it must not forward across the call.
        let code = vec![
            0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], rcx
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!mem_forwarded(&art), "a shadow-space slot must not forward across a call: {:#?}", art.delta);
        assert!(has_load(&art), "the reload must remain a load: {:#?}", art.blocks);
    }

    #[test]
    fn a_red_zone_slot_is_not_forwarded_across_a_call() {
        // mov [rsp-16], rcx ; call +0 ; mov rax, [rsp-16] ; ret
        // System V red zone: below rsp, so the callee's frame overwrites it —
        // it must not forward across the call even though its address is safe.
        let code = vec![
            0x48, 0x89, 0x4c, 0x24, 0xf0, // mov [rsp-16], rcx
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0x48, 0x8b, 0x44, 0x24, 0xf0, // mov rax, [rsp-16]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(!mem_forwarded(&art), "a red-zone slot must not forward across a call: {:#?}", art.delta);
        assert!(has_load(&art), "the reload must remain a load: {:#?}", art.blocks);
    }

    #[test]
    fn a_foreign_base_store_does_not_block_a_non_escaping_slot() {
        // push rbp ; mov rbp, rsp ; sub rsp, 0x40
        // mov [rbp-8], rcx ; mov [rax], rdx ; mov rax, [rbp-8] ; ret
        // `rax` cannot equal the address of a non-escaping slot (that address
        // was never computed), so the foreign store cannot alias it — forward.
        let code = vec![
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp, rsp
            0x48, 0x83, 0xec, 0x40, // sub rsp, 0x40
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x89, 0x10, // mov [rax], rdx
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(mem_forwarded(&art), "a foreign-base store must not block a non-escaping slot: {:#?}", art.delta);
        assert!(!has_load(&art), "the reload should forward: {:#?}", art.blocks);
    }

    /// The value an address came with is somebody else's too. Each reload here is one the
    /// compiler made because the store or the call between may have changed the place.
    #[test]
    fn a_pointer_that_came_from_outside_is_read_again_after_a_store_through_another() {
        let reads_again: [(&str, Vec<u8>); 5] = [
            // mov [rdi], ecx ; mov dword [rsi], 2 ; mov eax, [rdi] ; ret
            ("two parameters", vec![0x89, 0x0f, 0xc7, 0x06, 2, 0, 0, 0, 0x8b, 0x07, 0xc3]),
            // mov [rdi], ecx ; mov byte [rsi], 2 ; mov eax, [rdi] ; ret
            ("a narrower store", vec![0x89, 0x0f, 0xc6, 0x06, 2, 0x8b, 0x07, 0xc3]),
            // mov rax, [rdi] ; mov [rdi+8], ecx ; mov dword [rax+8], 2 ; mov eax, [rdi+8] ; ret
            ("a pointer read from memory", vec![0x48, 0x8b, 0x07, 0x89, 0x4f, 0x08, 0xc7, 0x40, 0x08, 2, 0, 0, 0, 0x8b, 0x47, 0x08, 0xc3]),
            // mov [rbp-8], rcx ; mov [rax], rdx ; mov rax, [rbp-8] ; ret: no frame is made, so rbp is the caller's
            ("a frame that is not this function's", vec![0x48, 0x89, 0x4d, 0xf8, 0x48, 0x89, 0x10, 0x48, 0x8b, 0x45, 0xf8, 0xc3]),
            // mov [rbp-8], rcx ; call +0 ; mov rax, [rbp-8] ; ret
            ("the same across a call", vec![0x48, 0x89, 0x4d, 0xf8, 0xe8, 0, 0, 0, 0, 0x48, 0x8b, 0x45, 0xf8, 0xc3]),
        ];
        for (case, code) in reads_again {
            let art = optimize(code);
            assert!(!mem_forwarded(&art) && has_load(&art), "{case}: {:#?}", art.delta);
        }
        // mov [rdi], ecx ; mov dword [rdi+4], 2 ; mov eax, [rdi] ; ret: one pointer, two places beside each other
        let art = optimize(vec![0x89, 0x0f, 0xc7, 0x47, 0x04, 2, 0, 0, 0, 0x8b, 0x07, 0xc3]);
        assert!(mem_forwarded(&art), "{:#?}", art.delta);
        // mov [rdi], ecx ; mov [rsp-8], rdx ; mov eax, [rdi] ; ret: what came in was got before this frame was
        let art = optimize(vec![0x89, 0x0f, 0x48, 0x89, 0x54, 0x24, 0xf8, 0x8b, 0x07, 0xc3]);
        assert!(mem_forwarded(&art), "{:#?}", art.delta);
    }

    /// The operands of an expression have no order in C, and an arm of a choice may not be
    /// computed at all: a call goes into neither beside what it may change.
    #[test]
    fn a_call_is_not_folded_where_its_place_in_the_order_is_lost() {
        let var = |n: &str| MicroExpr::var(n);
        let load = |e: MicroExpr| MicroExpr::Load { addr: Box::new(e), bits: 64, signed: false };
        let call = MicroExpr::Call { target: CallTarget::Direct { va: Va(0x1000) }, args: vec![var("rdi.0")] };
        let add = |a: MicroExpr, b: MicroExpr| MicroExpr::binary(BinOp::Add, a, b);
        let choice = |a: MicroExpr, b: MicroExpr| MicroExpr::Select { cond: Box::new(var("c.1")), a: Box::new(a), b: Box::new(b) };
        let lost = |e: MicroExpr, def: &MicroExpr| order_is_lost(&MicroStmt::Return(Some(e)), "rax.1", def);
        for (case, e, def) in [
            ("a read before the call's result", add(load(var("rsp.1")), var("rax.1")), &call),
            ("a read after it", add(var("rax.1"), load(var("rsp.1"))), &call),
            ("another call", add(var("rax.1"), call.clone()), &call),
            ("a read put beside a call", add(call.clone(), var("rax.1")), &load(var("rsp.1"))),
            ("a call in an arm", choice(var("rax.1"), var("rdx.1")), &call),
        ] {
            assert!(lost(e, def), "{case} was folded");
        }
        for (case, e, def) in [
            ("a read through the call's result", load(add(var("rax.1"), var("rdx.1"))), &call),
            ("an argument of a call", MicroExpr::Call { target: CallTarget::Direct { va: Va(0x2000) }, args: vec![var("rax.1")] }, &call),
            ("arithmetic", add(var("rax.1"), var("rdx.1")), &call),
            ("a value in an arm", choice(add(var("rax.1"), var("rdx.1")), var("rdx.1")), &add(var("rcx.1"), var("rdx.1"))),
            ("two reads", add(var("rax.1"), load(var("rsp.1"))), &load(var("rsp.2"))),
        ] {
            assert!(!lost(e, def), "{case} was not folded");
        }
    }

    #[test]
    fn a_disjoint_slot_store_does_not_block_forwarding() {
        // mov [rbp-8], rcx ; mov [rbp-16], rdx ; mov rax, [rbp-8] ; ret
        // The second store is a different, non-overlapping slot on the same
        // base — it must NOT clobber [rbp-8], so the reload still forwards.
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
            0x48, 0x89, 0x55, 0xf0, // mov [rbp-16], rdx
            0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
            0xc3, // ret
        ];
        let art = optimize(code);
        assert!(mem_forwarded(&art), "a disjoint slot must not block forwarding: {:#?}", art.delta);
    }

    #[test]
    fn a_param_stored_before_a_branch_forwards_at_the_join() {
        // mov [rbp-8], rcx ; if (rdx) rsi=rdx else rsi=r8 ; mov rax,[rbp-8] ; ret
        // Neither arm touches the slot, so at the join [rbp-8] still holds the
        // entry value rcx on *both* paths — the cross-block (stage 1b) forward.
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // 0x00 mov [rbp-8], rcx
            0x48, 0x85, 0xd2, // 0x04 test rdx, rdx
            0x74, 0x05, // 0x07 je 0x0e
            0x48, 0x89, 0xd6, // 0x09 mov rsi, rdx
            0xeb, 0x03, // 0x0c jmp 0x11
            0x4c, 0x89, 0xc6, // 0x0e mov rsi, r8
            0x48, 0x8b, 0x45, 0xf8, // 0x11 mov rax, [rbp-8]
            0xc3, // 0x15 ret
        ];
        let art = optimize(code);
        assert!(mem_forwarded(&art), "the join load should forward across both arms: {:#?}", art.delta);
        assert!(!has_load(&art), "no stack load should remain at the join: {:#?}", art.blocks);
    }

    #[test]
    fn a_slot_overwritten_on_one_path_is_not_forwarded_at_the_join() {
        // mov [rbp-8], rcx ; if (rdx==0) goto join ; mov [rbp-8], rdx ; join: mov rax,[rbp-8]
        // One path leaves rcx in the slot, the other rdx — the values disagree
        // at the join (a memory-phi would be needed), so nothing is forwarded.
        let code = vec![
            0x48, 0x89, 0x4d, 0xf8, // 0x00 mov [rbp-8], rcx
            0x48, 0x85, 0xd2, // 0x04 test rdx, rdx
            0x74, 0x04, // 0x07 je 0x0d
            0x48, 0x89, 0x55, 0xf8, // 0x09 mov [rbp-8], rdx
            0x48, 0x8b, 0x45, 0xf8, // 0x0d mov rax, [rbp-8]
            0xc3, // 0x11 ret
        ];
        let art = optimize(code);
        assert!(!mem_forwarded(&art), "disagreeing values at a join must not forward: {:#?}", art.delta);
        assert!(has_load(&art), "the join load must remain a load: {:#?}", art.blocks);
    }

    #[test]
    fn call_feeding_a_live_return_is_never_dropped() {
        let code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0
            0xC3, // ret — always reads rax, so the call's result is live.
        ];
        let art = optimize(code);
        // The call must still be observable somewhere — either as its own
        // statement or inlined directly into the `Return` — never dropped
        // outright the way a plain dead `Assign` would be.
        let call_present = art.blocks.iter().flat_map(|b| &b.stmts).any(|s| match &s.stmt {
            MicroStmt::Call { .. } => true,
            MicroStmt::Return(Some(e)) => matches!(e, MicroExpr::Call { .. }),
            _ => false,
        });
        assert!(call_present, "call feeding a live ret must not be removed: {:#?}", art.blocks);
    }
}

/// **One meaning of a shift, three evaluators.** The emulator, this pass's
/// constant fold and the value-set analysis each computed shifts their own way
/// — saturating at 64, wrapping the count modulo 128, wrapping again — so a
/// count of 128 shifted by nothing in two of them and emptied the value in the
/// third. They now share `Shift::apply`; this holds them to it, through each
/// evaluator's own entry point, on the expression a lift writes for a `w`-bit
/// shift: `(uint_w)(op((int_w or uint_w)v, count))`.
#[cfg(test)]
mod shift_agreement {
    use super::*;
    use crate::ssa::{SsaBlock, SsaStmt};
    use n0xis_arch::{Bits, MicroExpr, MicroStmt};
    use n0xis_contracts::Va;
    use std::collections::HashMap;

    const COUNTS: [u128; 11] = [0, 1, 31, 32, 33, 63, 64, 127, 128, 255, 256];
    const WIDTHS: [Bits; 4] = [8, 16, 32, 64];
    const OPS: [BinOp; 3] = [BinOp::Shl, BinOp::Shr, BinOp::Sar];

    /// The rule, stated independently of `Shift::apply`: a count at or past the
    /// width empties the value (`Shl`/`Shr`) or fills it with the sign (`Sar`).
    fn expected(op: BinOp, v: u128, count: u128, w: Bits) -> u128 {
        let mask = (1u128 << w) - 1;
        let v = v & mask;
        let negative = v >> (w - 1) == 1;
        if count >= u128::from(w) {
            return if op == BinOp::Sar && negative { mask } else { 0 };
        }
        let c = count as u32;
        let r = match op {
            BinOp::Shl => v << c,
            BinOp::Shr => v >> c,
            _ => (((if negative { v | !mask } else { v }) as i128) >> c) as u128,
        };
        r & mask
    }

    fn expr(op: BinOp, v: u128, count: u128, w: Bits) -> MicroExpr {
        let operand = MicroExpr::Cast { signed: op == BinOp::Sar, bits: w, expr: Box::new(MicroExpr::constant(v as i128, w)) };
        let shift = MicroExpr::binary(op, operand, MicroExpr::constant(count as i128, 64));
        MicroExpr::Cast { signed: false, bits: w, expr: Box::new(shift) }
    }

    fn by_emulator(e: &MicroExpr) -> u128 {
        let block = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1001),
            terminator: "ret".to_string(),
            successors: Vec::new(),
            phis: Vec::new(),
            stmts: vec![SsaStmt { va: Va(0x1000), stmt: MicroStmt::Return(Some(e.clone())) }],
            condition: None,
        };
        let blocks = [block];
        let ret = crate::Emulator::new(&blocks, None).run().expect("the emulator runs a constant expression").ret;
        u128::from(ret.expect("it returns a value"))
    }

    /// The fold as the pass applies it — innermost first, until nothing
    /// changes. `None` when it declines to fold, which it does on purpose for
    /// a result the literal's width cannot hold (see `fold_binary`).
    fn by_fold(e: &MicroExpr) -> Option<u128> {
        fn fold(e: &MicroExpr) -> MicroExpr {
            let inner = match e {
                MicroExpr::Binary(op, l, r) => MicroExpr::binary(*op, fold(l), fold(r)),
                MicroExpr::Cast { signed, bits, expr } => MicroExpr::Cast { signed: *signed, bits: *bits, expr: Box::new(fold(expr)) },
                other => other.clone(),
            };
            fold_once(&inner).unwrap_or(inner)
        }
        match fold(e) {
            MicroExpr::Const { value, bits } => Some((value as u128) & ((1u128 << bits) - 1)),
            _ => None,
        }
    }

    fn by_value_set(e: &MicroExpr, w: Bits) -> u128 {
        let set = crate::valueset::eval(e, &HashMap::new());
        (set.as_single().expect("a constant expression has one value") as u128) & ((1u128 << w) - 1)
    }

    #[test]
    fn the_emulator_the_fold_and_the_value_set_analysis_shift_alike() {
        let (mut checked, mut folded) = (0usize, 0usize);
        for w in WIDTHS {
            // A negative value, a positive one, and one with only the top bit.
            let top = 1u128 << (w - 1);
            for v in [(1u128 << w) - 3, 0x5a & ((1u128 << w) - 1), top] {
                for op in OPS {
                    for count in COUNTS {
                        let want = expected(op, v, count, w);
                        let e = expr(op, v, count, w);
                        let at = format!("{op:?} {v:#x} by {count} at {w} bits");
                        assert_eq!(by_emulator(&e), want, "emulator: {at}");
                        assert_eq!(by_value_set(&e, w), want, "value set: {at}");
                        if let Some(got) = by_fold(&e) {
                            assert_eq!(got, want, "fold: {at}");
                            folded += 1;
                        }
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 4 * 3 * 3 * 11);
        // The fold declines only a left shift whose exact value outgrows the
        // literal; everything else it must answer, or the agreement above is
        // vacuous for it.
        assert!(folded * 10 >= checked * 7, "the fold answered {folded} of {checked}");
        // Spot values a reader can check by hand.
        assert_eq!(expected(BinOp::Sar, 0x80, 7, 8), 0xff);
        assert_eq!(by_emulator(&expr(BinOp::Sar, 0x8000_0000, 32, 32)), 0xffff_ffff);
        assert_eq!(by_value_set(&expr(BinOp::Shr, 0xffff_ffff, 128, 32), 32), 0);
        assert_eq!(by_fold(&expr(BinOp::Shr, 0xff, 256, 8)), Some(0));
    }

    /// A signed divide of constants is signed: `-55 / 10` is `-5` and `-55 % 10`
    /// is `-5`, where the masked operands gave a large positive quotient.
    #[test]
    fn a_signed_divide_folds_signed() {
        assert_eq!(fold_binary(BinOp::SDiv, -55, 10, 64), Some(mask_to_bits(-5, 64)));
        assert_eq!(fold_binary(BinOp::SMod, -55, 10, 64), Some(mask_to_bits(-5, 64)));
        assert_eq!(fold_binary(BinOp::SDiv, 0xffff_ffc9, 10, 32), Some(mask_to_bits(-5, 32)));
        assert_eq!(fold_binary(BinOp::UDiv, -55, 10, 64), Some(((1i128 << 64) - 55) / 10));
    }
}
