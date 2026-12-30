// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`SsaPass`] — dominance-frontier phi insertion + renaming over
//! [`LiftedFunction`](crate::LiftedFunction), producing `n0xis.ir.ssa.v1`.
//!
//! This is the pass that makes ROADMAP Phase 3's correctness claim
//! ("conditions correct under intervening flag writes") a structural fact
//! rather than a heuristic: `"flags"` is renamed exactly like any other
//! variable, so a `Jcc` reads whichever SSA value of `"flags"` the dominator
//! tree actually delivers to it. If that value is a real
//! [`MicroExpr::Compare`], [`Arch::branch_condition`] renders the exact
//! condition; if a flag-setting instruction (or a merge of two different
//! compares from different predecessors, via a phi) intervened, the SSA
//! value is provably *not* that Compare, and the renderer gets an honest
//! placeholder instead of a stale guess.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{Arch, BinOp, CallTarget, CmpKind, MicroExpr, MicroStmt, UnliftedReads, FLAGS_VAR, JUMP_TARGET_VAR};
use n0xis_contracts::Va;
use serde::{Deserialize, Serialize};

use crate::dom::{DomTree, block_graph, dom_children, dominance_frontier, idom_from_roots};
use crate::frame::SlotNames;
use crate::ir::{Callsite, CfgArtifact, Successor};
use crate::lift::{LiftedFunction, LiftPass};
use crate::{Ctx, CoreError, Pass};

/// One incoming edge of a [`Phi`]: the SSA value of the phi's variable that
/// reaches the phi's block along the edge from `from_block`, or, where there is none,
/// from outside: a loop may begin at a function's first instruction, and what it merges
/// there is the caller's value and its own.
#[derive(Clone, Debug, Serialize)]
pub struct PhiInput {
    pub from_block: Option<usize>,
    pub value: String,
}

/// A phi node: `var` is the pre-SSA name (e.g. `"rax"`, `"flags"`); `dst` is
/// its fresh versioned name at this join point.
#[derive(Clone, Debug, Serialize)]
pub struct Phi {
    pub var: String,
    pub dst: String,
    pub inputs: Vec<PhiInput>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SsaStmt {
    pub va: Va,
    pub stmt: MicroStmt,
}

#[derive(Clone, Debug, Serialize)]
pub struct SsaBlock {
    pub id: usize,
    pub start: Va,
    pub end: Va,
    pub terminator: String,
    pub successors: Vec<Successor>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub phis: Vec<Phi>,
    pub stmts: Vec<SsaStmt>,
    /// The exact branch condition for a `cjmp` terminator, synthesized from
    /// the SSA value of `"flags"` reaching the end of this block. `None` for
    /// any other terminator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<MicroExpr>,
}

/// The SSA artifact (`n0xis.ir.ssa.v1`).
#[derive(Clone, Debug, Serialize)]
pub struct SsaArtifact {
    pub start: Va,
    pub end: Va,
    pub blocks: Vec<SsaBlock>,
    /// The function's call sites, carried from the [`CfgArtifact`] so downstream
    /// passes can resolve a call's *name* (an allocator, for the Rung 2c heap
    /// alias slice) without re-deriving it. In-memory metadata only — skipped in
    /// the `n0xis.ir.ssa.v1` serialization, which never carried it.
    #[serde(skip)]
    pub callsites: Vec<Callsite>,
    /// At least one `ret` in this function returns the ABI's **floating-point**
    /// return register rather than the integer one (see
    /// [`retarget_float_returns`]). Downstream that is the only surviving trace
    /// of *which register file the result came from* — expression propagation
    /// folds the register name away — and it is what tells type recovery the
    /// result is a `float`/`double` and not an integer of the same width.
    ///
    /// In-memory metadata, skipped in the `n0xis.ir.ssa.v1` serialization, which
    /// never carried it.
    #[serde(skip)]
    pub float_return: bool,
    /// The result came back in **two** vector registers — a struct of two
    /// floating-point members, which this IR has no single name for. The value
    /// returned is the first half; saying so is the difference between a
    /// partial answer and a wrong one.
    #[serde(skip)]
    pub float_return_pair: bool,
    /// What the form before propagation says about the values that came in.
    /// In-memory metadata, like `float_return` and for the same reason: the
    /// optimizer folds away the copies this is read from.
    #[serde(skip)]
    pub raw_flow: RawFlow,
}

/// What happened to the values a function received, read before propagation.
///
/// `mov %rdi,%rbx; call g; mov %rbx,%rdi; call h` is a function reading its first
/// argument, and after propagation it is two calls with a bare `rdi.0`, which every
/// call shows whether or not anything was passed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawFlow {
    /// Entry values a copy carried to the argument list of a real call: a register
    /// the compiler moved a value out of, or back into, to pass it. A phi alone is
    /// no movement, since a branch around a call merges a register nothing touched
    /// with what the call left in it.
    pub moved: BTreeSet<String>,
    /// Entry values stored to the frame and only ever loaded back into the register
    /// they came from, with nothing reading them there: a save and a restore.
    pub saved: BTreeSet<String>,
    /// Where in the frame an entry value was stored as it came, by frame offset.
    pub stored_at: BTreeMap<String, i128>,
    /// Entry values stored to the frame in part and the width, `mov %edi,-4(%rbp)`: read as surely as one
    /// stored whole, and by a function that does nothing else with an `int` the only sign
    /// of it. Apart from `stored_at`, since a register save area keeps whole registers.
    pub stored_part: BTreeMap<String, n0xis_arch::Bits>,
    /// What the function's returns hold.
    pub returns: ReturnEvidence,
    /// The frame offsets loaded from and stored to, before propagation: a load whose
    /// value nothing reads is gone after it, and it read the slot all the same. On i386
    /// gcc passes a local function's arguments in registers, and the load of a
    /// parameter into one went with the register the call no longer reads.
    pub frame: FrameAccess,
    /// What each slot of the frame is called.
    pub(crate) slots: SlotNames,
    /// The floating values each real call is made over that the function was itself given:
    /// the lift lists only the integer registers at a call, and a function that hands its
    /// `double` on to another takes it as surely as one that reads it.
    pub floats_passed: Vec<FloatsPassed>,
    /// What the function takes, once it was worked out: from the blocks where every call
    /// still lists the convention's registers, which the ones its body is printed from no
    /// longer do.
    pub(crate) own: Option<crate::callee::Uses>,
    /// What stands in the floating result register at each way back.
    pub(crate) float_at_ret: Vec<FloatAtRet>,
    /// See [`Retargeted::read_too`].
    pub(crate) number_read_too: bool,
}

/// See [`RawFlow::float_at_ret`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FloatAtRet {
    pub block: usize,
    pub version: String,
}

/// See [`RawFlow::floats_passed`].
#[derive(Clone, Debug, PartialEq)]
pub struct FloatsPassed {
    pub at: n0xis_contracts::Va,
    pub target: CallTarget,
    pub holds: Vec<GivenOn>,
    /// A floating argument register at the call, and an entry value an instruction read to
    /// make what it holds.
    pub made_of: Vec<(usize, String)>,
}

/// A floating argument register at a call, and one whose entry value it holds there, by
/// position. `f(b, a)` out of `g(a, b)` crosses them, and `f(c ? a : b)` holds either.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GivenOn {
    pub at: usize,
    pub from: usize,
    /// On every path it is one the function was given, this or another: where not, what stands
    /// there may be what was left over, and says nothing by itself.
    pub always: bool,
}

/// See [`RawFlow::frame`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FrameAccess {
    pub loaded: BTreeSet<i128>,
    pub stored: BTreeSet<i128>,
    /// The offsets a pointer was made to, other than the stack pointer's own.
    pub pointed: BTreeSet<i128>,
    /// The stack pointer goes further up than the return address: these bytes take off the
    /// stack what they did not put there. They are the end of a function, or a part of one
    /// kept elsewhere, and what lies above is no argument.
    pub unwinds: bool,
}

/// What stands behind the return register at each `ret`, where the lift returned it
/// whether or not anything was meant. Before propagation, so that a value moved to
/// `rax` from where it was kept is told from one a call just left there.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReturnEvidence {
    /// Some path computes it, loads it or moves it there: it is a return value.
    pub value: bool,
    /// Calls whose result some path returns untouched: only the callee can say.
    pub calls: Vec<CallTarget>,
    /// Those of them whose result nothing here stores, hands on or computes with, and whether
    /// something looks at it: reads through it, or compares it.
    pub alone: Vec<(CallTarget, bool)>,
    /// Of what is computed for a return, some is computed for nothing else. A value also
    /// read on its way, `mov (%rdi),%rax; add $1,%rax; mov %rax,(%rdi); ret`, may be the
    /// result or only what was left there, and the bytes do not say.
    pub only_returned: bool,
    /// There is a `ret` at all. A function with none gives nothing to a question about
    /// what it gives, since nothing it left in a register is ever seen.
    pub any: bool,
    /// How much of the return register the paths that compute a value here define,
    /// joined over them ([`Defines::join`]). `None` where no path computes one here: a
    /// path that returns a call's result untouched is in `calls`, and only the callee
    /// can say how much that is.
    pub defines: Option<Defines>,
    pub floats: FloatsLeft,
}

impl ReturnEvidence {
    /// What the calls gave that a path returns, the function also stores, hands on or computes
    /// with, each of them.
    pub(crate) fn kept_as_well(&self) -> bool {
        !self.calls.is_empty() && self.alone.is_empty()
    }
}

/// The calls whose floating result may be what the function returns: each way back leaves in
/// the floating register what one of them did, or a value made here, and nothing else reads
/// it. No calls where one way does not.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FloatsLeft {
    pub calls: Vec<CallTarget>,
    /// Some way leaves a value made here: a sum that begins with what a call gave, or that
    /// result loaded back from the stack, where it was kept over another call.
    pub and_made: bool,
}

/// How much of the return register a write defines. The lift returns the whole register
/// at every `ret`, and `mov %dil,%al; ret` defines eight bits of it: the other fifty-six
/// are what the caller or a call left there, and a return type as wide as the register
/// promises them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Defines {
    /// The width written, or the width the value was extended from.
    pub bits: n0xis_arch::Bits,
    /// The function sign-extended it itself.
    pub signed: bool,
    /// And did so to the whole register, which a declared `int` does not say.
    #[serde(default)]
    pub extended: bool,
    /// Every bit of the register is stated: a 32-bit write zeroes the upper half, an
    /// extension fills it. Where this is false the bits above `bits` are what was there
    /// before the write.
    pub whole: bool,
    /// The bits a narrower write put last over what the function had there itself: `sete al`
    /// where `rax` held a pointer. All 64 are stated, and a function of a byte ends so too.
    #[serde(default)]
    pub over: Option<n0xis_arch::Bits>,
}

impl Defines {
    /// A full write of a register `word` bits wide.
    pub fn full(word: n0xis_arch::Bits) -> Self {
        Defines { bits: word, signed: false, extended: false, whole: true, over: None }
    }

    /// Of a register that `bits` extended by their sign fill.
    fn by_sign(bits: n0xis_arch::Bits, signed: bool) -> Self {
        Defines { bits, signed, extended: signed, whole: true, over: None }
    }

    /// Two return paths of one function. A path that leaves bits above its width
    /// unstated makes them garbage for the function, so the narrowest such path decides.
    /// Two paths that each state the whole register join to the wider: `xor %eax,%eax`
    /// on one path and a 64-bit load on the other is a function that returns 64 bits,
    /// and the narrower answer would say its upper half is never returned. So is
    /// `movsxd rax,edi` on one and `mov eax,esi` on the other, whose upper halves no type of
    /// 32 bits gives both; a byte extended by zeros is a number with a sign as well.
    ///
    /// A byte written on one path and all 64 bits on another are of no one type: a function of
    /// a byte moves 32. One of the two is no result, a `setb al` some condition reads and the
    /// program never returns with, and nothing says which ([`Defines::is_of_no_type`]). Where
    /// the 64 are a byte written over a pointer the function had there, both paths are a byte.
    pub fn join(self, other: Defines, word: n0xis_arch::Bits) -> Defines {
        let all = |d: Defines| d.whole && d.bits == word && word > 32 && d.over.is_none();
        if self.is_of_no_type(word) || other.is_of_no_type(word) || !self.whole && all(other) || !other.whole && all(self) {
            return Defines { whole: false, ..Defines::full(word) };
        }
        let signed = self.signed && other.signed;
        let extended = self.extended && other.extended;
        let over = if all(self) || all(other) { None } else { self.over.or(other.over) };
        let by_sign_and_by_zeros = match (self.extended, other.extended) {
            (true, false) if !other.signed => Some((self, other)),
            (false, true) if !self.signed => Some((other, self)),
            _ => None,
        };
        match (self.whole, other.whole) {
            (true, true) => match by_sign_and_by_zeros {
                Some((sign, zeros)) if zeros.bits < sign.bits && sign.bits < word => sign,
                Some(_) => Defines { over, ..Defines::full(word) },
                None => Defines { bits: self.bits.max(other.bits), signed, extended, whole: true, over },
            },
            (false, false) => Defines { bits: self.bits.min(other.bits), signed, extended, whole: false, over: None },
            (false, true) => Defines { signed, extended, ..self },
            (true, false) => Defines { signed, extended, ..other },
        }
    }

    /// Every bit is written on one path and not on another.
    pub fn is_of_no_type(self, word: n0xis_arch::Bits) -> bool {
        !self.whole && self.bits >= word
    }

    /// See [`Defines::join`], for a path that may have said nothing yet.
    pub fn join_onto(self, acc: Option<Defines>, word: n0xis_arch::Bits) -> Defines {
        acc.map_or(self, |a| a.join(self, word))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SsaPass;

impl Pass for SsaPass {
    type In = CfgArtifact;
    type Out = SsaArtifact;

    fn name(&self) -> &'static str {
        "ir.ssa"
    }

    fn run(&self, ctx: &Ctx, mut cfg: CfgArtifact) -> Result<SsaArtifact, CoreError> {
        let mut lifted = LiftPass.run(ctx, cfg.clone())?;
        crate::alloca::past_probe_calls(ctx, &mut lifted);
        crate::alloca::past_probes(ctx.arch, &mut cfg, &mut lifted);
        crate::callee::keep_what_callees_leave(ctx, &cfg, &mut lifted);
        let (fr, fr2) = crate::ir::float_return_registers(ctx);
        let mut ssa = build_ssa(ctx.arch, &cfg, &lifted, fr, fr2);
        crate::alloca::settle(&mut ssa.blocks, ctx.arch, if crate::ir::float_args_share_position(ctx) { 0x20 } else { 0 });
        let word = ctx.arch.pointer_size().map_or(0, |bytes| n0xis_arch::Bits::from(bytes) * 8);
        ssa.raw_flow.floats_passed = floats_passed(&cfg, &ssa.blocks, &crate::typeinfer::abi_arg_regs(ctx), crate::ir::float_arg_registers(ctx));
        let result = crate::ir::abi_return_register(ctx);
        // gcc passes the first argument of an i386 function of its own in the same register,
        // and so does a convention that is not C's, where the function reads what it holds.
        let not_given = result.as_deref().is_some_and(|r| word == 64 && !crate::typeinfer::abi_arg_regs(ctx).contains(&r) && !reads_as_entered(&ssa.blocks, r));
        ssa.raw_flow.returns = return_evidence(&ssa.blocks, result.as_deref(), not_given, word, ctx.arch.stack_pointer().map(|sp| (sp, ctx.arch.pointer_size())));
        let returns = &mut ssa.raw_flow.returns;
        // Nothing in the integer register, and in the other a number that may be the result.
        returns.value |= ssa.raw_flow.number_read_too && returns.any && returns.calls.is_empty();
        if returns.any && !returns.only_returned && !ssa.float_return {
            let frame = || ctx.arch.stack_pointer().map(|sp| frame_offsets(&ssa.blocks, sp, ctx.arch.pointer_size()));
            returns.floats = floats_left(&ssa.blocks, &ssa.raw_flow.float_at_ret, frame);
        }
        Ok(ssa)
    }
}

/// Whether the function computes with what `reg` held as it was entered. To keep it on the
/// stack is not to, nor is what a function with unnamed arguments does with `al`, the count
/// of them in vector registers: it compares it with zero.
fn reads_as_entered(blocks: &[SsaBlock], reg: &str) -> bool {
    let entry = format!("{reg}.0");
    let mut read = BTreeSet::new();
    for s in blocks.iter().flat_map(|b| &b.stmts) {
        match &s.stmt {
            MicroStmt::Return(_) | MicroStmt::Store { value: MicroExpr::Var(_), .. } => {}
            MicroStmt::Assign { dst, value: MicroExpr::Var(v) } if ssa_root(dst) == ssa_root(v) => {}
            MicroStmt::Assign { dst, value: MicroExpr::Compare { kind: CmpKind::Test, .. } } if ssa_root(dst) == FLAGS_VAR => {}
            MicroStmt::Call { args, .. } if args.iter().all(|a| matches!(a, MicroExpr::Var(_))) => {}
            stmt => stmt_uses(stmt, &mut read),
        }
    }
    read.contains(&entry)
}

/// See [`ReturnEvidence::floats`]. `at_ret` is what stands in the floating register at each
/// way back; one that ends in another function leaves what that one does. `frame` places
/// what the function keeps on its stack.
fn floats_left(blocks: &[SsaBlock], at_ret: &[FloatAtRet], frame: impl FnOnce() -> Option<Frame>) -> FloatsLeft {
    let mut left: HashMap<&str, &CallTarget> = HashMap::new();
    let mut made: HashMap<&str, &MicroExpr> = HashMap::new();
    let mut from: HashMap<&str, Vec<&str>> = HashMap::new();
    for b in blocks {
        from.extend(b.phis.iter().map(|p| (p.dst.as_str(), p.inputs.iter().map(|i| i.value.as_str()).collect())));
        let mut last = None;
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Call { target, ret, .. } => {
                    last = Some((s.va, target));
                    left.extend(ret.as_deref().map(|r| (r, target)));
                }
                // Kept over a call that leaves it alone.
                MicroStmt::Assign { dst, value: MicroExpr::Var(v) } if ssa_root(v) == ssa_root(dst) => {
                    from.insert(dst, vec![v]);
                }
                MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } => {
                    left.extend(last.filter(|(va, _)| *va == s.va && u == n0xis_arch::CALL_CLOBBER).map(|(_, t)| (dst.as_str(), t)));
                }
                MicroStmt::Assign { dst, value } => {
                    made.insert(dst, value);
                }
                _ => {}
            }
        }
    }
    let mut out = FloatsLeft::default();
    let mut returned: BTreeSet<&str> = BTreeSet::new();
    let mut work: Vec<&str> = Vec::new();
    for at in at_ret {
        let b = &blocks[at.block];
        if b.terminator != "tail-call" {
            work.push(&at.version);
        } else if let Some(MicroStmt::Call { target, .. }) = b.stmts.iter().rev().map(|s| &s.stmt).find(|s| matches!(s, MicroStmt::Call { .. })) {
            out.calls.push(target.clone());
        }
    }
    while let Some(v) = work.pop() {
        if !returned.insert(v) {
            continue;
        }
        match (from.get(v), left.get(v)) {
            (Some(inputs), _) => work.extend(inputs),
            (None, Some(target)) => out.calls.push((*target).clone()),
            (None, None) if made.contains_key(v) => out.and_made = true,
            (None, None) => return FloatsLeft::default(),
        }
    }
    if out.calls.is_empty() || read_for_something_else(blocks, &returned, &from, &made, frame) { FloatsLeft::default() } else { out }
}

/// Whether something but the `ret` reads one of the `returned` versions. What only makes
/// another of them does not: `sum = sum + a[i]`. Nor does keeping one on the stack over a
/// call, where it is loaded back to be returned.
fn read_for_something_else(blocks: &[SsaBlock], returned: &BTreeSet<&str>, from: &HashMap<&str, Vec<&str>>, made: &HashMap<&str, &MicroExpr>, frame: impl FnOnce() -> Option<Frame>) -> bool {
    // The same values by the names they have further on.
    let mut watched = returned.clone();
    loop {
        let before = watched.len();
        watched.extend(from.iter().filter(|(_, of)| of.iter().any(|v| watched.contains(v))).map(|(to, _)| *to).collect::<Vec<_>>());
        if watched.len() == before {
            break;
        }
    }
    let mut kept: Vec<&MicroExpr> = Vec::new();
    let mut read: BTreeSet<String> = BTreeSet::new();
    // What another register is made of is read where that one is: the second half of a pair,
    // made of the first, is left at the `ret` too, and nothing here reads it.
    let mut makes: HashMap<&str, &MicroExpr> = HashMap::new();
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Return(_) => continue,
                MicroStmt::Assign { dst, .. } if from.contains_key(dst.as_str()) => continue,
                MicroStmt::Assign { dst, value } => {
                    makes.insert(dst, value);
                }
                MicroStmt::Store { addr, value: MicroExpr::Var(v), .. } if watched.contains(v.as_str()) => {
                    kept.push(addr);
                    collect_expr_vars(addr, &mut read);
                }
                stmt => stmt_uses(stmt, &mut read),
            }
        }
        b.condition.iter().for_each(|c| collect_expr_vars(c, &mut read));
    }
    let mut work: Vec<String> = read.iter().cloned().collect();
    while let Some(v) = work.pop() {
        let mut of = BTreeSet::new();
        makes.get(v.as_str()).iter().for_each(|e| collect_expr_vars(e, &mut of));
        of.extend(from.get(v.as_str()).into_iter().flatten().map(|v| v.to_string()));
        work.extend(of.into_iter().filter(|r| read.insert(r.clone())));
    }
    if watched.iter().any(|v| read.contains(*v)) {
        return true;
    }
    if kept.is_empty() {
        return false;
    }
    let Some(frame) = frame() else { return true };
    let back: BTreeSet<i128> = returned.iter().filter_map(|v| made.get(v)).filter_map(|e| if let MicroExpr::Load { addr, .. } = e { frame.offset_of(addr) } else { None }).collect();
    kept.iter().any(|addr| frame.offset_of(addr).is_none_or(|at| !back.contains(&at)))
}

/// See [`RawFlow::floats_passed`]: which of `regs` no path to each call has written. A call
/// the convention lets change them writes them all, so only what comes first is ever here.
fn floats_passed(cfg: &CfgArtifact, blocks: &[SsaBlock], ints: &[&str], regs: &[&str]) -> Vec<FloatsPassed> {
    if regs.is_empty() {
        return Vec::new();
    }
    let writes = |s: &SsaStmt| stmt_dst(&s.stmt).and_then(|d| regs.iter().position(|r| d.split('.').next() == Some(*r))).map_or(0, |i| 1u64 << i);
    let own: Vec<u64> = blocks.iter().map(|b| b.stmts.iter().map(writes).fold(0, |a, w| a | w)).collect();
    let index: HashMap<u64, usize> = cfg.blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
    let mut before = vec![0u64; blocks.len()];
    let mut work: Vec<usize> = (0..blocks.len()).collect();
    while let Some(i) = work.pop() {
        let after = before[i] | own[i];
        for to in cfg.blocks.get(i).into_iter().flat_map(|b| &b.successors).filter_map(|s| index.get(&s.to.0).copied()).filter(|&t| t < blocks.len()) {
            if before[to] | after != before[to] {
                before[to] |= after;
                work.push(to);
            }
        }
    }
    // What each vector register is a copy or a merge of, if it ever is: seldom of what came
    // in, and only then is it asked which version stands at a call.
    let mut from: HashMap<&str, Vec<&str>> = HashMap::new();
    for b in blocks {
        for p in b.phis.iter().filter(|p| in_a_vector(&p.dst)) {
            from.insert(&p.dst, p.inputs.iter().map(|i| i.value.as_str()).collect());
        }
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && let Some(v) = copied_var(value).filter(|v| in_a_vector(v) && in_a_vector(dst))
            {
                from.insert(dst, vec![v]);
            }
        }
    }
    let position = |v: &str| v.strip_suffix(".0").and_then(|root| regs.iter().position(|r| *r == root));
    let crossed = from.iter().any(|(dst, of)| regs.contains(&ssa_root(dst)) && of.iter().any(|v| from.contains_key(v) || position(v).is_some()));
    let made = made_of_what_came(blocks, ints, regs);
    let made_in = made.keys().filter_map(|v| regs.iter().position(|r| *r == ssa_root(v))).fold(0u64, |m, i| m | 1 << i);
    let versions = (crossed || made_in != 0).then(|| crate::callee::Versions::of(cfg, blocks));
    let version = |b: usize, at: usize, i: usize| versions.as_ref()?.before(b, at, regs[i]);
    let entries_of = |b: usize, at: usize, i: usize| {
        let version = version(b, at, i).unwrap_or_default();
        let (mut seen, mut work) = (BTreeSet::new(), vec![version.as_str()]);
        let (mut entries, mut always) = (BTreeSet::new(), true);
        while let Some(v) = work.pop() {
            if !seen.insert(v) {
                continue;
            }
            match (from.get(v), position(v)) {
                (Some(of), _) => work.extend(of),
                (None, Some(entry)) => _ = entries.insert(entry),
                (None, None) => always = false,
            }
        }
        entries.into_iter().map(move |from| GivenOn { at: i, from, always }).collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    for (bi, (b, written)) in blocks.iter().zip(before).enumerate() {
        let mut written = written;
        for (si, s) in b.stmts.iter().enumerate() {
            if let MicroStmt::Call { target, .. } = &s.stmt
                && !matches!(target, CallTarget::Intrinsic(_))
            {
                let as_it_came = |i: usize| written & (1 << i) == 0;
                let holds: Vec<GivenOn> = (0..regs.len())
                    .flat_map(|i| match as_it_came(i) {
                        true => vec![GivenOn { at: i, from: i, always: true }],
                        false if crossed => entries_of(bi, si, i),
                        false => Vec::new(),
                    })
                    .collect();
                let given = |i: usize| version(bi, si, i).and_then(|v| made.get(v.as_str())).into_iter().flatten().map(move |entry| (i, entry.to_string()));
                let made_of: Vec<(usize, String)> = (0..regs.len()).filter(|&i| made_in & (1 << i) != 0 && !as_it_came(i)).flat_map(given).collect();
                if !holds.is_empty() || !made_of.is_empty() {
                    out.push(FloatsPassed { at: s.va, target: target.clone(), holds, made_of });
                }
            }
            written |= writes(s);
        }
    }
    out
}

/// For each version of `regs` this body computes, the entry values an instruction read on
/// the way to it: `cvtsi2sd xmm0,edi` reads `rdi`, `movss xmm0,[rdi+8]` does. Where only a
/// call takes the number and nobody has said yet that it does, propagation drops both.
fn made_of_what_came<'b>(blocks: &'b [SsaBlock], ints: &[&str], regs: &[&str]) -> HashMap<&'b str, BTreeSet<&'b str>> {
    fn reads<'b>(e: &'b MicroExpr, out: &mut Vec<&'b str>) {
        match e {
            MicroExpr::Var(v) => out.push(v),
            // Zero, whatever was there; and what a write to part of a register keeps of it.
            MicroExpr::Binary(BinOp::Xor | BinOp::Sub, l, r) if l == r => {}
            MicroExpr::Binary(BinOp::Or, old, new) if matches!(old.as_ref(), MicroExpr::Binary(BinOp::And, x, keep) if matches!((x.as_ref(), keep.as_ref()), (MicroExpr::Var(_), MicroExpr::Const { .. }))) => reads(new, out),
            // What a function gives is not made of what its call lists.
            MicroExpr::Call { target, .. } if !matches!(target, CallTarget::Intrinsic(_)) => {}
            _ => crate::typeinfer::expr_children(e).for_each(|c| reads(c, out)),
        }
    }
    // Forward from each entry value to what is made of it, once over each edge. A copy and
    // a join of two paths make nothing: what came in on one of the paths is still that.
    let mut into: HashMap<&str, Vec<(&str, bool)>> = HashMap::new();
    let mut asked = Vec::new();
    for b in blocks {
        for p in &b.phis {
            p.inputs.iter().for_each(|i| into.entry(&i.value).or_default().push((&p.dst, false)));
            asked.push(p.dst.as_str());
        }
        for s in &b.stmts {
            let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
            let mut read = Vec::new();
            reads(value, &mut read);
            // A copy of what came in is what came in ([`FloatsPassed::holds`]).
            if copied_var(value).is_none_or(|v| !regs.contains(&ssa_root(v))) {
                asked.push(dst.as_str());
            }
            // From one file of registers to the other, `movq xmm0,rdi`, it makes a number.
            let makes = copied_var(value).is_none_or(|v| ssa_root(v).starts_with("xmm") != ssa_root(dst).starts_with("xmm"));
            read.into_iter().for_each(|v| into.entry(v).or_default().push((dst, makes)));
        }
    }
    asked.retain(|v| regs.contains(&ssa_root(v)));
    if asked.is_empty() {
        return HashMap::new();
    }
    let mut entries: Vec<&str> = into.keys().copied().filter(|v| v.strip_suffix(".0").is_some_and(|r| ints.contains(&r) || regs.contains(&r))).collect();
    if !entries.is_empty() {
        let decide = crate::demand::decide(blocks, asked.iter().copied());
        entries.retain(|v| decide.contains(*v));
    }
    let mut out: HashMap<&str, BTreeSet<&str>> = asked.into_iter().map(|v| (v, BTreeSet::new())).collect();
    for entry in entries {
        let (mut seen, mut work) = (BTreeSet::from([(entry, false)]), vec![(entry, false)]);
        while let Some((v, made)) = work.pop() {
            for (to, makes) in into.get(v).into_iter().flatten().copied() {
                let made = made || makes;
                if seen.insert((to, made)) {
                    work.push((to, made));
                    if let Some(of) = out.get_mut(to).filter(|_| made) {
                        of.insert(entry);
                    }
                }
            }
        }
    }
    out.retain(|_, of| !of.is_empty());
    out
}

fn stmt_dst(stmt: &MicroStmt) -> Option<&str> {
    match stmt {
        MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
        MicroStmt::Call { ret: Some(r), .. } => Some(r.as_str()),
        _ => None,
    }
}

pub(crate) fn collect_expr_vars(e: &MicroExpr, out: &mut BTreeSet<String>) {
    match e {
        MicroExpr::Var(name) => {
            if !out.contains(name) {
                out.insert(name.clone());
            }
        }
        MicroExpr::Load { addr, .. } => collect_expr_vars(addr, out),
        MicroExpr::Unary(_, v) => collect_expr_vars(v, out),
        MicroExpr::Binary(_, l, r) => {
            collect_expr_vars(l, out);
            collect_expr_vars(r, out);
        }
        MicroExpr::Cast { expr, .. } => collect_expr_vars(expr, out),
        MicroExpr::AddrOf(e2) => collect_expr_vars(e2, out),
        MicroExpr::Compare { lhs, rhs, .. } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        MicroExpr::Select { cond, a, b } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(a, out);
            collect_expr_vars(b, out);
        }
        // Never produced by `lift`/SSA renaming (only by the optimizer's
        // expression-propagation), but matched exhaustively for correctness.
        MicroExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_vars(e, out);
            }
            for a in args {
                collect_expr_vars(a, out);
            }
        }
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
    }
}

fn collect_stmt_vars(stmt: &MicroStmt, out: &mut BTreeSet<String>) {
    match stmt {
        MicroStmt::Assign { dst, value } => {
            out.insert(dst.clone());
            collect_expr_vars(value, out);
        }
        MicroStmt::Store { addr, value, .. } => {
            collect_expr_vars(addr, out);
            collect_expr_vars(value, out);
        }
        MicroStmt::Call { target, args, ret } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_vars(e, out);
            }
            for a in args {
                collect_expr_vars(a, out);
            }
            if let Some(r) = ret {
                out.insert(r.clone());
            }
        }
        MicroStmt::Return(Some(e)) => collect_expr_vars(e, out),
        // An unlifted instruction's reads are variables like any other: each
        // needs an entry version, or a read of a register nothing in the
        // function writes would have no name to be renamed to.
        MicroStmt::Unlifted { reads, .. } => out.extend(reads.regs().iter().cloned()),
        MicroStmt::Return(None) | MicroStmt::Nop => {}
    }
}

fn rename_expr(e: &MicroExpr, stacks: &HashMap<String, Vec<String>>) -> MicroExpr {
    match e {
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => e.clone(),
        MicroExpr::Var(name) => {
            let top = stacks.get(name).and_then(|s| s.last()).cloned().unwrap_or_else(|| name.clone());
            MicroExpr::Var(top)
        }
        MicroExpr::Load { addr, bits, signed } => {
            MicroExpr::Load { addr: Box::new(rename_expr(addr, stacks)), bits: *bits, signed: *signed }
        }
        MicroExpr::Unary(op, v) => MicroExpr::Unary(*op, Box::new(rename_expr(v, stacks))),
        MicroExpr::Binary(op, l, r) => {
            MicroExpr::Binary(*op, Box::new(rename_expr(l, stacks)), Box::new(rename_expr(r, stacks)))
        }
        MicroExpr::Cast { signed, bits, expr } => {
            MicroExpr::Cast { signed: *signed, bits: *bits, expr: Box::new(rename_expr(expr, stacks)) }
        }
        MicroExpr::AddrOf(e2) => MicroExpr::AddrOf(Box::new(rename_expr(e2, stacks))),
        MicroExpr::Compare { kind, lhs, rhs } => {
            MicroExpr::Compare { kind: *kind, lhs: Box::new(rename_expr(lhs, stacks)), rhs: Box::new(rename_expr(rhs, stacks)) }
        }
        MicroExpr::Select { cond, a, b } => MicroExpr::Select {
            cond: Box::new(rename_expr(cond, stacks)),
            a: Box::new(rename_expr(a, stacks)),
            b: Box::new(rename_expr(b, stacks)),
        },
        MicroExpr::Call { target, args } => MicroExpr::Call {
            target: rename_call_target(target, stacks),
            args: args.iter().map(|a| rename_expr(a, stacks)).collect(),
        },
    }
}

/// Resolve a `setcc` carrier the lifter emitted (`OpaqueFlags{"setcc:<jcc>"}`)
/// into the reconstructed boolean of that condition, using the `flags` value
/// reaching this point — the mid-block twin of how a `cjmp` terminator is
/// resolved from `end_flags_name`. The soundness guarantee is identical: the
/// reaching `Compare` captured its operands at flag-set time, so the recovered
/// condition tests the right values even if a source register was reassigned
/// between the compare and the `setcc`. When the reaching flags are not a
/// precise `Compare` (an intervening opaque flag-setter), `branch_condition`
/// yields a `/*cond*/` placeholder — sound-but-vague, never a wrong guess. Flags that
/// paths merge are answered later, by [`crate::merged_flags::settle`].
/// Anything that is not a `setcc:` marker passes through untouched.
fn resolve_flag_marker(
    value: MicroExpr,
    arch: &dyn Arch,
    stacks: &HashMap<String, Vec<String>>,
    defs: &HashMap<String, MicroExpr>,
) -> MicroExpr {
    // The walk is over the **whole** expression, not just its root. `setg al`
    // writes one byte of `rax`, so the marker sits inside the read-modify-write
    // that preserves the other seven — `(rax & ~0xff) | (uint8_t)<marker>`.
    // Matching only at the root left the marker unresolved there, and an
    // unresolved marker is a variable nothing defines. Recursion costs nothing
    // and removes the structural assumption that bit it.
    let go = |e: MicroExpr| resolve_flag_marker(e, arch, stacks, defs);
    let boxed = |e: Box<MicroExpr>| Box::new(resolve_flag_marker(*e, arch, stacks, defs));
    match value {
        MicroExpr::OpaqueFlags { mnemonic } if mnemonic.starts_with("setcc:") => {
            let jcc = mnemonic.strip_prefix("setcc:").expect("just checked the prefix");
            crate::merged_flags::condition(arch, jcc, stacks.get(FLAGS_VAR).and_then(|s| s.last()), defs)
        }
        // A `cmovcc` select carries the marker in its condition; the operands
        // are already renamed, and walking them again is a no-op.
        MicroExpr::Select { cond, a, b } => {
            MicroExpr::Select { cond: boxed(cond), a: boxed(a), b: boxed(b) }
        }
        MicroExpr::Unary(op, e) => MicroExpr::Unary(op, boxed(e)),
        MicroExpr::Binary(op, l, r) => MicroExpr::Binary(op, boxed(l), boxed(r)),
        MicroExpr::Cast { signed, bits, expr } => {
            MicroExpr::Cast { signed, bits, expr: boxed(expr) }
        }
        MicroExpr::Load { addr, bits, signed } => {
            MicroExpr::Load { addr: boxed(addr), bits, signed }
        }
        MicroExpr::AddrOf(e) => MicroExpr::AddrOf(boxed(e)),
        MicroExpr::Compare { kind, lhs, rhs } => {
            MicroExpr::Compare { kind, lhs: boxed(lhs), rhs: boxed(rhs) }
        }
        MicroExpr::Call { target, args } => {
            MicroExpr::Call { target, args: args.into_iter().map(go).collect() }
        }
        other => other,
    }
}

fn rename_call_target(target: &CallTarget, stacks: &HashMap<String, Vec<String>>) -> CallTarget {
    match target {
        CallTarget::Direct { va } => CallTarget::Direct { va: *va },
        CallTarget::Indirect(e) => CallTarget::Indirect(Box::new(rename_expr(e, stacks))),
        CallTarget::Intrinsic(name) => CallTarget::Intrinsic(name.clone()),
    }
}

fn fresh(var: &str, counters: &mut HashMap<String, u32>) -> String {
    let c = counters.entry(var.to_string()).or_insert(0);
    *c += 1;
    format!("{var}.{c}")
}

/// Rename one statement: uses first (against the stacks as they stand), then
/// any def gets a fresh version pushed. Returns the rewritten statement;
/// pushed variable names are appended to `pushed` so the caller can restore
/// the stacks on the way back out of this block.
fn rename_stmt(
    stmt: &MicroStmt,
    arch: &dyn Arch,
    stacks: &mut HashMap<String, Vec<String>>,
    counters: &mut HashMap<String, u32>,
    defs: &mut HashMap<String, MicroExpr>,
    pushed: &mut Vec<String>,
) -> MicroStmt {
    match stmt {
        MicroStmt::Assign { dst, value } => {
            let renamed_value = resolve_flag_marker(rename_expr(value, stacks), arch, stacks, defs);
            let name = fresh(dst, counters);
            stacks.entry(dst.clone()).or_default().push(name.clone());
            defs.insert(name.clone(), renamed_value.clone());
            pushed.push(dst.clone());
            MicroStmt::Assign { dst: name, value: renamed_value }
        }
        MicroStmt::Store { addr, value, bits } => MicroStmt::Store {
            addr: rename_expr(addr, stacks),
            value: resolve_flag_marker(rename_expr(value, stacks), arch, stacks, defs),
            bits: *bits,
        },
        MicroStmt::Call { target, args, ret } => {
            let renamed_target = rename_call_target(target, stacks);
            let renamed_args = args.iter().map(|a| rename_expr(a, stacks)).collect();
            let renamed_ret = ret.as_ref().map(|r| {
                let name = fresh(r, counters);
                stacks.entry(r.clone()).or_default().push(name.clone());
                defs.insert(name.clone(), MicroExpr::Unknown("call-result".to_string()));
                pushed.push(r.clone());
                name
            });
            MicroStmt::Call { target: renamed_target, args: renamed_args, ret: renamed_ret }
        }
        MicroStmt::Return(e) => MicroStmt::Return(e.as_ref().map(|x| rename_expr(x, stacks))),
        MicroStmt::Nop => MicroStmt::Nop,
        // The reads take the version reaching the instruction, exactly as an
        // expression's variables do — this is what makes them *uses* to every
        // pass downstream (DCE, liveness, parameter recovery).
        //
        // An instruction that may read anything reads, here, the reaching
        // version of every variable the function names: the widest set that
        // matters, since a register nothing in the function mentions has no
        // definition to keep alive. Stated as a bound, so it keeps those
        // definitions without being evidence that any one of them is read.
        // The pseudo-variables (`flags`, the jump target) are not registers.
        MicroStmt::Unlifted { va, text, reads, mem } => MicroStmt::Unlifted {
            va: *va,
            text: text.clone(),
            reads: match reads {
                UnliftedReads::Unknown => {
                    let every: BTreeSet<&String> = stacks.keys().filter(|v| *v != FLAGS_VAR && *v != JUMP_TARGET_VAR).collect();
                    UnliftedReads::Bound(every.into_iter().filter_map(|v| stacks[v].last().cloned()).collect())
                }
                known => known.map_names(|n| stacks.get(n).and_then(|s| s.last()).cloned().unwrap_or_else(|| n.to_string())),
            },
            mem: *mem,
        },
    }
}

/// Dominator-tree preorder renaming walk (Cytron et al.). `root` is a block
/// *index* (identical to its `CfgBlock::id` — both are assigned in the same
/// address-sorted enumeration by `CfgPass`). The walk keeps its own stack: a run
/// of `if`s one after another makes the tree as deep as the function is long.
#[allow(clippy::too_many_arguments)]
fn rename_tree(
    root: usize,
    arch: &dyn Arch,
    cfg: &CfgArtifact,
    lifted: &LiftedFunction,
    succ: &[Vec<usize>],
    children: &[Vec<usize>],
    phis: &mut [Vec<Phi>],
    stacks: &mut HashMap<String, Vec<String>>,
    counters: &mut HashMap<String, u32>,
    defs: &mut HashMap<String, MicroExpr>,
    out_stmts: &mut [Vec<SsaStmt>],
    end_flags_name: &mut [Option<String>],
    visited: &mut [bool],
    float_ret: Option<&str>,
    float_ret2: Option<&str>,
    ret_sites: &mut Vec<RetSite>,
) {
    let pushed = rename_block(
        root, arch, cfg, lifted, phis, stacks, counters, defs, out_stmts, end_flags_name, visited, float_ret, float_ret2,
        ret_sites,
    );
    feed_successors(root, cfg, succ, phis, stacks);
    let mut open = vec![(root, pushed, 0usize)];
    while let Some((b, pushed, next)) = open.last_mut() {
        if let Some(&c) = children[*b].get(*next) {
            *next += 1;
            let pushed = rename_block(
                c, arch, cfg, lifted, phis, stacks, counters, defs, out_stmts, end_flags_name, visited, float_ret,
                float_ret2, ret_sites,
            );
            feed_successors(c, cfg, succ, phis, stacks);
            open.push((c, pushed, 0));
        } else {
            // Restore the stacks for siblings.
            for var in pushed.iter().rev() {
                if let Some(stack) = stacks.get_mut(var) {
                    stack.pop();
                }
            }
            open.pop();
        }
    }
}

/// Renames one block; returns the variables whose stacks it pushed, for the walk
/// to pop when it leaves the block's subtree.
#[allow(clippy::too_many_arguments)]
fn rename_block(
    b: usize,
    arch: &dyn Arch,
    cfg: &CfgArtifact,
    lifted: &LiftedFunction,
    phis: &mut [Vec<Phi>],
    stacks: &mut HashMap<String, Vec<String>>,
    counters: &mut HashMap<String, u32>,
    defs: &mut HashMap<String, MicroExpr>,
    out_stmts: &mut [Vec<SsaStmt>],
    end_flags_name: &mut [Option<String>],
    visited: &mut [bool],
    float_ret: Option<&str>,
    float_ret2: Option<&str>,
    ret_sites: &mut Vec<RetSite>,
) -> Vec<String> {
    visited[b] = true;
    let mut pushed: Vec<String> = Vec::new();

    // 1. Phi defs at the top of the block.
    for phi in phis[b].iter_mut() {
        let name = fresh(&phi.var, counters);
        stacks.entry(phi.var.clone()).or_default().push(name.clone());
        defs.insert(name.clone(), MicroExpr::Unknown(format!("phi({})", phi.var)));
        phi.dst = name;
        pushed.push(phi.var.clone());
    }

    // 2. Straight-line statements.
    for lstmt in &lifted.blocks[b].stmts {
        let renamed = rename_stmt(&lstmt.stmt, arch, stacks, counters, defs, &mut pushed);
        // The statement stays as lifted. What a later branch reads of these flags
        // can say more, once the instruction that set them is known.
        if let MicroStmt::Assign { dst, value } = &renamed
            && dst.split('.').next() == Some(FLAGS_VAR)
            && let Some(insn) = cfg.blocks[b].insns.iter().find(|i| i.va == lstmt.va)
            && let Some(known) = arch.flags_of_operation(&insn.mnemonic, value, &|name| defs.get(name).cloned())
        {
            defs.insert(dst.clone(), known);
        }
        // The reaching value of the ABI's *float* return register at this `ret`.
        // Reading it here is the whole reason this is recorded during renaming
        // rather than after it: `stacks` **is** the reaching-definition map, and
        // the lift's `return rax;` never mentions the other candidate, so there
        // is nothing to read it off afterwards.
        if matches!(renamed, MicroStmt::Return(Some(_)))
            && let Some(fr) = float_ret
            && let Some(reaching) = stacks.get(fr).and_then(|st| st.last())
        {
            let float2 = float_ret2.and_then(|r| stacks.get(r)).and_then(|st| st.last()).cloned();
            ret_sites.push(RetSite { block: b, stmt: out_stmts[b].len(), float: reaching.clone(), float2 });
        }
        out_stmts[b].push(SsaStmt { va: lstmt.va, stmt: renamed });
    }
    end_flags_name[b] = stacks.get(FLAGS_VAR).and_then(|s| s.last()).cloned();

    pushed
}

/// Feeds the values a block leaves into each successor's phis, while the stacks
/// still say what it leaves.
fn feed_successors(
    b: usize,
    cfg: &CfgArtifact,
    succ: &[Vec<usize>],
    phis: &mut [Vec<Phi>],
    stacks: &HashMap<String, Vec<String>>,
) {
    for &s in &succ[b] {
        for phi in phis[s].iter_mut() {
            if let Some(top) = stacks.get(&phi.var).and_then(|st| st.last()) {
                phi.inputs.push(PhiInput { from_block: Some(cfg.blocks[b].id), value: top.clone() });
            }
        }
    }
}

/// One `ret` and the SSA value of the ABI's float return register that reaches
/// it — recorded while the reaching-definition stacks are still live.
struct RetSite {
    block: usize,
    stmt: usize,
    float: String,
    /// The reaching value of the ABI's *second* float return register, when the
    /// convention has one.
    float2: Option<String>,
}

/// Every SSA name a statement **reads**, for the purpose of "did anything in
/// this function consume this value".
///
/// Definitions (`Assign`'s `dst`, a call's `ret`) are absent because a name is
/// not a consumer of itself. So is a `Return`'s operand: being handed to the
/// caller is the opposite of being consumed here, and counting it would make
/// every candidate look consumed the moment it is the returned one.
fn stmt_uses(stmt: &MicroStmt, out: &mut BTreeSet<String>) {
    match stmt {
        MicroStmt::Assign { value, .. } => collect_expr_vars(value, out),
        MicroStmt::Store { addr, value, .. } => {
            collect_expr_vars(addr, out);
            collect_expr_vars(value, out);
        }
        MicroStmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_vars(e, out);
            }
            for a in args {
                collect_expr_vars(a, out);
            }
        }
        // An unlifted instruction consumes what it reads — a bound included:
        // "may consume" is enough to stop a value from being called unread.
        MicroStmt::Unlifted { reads, .. } => out.extend(reads.regs().iter().cloned()),
        MicroStmt::Return(_) | MicroStmt::Nop => {}
    }
}

/// Whether `name` is loaded from the slot its register was pushed to on entry. clang makes
/// room for one word with `push rax` and gives it back with `pop rax`: no result, though a
/// load like any other.
fn put_back(name: &str, value: &MicroExpr, blocks: &[SsaBlock], stack_pointer: &str, word_bytes: Option<u8>) -> bool {
    let MicroExpr::Load { addr, .. } = value else { return false };
    let at = frame_offsets(blocks, stack_pointer, word_bytes);
    let Some(slot) = at.offset_of(addr) else { return false };
    let entry = format!("{}.0", ssa_root(name));
    blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(&s.stmt, MicroStmt::Store { addr, value: MicroExpr::Var(v), .. } if *v == entry && at.offset_of(addr) == Some(slot)))
}

/// The guard of the thread's stack: `fs:0x28`, on i386 `gs:0x14`, in a kernel `gs:0x28`.
/// Another place there is a variable of the thread: `return a - counter;` takes one away as
/// the check does.
fn is_the_guard(e: &MicroExpr) -> bool {
    let MicroExpr::Load { addr, .. } = e else { return false };
    let MicroExpr::Call { target: CallTarget::Intrinsic(name), args } = addr.as_ref() else { return false };
    matches!((name.as_str(), args.as_slice()), ("__seg_fs", [MicroExpr::Const { value: 0x28, .. }]) | ("__seg_gs", [MicroExpr::Const { value: 0x14 | 0x28, .. }]))
}

/// Whether `e` takes the thread's stack guard away from the copy kept in the frame:
/// `mov rax,[rbp-8]; sub rax,fs:0x28; jne fail`. The difference is made for the branch, and
/// gcc makes it in `rax` where the function returns nothing there.
fn checks_the_guard(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Binary(BinOp::Sub | BinOp::Xor, l, r) if is_the_guard(l) || is_the_guard(r))
}

/// The version `stmt` compares with what is in memory: clang's check of the guard,
/// `mov rax,fs:0x28; cmp rax,[rsp+8]; jne fail`.
fn compared_with_memory(stmt: &MicroStmt) -> Option<&str> {
    let MicroStmt::Assign { value: MicroExpr::Compare { kind: CmpKind::Cmp, lhs, rhs }, .. } = stmt else { return None };
    match (lhs.as_ref(), rhs.as_ref()) {
        (MicroExpr::Var(v), MicroExpr::Load { .. }) | (MicroExpr::Load { .. }, MicroExpr::Var(v)) => Some(v),
        _ => None,
    }
}

/// Was `name` **computed by this function**, as opposed to arriving in the
/// register from outside it?
///
/// Three things are not a computation: the entry value of a register (the
/// caller put it there), a call's clobber (the model saying it no longer knows),
/// and a phi none of whose inputs is itself a computation. A phi *is* one when
/// every input is — that is the shared-epilogue shape, where each arm computes
/// the value and one `ret` returns the merge. Requiring *every* input keeps the
/// partial case (`if (c) xmm0 = …;`) out: a value only some paths produce is not
/// this function's answer.
fn computed_here(
    name: &str,
    defs: &HashMap<String, MicroExpr>,
    phi_inputs: &HashMap<String, Vec<String>>,
    seen: &mut BTreeSet<String>,
) -> bool {
    match defs.get(name) {
        None => false,
        Some(MicroExpr::Unknown(_)) => match phi_inputs.get(name) {
            Some(inputs) if !inputs.is_empty() => {
                // A back edge reaches its own phi; it can neither confirm nor
                // veto, so it is skipped rather than answered.
                if !seen.insert(name.to_string()) {
                    return true;
                }
                inputs.iter().all(|i| computed_here(i, defs, phi_inputs, seen))
            }
            _ => false,
        },
        // Kept over a call that leaves the register alone: what it was before.
        Some(MicroExpr::Var(from)) if ssa_root(from) == ssa_root(name) => computed_here(from, defs, phi_inputs, seen),
        Some(_) => true,
    }
}

/// Point each `ret` at the register that actually carries this function's
/// result.
///
/// The lift sees one instruction at a time, so a `ret` can only be modelled as
/// `return <integer return register>;` — it has no way to know the function
/// returns a `double`, which comes back in a different register file entirely.
/// Left there, the float result is a value nothing reads: DCE removes it and
/// everything that produced it, and the function renders as an empty body
/// returning the caller's own `rax`. Measured on a purpose-built target where
/// every return type was known in advance, that was **every** function
/// returning `float` or `double` and no others.
///
/// The rule that separates the two: at this `ret`, the float return register
/// holds a value this function **computed and nothing here reads**. A value
/// computed for no local consumer was computed for the caller. When the integer
/// register is the real result the float register fails the test either way — it
/// still holds the caller's value (nothing computed), or it holds something a
/// store or a convert consumed (something reads it), which is exactly the shape
/// of a function that returns a pointer and writes a `double` through it.
///
/// Returns `(retargeted, pair)` — whether any `ret` was retargeted, and whether
/// the result spans both vector return registers. Both are facts type recovery
/// needs and cannot re-derive once the optimizer has folded the register names
/// away.
/// The flags an instruction sets from its own result, which read nothing it was not
/// going to produce anyway (see [`retarget_float_returns`]).
fn flags_by_product(stmt: &MicroStmt) -> bool {
    matches!(stmt, MicroStmt::Assign { dst, value: MicroExpr::Compare { kind: CmpKind::Result | CmpKind::LogicalResult, .. } } if dst.split('.').next() == Some(FLAGS_VAR))
}

fn in_a_vector(name: &str) -> bool {
    name.starts_with("xmm")
}

/// Everything `name` is made of, itself with it, back through assignments and merges.
fn made_of(name: &str, defs: &HashMap<String, MicroExpr>, phi_inputs: &HashMap<String, Vec<String>>) -> BTreeSet<String> {
    let (mut seen, mut work) = (BTreeSet::new(), vec![name.to_string()]);
    while let Some(v) = work.pop() {
        if !seen.insert(v.clone()) {
            continue;
        }
        let mut from = BTreeSet::new();
        if let Some(e) = defs.get(&v) {
            collect_expr_vars(e, &mut from);
        }
        work.extend(from);
        work.extend(phi_inputs.get(&v).into_iter().flatten().cloned());
    }
    seen
}

fn retarget_float_returns(
    blocks: &mut [SsaBlock],
    sites: &[RetSite],
    defs: &HashMap<String, MicroExpr>,
    stack_pointer: Option<&str>,
    word_bytes: Option<u8>,
) -> Retargeted {
    if sites.is_empty() {
        return Retargeted::default();
    }
    // Uses by real statements only. A phi's use of its own input is not a
    // consumer — it is the merge itself — and counting it would make every
    // input look consumed.
    let mut uses: BTreeSet<String> = BTreeSet::new();
    // What each version is made of, and the versions read to make each: a sum kept in a
    // loop, `x = (x + a[i]) * k`, is read by its own next round and by nothing else.
    let mut readers: HashMap<String, Vec<String>> = HashMap::new();
    let mut phi_inputs: HashMap<String, Vec<String>> = HashMap::new();
    for b in blocks.iter() {
        for s in &b.stmts {
            // Writing the flags is sometimes a side effect of producing the
            // value and sometimes the whole point of the instruction, and only
            // the first is a non-consumer. `add rax, 7` sets flags *from* its
            // own result — counting that as a use makes every arithmetic result
            // look consumed. `cmp a, b` and `ucomisd a, b` produce nothing but
            // flags: the operands are what they consume, and a value tested and
            // never stored was not computed for the caller.
            //
            // The two are told apart by the comparison's kind, which the lift
            // already records: `Result`/`LogicalResult` are the by-product of an
            // instruction whose real output is its destination register.
            if flags_by_product(&s.stmt) {
                continue;
            }
            // Nor does keeping it over a call: who reads the version after reads this one.
            if let MicroStmt::Assign { dst, value: MicroExpr::Var(from) } = &s.stmt
                && ssa_root(from) == ssa_root(dst)
            {
                phi_inputs.insert(dst.clone(), vec![from.clone()]);
                continue;
            }
            let mut read = BTreeSet::new();
            // What a write of one lane keeps of its register it does not consume: the
            // register is one value replaced by the next.
            if let MicroStmt::Assign { value, .. } = &s.stmt
                && let Some((_, written, _)) = n0xis_arch::lane_merge(value)
            {
                collect_expr_vars(written, &mut read);
            } else {
                stmt_uses(&s.stmt, &mut read);
            }
            match &s.stmt {
                MicroStmt::Assign { dst, .. } if in_a_vector(dst) && read.iter().any(|v| in_a_vector(v)) => {
                    for v in read {
                        if in_a_vector(&v) {
                            readers.entry(v).or_default().push(dst.clone());
                        } else {
                            uses.insert(v);
                        }
                    }
                }
                // Not `append`, which builds the whole set anew each time.
                _ => uses.extend(read),
            }
        }
        if let Some(c) = &b.condition {
            collect_expr_vars(c, &mut uses);
        }
        for phi in &b.phis {
            phi_inputs.insert(phi.dst.clone(), phi.inputs.iter().map(|i| i.value.clone()).collect());
        }
    }
    /// Is this value consumed by nothing in this function — **through** a phi?
    ///
    /// A phi at a join point is never itself read: each arm's use consumed that
    /// arm's own value, and the merged name exists only so later code has one
    /// name to refer to. So "nothing reads the phi" is true by construction and
    /// says nothing about whether the value was computed for the caller.
    ///
    /// Found by an independent decompiler on a Qt build: a getter that fills a
    /// caller-provided buffer stores a vector register on both paths and joins
    /// at a shared `ret`. Nothing reads the phi, so the return register was
    /// swapped and the function claimed to return a `double` — 253 functions in
    /// that image, none of which returns one. Reading through the phi to its
    /// inputs is the difference: there, both inputs *are* read, so the value was
    /// not computed for the caller; in the shape this rule exists for — each arm
    /// computing the result and one `ret` returning the merge — none of them is.
    fn unread(name: &str, uses: &BTreeSet<String>, phi_inputs: &HashMap<String, Vec<String>>, seen: &mut BTreeSet<String>) -> bool {
        if uses.contains(name) {
            return false;
        }
        match phi_inputs.get(name) {
            // A back edge cannot say anything its own cycle has not said.
            Some(inputs) if seen.insert(name.to_string()) => inputs.iter().all(|i| unread(i, uses, phi_inputs, seen)),
            _ => true,
        }
    }

    let mut needs: HashMap<&str, Vec<&str>> = HashMap::new();
    for (v, by) in &readers {
        by.iter().for_each(|to| needs.entry(to).or_default().push(v));
    }
    let compared: BTreeSet<String> = blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| compared_with_memory(&s.stmt)).map(str::to_string).collect();
    let beside = made_beside_what_is_read(blocks, |v| uses.contains(v));
    // Which register the result is in is asked of all ways back at once: a function gives it
    // in one. Asked of each alone, `if (c) { x = p[0]; *q = x; return x; } return p[1];` gave
    // the number on one way and what `rax` was last used for on the other.
    let mut ways: Vec<WayBack> = Vec::new();
    for site in sites {
        // A block that leaves by a tail call hands the whole register file to
        // the callee: whatever is live in the float register there is an
        // **argument**, not this function's result. Without this, an outlined
        // cold fragment ending `vpcmpeqd xmm0,xmm0,xmm0 ; jmp <back into the
        // caller>` reads as a function returning a double. Measured on a Qt
        // build, that shape alone was most of the wrong answers — and the model
        // cannot see it from the dataflow, because `call_args` carries only the
        // integer argument registers, so nothing appears to read `xmm0`.
        if blocks.get(site.block).is_some_and(|b| b.terminator == "tail-call") {
            continue;
        }
        let whole = blocks
            .get(site.block)
            .and_then(|b| b.stmts.get(site.stmt))
            .and_then(|s| match &s.stmt {
                MicroStmt::Return(Some(MicroExpr::Var(n))) => Some(n.clone()),
                _ => None,
            });
        // What the integer register holds is shown to be no result.
        let none_there = whole.as_ref().is_some_and(|n| {
            defs.get(n).is_some_and(|e| {
                checks_the_guard(e) || is_the_guard(e) && compared.contains(n) || stack_pointer.is_some_and(|sp| put_back(n, e, blocks, sp, word_bytes))
            })
        });
        let uses = {
            // Read for something that is no part of what is returned: read.
            let part = made_of(&site.float, defs, &phi_inputs);
            let elsewhere = readers.iter().filter(|(_, by)| by.iter().any(|to| !part.contains(to))).map(|(v, _)| v.clone());
            with_what_they_need(uses.iter().cloned().chain(elsewhere).chain(beside.iter().cloned()).collect(), &needs, &phi_inputs)
        };
        let made = |name: &str| unread(name, &uses, &phi_inputs, &mut BTreeSet::new()) && computed_here(name, defs, &phi_inputs, &mut BTreeSet::new());
        // The integer return register keeps the return whenever it *also* holds
        // a value this function computed and nothing here reads — it is the
        // ABI's default and only loses when it has nothing to offer.
        //
        // Without this, a dependency-breaking `vpxor xmm0,xmm0,xmm0` at the top
        // of a function decided the whole question: on a Qt build,
        // `QImage::pixelIndex` computes its `int` in `eax` and still opened with
        // that idiom, and the float register won on a value the code never
        // touched again. The integer result is a computation *for the caller*
        // by the same test the float side has to pass; when both pass, nothing
        // here says the float one is the answer, and the ABI's default stands.
        let whole = whole.filter(|_| !none_there);
        let whole_made = whole.as_ref().is_some_and(|n| made(n));
        // And one value made for nothing else says it where others are read as well, of the
        // number and of the integer alike: compilers leave no work nobody asked for.
        let one_of = |name: &str| made_only_to_be_returned(name, &uses, defs, &phi_inputs);
        let one_number = one_of(&site.float).number;
        let one_whole = whole.as_ref().is_some_and(|n| one_of(n).any);
        // What the function was given there is a value like one it makes: `x` of
        // `while (n--) x *= k; return x;` where `n` is 0.
        let holds_a_number = || merged_into(&site.float, defs, &phi_inputs).iter().all(|(v, _)| is_entry_version(v) || defs.get(*v).is_some_and(|e| !matches!(e, MicroExpr::Unknown(_))));
        let number = if made(&site.float) { !(whole_made && (one_whole || !one_number)) } else { one_number && !one_whole && holds_a_number() };
        let whole_made = whole_made && one_whole;
        // What a call left in both: which of the two it gave its result in is the callee's word.
        let a_calls = whole.as_ref().is_some_and(|n| !defs.contains_key(n) && !is_entry_version(n)) && matches!(defs.get(&site.float), Some(MicroExpr::Unknown(_))) && !phi_inputs.contains_key(&site.float);
        let pair = site.float2.as_ref().is_some_and(|second| made(second));
        ways.push(WayBack { site, number, wide: !leaves_a_number(&site.float, defs, &phi_inputs), whole_made, a_calls, pair, read_too: holds_a_number() && takes_up_what_it_was_given(&site.float, defs, &phi_inputs) && leaves_a_number(&site.float, defs, &phi_inputs) });
    }
    let float = ways.iter().any(|w| w.number && !w.wide) || !ways.is_empty() && ways.iter().all(|w| w.number);
    let mut out = Retargeted { read_too: !float && !ways.is_empty() && ways.iter().all(|w| w.read_too), ..Retargeted::default() };
    for w in ways.iter().filter(|w| float && !w.whole_made && !w.a_calls) {
        if let Some(s) = blocks.get_mut(w.site.block).and_then(|b| b.stmts.get_mut(w.site.stmt))
            && let MicroStmt::Return(Some(_)) = &s.stmt
        {
            s.stmt = MicroStmt::Return(Some(MicroExpr::Var(w.site.float.clone())));
            out.float = true;
            // The second vector return register passing the same test is not a
            // coincidence: a struct of two floating-point members comes back in
            // both. The value returned is the first half — the answer says the
            // result is a pair so that half is not read as the whole.
            out.pair |= w.pair;
        }
    }
    out
}

/// One `ret`, and what stands in the two registers a result may be in.
struct WayBack<'s> {
    site: &'s RetSite,
    /// A number made to be returned, by itself.
    number: bool,
    /// Or no number but a whole vector: read into the register for something not done on this
    /// way, unless every way leaves one.
    wide: bool,
    /// An integer made to be returned.
    whole_made: bool,
    /// The result of the last call, untouched.
    a_calls: bool,
    /// Another number in the second register.
    pair: bool,
    /// See [`Retargeted::read_too`].
    read_too: bool,
}

/// What [`retarget_float_returns`] found of the floating register.
#[derive(Default)]
struct Retargeted {
    /// It is where the result is.
    float: bool,
    /// And the second one holds the other half of it.
    pair: bool,
    /// Each way back leaves a number made here, and something here reads each: `*p = x + y;`
    /// and `return *p = x + y;` are the same bytes. So are the two where a loop makes it, and
    /// leaves the number the function was given where it is not entered.
    read_too: bool,
}

/// What of the values merged into one is made for nothing but the `ret`.
struct MadeOnly {
    /// Any of them.
    any: bool,
    /// One that is no zero, which is also how the next write of a vector register is made to
    /// wait for nothing, nor sixteen bytes on their way through the register, and that no call
    /// was made over: what stands in the register then may be its argument, and a call lists
    /// only the integer ones here.
    number: bool,
}

/// Whether one of the values merged into `name` is made for nothing but the `ret`: `uses`
/// are the names read, [`with_what_they_need`].
fn made_only_to_be_returned(name: &str, uses: &BTreeSet<String>, defs: &HashMap<String, MicroExpr>, phi_inputs: &HashMap<String, Vec<String>>) -> MadeOnly {
    let mut out = MadeOnly { any: false, number: false };
    for (v, over_a_call) in merged_into(name, defs, phi_inputs) {
        let Some(e) = defs.get(v).filter(|e| !uses.contains(v) && !matches!(e, MicroExpr::Unknown(_))) else { continue };
        out.any = true;
        out.number |= !over_a_call && !matches!(e, MicroExpr::Const { .. }) && leaves_a_number(v, defs, phi_inputs);
    }
    out
}

/// `names` and every value one of them is made of or merges, `needs` being the vector values
/// each vector value reads. A sum its loop also stores is needed by the next round, whatever
/// is returned.
fn with_what_they_need(mut names: BTreeSet<String>, needs: &HashMap<&str, Vec<&str>>, phi_inputs: &HashMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut work: Vec<String> = names.iter().cloned().collect();
    while let Some(v) = work.pop() {
        let of = needs.get(v.as_str()).into_iter().flatten().copied().chain(phi_inputs.get(&v).into_iter().flatten().map(String::as_str));
        for i in of {
            if !names.contains(i) {
                names.insert(i.to_string());
                work.push(i.to_string());
            }
        }
    }
    names
}

/// The values `name` is one of, back through merges and what is kept over a call, and
/// whether one was.
fn merged_into<'a>(name: &'a str, defs: &HashMap<String, MicroExpr>, phi_inputs: &'a HashMap<String, Vec<String>>) -> Vec<(&'a str, bool)> {
    let (mut seen, mut work, mut out) = (BTreeSet::new(), vec![(name, false)], Vec::new());
    while let Some((v, over)) = work.pop() {
        if !seen.insert((v, over)) {
            continue;
        }
        match phi_inputs.get(v).map(Vec::as_slice) {
            Some(inputs) => {
                let over = over || matches!(defs.get(v), Some(MicroExpr::Var(_)));
                work.extend(inputs.iter().map(|i| (i.as_str(), over)));
            }
            None => out.push((v, over)),
        }
    }
    out
}

/// Whether what the function was given in the register, where that is one of the values merged
/// into `name`, is also what another of them is made of. A register nothing here reads as it
/// came holds nothing that was meant for the function, nor for its caller.
fn takes_up_what_it_was_given(name: &str, defs: &HashMap<String, MicroExpr>, phi_inputs: &HashMap<String, Vec<String>>) -> bool {
    let merged = merged_into(name, defs, phi_inputs);
    let mut given = merged.iter().filter(|(v, _)| is_entry_version(v)).peekable();
    if given.peek().is_none() {
        return true;
    }
    let of: BTreeSet<String> = merged.iter().filter(|(v, _)| !is_entry_version(v)).flat_map(|(v, _)| made_of(v, defs, phi_inputs)).collect();
    given.all(|(v, _)| of.contains(*v))
}

/// Whether what `name` holds may be one number, on some way: made in one lane, or loaded no
/// wider than one. Sixteen bytes copied through the register are none.
fn leaves_a_number(name: &str, defs: &HashMap<String, MicroExpr>, phi_inputs: &HashMap<String, Vec<String>>) -> bool {
    let (mut seen, mut work) = (BTreeSet::new(), vec![name]);
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        match (phi_inputs.get(v), defs.get(v)) {
            (Some(inputs), _) => work.extend(inputs.iter().map(String::as_str)),
            (None, Some(MicroExpr::Load { bits, .. } | MicroExpr::Cast { bits, .. })) if *bits <= 64 => return true,
            (None, Some(e @ MicroExpr::Call { target: CallTarget::Intrinsic(f), .. })) if n0xis_arch::lane_merge(e).is_some() || n0xis_arch::scalar_result(f, false).is_some() => return true,
            // Moved from another register: of its kind, or the bits of a number made whole.
            // What the function was given in one register and leaves in another, nobody has said the kind of.
            (None, Some(MicroExpr::Var(from))) if in_a_vector(from) && is_entry_version(from) && ssa_root(from) != ssa_root(v) => return true,
            (None, Some(MicroExpr::Var(from))) if in_a_vector(from) => work.push(from),
            (None, Some(MicroExpr::Var(_))) => return true,
            // The sign taken off or turned: bits of the whole register.
            (None, Some(e @ MicroExpr::Binary(..))) => crate::optimize::walk_expr_vars(e, &mut |r| work.extend(in_a_vector(r).then_some(r))),
            _ => {}
        }
    }
    false
}

/// The condition of a block the dominator walk never reached: the target of an indirect
/// jump nothing resolved, a landing pad of a function whose other instructions may throw
/// as well as its calls, and what only they lead to. The flags set in the block itself
/// still say what its branch tests, while nothing between has changed what they read.
/// Flags from before the block are not known to anything here. A register written again
/// between is a change by its register, not by its version: the condition stays as narrow
/// as it was when these blocks kept the lift's bare register names.
fn unreached_condition(arch: &dyn Arch, jcc: &str, stmts: &[SsaStmt]) -> Option<MicroExpr> {
    let at = stmts.iter().rposition(|s| matches!(&s.stmt, MicroStmt::Assign { dst, .. } if ssa_root(dst) == FLAGS_VAR))?;
    let MicroStmt::Assign { value, .. } = &stmts[at].stmt else { return None };
    let mut read = BTreeSet::new();
    collect_expr_vars(value, &mut read);
    let reads_memory = expr_reads_memory(value);
    let undisturbed = stmts[at + 1..].iter().all(|s| match &s.stmt {
        MicroStmt::Assign { dst, .. } => !read.iter().any(|r| ssa_root(r) == ssa_root(dst)),
        MicroStmt::Nop => true,
        MicroStmt::Store { .. } => !reads_memory,
        _ => false,
    });
    undisturbed.then(|| arch.branch_condition(jcc, value))
}

/// `sub rsi,1; jne top` tests what `rsi` held before, by the flags, and after, by the
/// count: `rsi.1 != 1` is `rsi.2 != 0`. Where the loop merges the two, the second is said:
/// said by the first, both are alive at the end of the body, and the count needs a copy of
/// itself and the loop an exit in its middle.
fn test_what_a_loop_counts_to(blocks: &mut [SsaBlock]) {
    let merged: HashMap<&str, &Phi> = blocks.iter().flat_map(|b| &b.phis).map(|p| (p.dst.as_str(), p)).collect();
    let said = |b: &SsaBlock| {
        let Some(MicroExpr::Binary(op @ (BinOp::Eq | BinOp::Ne), old, by)) = &b.condition else { return None };
        let merge = merged.get(copied_var(old)?)?;
        b.stmts.iter().find_map(|s| {
            let MicroStmt::Assign { dst, value } = &s.stmt else { return None };
            // Written to the whole register, at the width the flags were of.
            let (bits, result) = match value {
                MicroExpr::Cast { signed: false, bits, expr } => (Some(*bits), expr.as_ref()),
                whole => (None, whole),
            };
            let width = match old.as_ref() {
                MicroExpr::Cast { signed: false, bits, expr } if matches!(**expr, MicroExpr::Var(_)) => Some(*bits),
                MicroExpr::Var(_) => None,
                _ => return None,
            };
            let counts = matches!(result, MicroExpr::Binary(BinOp::Sub, l, r) if l == old && r == by);
            if !counts || bits != width || !merge.inputs.iter().any(|i| i.value == *dst) {
                return None;
            }
            let new = MicroExpr::Var(dst.clone());
            let new = match width {
                Some(bits) => MicroExpr::Cast { signed: false, bits, expr: Box::new(new) },
                None => new,
            };
            Some(MicroExpr::binary(*op, new, MicroExpr::constant(0, width.unwrap_or(64))))
        })
    };
    let conditions: Vec<(usize, MicroExpr)> = blocks.iter().enumerate().filter_map(|(i, b)| Some((i, said(b)?))).collect();
    for (i, condition) in conditions {
        blocks[i].condition = Some(condition);
    }
}

fn expr_reads_memory(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Load { .. } => true,
        // An intrinsic reads what its arguments do; the flags of an operation are one.
        MicroExpr::Call { target: CallTarget::Intrinsic(_), args } => args.iter().any(expr_reads_memory),
        MicroExpr::Call { .. } => true,
        MicroExpr::Binary(_, l, r) => expr_reads_memory(l) || expr_reads_memory(r),
        MicroExpr::Cast { expr: x, .. } | MicroExpr::Unary(_, x) | MicroExpr::AddrOf(x) => expr_reads_memory(x),
        MicroExpr::Compare { lhs, rhs, .. } => expr_reads_memory(lhs) || expr_reads_memory(rhs),
        MicroExpr::Select { cond, a, b } => [cond, a, b].iter().any(|x| expr_reads_memory(x)),
        MicroExpr::Var(_) | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => false,
    }
}

/// Is this the version a register held when the function was called? No statement and no
/// phi gives it: renaming counts from it.
pub(crate) fn is_entry_version(name: &str) -> bool {
    name.ends_with(".0")
}

pub(crate) fn ssa_root(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

/// The value this copies, through a width change: `mov %edi,%ebx` moves a value too.
pub(crate) fn copied_var(e: &MicroExpr) -> Option<&str> {
    match e {
        MicroExpr::Var(v) => Some(v),
        MicroExpr::Cast { expr, .. } => copied_var(expr),
        _ => None,
    }
}

/// Reads [`RawFlow`] off the blocks as they are before propagation.
pub(crate) fn raw_flow(blocks: &[SsaBlock], stack_pointer: Option<&'static str>, word_bytes: Option<u8>) -> RawFlow {
    // Where each value goes by copy or merge. A name is defined once.
    let mut goes_to: HashMap<&str, Vec<&str>> = HashMap::new();
    for b in blocks {
        for p in &b.phis {
            for i in &p.inputs {
                goes_to.entry(i.value.as_str()).or_default().push(p.dst.as_str());
            }
        }
        for s in &b.stmts {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && let Some(from) = copied_var(value)
            {
                goes_to.entry(from).or_default().push(dst.as_str());
            }
        }
    }
    // Every name a real call takes bare, in any position.
    let mut passed: BTreeSet<&str> = BTreeSet::new();
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Call { target, args, .. } = &s.stmt
                && !matches!(target, CallTarget::Intrinsic(_))
            {
                passed.extend(args.iter().filter_map(|a| if let MicroExpr::Var(v) = a { Some(v.as_str()) } else { None }));
            }
        }
    }
    let mut moved = BTreeSet::new();
    for entry in goes_to.keys().copied().filter(|n| n.ends_with(".0")) {
        // (a name, whether the value has left its register by then): another
        // register's name on the way is what says a copy happened, also where the
        // value then comes back to its own, `mov %rdi,%rbx; ...; mov %rbx,%rdi`.
        let mut seen: BTreeSet<(&str, bool)> = BTreeSet::from([(entry, false)]);
        let mut work = vec![(entry, false)];
        while let Some((v, left)) = work.pop() {
            for &next in goes_to.get(v).into_iter().flatten() {
                let left = left || ssa_root(next) != ssa_root(entry);
                if seen.insert((next, left)) {
                    work.push((next, left));
                }
            }
        }
        if seen.iter().any(|(n, left)| *left && passed.contains(n)) {
            moved.insert(entry.to_string());
        }
    }
    let (saved, stored_at) = saved_entries(blocks, stack_pointer, word_bytes);
    let at = stack_pointer.map(|sp| frame_offsets(blocks, sp, word_bytes)).unwrap_or_default();
    let slots = stack_pointer.map(|sp| SlotNames::of(blocks, sp, word_bytes)).unwrap_or_default();
    let stored_part = stack_pointer.map(|sp| stored_in_part(blocks, sp, word_bytes)).unwrap_or_default();
    let frame = FrameAccess {
        loaded: crate::stack_args::loaded_offsets(blocks, &at),
        stored: crate::stack_args::stored_offsets(blocks, &at),
        unwinds: stack_pointer.is_some_and(|sp| at.iter().any(|(v, off)| ssa_root(v) == sp && *off > i128::from(word_bytes.unwrap_or(8)))),
        pointed: stack_pointer.map(|sp| pointed_offsets(blocks, &at, sp)).unwrap_or_default(),
    };
    RawFlow { moved, saved, stored_at, stored_part, returns: ReturnEvidence::default(), frame, slots, floats_passed: Vec::new(), own: None, float_at_ret: Vec::new(), number_read_too: false }
}

/// See [`ReturnEvidence`]. `ret_reg` is the convention's integer return register: its
/// entry value, and a marker of what a call may have changed, are no value. A phi
/// asks each of the paths into it. `word` is the width of the register.
/// `not_given`: the convention passes nothing in `ret_reg`.
fn return_evidence(blocks: &[SsaBlock], ret_reg: Option<&str>, not_given: bool, word: n0xis_arch::Bits, stack: Option<(&str, Option<u8>)>) -> ReturnEvidence {
    let mut defs: HashMap<&str, Def> = HashMap::new();
    for b in blocks {
        for p in &b.phis {
            defs.insert(p.dst.as_str(), Def::Phi(&p.inputs));
        }
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } if u == n0xis_arch::CALL_CLOBBER => {
                    defs.insert(dst.as_str(), Def::Clobber);
                }
                MicroStmt::Assign { dst, value: MicroExpr::Var(from) } => {
                    defs.insert(dst.as_str(), Def::Copy(from.as_str()));
                }
                MicroStmt::Assign { dst, value } => {
                    defs.insert(dst.as_str(), Def::Other(value));
                }
                MicroStmt::Call { ret: Some(dst), target, .. } => {
                    defs.insert(dst.as_str(), Def::Call(target));
                }
                _ => {}
            }
        }
    }
    let mut out = ReturnEvidence::default();
    let (mut none_there, mut as_entered) = (false, false);
    // What a function was entered with in the register of its result, given back as it came.
    // Where the convention passes nothing in that register it is nobody's.
    let entry = ret_reg.filter(|_| not_given).map(|r| format!("{r}.0"));
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut work: Vec<&str> = Vec::new();
    // Versions that reach the `ret` over a call that leaves the register alone. A result
    // kept over one is moved there first as a rule, and what an earlier call left there or
    // what the call before `ret` was given (`xor eax,eax` before one with no prototype) is
    // as likely nobody's: a value, and not one that is only returned.
    let mut over_a_call: BTreeSet<&str> = BTreeSet::new();
    // Every read but the `ret`'s own, through the merges: a value that joins another
    // that something reads is read too.
    let mut read: BTreeSet<&str> = BTreeSet::new();
    let mut owned: BTreeSet<String> = BTreeSet::new();
    // And of these the ones that take the value itself elsewhere.
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    let mut taken_by_others: BTreeSet<String> = BTreeSet::new();
    // A register kept over a call is read by nothing there: read where the version after is.
    let mut kept: Vec<(&str, &str)> = Vec::new();
    let mut compared: BTreeSet<&str> = BTreeSet::new();
    for b in blocks {
        for s in &b.stmts {
            compared.extend(compared_with_memory(&s.stmt));
            if let MicroStmt::Assign { dst, value: MicroExpr::Var(from) } = &s.stmt
                && ssa_root(from) == ssa_root(dst)
            {
                kept.push((dst, from));
            } else if !matches!(s.stmt, MicroStmt::Return(_)) && !flags_by_product(&s.stmt) {
                stmt_uses(&s.stmt, &mut owned);
                match &s.stmt {
                    MicroStmt::Assign { value, .. } | MicroStmt::Store { value, .. } => takes(value, &mut taken),
                    stmt => stmt_uses(stmt, &mut taken_by_others),
                }
            }
        }
        if let Some(c) = &b.condition {
            collect_expr_vars(c, &mut owned);
        }
    }
    read.extend(owned.iter().map(String::as_str));
    taken.extend(taken_by_others.iter().map(String::as_str));
    for set in [&mut read, &mut taken] {
        loop {
            let before = set.len();
            for p in blocks.iter().flat_map(|b| &b.phis) {
                if set.contains(p.dst.as_str()) {
                    set.extend(p.inputs.iter().map(|i| i.value.as_str()));
                }
            }
            set.extend(kept.iter().filter(|(dst, _)| set.contains(dst)).map(|(_, from)| *from).collect::<Vec<_>>());
            if set.len() == before {
                break;
            }
        }
    }
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Return(Some(MicroExpr::Var(v))) => {
                    out.any = true;
                    work.push(v.as_str());
                }
                MicroStmt::Return(Some(e)) => {
                    out.any = true;
                    out.value = true;
                    if !states_zero(e, word) {
                        out.defines = Some(written(e, None, &defs, word, 0).join_onto(out.defines, word));
                    }
                }
                MicroStmt::Return(None) => out.any = true,
                _ => {}
            }
        }
    }
    let beside = made_beside_what_is_read(blocks, |v| read.contains(v));
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        match defs.get(v) {
            None if entry.as_deref() == Some(v) => as_entered = true,
            None => {
                if v.ends_with(".0") && Some(ssa_root(v)) != ret_reg {
                    out.value = true;
                    out.defines = Some(Defines::full(word).join_onto(out.defines, word));
                }
            }
            Some(Def::Clobber) => {}
            Some(Def::Other(e)) if checks_the_guard(e) || is_the_guard(e) && compared.contains(v) => none_there = true,
            Some(Def::Other(e)) if stack.is_some_and(|(sp, bytes)| put_back(v, e, blocks, sp, bytes)) => none_there |= entry.is_some(),
            Some(Def::Other(e)) => {
                out.value = true;
                out.only_returned |= !read.contains(v) && !beside.contains(v) && !(over_a_call.contains(v) && states_zero(e, word));
                if !states_zero(e, word) {
                    out.defines = Some(written(e, Some(v), &defs, word, 0).join_onto(out.defines, word));
                }
            }
            Some(Def::Call(_)) if over_a_call.contains(v) => {
                out.value = true;
                out.defines = Some(Defines::full(word).join_onto(out.defines, word));
            }
            Some(Def::Call(t)) => {
                out.calls.push((*t).clone());
                if !taken.contains(v) {
                    out.alone.push(((*t).clone(), read.contains(v)));
                }
            }
            Some(Def::Phi(inputs)) => {
                if over_a_call.contains(v) {
                    over_a_call.extend(inputs.iter().map(|i| i.value.as_str()));
                }
                work.extend(inputs.iter().map(|i| i.value.as_str()));
            }
            // One register's version of another of itself passes the question on;
            // from any other register, somebody moved it here to return it.
            Some(Def::Copy(from)) if ssa_root(from) == ssa_root(v) => {
                over_a_call.insert(from);
                work.push(from);
            }
            Some(Def::Copy(from)) => {
                out.value = true;
                out.only_returned |= !read.contains(v) && !beside.contains(v);
                // A zero kept in another register and moved here is the same zero.
                if !matches!(defs.get(from), Some(Def::Other(e)) if states_zero(e, word)) {
                    out.defines = Some(moved(from, &defs, word, 0).join_onto(out.defines, word));
                }
            }
        }
    }
    // The check of the guard is made in a register that holds nothing more, and what the
    // caller had there is given back where nothing took its place. One way back says it of
    // all: a function that returns a value does on each. What another way leaves there, a
    // call in the tail or a number made for a store, is not taken for one.
    if none_there || as_entered && !out.only_returned {
        return ReturnEvidence { any: true, ..ReturnEvidence::default() };
    }
    // But C lets a function that returns a value end without one. Where another way makes one
    // for nothing else, the two speak against each other, and it is left open.
    if as_entered {
        return ReturnEvidence { only_returned: false, calls: Vec::new(), alone: Vec::new(), ..out };
    }
    out
}

/// The half of what one multiplication or division gives of which something reads the other half.
/// `mul` leaves the low half of the product in `rax` where a division by ten needs the high one,
/// `div` the quotient where the remainder is asked for: made, unread, and wanted by nobody.
fn made_beside_what_is_read(blocks: &[SsaBlock], read: impl Fn(&str) -> bool) -> BTreeSet<String> {
    fn gives_two(e: &MicroExpr) -> bool {
        match e {
            MicroExpr::Cast { expr, .. } => gives_two(expr),
            // Where the quotient waits for the remainder to be written.
            MicroExpr::Var(v) => ssa_root(v) == n0xis_arch::DIV_TEMP,
            MicroExpr::Binary(op, ..) => matches!(op, BinOp::Mul | BinOp::UDiv | BinOp::SDiv | BinOp::UMod | BinOp::SMod),
            MicroExpr::Call { target: CallTarget::Intrinsic(f), .. } => matches!(f.as_str(), "__udiv" | "__idiv" | "__urem" | "__irem" | "__umulh" | "__mulh"),
            _ => false,
        }
    }
    let mut out = BTreeSet::new();
    for b in blocks {
        for one in b.stmts.chunk_by(|a, b| a.va == b.va) {
            let given = || one.iter().filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value } if ssa_root(dst) != FLAGS_VAR => Some((dst, value)),
                _ => None,
            });
            for (dst, _) in given().filter(|(_, e)| gives_two(e)) {
                if given().any(|(other, _)| ![ssa_root(dst), n0xis_arch::DIV_TEMP].contains(&ssa_root(other)) && read(other)) {
                    out.insert(dst.clone());
                }
            }
        }
    }
    out
}

/// The variables whose value `e` is made of: not those it only reads through or compares.
fn takes<'e>(e: &'e MicroExpr, out: &mut BTreeSet<&'e str>) {
    match e {
        MicroExpr::Var(v) => drop(out.insert(v)),
        MicroExpr::Unary(_, e) | MicroExpr::Cast { expr: e, .. } | MicroExpr::AddrOf(e) => takes(e, out),
        MicroExpr::Binary(_, a, b) | MicroExpr::Select { a, b, .. } => {
            takes(a, out);
            takes(b, out);
        }
        MicroExpr::Call { args, .. } => args.iter().for_each(|a| takes(a, out)),
        MicroExpr::Load { .. } | MicroExpr::Compare { .. } | MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
    }
}

/// What defines a version of a register, as [`return_evidence`] reads it.
enum Def<'b> {
    Phi(&'b [crate::ssa::PhiInput]),
    Call(&'b CallTarget),
    Copy(&'b str),
    Clobber,
    Other(&'b MicroExpr),
}

/// How many definitions back a width is followed: a partial write over a partial write
/// over a copy. Past it nothing is claimed of what was there before.
const DEFINES_DEPTH: u8 = 8;

/// How much of its register one write defines, read off the form the lift gives a
/// write before anything is propagated into it (`reg_write` in the x86 lift): a write
/// of part of a register is `(old & keep) | (uintN_t)value`, a 32-bit write on a 64-bit
/// target and an extension are a cast, and anything else fills the register. `dst` is
/// the version written, where there is one: a merge that keeps another register's bits
/// is an `or` the program wrote, not a partial write.
fn written(e: &MicroExpr, dst: Option<&str>, defs: &HashMap<&str, Def>, word: n0xis_arch::Bits, depth: u8) -> Defines {
    match e {
        MicroExpr::Cast { bits, signed, .. } | MicroExpr::Load { bits, signed, .. } => Defines::by_sign(*bits, *signed),
        MicroExpr::Const { bits, value } => Defines::by_sign(*bits, *value < 0),
        MicroExpr::Binary(BinOp::Or, kept, _) => {
            let MicroExpr::Binary(BinOp::And, old, keep) = kept.as_ref() else { return Defines::full(word) };
            let (MicroExpr::Var(old), MicroExpr::Const { value: keep, bits: container }) = (old.as_ref(), keep.as_ref()) else {
                return Defines::full(word);
            };
            if dst.is_some_and(|d| ssa_root(d) != ssa_root(old)) {
                return Defines::full(word);
            }
            let all = if *container >= 128 { u128::MAX } else { (1u128 << *container) - 1 };
            let field = !(*keep as u128) & all;
            // The field written starts at bit 0 and is `n` bits: `al`, `ax`. One that
            // does not (`ah`) says nothing of a width.
            if field & field.wrapping_add(1) != 0 {
                return Defines::full(word);
            }
            let n = field.count_ones();
            // A write of part of a register merges with what the register held. Over
            // what the function put there itself the result is as wide as the wider of
            // the two: `mov %rdi,%rax; mov %sil,%al` returns 64 bits with a byte merged
            // in, and `xor %eax,%eax; setl %al` 32. Over what came in, or what a call
            // left, the write defines its own bits and the rest is nobody's.
            match own(old, defs, word, depth) {
                Some(under) => Defines { bits: under.bits.max(n), signed: false, extended: false, whole: under.whole, over: (under.whole && n < under.bits).then_some(n) },
                None => Defines { bits: n, signed: false, extended: false, whole: false, over: None },
            }
        }
        _ => Defines::full(word),
    }
}

/// A register zeroed by a write narrower than itself: `xor %eax,%eax`, `mov $0,%eax`.
/// It is how a compiler writes `return 0` and `return NULL` alike, in a function of
/// any return type, so it says nothing of a width: a thread's entry function that only
/// ever returns `NULL` printed `uint32_t` for its `void *`. A return path that is one
/// adds nothing to what the other paths define, and alone leaves the width not known.
/// On a target whose register is that wide the write is a full one and says so.
fn states_zero(e: &MicroExpr, word: n0xis_arch::Bits) -> bool {
    let MicroExpr::Cast { signed: false, bits, expr } = e else { return false };
    *bits < word
        && match expr.as_ref() {
            MicroExpr::Const { value, .. } => *value == 0,
            MicroExpr::Binary(BinOp::Xor | BinOp::Sub, a, b) => matches!((a.as_ref(), b.as_ref()), (MicroExpr::Var(a), MicroExpr::Var(b)) if a == b),
            _ => false,
        }
}

/// What this function's own writes define in one version of a register, or `None`
/// where it is what the caller or a call left there.
fn own(v: &str, defs: &HashMap<&str, Def>, word: n0xis_arch::Bits, depth: u8) -> Option<Defines> {
    if depth >= DEFINES_DEPTH {
        return None;
    }
    match defs.get(v)? {
        Def::Other(e) => Some(written(e, Some(v), defs, word, depth + 1)),
        Def::Copy(from) if ssa_root(from) == ssa_root(v) => own(from, defs, word, depth + 1),
        Def::Copy(from) => Some(moved(from, defs, word, depth + 1)),
        Def::Phi(_) | Def::Call(_) | Def::Clobber => None,
    }
}

/// A register moved whole into another: as much as its own writes defined, and where
/// it holds what came in, or what a call or a merge left, the whole of that.
fn moved(from: &str, defs: &HashMap<&str, Def>, word: n0xis_arch::Bits, depth: u8) -> Defines {
    own(from, defs, word, depth).unwrap_or(Defines::full(word))
}

/// The frame offset of every version of the stack pointer and every copy of one (a
/// frame pointer), from the stack pointer at entry, or from the root
/// [`Moves::offsets_from`] is given: what the stack-pointer tracking places at an
/// offset from it, on either side of it. One notion of the frame for every reader:
/// the stack arguments a call is given and a function takes, the saves, and
/// `writes_memory`.
///
/// A version is placed when its definition is the root, a placed version plus or
/// minus a constant (any number of times: the optimizer folds a chain into one
/// expression, `&(rsp.1 - 0x20) + 4`), the address of such an expression (`lea
/// rbp, [rsp+0x20]`, `lea 0x8(%esp),%ecx`), or a phi whose every input is placed
/// at the same offset. Anything else is not placed, and neither is a phi whose
/// inputs disagree. The phi case is solved as a fixpoint over a three-step lattice
/// (not yet seen, one offset, not the frame), so a loop's phi of the stack pointer
/// with its own unchanged version is placed: it used to be left out, and with it
/// every slot addressed inside the loop.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Frame {
    at: HashMap<String, i128>,
    /// The target's word, in bits. A 32-bit lift computes on the canonical 64-bit
    /// registers and casts each result to 32 bits, so on i386 every address is
    /// `(uint32_t)(esp.0 + 0x4)`: a cast to the word is the value itself there, and
    /// on x86-64 a cast to 32 bits of a stack address is no address of the frame.
    /// Without it nothing on i386 was placed at all.
    word_bits: Option<u32>,
}

impl Frame {
    /// The frame of a function's SSA blocks, raw or optimized, from the stack
    /// pointer at entry. Empty for an architecture with no stack pointer.
    pub(crate) fn of(blocks: &[SsaBlock], arch: &dyn Arch) -> Frame {
        arch.stack_pointer().map(|sp| frame_offsets(blocks, sp, arch.pointer_size())).unwrap_or_default()
    }

    /// No version placed, for a target of this word: what its [`Frame::split`] needs.
    pub(crate) fn nowhere(word_bytes: Option<u8>) -> Frame {
        Frame { at: HashMap::new(), word_bits: word_bytes.map(|b| u32::from(b) * 8) }
    }

    /// The versions placed, in no order, and the offset of each.
    pub(crate) fn placed(&self) -> impl Iterator<Item = (&str, i128)> {
        self.at.iter().map(|(v, off)| (v.as_str(), *off))
    }

    /// The frame offset an address names.
    pub(crate) fn offset_of(&self, e: &MicroExpr) -> Option<i128> {
        let (base, c) = self.split(e)?;
        Some(self.wrap(self.at.get(base)? + c))
    }

    /// `e` as a variable and a constant away from it, if it is one: through a
    /// constant added or taken away, on either side, any number of times, and
    /// through what [`Frame::bare`] takes off.
    pub(crate) fn split<'e>(&self, e: &'e MicroExpr) -> Option<(&'e str, i128)> {
        self.split_knowing(e, &HashMap::new())
    }

    /// The same, where the versions in `known` are the constants they are given there.
    fn split_knowing<'e>(&self, e: &'e MicroExpr, known: &HashMap<&str, i128>) -> Option<(&'e str, i128)> {
        let constant = |e: &MicroExpr| match self.bare(e) {
            MicroExpr::Const { value, .. } => Some(*value),
            MicroExpr::Var(v) => known.get(v.as_str()).copied(),
            _ => None,
        };
        match self.bare(e) {
            MicroExpr::Var(v) => Some((v.as_str(), 0)),
            MicroExpr::Binary(BinOp::Add, l, r) => match (constant(r), constant(l)) {
                (Some(c), _) => self.split_knowing(l, known).map(|(v, o)| (v, o + c)),
                (None, Some(c)) => self.split_knowing(r, known).map(|(v, o)| (v, o + c)),
                (None, None) => None,
            },
            MicroExpr::Binary(BinOp::Sub, l, r) => {
                let c = constant(r)?;
                self.split_knowing(l, known).map(|(v, o)| (v, o - c))
            }
            _ => None,
        }
    }

    /// An offset as the target's address arithmetic has it: on i386 `ecx.1 + 0xfffffffc`
    /// is four bytes below `ecx.1`, not four GiB above, and read as the second, gcc's
    /// `main` asked for a billion arguments.
    pub(crate) fn wrap(&self, off: i128) -> i128 {
        match self.word_bits {
            Some(w) if w > 0 && w < 128 => {
                let shift = 128 - w;
                (off << shift) >> shift
            }
            _ => off,
        }
    }

    /// `e` with what changes nothing taken off: the casts to the target's word or
    /// wider, and the `lea` that makes an address a value (`AddrOf`), so `lea
    /// 0x8(%esp),%ecx` is eight bytes up the frame like `esp.0 + 0x8` is. A cut to
    /// any narrower width is not: on x86-64 `(u32)rsp` is not in the frame.
    fn bare<'e>(&self, mut e: &'e MicroExpr) -> &'e MicroExpr {
        loop {
            match e {
                MicroExpr::Cast { bits, expr, .. } if self.word_bits.is_some_and(|w| *bits >= w) => e = expr,
                MicroExpr::AddrOf(inner) => e = inner,
                _ => return e,
            }
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<i128> {
        self.at.get(name).copied()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &i128)> {
        self.at.iter()
    }
}

/// See [`Frame`]. `word_bytes` is the target's pointer size.
pub(crate) fn frame_offsets(blocks: &[SsaBlock], stack_pointer: &str, word_bytes: Option<u8>) -> Frame {
    Moves::of(blocks, word_bytes).offsets_from(&format!("{stack_pointer}.0"))
}

/// The definitions a place can be carried through: a constant away from another
/// version, or a merge. Read from the blocks once and asked from any root, and a
/// root's answer costs what is placed from it: a function that loses its stack
/// pointer at each landing pad has many roots, and going over the whole of it for
/// each was most of a decompile.
pub(crate) struct Moves<'b> {
    steps: Vec<(&'b str, Step<'b>)>,
    /// The steps that read a version.
    readers: HashMap<&'b str, Vec<usize>>,
    /// The step that is a constant away from another version, by its own.
    shifts: HashMap<&'b str, usize>,
    word_bits: Option<u32>,
}

enum Step<'b> {
    Shift(&'b str, i128),
    Merge(&'b [PhiInput]),
}

impl<'b> Moves<'b> {
    pub(crate) fn of(blocks: &'b [SsaBlock], word_bytes: Option<u8>) -> Moves<'b> {
        let word_bits = word_bytes.map(|b| u32::from(b) * 8);
        let split = Frame { at: HashMap::new(), word_bits };
        // A frame of a page or more is taken by a size in a register (`mov eax,0x17f8;
        // call probe; sub rsp,rax`), and is as far from entry as one taken by a number.
        // What the probe leaves as it was is a copy of what stood there before the call.
        let mut known: HashMap<&str, i128> = HashMap::new();
        let mut copies: Vec<(&str, &str)> = Vec::new();
        for s in blocks.iter().flat_map(|b| &b.stmts) {
            let MicroStmt::Assign { dst, value } = &s.stmt else { continue };
            match (split.bare(value), crate::optimize::fold_once(value)) {
                (MicroExpr::Const { value, .. }, _) => _ = known.insert(dst, *value),
                (_, Some(MicroExpr::Const { value, .. })) => _ = known.insert(dst, value),
                (MicroExpr::Var(from), _) => copies.push((dst, from)),
                _ => {}
            }
        }
        loop {
            let before = copies.len();
            copies.retain(|(dst, from)| known.get(from).copied().map(|c| known.insert(dst, c)).is_none());
            if copies.len() == before {
                break;
            }
        }
        let mut moves = Moves { steps: Vec::new(), readers: HashMap::new(), shifts: HashMap::new(), word_bits };
        for b in blocks {
            for p in &b.phis {
                for i in &p.inputs {
                    moves.readers.entry(&i.value).or_default().push(moves.steps.len());
                }
                moves.steps.push((&p.dst, Step::Merge(&p.inputs)));
            }
            for s in &b.stmts {
                if let MicroStmt::Assign { dst, value } = &s.stmt
                    && let Some((base, off)) = split.split_knowing(value, &known)
                {
                    moves.readers.entry(base).or_default().push(moves.steps.len());
                    moves.shifts.insert(dst, moves.steps.len());
                    moves.steps.push((dst, Step::Shift(base, off)));
                }
            }
        }
        moves
    }

    /// The version `v` is a constant away from, as far back as constants go. Past
    /// `and $-8,%esp` the offset from entry is lost, and what a call is given is still a
    /// constant away from what that left: [`Moves::offsets_from`] it.
    pub(crate) fn root<'v>(&self, v: &'v str) -> &'v str
    where
        'b: 'v,
    {
        let mut cur = v;
        for _ in 0..=self.shifts.len() {
            match self.shifts.get(cur).map(|i| &self.steps[*i].1) {
                Some(Step::Shift(base, _)) if *base != cur => cur = base,
                _ => break,
            }
        }
        cur
    }

    /// The offset of every version `root` leads to, by the rules of [`Frame`].
    pub(crate) fn offsets_from(&self, root: &str) -> Frame {
        self.offsets_from_all(&[(root, 0)])
    }

    /// The same from several versions, each at the offset it is taken to be at.
    pub(crate) fn offsets_from_all(&self, roots: &[(&str, i128)]) -> Frame {
        #[derive(Clone, Copy, PartialEq)]
        enum Place {
            At(i128),
            NotFrame,
        }
        // What the roots may lead to. A version that is not among these is not the frame,
        // whatever it is.
        let mut led: BTreeSet<usize> = BTreeSet::new();
        let mut undecided: HashSet<&str> = HashSet::new();
        let mut work: Vec<&str> = roots.iter().map(|(root, _)| *root).collect();
        while let Some(v) = work.pop() {
            for i in self.readers.get(v).into_iter().flatten().filter(|i| !roots.iter().any(|(root, _)| self.steps[**i].0 == *root)) {
                if led.insert(*i) {
                    undecided.insert(self.steps[*i].0);
                    work.push(self.steps[*i].0);
                }
            }
        }
        let frame = Frame { at: HashMap::new(), word_bits: self.word_bits };
        let mut at: HashMap<&str, Place> = roots.iter().map(|(root, off)| (*root, Place::At(*off))).collect();
        loop {
            let mut changed = false;
            for (dst, step) in led.iter().map(|i| &self.steps[*i]) {
                let place = |v: &str| at.get(v).copied().or_else(|| (!undecided.contains(v)).then_some(Place::NotFrame));
                let p = match step {
                    Step::Shift(base, off) => place(base).map(|p| match p {
                        Place::At(from) => Place::At(frame.wrap(from + off)),
                        Place::NotFrame => Place::NotFrame,
                    }),
                    // Decided on the inputs reached so far.
                    Step::Merge(inputs) => inputs
                        .iter()
                        .filter_map(|i| place(&i.value))
                        .reduce(|a, b| if a == b { a } else { Place::NotFrame }),
                };
                // Raised, never lowered: a phi decided on part of its inputs is raised
                // again when the rest arrive, and what was placed through it follows.
                let next = match (at.get(dst), p) {
                    (_, None) => continue,
                    (None, Some(p)) => p,
                    (Some(old), Some(p)) if *old == p => continue,
                    (Some(_), Some(_)) => Place::NotFrame,
                };
                changed |= at.insert(dst, next) != Some(next);
            }
            if !changed {
                break;
            }
        }
        let placed = at.into_iter().filter_map(|(v, p)| match p {
            Place::At(off) => Some((v.to_string(), off)),
            Place::NotFrame => None,
        });
        Frame { at: placed.collect(), ..frame }
    }
}

/// The frame offsets something besides the stack pointer is made to point to. A pointer
/// that is only compared is where a loop ends, and points to nothing: `lea rsi,[rsp+0x438]`
/// is a row past an array at the top of the frame, and a function that takes nothing was
/// given eight words of its caller's.
pub(crate) fn pointed_offsets(blocks: &[SsaBlock], at: &Frame, stack_pointer: &str) -> BTreeSet<i128> {
    let pointers = pointers(blocks, stack_pointer);
    at.placed().filter(|(v, _)| pointers.contains(v)).map(|(_, off)| off).collect()
}

/// The versions [`pointed_offsets`] are of, wherever the frame is placed from.
pub(crate) fn pointers<'b>(blocks: &'b [SsaBlock], stack_pointer: &str) -> HashSet<&'b str> {
    fn vars_of<'e>(e: &'e MicroExpr, out: &mut HashSet<&'e str>) {
        if let MicroExpr::Var(v) = e {
            out.insert(v);
        }
        crate::typeinfer::expr_children(e).for_each(|c| vars_of(c, out));
    }
    let (mut compared, mut used) = (HashSet::new(), HashSet::new());
    for b in blocks {
        used.extend(b.phis.iter().flat_map(|p| p.inputs.iter().map(|i| i.value.as_str())));
        for s in &b.stmts {
            let flags = matches!(&s.stmt, MicroStmt::Assign { dst, .. } if ssa_root(dst) == n0xis_arch::FLAGS_VAR);
            let of = if flags { &mut compared } else { &mut used };
            crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| vars_of(e, of));
        }
    }
    let bound = |v: &str| compared.contains(v) && !used.contains(v);
    let to = |s: &'b SsaStmt| match &s.stmt {
        MicroStmt::Assign { dst, .. } if ssa_root(dst) != stack_pointer && !bound(dst) => Some(dst.as_str()),
        _ => None,
    };
    blocks.iter().flat_map(|b| &b.stmts).filter_map(to).collect()
}

/// See [`RawFlow::stored_part`].
fn stored_in_part(blocks: &[SsaBlock], stack_pointer: &str, word_bytes: Option<u8>) -> BTreeMap<String, n0xis_arch::Bits> {
    let at = frame_offsets(blocks, stack_pointer, word_bytes);
    let entry = |s: &SsaStmt| match &s.stmt {
        MicroStmt::Store { addr, value, bits } if at.offset_of(addr).is_some() => {
            // A `movss` or a `movsd` stores a part of a vector register and names it whole.
            let vector = |v: &&str| ssa_root(v).starts_with("xmm") && *bits < 128;
            copied_var(value).filter(|v| v.ends_with(".0")).filter(|v| matches!(value, MicroExpr::Cast { .. }) || vector(v)).map(|v| (v.to_string(), *bits))
        }
        _ => None,
    };
    blocks.iter().flat_map(|b| &b.stmts).filter_map(entry).collect()
}

/// See [`RawFlow::saved`]. A store nothing loads is not a save: at `-O0` that is a
/// parameter written to its slot and not used, which the bytes do read.
fn saved_entries(blocks: &[SsaBlock], stack_pointer: Option<&str>, word_bytes: Option<u8>) -> (BTreeSet<String>, BTreeMap<String, i128>) {
    let Some(sp) = stack_pointer else { return Default::default() };
    let at = frame_offsets(blocks, sp, word_bytes);
    let mut stored: Vec<(&str, i128)> = Vec::new();
    let mut loaded: HashMap<i128, Vec<&str>> = HashMap::new();
    let mut reads: BTreeSet<String> = BTreeSet::new();
    for b in blocks {
        for s in &b.stmts {
            match &s.stmt {
                MicroStmt::Store { addr, value: MicroExpr::Var(v), .. } if v.ends_with(".0") && at.offset_of(addr).is_some() => {
                    stored.push((v.as_str(), at.offset_of(addr).expect("just checked")));
                    collect_expr_vars(addr, &mut reads);
                }
                MicroStmt::Assign { dst, value: MicroExpr::Load { addr, .. } } if at.offset_of(addr).is_some() => {
                    loaded.entry(at.offset_of(addr).expect("just checked")).or_default().push(dst.as_str());
                    collect_expr_vars(addr, &mut reads);
                }
                // What `ret` reads of the return register says nothing of a value
                // that was put back there: it reads it on every path.
                MicroStmt::Return(Some(MicroExpr::Var(_))) => {}
                other => stmt_uses(other, &mut reads),
            }
        }
        reads.extend(b.phis.iter().flat_map(|p| p.inputs.iter().map(|i| i.value.clone())));
        if let Some(c) = &b.condition {
            collect_expr_vars(c, &mut reads);
        }
    }
    // What reads the slot besides, or a part of it: the slot is a parameter's, and the `pop`
    // that loads it whole only takes it off the stack.
    let besides = crate::stack_args::loaded_by(blocks, &at, &|s| !matches!(s, MicroStmt::Assign { value: MicroExpr::Load { .. }, .. }));
    let word = i128::from(word_bytes.unwrap_or(8));
    let mut saved = BTreeSet::new();
    let mut not_saved = BTreeSet::new();
    let stored_at = stored.iter().map(|(e, off)| (e.to_string(), *off)).collect();
    for (entry, off) in stored {
        let back = loaded.get(&off).map(Vec::as_slice).unwrap_or_default();
        // No convention has a function keep a vector register it may be given an argument in.
        let kept = !ssa_root(entry).starts_with("xmm") && besides.range(off..off + word).next().is_none();
        if kept && !back.is_empty() && back.iter().all(|d| ssa_root(d) == ssa_root(entry) && !reads.contains(*d)) {
            saved.insert(entry.to_string());
        } else {
            not_saved.insert(entry);
        }
    }
    saved.retain(|e| !not_saved.contains(e.as_str()));
    (saved, stored_at)
}

/// Iterated-dominance-frontier phi placement (Cytron et al.): the registers
/// each block merges, given where each is defined.
fn place_phis(n: usize, df: &[BTreeSet<usize>], defsites: &HashMap<String, BTreeSet<usize>>) -> Vec<Vec<Phi>> {
    let mut phi_vars_per_block: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
    for (var, sites) in defsites {
        let mut worklist: Vec<usize> = sites.iter().copied().collect();
        let mut on_worklist: BTreeSet<usize> = sites.clone();
        let mut has_phi: BTreeSet<usize> = BTreeSet::new();
        while let Some(b) = worklist.pop() {
            for &d in &df[b] {
                if has_phi.insert(d) {
                    phi_vars_per_block[d].insert(var.clone());
                    if on_worklist.insert(d) {
                        worklist.push(d);
                    }
                }
            }
        }
    }
    phi_vars_per_block
        .into_iter()
        .map(|vs| vs.into_iter().map(|var| Phi { var, dst: String::new(), inputs: Vec::new() }).collect())
        .collect()
}

/// Where the renaming of the blocks the entry does not reach starts: each such
/// block with no known predecessor, and, for a cycle of them nothing else leads
/// into, its lowest block, whose edges from the cycle are then not followed.
/// Nothing says where such a cycle is entered; its lowest block is a choice, and
/// an edge not followed only leaves a value unknown that was known.
fn unreached_roots(succ: &[Vec<usize>], pred: &[Vec<usize>], reached: &[bool]) -> Vec<usize> {
    let n = reached.len();
    let mut roots: Vec<usize> = (0..n).filter(|&i| !reached[i] && pred[i].is_empty()).collect();
    let mut covered = vec![false; n];
    let mut stack = roots.clone();
    loop {
        while let Some(b) = stack.pop() {
            if std::mem::replace(&mut covered[b], true) {
                continue;
            }
            stack.extend(succ[b].iter().copied().filter(|&s| !reached[s] && !covered[s]));
        }
        match (0..n).find(|&i| !reached[i] && !covered[i]) {
            Some(i) => {
                roots.push(i);
                stack.push(i);
            }
            None => return roots,
        }
    }
}

fn build_ssa(
    arch: &dyn Arch,
    cfg: &CfgArtifact,
    lifted: &LiftedFunction,
    float_ret: Option<&str>,
    float_ret2: Option<&str>,
) -> SsaArtifact {
    let n = cfg.blocks.len();
    if n == 0 {
        return SsaArtifact {
            start: cfg.start,
            end: cfg.end,
            blocks: Vec::new(),
            callsites: cfg.callsites.clone(),
            float_return: false,
            float_return_pair: false,
            raw_flow: RawFlow::default(),
        };
    }
    let (succ, pred) = block_graph(cfg);
    let dom = DomTree::forward(n, &pred);
    let idom = dom.idom();
    let df = dominance_frontier(n, &pred, idom);
    let children = dom_children(idom);

    let mut vars: BTreeSet<String> = BTreeSet::new();
    for b in &lifted.blocks {
        for s in &b.stmts {
            collect_stmt_vars(&s.stmt, &mut vars);
        }
    }

    let mut defsites: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for b in &lifted.blocks {
        for s in &b.stmts {
            if let Some(d) = stmt_dst(&s.stmt) {
                defsites.entry(d.to_string()).or_default().insert(b.id);
            }
        }
    }

    let mut phis = place_phis(n, &df, &defsites);
    // What is a landing pad's from its first statement, the exception it is entered with,
    // is merged for nobody there.
    let is_pad: BTreeSet<Va> = cfg.blocks.iter().flat_map(|b| &b.successors).filter(|s| s.kind == crate::ir::EH_EDGE).map(|s| s.to).collect();
    let without_unread = |i: usize, phis: &mut Vec<Phi>| {
        if is_pad.contains(&cfg.blocks[i].start) {
            let mut read = BTreeSet::new();
            let mut given: BTreeSet<&str> = BTreeSet::new();
            for s in &lifted.blocks[i].stmts {
                let MicroStmt::Assign { dst, value } = &s.stmt else { break };
                collect_expr_vars(value, &mut read);
                if !read.is_empty() {
                    break;
                }
                given.insert(dst);
            }
            phis.retain(|p| !given.contains(p.var.as_str()));
        }
    };
    for (i, block_phis) in phis.iter_mut().enumerate() {
        without_unread(i, block_phis);
    }
    for phi in &mut phis[0] {
        phi.inputs.push(PhiInput { from_block: None, value: format!("{}.0", phi.var) });
    }

    let mut stacks: HashMap<String, Vec<String>> = HashMap::new();
    let mut counters: HashMap<String, u32> = HashMap::new();
    let mut defs: HashMap<String, MicroExpr> = HashMap::new();
    for v in &vars {
        let v0 = format!("{v}.0");
        stacks.insert(v.clone(), vec![v0.clone()]);
        defs.insert(v0, MicroExpr::Unknown(format!("{v}@entry")));
    }

    let mut out_stmts: Vec<Vec<SsaStmt>> = vec![Vec::new(); n];
    let mut end_flags_name: Vec<Option<String>> = vec![None; n];
    let mut visited = vec![false; n];

    let mut ret_sites: Vec<RetSite> = Vec::new();
    rename_tree(
        0,
        arch,
        cfg,
        lifted,
        &succ,
        &children,
        &mut phis,
        &mut stacks,
        &mut counters,
        &mut defs,
        &mut out_stmts,
        &mut end_flags_name,
        &mut visited,
        float_ret,
        float_ret2,
        &mut ret_sites,
    );

    // The blocks the walk never reached — the target of an indirect jump nothing
    // resolved, a landing pad whose way in is not known (the `eh` edges of the others
    // are ones the walk follows), and what only they lead to — are renamed too, as a
    // function of their own: entered, from somewhere no branch the engine read says, at
    // each block with no known predecessor.
    // There every register is a fresh version defined nowhere, what the block's
    // own statements write is what it reads after, and a block they lead to
    // merges what its known predecessors leave with phis, as any block does.
    //
    // Left with the lift's bare register names, these blocks were read by every
    // later pass as if `rcx` were one SSA name: one block's `mov %r15,%rcx` made
    // copy propagation rewrite every other such block's `rcx` to `r15`, and the
    // call's own argument, then read by nothing, was removed as dead. On a jump
    // table nothing resolved, that printed each arm's call with the arguments of
    // another (D12).
    //
    // What they leave is fed into the phis of a reached block they jump to: that
    // edge is one the engine read, and a phi missing its input was collapsed by
    // copy propagation to what the other edges bring, while what an arm computed
    // for the join was removed as read by nothing. A `ret` here is still no
    // evidence of a float return, as before these blocks were renamed.
    let reached = visited.clone();
    let walked_rets = ret_sites.len();
    if reached.iter().any(|r| !r) {
        let roots = unreached_roots(&succ, &pred, &reached);
        let mut is_root = vec![false; n];
        for &r in &roots {
            is_root[r] = true;
        }
        let region_pred: Vec<Vec<usize>> =
            (0..n).map(|i| if reached[i] || is_root[i] { Vec::new() } else { pred[i].clone() }).collect();
        let region_idom = idom_from_roots(n, &region_pred, &roots);
        let region_df = dominance_frontier(n, &region_pred, &region_idom);
        let region_children = dom_children(&region_idom);
        // A root defines every register: what was there when it was entered.
        let region_sites: HashMap<String, BTreeSet<usize>> = vars
            .iter()
            .map(|v| {
                let mut sites: BTreeSet<usize> = roots.iter().copied().collect();
                sites.extend(defsites.get(v).into_iter().flatten().copied().filter(|&b| !reached[b]));
                (v.clone(), sites)
            })
            .collect();
        for (i, mut block_phis) in place_phis(n, &region_df, &region_sites).into_iter().enumerate() {
            if !reached[i] {
                without_unread(i, &mut block_phis);
                phis[i] = block_phis;
            }
        }
        // The walk starts at every block the virtual entry dominates directly: each
        // root, and each block paths from two roots first meet at. Such a meeting
        // block has a phi for every register, roots defining them all, so what is
        // pushed under its phis is never read; it stands there so that nothing
        // from the reached blocks could be.
        let tops: Vec<usize> = (0..n).filter(|&i| !reached[i] && region_idom[i].is_none()).collect();
        for &top in &tops {
            for v in &vars {
                let name = fresh(v, &mut counters);
                defs.insert(name.clone(), MicroExpr::Unknown(format!("{v}@unreached")));
                stacks.entry(v.clone()).or_default().push(name);
            }
            rename_tree(
                top,
                arch,
                cfg,
                lifted,
                &succ,
                &region_children,
                &mut phis,
                &mut stacks,
                &mut counters,
                &mut defs,
                &mut out_stmts,
                &mut end_flags_name,
                &mut visited,
                float_ret,
                float_ret2,
                &mut ret_sites,
            );
            for v in &vars {
                if let Some(stack) = stacks.get_mut(v) {
                    stack.pop();
                }
            }
        }
        ret_sites.truncate(walked_rets);
        debug_assert!(visited.iter().all(|&v| v), "every block is renamed");
    }

    let mut blocks: Vec<SsaBlock> = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let stmts = std::mem::take(&mut out_stmts[i]);
            let condition = if b.terminator == "cjmp" && reached[i] {
                let mnemonic = b.insns.last().map(|ins| ins.mnemonic.clone());
                mnemonic.map(|m| crate::merged_flags::condition(arch, &m, end_flags_name[i].as_ref(), &defs))
            } else if b.terminator == "cjmp" {
                let mnemonic = b.insns.last().map(|ins| ins.mnemonic.clone());
                mnemonic.and_then(|m| unreached_condition(arch, &m, &stmts))
            } else {
                None
            };
            SsaBlock {
                id: b.id,
                start: b.start,
                end: b.end,
                terminator: b.terminator.clone(),
                successors: b.successors.clone(),
                phis: std::mem::take(&mut phis[i]),
                stmts,
                condition,
            }
        })
        .collect();

    crate::merged_flags::answer_where_nothing_wrote(&mut blocks, arch, &defs);
    let Retargeted { float: float_return, pair: float_return_pair, read_too } = retarget_float_returns(&mut blocks, &ret_sites, &defs, arch.stack_pointer(), arch.pointer_size());
    crate::merged_flags::settle(&mut blocks, arch, &defs);
    test_what_a_loop_counts_to(&mut blocks);
    crate::demand::settle_lanes(&mut blocks, arch.stack_pointer(), crate::demand::Returned::of(float_return, n0xis_arch::Bits::MAX));
    let mut raw_flow = raw_flow(&blocks, arch.stack_pointer(), arch.pointer_size());
    raw_flow.number_read_too = read_too;
    raw_flow.float_at_ret = ret_sites.into_iter().map(|r| FloatAtRet { block: r.block, version: r.float }).collect();
    SsaArtifact {
        start: cfg.start,
        end: cfg.end,
        blocks,
        callsites: cfg.callsites.clone(),
        float_return,
        float_return_pair,
        raw_flow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::{BinOp, X64};
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    /// The frame offsets of an i386 body's stores, in order. Every step of `esp` is
    /// cut to 32 bits there, and a displacement arrives as its unsigned word.
    fn i386_store_offsets(code: Vec<u8>) -> Vec<Option<i128>> {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::x86();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(0x1000), 64)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg).unwrap();
        let frame = Frame::of(&ssa.blocks, &arch);
        ssa.blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| match &s.stmt {
            MicroStmt::Store { addr, .. } => Some(frame.offset_of(addr)),
            _ => None,
        }).collect()
    }

    /// `ebp - 0xc` is 0x10 below the entry `esp` after `push ebp; mov ebp, esp`, and
    /// not 4 GiB above it: the cut to 32 bits is arithmetic modulo 2^32.
    #[test]
    fn an_i386_slot_is_placed_at_its_signed_offset() {
        // push ebp ; mov ebp,esp ; mov dword [ebp-0xc],0 ; pop ebp ; ret
        let offsets = i386_store_offsets(vec![0x55, 0x89, 0xE5, 0xC7, 0x45, 0xF4, 0x00, 0x00, 0x00, 0x00, 0x5D, 0xC3]);
        assert_eq!(offsets, vec![Some(-4), Some(-0x10)], "the push, then the local");
    }

    fn build(code: Vec<u8>) -> SsaArtifact {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(0x1000), 64)).unwrap();
        SsaPass.run(&ctx, cfg).unwrap()
    }

    /// The value returned by the last statement of the only block.
    fn returned(art: &SsaArtifact) -> Option<String> {
        match &art.blocks.last()?.stmts.last()?.stmt {
            MicroStmt::Return(Some(MicroExpr::Var(n))) => Some(n.clone()),
            _ => None,
        }
    }

    #[test]
    fn a_double_computed_for_nobody_here_is_what_this_function_returns() {
        // addsd xmm0, xmm1 ; ret  — the whole body of `double add(double,double)`.
        // The lift models `ret` as `return rax;`, which is a value this function
        // never touched: left there, DCE deletes the `addsd` and the function
        // renders as an empty body. `xmm0.1` is computed here and read by
        // nothing, so it is the value the caller was given.
        let art = build(vec![0xF2, 0x0F, 0x58, 0xC1, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("xmm0.1"));
        assert!(art.float_return);
    }

    #[test]
    fn a_double_only_loaded_into_the_return_register_counts_too() {
        // movsd xmm0, [rdi+8] ; ret — `double get(S *p) { return p->val; }`.
        // Nothing arithmetic happens; the register is still where the answer is.
        let art = build(vec![0xF2, 0x0F, 0x10, 0x47, 0x08, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("xmm0.1"));
        assert!(art.float_return);
    }

    #[test]
    fn a_double_something_here_reads_is_not_the_return_value() {
        // movsd [rdi], xmm0 ; ret — a `void` function that stores its argument.
        // `xmm0`'s value is consumed by the store, so it was not computed for the
        // caller; the return register stays the integer one. This is the case
        // that separates "returns a double" from "writes a double through a
        // pointer and returns something else".
        let art = build(vec![0xF2, 0x0F, 0x11, 0x07, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("rax.0"));
        assert!(!art.float_return);
    }

    #[test]
    fn a_value_both_arms_already_consumed_is_not_the_return_value() {
        // test rdi,rdi ; je L ; movsd xmm0,[rdi+8] ; movsd [rsi],xmm0 ; jmp E
        //  L: pxor xmm0,xmm0 ; movsd [rsi],xmm0
        //  E: ret
        // A getter that fills a caller-provided buffer on both paths. The `ret`
        // block's `xmm0` is a phi, and a phi is never itself read — each arm's
        // store consumed that arm's own value. Reading only the phi made this
        // look like a computed-for-the-caller double; on a Qt build that shape
        // was 253 functions, none of which returns one.
        let art = build(vec![
            0x48, 0x85, 0xFF, 0x74, 0x0B, 0xF2, 0x0F, 0x10, 0x47, 0x08, 0xF2, 0x0F, 0x11, 0x06, 0xEB, 0x08, 0x66,
            0x0F, 0xEF, 0xC0, 0xF2, 0x0F, 0x11, 0x06, 0xC3,
        ]);
        assert_eq!(returned(&art).as_deref(), Some("rax.0"));
        assert!(!art.float_return);
    }

    #[test]
    fn the_integer_register_keeps_the_return_when_it_computed_something_too() {
        // pxor xmm0,xmm0 ; mov rax,[rdi] ; add rax,7 ; ret
        // The leading `pxor` is a dependency-breaking idiom, not a value — and
        // it is indistinguishable from `return 0.0;` by itself. What separates
        // them is the other candidate: here `rax` holds a computation of this
        // function's own that nothing reads either, so the ABI's default stands.
        let art = build(vec![0x66, 0x0F, 0xEF, 0xC0, 0x48, 0x8B, 0x07, 0x48, 0x83, 0xC0, 0x07, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("rax.2"));
        assert!(!art.float_return);
    }

    /// A value the code only *compares* was not computed for the caller.
    ///
    /// `xorps xmm0,xmm0 ; ucomiss xmm0,xmm1 ; ret` — a `void` early-out testing
    /// an argument against zero. The compare writes nothing but flags, so
    /// nothing appeared to read the constant and it looked like the result. Ten
    /// of eleven functions where this rule still answered wrongly on a Qt build
    /// traced back to exactly that: the lift dropped the compare's operands, so
    /// the use edge did not exist to be found.
    #[test]
    fn a_value_only_a_float_compare_reads_is_not_the_return_value() {
        // 0f 57 c0        xorps  xmm0,xmm0
        // 0f 2e c1        ucomiss xmm0,xmm1
        // c3              ret
        let art = build(vec![0x0F, 0x57, 0xC0, 0x0F, 0x2E, 0xC1, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("rax.0"));
        assert!(!art.float_return);
    }

    /// …while the flags an arithmetic instruction leaves behind are still not a
    /// use: `add rax, 7` sets them *from* its own result. Only a dedicated
    /// comparison consumes what it is given.
    #[test]
    fn arithmetic_flags_are_still_a_by_product_and_not_a_use() {
        let art = build(vec![0x66, 0x0F, 0xEF, 0xC0, 0x48, 0x8B, 0x07, 0x48, 0x83, 0xC0, 0x07, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("rax.2"));
    }

    /// A struct of two floating-point members comes back in **both** vector
    /// return registers. Naming one of them `double` answers half the question
    /// as if it were the whole; the artifact says the result is a pair so the
    /// signature can say so too.
    #[test]
    fn a_result_in_both_vector_registers_is_reported_as_a_pair() {
        // f2 0f 10 47 08   movsd xmm0,[rdi+8]
        // f2 0f 10 4f 10   movsd xmm1,[rdi+0x10]
        // c3               ret
        let art = build(vec![0xF2, 0x0F, 0x10, 0x47, 0x08, 0xF2, 0x0F, 0x10, 0x4F, 0x10, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("xmm0.1"));
        assert!(art.float_return && art.float_return_pair);

        // One register alone is an ordinary scalar return, not a pair.
        let art = build(vec![0xF2, 0x0F, 0x10, 0x47, 0x08, 0xC3]);
        assert!(art.float_return && !art.float_return_pair);
    }

    #[test]
    fn a_return_register_the_function_never_wrote_is_left_alone() {
        // mov rax, [rdi] ; ret — no vector register appears at all, so there is
        // nothing to choose between and the integer return stands.
        let art = build(vec![0x48, 0x8B, 0x07, 0xC3]);
        assert_eq!(returned(&art).as_deref(), Some("rax.1"));
        assert!(!art.float_return);
    }

    #[test]
    fn straight_line_defs_get_distinct_versions() {
        // mov rax, rcx ; mov rax, rdx ; ret
        let art = build(vec![0x48, 0x89, 0xC8, 0x48, 0x89, 0xD0, 0xC3]);
        assert_eq!(art.blocks.len(), 1);
        let dsts: Vec<&str> = art.blocks[0]
            .stmts
            .iter()
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(dsts, vec!["rax.1", "rax.2"]);
    }

    #[test]
    fn a_block_no_path_reaches_tests_the_flags_it_set_itself() {
        let arch = X64::new();
        let at = |stmt| SsaStmt { va: Va(0x1000), stmt };
        let flags = MicroStmt::Assign {
            dst: FLAGS_VAR.to_string(),
            value: MicroExpr::compare(CmpKind::Result, MicroExpr::var("r15"), MicroExpr::constant(0, 64)),
        };
        let cond = unreached_condition(&arch, "je", &[at(flags.clone())]);
        assert_eq!(cond, Some(MicroExpr::binary(n0xis_arch::BinOp::Eq, MicroExpr::var("r15"), MicroExpr::constant(0, 64))));
        // Nothing set in the block: what they say is not known here.
        assert_eq!(unreached_condition(&arch, "je", &[]), None);
        // What the flags read was written since, under one bare name: no version
        // tells the two apart, so the condition cannot be spelled.
        let later = at(MicroStmt::Assign { dst: "r15".to_string(), value: MicroExpr::constant(1, 64) });
        assert_eq!(unreached_condition(&arch, "je", &[at(flags), later]), None);
        // `lock decq (%rax); jne` in such a block: its flags are of what it read
        // before the store, and the store is after them.
        let dec = at(MicroStmt::Assign {
            dst: FLAGS_VAR.to_string(),
            value: MicroExpr::intrinsic("__flags_dec", vec![MicroExpr::var("old")]),
        });
        let store = at(MicroStmt::Store { addr: MicroExpr::var("rax"), value: MicroExpr::var("old"), bits: 64 });
        assert!(matches!(unreached_condition(&arch, "jne", &[dec, store]), Some(MicroExpr::Binary(n0xis_arch::BinOp::Ne, ..))));
        // A flag read from memory, past a store.
        let from_memory = MicroStmt::Assign {
            dst: FLAGS_VAR.to_string(),
            value: MicroExpr::compare(CmpKind::Cmp, MicroExpr::load(MicroExpr::var("rdi"), 64, false), MicroExpr::constant(0, 64)),
        };
        let store = at(MicroStmt::Store { addr: MicroExpr::var("rsi"), value: MicroExpr::constant(1, 64), bits: 64 });
        assert_eq!(unreached_condition(&arch, "je", &[at(from_memory), store]), None);
    }

    #[test]
    fn condition_survives_intervening_add_as_a_placeholder() {
        // cmp rcx,0 ; je +5 ; add rcx,rdx ; nop(pad) -- then at 0x100a: ret
        // Layout: entry block ends at the je (cjmp); its condition must come
        // from the cmp right above it (no intervening flag write in *this*
        // block), so it should resolve to an exact `rcx == 0`.
        let code = vec![
            0x48, 0x83, 0xf9, 0x00, // cmp rcx, 0
            0x74, 0x03, // je +3 -> 0x1009
            0x48, 0xff, 0xc1, // inc rcx (only in the fallthrough block)
            0xc3, // ret
        ];
        let art = build(code);
        let entry = &art.blocks[0];
        assert_eq!(entry.terminator, "cjmp");
        let cond = entry.condition.clone().expect("cjmp block has a condition");
        assert_eq!(
            cond,
            MicroExpr::binary(BinOp::Eq, MicroExpr::var("rcx.0"), MicroExpr::constant(0, 64))
        );
    }

    fn rcx_assign_value(art: &SsaArtifact) -> MicroExpr {
        art.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .find_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value } if dst.starts_with("rcx") => Some(value.clone()),
                _ => None,
            })
            .expect("an assign to the setcc destination register")
    }

    /// The interesting sub-expression of a sub-register write.
    ///
    /// `setne cl` writes **one byte** of `rcx` and preserves the other seven,
    /// so the recovered condition is nested inside `(rcx & ~0xff) | (uint8_t)…`
    /// rather than sitting at the root. These tests are about *what was
    /// recovered*, not about how a byte write is spelled, so they dig it out.
    fn inner(e: &MicroExpr) -> &MicroExpr {
        match e {
            MicroExpr::Cast { expr, .. } => inner(expr),
            // The merge's right-hand side is the newly written field.
            MicroExpr::Binary(BinOp::Or, _, rhs) => inner(rhs),
            other => other,
        }
    }

    #[test]
    fn setcc_reconstructs_the_condition_from_the_reaching_compare() {
        // cmp eax, 5 ; setne cl ; ret  — `cl` is the boolean `eax != 5`, and it
        // must be recovered against the compare that set the flags, exactly like
        // a `jne` would be.
        //   83 F8 05  cmp eax, 5
        //   0F 95 C1  setne cl
        //   C3        ret
        let art = build(vec![0x83, 0xF8, 0x05, 0x0F, 0x95, 0xC1, 0xC3]);
        assert_eq!(
            *inner(&rcx_assign_value(&art)),
            MicroExpr::binary(
                BinOp::Ne,
                MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(MicroExpr::var("rax.0")) },
                MicroExpr::constant(5, 32),
            ),
        );
    }

    #[test]
    fn setcc_without_a_preceding_compare_stays_a_placeholder_never_a_guess() {
        // setne cl ; ret  — no compare set the flags, so the reaching value is
        // the opaque entry flags. The result must be a sound `/*cond*/`
        // placeholder, not a fabricated condition.
        //   0F 95 C1  setne cl
        //   C3        ret
        let art = build(vec![0x0F, 0x95, 0xC1, 0xC3]);
        assert!(
            matches!(inner(&rcx_assign_value(&art)), MicroExpr::Unknown(_)),
            "an unreconstructable setcc must stay opaque, not guess",
        );
    }

    #[test]
    fn cmov_becomes_a_ternary_select_with_the_recovered_condition() {
        // cmp eax, 5 ; cmovb ecx, edx ; ret — `ecx = (eax < 5) ? edx : ecx`,
        // a conditional select whose condition is reconstructed from the compare.
        //   83 F8 05     cmp eax, 5
        //   0F 42 CA     cmovb ecx, edx
        //   C3           ret
        let art = build(vec![0x83, 0xF8, 0x05, 0x0F, 0x42, 0xCA, 0xC3]);
        let value = rcx_assign_value(&art);
        // `cmovb ecx, edx` writes a 32-bit destination, so the select is wrapped
        // in the zero-extension that write performs — the Select is the value,
        // the cast is the register rule around it.
        let MicroExpr::Select { cond, a, b } = inner(&value) else {
            panic!("cmovb must lower to a Select, got {value:?}");
        };
        let low32 = |n: &str| MicroExpr::Cast {
            signed: false,
            bits: 32,
            expr: Box::new(MicroExpr::var(n)),
        };
        // condition: unsigned-below from the compare (cmovb ↔ jb ↔ Ult)
        assert_eq!(**cond, MicroExpr::binary(BinOp::Ult, low32("rax.0"), MicroExpr::constant(5, 32)));
        assert_eq!(**a, low32("rdx.0"), "the moved-in source when the condition holds");
        assert_eq!(**b, low32("rcx.0"), "the kept destination otherwise");
    }

    #[test]
    fn diamond_join_gets_a_phi_for_the_merged_register() {
        // if (rcx == 0) { rax = 1; } else { rax = 2; } ret  (both arms
        // fall/jump into a shared ret block that reads rax -> must phi).
        //
        // 0x1000: cmp rcx,0        48 83 f9 00
        // 0x1004: je 0x100f        74 09
        // 0x1006: mov rax,1        48 c7 c0 01 00 00 00
        // 0x100d: jmp 0x1016       eb 07
        // 0x100f: mov rax,2        48 c7 c0 02 00 00 00
        // 0x1016: ret              c3
        let code = vec![
            0x48, 0x83, 0xf9, 0x00, // 0x1000 cmp rcx, 0
            0x74, 0x09, // 0x1004 je 0x100f
            0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00, // 0x1006 mov rax, 1
            0xeb, 0x07, // 0x100d jmp 0x1016
            0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // 0x100f mov rax, 2
            0xc3, // 0x1016 ret
        ];
        let art = build(code);
        let join = art.blocks.iter().find(|b| !b.phis.is_empty()).expect("a join block with a phi");
        let phi = join.phis.iter().find(|p| p.var == "rax").expect("phi for rax");
        assert_eq!(phi.inputs.len(), 2);
    }
}
