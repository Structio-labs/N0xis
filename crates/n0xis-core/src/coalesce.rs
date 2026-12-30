// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! SSA-version coalescing (ROADMAP Rung 3b) — turn a register's phi-web of
//! versions (`rcx.1`/`rcx.2`/`rcx.3`, the loop-carried counter) back into one
//! named variable — the readable-locals win:
//!
//! ```text
//!   rcx.1 = 0x3;                        v1 = 3;
//!   while (rcx.3 != 0x0) {       ->     while (v1 != 0) {
//!       rcx.3 = (rcx.2 - 0x1);              v1 = v1 - 1;
//!   }                                   }
//! ```
//!
//! This is SSA destruction, which is unsound if done naively (the classic
//! lost-copy / swap problems): two versions that are *simultaneously live with
//! different values* must never share a name. So this pass is **guarded by a
//! real liveness analysis** and refuses to coalesce a class the moment any two
//! of its members interfere — a refused class simply keeps its subscripts
//! (sound, just less pretty). Sound-over-complete, rule #1.
//!
//! One structural fact keeps naming collision-free: a phi merges only versions
//! of the *same* register (`Phi::var` is a single root), so every congruence
//! class is single-root. A class that contains a recovered parameter's entry
//! version is named after that parameter; every other coalesced class gets a
//! fresh `vN`, which can collide with neither a register name nor a
//! `root.version` (both carry a `.`), nor another `vN`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;

use crate::ir::{EH_EDGE, CfgArtifact, CfgBlock, Successor};
use crate::ssa::{SsaBlock, SsaStmt};
use crate::typeinfer::RecoveredSignature;

/// The `flags` pseudo-register is never rendered (it's filtered as noise), so
/// its phi-webs must not consume a `vN` or be coalesced.
fn is_flags(name: &str) -> bool {
    name.split('.').next() == Some("flags")
}

/// Every `Var` name referenced in an expression tree.
fn expr_vars(e: &MicroExpr, out: &mut HashSet<String>) {
    match e {
        MicroExpr::Var(n) => {
            out.insert(n.clone());
        }
        MicroExpr::Load { addr, .. } => expr_vars(addr, out),
        MicroExpr::Unary(_, v) => expr_vars(v, out),
        MicroExpr::Binary(_, l, r) => {
            expr_vars(l, out);
            expr_vars(r, out);
        }
        MicroExpr::Cast { expr, .. } => expr_vars(expr, out),
        MicroExpr::AddrOf(inner) => expr_vars(inner, out),
        MicroExpr::Select { cond, a, b } => {
            expr_vars(cond, out);
            expr_vars(a, out);
            expr_vars(b, out);
        }
        MicroExpr::Compare { lhs, rhs, .. } => {
            expr_vars(lhs, out);
            expr_vars(rhs, out);
        }
        MicroExpr::Call { target, args } => {
            if let CallTarget::Indirect(t) = target {
                expr_vars(t, out);
            }
            for a in args {
                expr_vars(a, out);
            }
        }
        MicroExpr::Const { .. } | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
    }
}

/// The variable a statement defines (its single SSA dst), if any.
fn stmt_def(stmt: &MicroStmt) -> Option<&str> {
    match stmt {
        MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
        MicroStmt::Call { ret: Some(r), .. } => Some(r.as_str()),
        _ => None,
    }
}

/// The variables a statement *reads* (uses), not counting its own dst.
fn stmt_uses(stmt: &MicroStmt, out: &mut HashSet<String>) {
    match stmt {
        MicroStmt::Assign { value, .. } => expr_vars(value, out),
        MicroStmt::Store { addr, value, .. } => {
            expr_vars(addr, out);
            expr_vars(value, out);
        }
        MicroStmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(t) = target {
                expr_vars(t, out);
            }
            for a in args {
                expr_vars(a, out);
            }
        }
        MicroStmt::Return(Some(e)) => expr_vars(e, out),
        // What an unlifted instruction reads is live up to it: two versions it
        // reads and another assigns must not share a name.
        MicroStmt::Unlifted { reads, .. } => out.extend(reads.regs().iter().cloned()),
        MicroStmt::Return(None) | MicroStmt::Nop => {}
    }
}

/// Minimal union-find over SSA variable names.
#[derive(Default)]
struct Uf {
    parent: HashMap<String, String>,
}

impl Uf {
    fn find(&mut self, x: &str) -> String {
        let mut cur = x.to_string();
        loop {
            let p = self.parent.get(&cur).cloned().unwrap_or_else(|| cur.clone());
            if p == cur {
                return cur;
            }
            // Path halving keeps this near-flat without recursion.
            let gp = self.parent.get(&p).cloned().unwrap_or_else(|| p.clone());
            self.parent.insert(cur.clone(), gp.clone());
            cur = p;
        }
    }
    fn union(&mut self, a: &str, b: &str) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent.insert(ra, rb);
        }
    }
}

/// Per-block upward-exposed uses and definitions, for the liveness pass.
struct BlockUseDef {
    /// Vars read before any local definition (upward-exposed) — the ones whose
    /// liveness flows *in* to this block.
    use_set: HashSet<String>,
    /// Vars defined in this block (phi dsts and statement dsts).
    def_set: HashSet<String>,
}

/// Standard backward SSA liveness. Returns `(live_in, live_out)` indexed the
/// same as `blocks`. Phi semantics are modelled precisely: a phi dst is a
/// definition at the head of its block, and each phi input value is a use on
/// the edge from its predecessor (so it is live-*out* of that predecessor, not
/// live-in of the phi's block).
fn liveness(blocks: &[SsaBlock]) -> (Vec<HashSet<String>>, Vec<HashSet<String>>) {
    let n = blocks.len();
    let idx_of_id: HashMap<usize, usize> = blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let idx_of_va: HashMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start.get(), i)).collect();

    // Successors (block indices) and the phi-input values each block must keep
    // live *out* because a successor's phi consumes them along this edge.
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut phi_out: Vec<HashSet<String>> = vec![HashSet::new(); n];
    for (i, b) in blocks.iter().enumerate() {
        for s in &b.successors {
            if let Some(&j) = idx_of_va.get(&s.to.get()) {
                succ[i].push(j);
            }
        }
        // For every phi in this block, the input value from predecessor P is a
        // use live-out of P.
        for phi in &b.phis {
            if phi.dst.is_empty() {
                continue;
            }
            for input in &phi.inputs {
                if let Some(&p) = input.from_block.and_then(|id| idx_of_id.get(&id)) {
                    phi_out[p].insert(input.value.clone());
                }
            }
        }
    }

    // use/def per block. Phi input values are NOT uses of their own block.
    let ud: Vec<BlockUseDef> = blocks
        .iter()
        .map(|b| {
            let mut use_set = HashSet::new();
            let mut def_set = HashSet::new();
            for phi in &b.phis {
                if !phi.dst.is_empty() {
                    def_set.insert(phi.dst.clone());
                }
            }
            for s in &b.stmts {
                let mut uses = HashSet::new();
                stmt_uses(&s.stmt, &mut uses);
                for u in uses {
                    if !def_set.contains(&u) {
                        use_set.insert(u);
                    }
                }
                if let Some(d) = stmt_def(&s.stmt) {
                    def_set.insert(d.to_string());
                }
            }
            if let Some(c) = &b.condition {
                let mut uses = HashSet::new();
                expr_vars(c, &mut uses);
                for u in uses {
                    if !def_set.contains(&u) {
                        use_set.insert(u);
                    }
                }
            }
            BlockUseDef { use_set, def_set }
        })
        .collect();

    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut live_out: Vec<HashSet<String>> = vec![HashSet::new(); n];

    let mut changed = true;
    while changed {
        changed = false;
        // Reverse order converges faster on mostly-forward CFGs.
        for i in (0..n).rev() {
            // live_out[i] = ∪ live_in[succ] ∪ phi_out[i]
            let mut new_out = phi_out[i].clone();
            for &j in &succ[i] {
                new_out.extend(live_in[j].iter().cloned());
            }
            // live_in[i] = use[i] ∪ (live_out[i] \ def[i])
            let mut new_in = ud[i].use_set.clone();
            for v in &new_out {
                if !ud[i].def_set.contains(v) {
                    new_in.insert(v.clone());
                }
            }
            if new_out != live_out[i] {
                live_out[i] = new_out;
                changed = true;
            }
            if new_in != live_in[i] {
                live_in[i] = new_in;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

/// What is live where the call that ends block `b` came back: what the blocks it goes on to
/// read, and not what a landing pad does.
fn live_past_the_call(blocks: &[SsaBlock], by_start: &HashMap<Va, usize>, live_in: &[HashSet<String>], b: usize) -> HashSet<String> {
    let mut live = HashSet::new();
    for &i in blocks[b].successors.iter().filter(|s| s.kind != EH_EDGE).filter_map(|s| by_start.get(&s.to)) {
        live.extend(live_in[i].iter().cloned());
        live.extend(blocks[i].phis.iter().flat_map(|p| &p.inputs).filter(|i| i.from_block == Some(blocks[b].id)).map(|i| i.value.clone()));
    }
    live
}

/// The coalescing result: a map from an SSA variable name to the display name
/// it should render under. A variable absent from the map renders unchanged.
///
/// `throwing` is the calls that end a block and may throw into a landing pad. What such a
/// call returns is there only when it does not throw, so it shares no moment with a value
/// only the pad reads: `v1 = f(); g(); v1 = h();` is what one register held, and what the
/// pad of all three calls reads of it.
pub fn coalesce_vars(blocks: &[SsaBlock], sig: &RecoveredSignature, throwing: &HashSet<Va>) -> HashMap<String, String> {
    // A recovered parameter's entry version renders under its parameter name
    // (Rung 3b baseline — holds whether or not the parameter is in a phi web).
    let param_name: HashMap<String, String> = sig.entries().map(|(entry, p)| (entry, p.name.clone())).collect();

    // Build phi-congruence classes: union each phi dst with its input values.
    //
    // What a register was entered with is in none of them where no parameter is named for
    // it: no line would set the variable it became a part of, and the one read of `rcx` in
    // the body of a variadic function was `local_48 = v8;`. It keeps its own name, and a
    // copy on the edge gives the variable its value.
    let nameless = |v: &str| crate::ssa::is_entry_version(v) && !param_name.contains_key(v);
    let mut uf = Uf::default();
    let mut members: BTreeSet<String> = BTreeSet::new();
    for b in blocks {
        for phi in &b.phis {
            if phi.dst.is_empty() || is_flags(&phi.dst) {
                continue;
            }
            members.insert(phi.dst.clone());
            for input in &phi.inputs {
                if is_flags(&input.value) || nameless(&input.value) {
                    continue;
                }
                members.insert(input.value.clone());
                uf.union(&phi.dst, &input.value);
            }
        }
    }

    let mut out = param_name.clone();
    if members.is_empty() {
        return out; // nothing to coalesce; parameter naming still applies.
    }

    // Group members by congruence-class root.
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in &members {
        classes.entry(uf.find(m)).or_default().push(m.clone());
    }

    // Liveness → **statement-granularity** interference. Block-boundary
    // liveness alone would miss two class members that are both born and killed
    // inside one block with overlapping ranges, so this walks each block
    // backward from its live-out set and records an interference between a
    // variable being defined and every variable simultaneously live at that
    // point. Only pairs among phi-web members are stored (the only ones this
    // pass could coalesce). A variable used in the *same* statement that
    // defines another does not interfere with it — it is added to the live set
    // only after the def is processed — so a loop-counter self-update
    // (`v = v - 1`) still coalesces, while a counter whose pre-update value is
    // also read at the block's end (`v-1; if (v != 0)`) correctly does not.
    let (live_in, live_out) = liveness(blocks);
    let by_start: HashMap<Va, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut interference: HashSet<(String, String)> = HashSet::new();
    let mark = |a: &str, b: &str, set: &mut HashSet<(String, String)>| {
        if a != b && members.contains(a) && members.contains(b) {
            let (x, y) = if a < b { (a.to_string(), b.to_string()) } else { (b.to_string(), a.to_string()) };
            set.insert((x, y));
        }
    };
    for (i, b) in blocks.iter().enumerate() {
        let ends_in_throw = b.stmts.last().is_some_and(|s| throwing.contains(&s.va));
        let mut live = if ends_in_throw { live_past_the_call(blocks, &by_start, &live_in, i) } else { live_out[i].clone() };
        // The terminator's condition is evaluated at the block's end.
        if let Some(c) = &b.condition {
            expr_vars(c, &mut live);
        }
        let mut past_the_call = ends_in_throw;
        for s in b.stmts.iter().rev() {
            if past_the_call && !throwing.contains(&s.va) {
                past_the_call = false;
                live.extend(live_out[i].iter().cloned());
            }
            if let Some(d) = stmt_def(&s.stmt) {
                for v in &live {
                    mark(d, v, &mut interference);
                }
                live.remove(d);
            }
            let mut uses = HashSet::new();
            stmt_uses(&s.stmt, &mut uses);
            live.extend(uses);
        }
        if past_the_call {
            live.extend(live_out[i].iter().cloned());
        }
        // Phi destinations are defined at the block head, after all statements.
        for phi in &b.phis {
            if phi.dst.is_empty() {
                continue;
            }
            for v in &live {
                mark(&phi.dst, v, &mut interference);
            }
            live.remove(&phi.dst);
        }
    }
    // What the function was entered with it was entered with at once: no line gives any of it
    // its value, and `return c ? x : y;` made of a branch and a move was `return y;`.
    let entered: Vec<&String> = live_in.first().into_iter().flatten().filter(|v| crate::ssa::is_entry_version(v)).collect();
    for (i, a) in entered.iter().enumerate() {
        entered[i + 1..].iter().for_each(|b| mark(a, b, &mut interference));
    }
    let interfere = |a: &str, b: &str| -> bool {
        let (x, y) = if a < b { (a, b) } else { (b, a) };
        interference.contains(&(x.to_string(), y.to_string()))
    };

    let mut next_v = 1usize;
    for (_root, mut group) in classes {
        group.sort();
        if group.len() < 2 {
            continue; // a lone version is not a coalescing (parameter map still applies).
        }
        // Refuse the whole class if any two members interfere.
        let mut safe = true;
        'pairs: for i in 0..group.len() {
            for j in (i + 1)..group.len() {
                if interfere(&group[i], &group[j]) {
                    safe = false;
                    break 'pairs;
                }
            }
        }
        if !safe {
            continue;
        }
        // Name the class: a parameter's name if it contains a parameter entry
        // version, else a fresh `vN`.
        let name = group
            .iter()
            .find_map(|m| param_name.get(m).cloned())
            .unwrap_or_else(|| {
                let v = format!("v{next_v}");
                next_v += 1;
                v
            });
        for m in group {
            out.insert(m, name.clone());
        }
    }
    out
}

/// Base for synthetic block addresses minted when splitting a critical edge.
/// Non-canonical (in the address-space hole, bit 63 set) so it can never
/// collide with a real image or live address, and stays obviously synthetic in
/// a rendered `// block_…:` comment.
pub(crate) const SYNTHETIC_VA_BASE: u64 = 0xF000_0000_0000_0000;

/// `cfg` with an empty block above the entry, where the function jumps back to its first
/// instruction: a loop begins there, and what is set up for the loop needs a place that
/// runs once. For a body that is printed, and not in the graph itself.
pub(crate) fn with_an_entry_of_its_own(mut cfg: CfgArtifact) -> CfgArtifact {
    let Some(first) = cfg.blocks.first().map(|b| b.start) else { return cfg };
    if !cfg.blocks.iter().flat_map(|b| &b.successors).any(|s| s.to == first) {
        return cfg;
    }
    cfg.blocks.iter_mut().for_each(|b| b.id += 1);
    // Apart from the addresses given to landing pads' entries and to the edges split later.
    let above = Va(SYNTHETIC_VA_BASE + (1 << 57));
    let to = Successor { to: first, kind: "fall".into(), confidence: 1.0 };
    cfg.blocks.insert(0, CfgBlock { id: 0, start: above, end: above, terminator: "fall".into(), successors: vec![to], insns: Vec::new() });
    cfg
}

/// Whether an address is a synthetic edge-split block minted by
/// [`destruct_ssa`] (it has no real instruction address to show).
pub(crate) fn is_synthetic_va(va: Va) -> bool {
    va.get() >= SYNTHETIC_VA_BASE
}

/// What a version holds when nothing gave it a value: no statement of this
/// function, and no caller through a parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Nothing {
    /// What a call left behind ([`n0xis_arch::CALL_CLOBBER`]): the ABI says the
    /// register holds nothing past the call.
    Clobbered,
    /// The entry value of a register the signature does not take: what the
    /// caller happened to leave there, which a read of it says
    /// (`/*from caller*/`, see `RenderNames::unexplained`).
    FromCaller(String),
    /// Paths that disagree: a clobber along some and the caller's leftover
    /// along others (or two registers' leftovers, met through a copy).
    Mixed,
}

impl Nothing {
    /// The two arms of a phi meet: one reason if they agree, `Mixed` if not.
    fn meet(a: Option<Nothing>, b: &Nothing) -> Option<Nothing> {
        Some(match a {
            None => b.clone(),
            Some(a) if a == *b => a,
            Some(_) => Nothing::Mixed,
        })
    }

    /// The expression a read of such a version prints, which says the value is
    /// not known rather than naming a version no line defines.
    fn said(&self) -> MicroExpr {
        match self {
            Nothing::Clobbered => MicroExpr::Unknown(n0xis_arch::CALL_CLOBBER.to_string()),
            // Every path brings the same entry value: the read is of it.
            Nothing::FromCaller(entry) => MicroExpr::var(entry),
            Nothing::Mixed => MicroExpr::Unknown(UNSET_ON_EVERY_PATH.to_string()),
        }
    }
}

/// What a read prints of a value a call clobbered on some paths and the caller
/// left on the others: neither marker alone is true of it.
pub(crate) const UNSET_ON_EVERY_PATH: &str = "no value on any path";

/// A phi input that holds a value — the only thing an edge copy is made from,
/// so a copy out of a version nothing defines cannot be written.
struct Held(String);

impl Held {
    fn read(self) -> MicroExpr {
        MicroExpr::Var(self.0)
    }
}

/// The copies of one edge, one after another. They all happen at once: each gives its phi what a
/// version held on the way in, and that may be another phi of the same block. `a, b = b, a + b`
/// round a loop copies `b` to `a` and the sum to `b`, and in the other order `a` gets the sum too.
/// So a copy waits for those that read what it writes. Where each waits for another, as in
/// `a, b = b, a`, one value is `kept` under a name of its own first.
fn one_after_another(mut copies: Vec<(String, Held)>, shown: &impl Fn(&str) -> String, mut kept: impl FnMut(&str) -> String) -> Vec<(String, Held)> {
    let mut out = Vec::with_capacity(copies.len());
    while !copies.is_empty() {
        let is_read = |at: usize| {
            let written = shown(&copies[at].0);
            copies.iter().enumerate().any(|(other, (_, held))| other != at && shown(&held.0) == written)
        };
        if let Some(at) = (0..copies.len()).find(|&at| !is_read(at)) {
            out.push(copies.remove(at));
            continue;
        }
        let written = copies[0].0.clone();
        let name = kept(&written);
        for (_, held) in copies.iter_mut().filter(|(_, held)| shown(&held.0) == shown(&written)) {
            held.0.clone_from(&name);
        }
        out.push((name, Held(written)));
    }
    out
}

/// A version of `of`'s register that no line of the body has.
fn unused_version(blocks: &[SsaBlock], of: &str, taken: &[(String, String)]) -> String {
    let root = crate::ssa::ssa_root(of);
    let version = |name: &str| (crate::ssa::ssa_root(name) == root).then(|| name.rsplit('.').next()?.parse::<u32>().ok()).flatten();
    let written = blocks.iter().flat_map(|b| b.phis.iter().map(|p| p.dst.as_str()).chain(b.stmts.iter().filter_map(|s| stmt_def(&s.stmt))));
    let last = written.chain(taken.iter().map(|(name, _)| name.as_str())).filter_map(version).max();
    format!("{root}.{}", last.unwrap_or(0) + 1)
}

/// The versions of one body that hold no value ([`Nothing`]).
///
/// Leaving SSA turns every phi input into a copy along its edge. An input a call
/// clobbered is defined by a statement the text hides (it is not something the
/// program computed), and an input that is the entry value of a register the
/// signature does not take is defined by no line at all; copied, both printed
/// `rcx.5 = rcx.316;` out of a name the body never assigns. They became common
/// once switch cases that were roots of their own were reached and merged: the
/// merge's phis carry exactly these.
struct Unset {
    nothing: HashMap<String, Nothing>,
}

/// What leaving SSA is told of the body's convention, to know a version that
/// holds no value from one that does.
pub(crate) struct Arrivals<'a> {
    /// Is `v` the entry value of a register a reader would take for a
    /// parameter, which the signature does not list (`RenderNames::is_unnamed_entry`)?
    pub unlisted_entry: &'a dyn Fn(&str) -> bool,
    /// The registers a callee can leave its result in that a call does not
    /// define: the floating-point return registers. The lift marks them
    /// clobbered at every call, and after a call to `cosf` the one is the
    /// result — a read of it is the call's value, which no marker may replace.
    pub results_in: &'a [&'a str],
}

/// The versions a call's clobber defines.
fn clobbers(blocks: &[SsaBlock]) -> impl Iterator<Item = &str> {
    blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| match &s.stmt {
        MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } if u == n0xis_arch::CALL_CLOBBER => Some(dst.as_str()),
        _ => None,
    })
}

/// Where a version takes the value of others: a phi, and a plain copy (a phi of one arm).
fn joins(blocks: &[SsaBlock]) -> Vec<(&str, Vec<&str>)> {
    blocks
        .iter()
        .flat_map(|b| {
            let phis = b.phis.iter().filter(|p| !p.dst.is_empty() && !is_flags(&p.dst)).map(|p| (p.dst.as_str(), p.inputs.iter().map(|i| i.value.as_str()).collect()));
            let copies = b.stmts.iter().filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value: MicroExpr::Var(src) } if !is_flags(dst) => Some((dst.as_str(), vec![src.as_str()])),
                _ => None,
            });
            phis.chain(copies)
        })
        .collect()
}

/// Those of `asked` that hold only what calls left in their register, on every path: a
/// call's clobber, and a join no value comes into.
pub(crate) fn left_by_calls<'a>(blocks: &'a [SsaBlock], asked: BTreeSet<&'a str>) -> HashSet<String> {
    if asked.is_empty() {
        return HashSet::new();
    }
    let clobbered: HashSet<&str> = clobbers(blocks).collect();
    let joins: HashMap<&str, Vec<&str>> = if clobbered.is_empty() { HashMap::new() } else { joins(blocks).into_iter().collect() };
    let left = |v: &str| {
        let (mut seen, mut next) = (HashSet::from([v]), vec![v]);
        while let Some(v) = next.pop() {
            match joins.get(v) {
                _ if clobbered.contains(v) => {}
                Some(inputs) => next.extend(inputs.iter().filter(|i| seen.insert(i))),
                None => return false,
            }
        }
        true
    };
    asked.into_iter().filter(|v| left(v)).map(str::to_string).collect()
}

impl Unset {
    fn of(blocks: &[SsaBlock], arrivals: &Arrivals) -> Self {
        let clobbered: HashSet<&str> = clobbers(blocks).filter(|v| !arrivals.results_in.contains(&v.split('.').next().unwrap_or(v))).collect();
        let leaf = |v: &str| -> Option<Nothing> {
            if clobbered.contains(v) {
                Some(Nothing::Clobbered)
            } else if v.ends_with(".0") && (arrivals.unlisted_entry)(v) {
                Some(Nothing::FromCaller(v.to_string()))
            } else {
                None
            }
        };
        let joins = joins(blocks);
        // A join holds nothing when none of its inputs holds anything. Loops make
        // this a greatest fixed point: every join starts as holding nothing, and
        // one input with a value (a statement's, a parameter's, a join's that
        // has one) clears it, until nothing changes.
        let mut empty: HashSet<&str> = joins.iter().map(|(d, _)| *d).collect();
        let mut changed = true;
        while changed {
            changed = false;
            for (dst, inputs) in &joins {
                if empty.contains(dst) && inputs.iter().any(|i| leaf(i).is_none() && !empty.contains(i)) {
                    empty.remove(dst);
                    changed = true;
                }
            }
        }
        // Then why: the reasons of the inputs, met. A join only a cycle feeds
        // (no input leads back to a reason) keeps none and is left as it is.
        let mut why: HashMap<&str, Nothing> = HashMap::new();
        let mut changed = true;
        while changed {
            changed = false;
            for (dst, inputs) in joins.iter().filter(|(d, _)| empty.contains(d)) {
                let met = inputs.iter().fold(None, |acc, i| match leaf(i).or_else(|| why.get(i).cloned()) {
                    Some(r) => Nothing::meet(acc, &r),
                    None => acc,
                });
                if let Some(r) = met
                    && why.get(dst) != Some(&r)
                {
                    why.insert(dst, r);
                    changed = true;
                }
            }
        }
        let mut nothing: HashMap<String, Nothing> = clobbered.iter().map(|v| (v.to_string(), Nothing::Clobbered)).collect();
        // An entry version is defined by no line, so it is named here by the
        // joins that take it, the only place a copy could be made of it.
        for (_, inputs) in &joins {
            for i in inputs {
                if let Some(r @ Nothing::FromCaller(_)) = leaf(i) {
                    nothing.insert(i.to_string(), r);
                }
            }
        }
        nothing.extend(why.into_iter().map(|(d, r)| (d.to_string(), r)));
        Self { nothing }
    }

    /// `v` as a copy's source, if it holds a value.
    fn held(&self, v: &str) -> Option<Held> {
        (!self.nothing.contains_key(v)).then(|| Held(v.to_string()))
    }

    /// The blocks with every read of a version that holds nothing saying so
    /// ([`Nothing::said`]), and without the copies out of one, which give
    /// their destination nothing to hold.
    fn said_at_reads(&self, blocks: &[SsaBlock]) -> Vec<SsaBlock> {
        let mut say = |e: MicroExpr| match &e {
            MicroExpr::Var(v) => self.nothing.get(v).map_or(e, Nothing::said),
            _ => e,
        };
        blocks
            .iter()
            .map(|b| {
                let mut b = b.clone();
                b.stmts.retain(|s| !matches!(&s.stmt, MicroStmt::Assign { value: MicroExpr::Var(src), .. } if self.held(src).is_none()));
                for s in &mut b.stmts {
                    s.stmt = crate::optimize::map_stmt_exprs(&s.stmt, &mut say);
                }
                b.condition = b.condition.as_ref().map(|c| crate::optimize::map_expr(c, &mut say));
                b
            })
            .collect()
    }
}

/// Where in the block `from` a call ends the values the landing pad `to` merges may be
/// given: before the call, for no statement runs between it and the pad. They are ones the
/// call leaves alone, and where it does not throw nothing reads them.
///
/// `None` where one of them is still read there, by the call or on the way past it, which
/// is after another call has given it a value (a pad in a loop), or by another of the copies.
fn before_the_call(cfg: &CfgArtifact, blocks: &[SsaBlock], live_in: &[HashSet<String>], from: usize, copies: &[(String, Held)]) -> Option<usize> {
    let stmts = &blocks[from].stmts;
    let at = cfg.blocks[from].insns.last().map(|i| i.va);
    let call = stmts.iter().position(|s| Some(s.va) == at).unwrap_or(stmts.len());
    let mut read: HashSet<String> = copies.iter().map(|(_, held)| held.0.clone()).collect();
    stmts[call..].iter().for_each(|s| stmt_uses(&s.stmt, &mut read));
    let past: HashSet<Va> = blocks[from].successors.iter().filter(|s| s.kind != EH_EDGE).map(|s| s.to).collect();
    let past: Vec<usize> = blocks.iter().enumerate().filter(|(_, b)| past.contains(&b.start)).map(|(i, _)| i).collect();
    copies.iter().all(|(dst, _)| !read.contains(dst) && past.iter().all(|&b| !live_in[b].contains(dst))).then_some(call)
}

/// Complete SSA destruction: eliminate every phi that [`coalesce_vars`] did
/// **not** merge, so no phi destination is ever read without a visible
/// definition (the `rax.6` "undefined variable" artifact). A coalesced phi
/// needs nothing — its members already share one name and one defining
/// assignment. A phi that survived coalescing (an interference refused it) is
/// materialized with edge copies:
///
/// ```text
///   dst = φ(v_i from pred_i)   ->   append  dst = v_i  at the end of pred_i
/// ```
///
/// When the edge `pred_i -> phi-block` is **critical** (`pred_i` has more than
/// one successor) the copy cannot live in `pred_i` — it would also run on
/// `pred_i`'s other out-edges — so the edge is split by a fresh fall-through
/// block that carries the copy. In structured output that split block becomes
/// the matching `if`/`else` arm. Returns modified copies of the CFG and SSA
/// blocks (the caller keeps the originals for the other render styles).
///
/// An input that holds no value ([`Unset`]: a call's clobber, the entry value of
/// a register the signature does not take, a phi of only those) is copied along
/// no edge, and a read of a version that holds none says so in its place: no
/// line the text prints copies or reads a name no line assigns.
///
/// Last come the names made here to keep a value over the copies of an edge, each with the
/// version it is a copy of.
pub fn destruct_ssa(
    cfg: &CfgArtifact,
    blocks: &[SsaBlock],
    names: &HashMap<String, String>,
    arrivals: &Arrivals,
) -> (CfgArtifact, Vec<SsaBlock>, Vec<(String, String)>) {
    let unset = Unset::of(blocks, arrivals);
    let mut cfg = cfg.clone();
    let mut blocks = unset.said_at_reads(blocks);
    let disp = |n: &str| names.get(n).cloned().unwrap_or_else(|| n.to_string());
    let id_to_idx: HashMap<usize, usize> = blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();

    // The copies each edge must carry: (from_idx, phi_block_idx) -> [(dst, val)].
    let mut edge_copies: BTreeMap<(usize, usize), Vec<(String, Held)>> = BTreeMap::new();
    for (bi, b) in blocks.iter().enumerate() {
        for phi in &b.phis {
            if phi.dst.is_empty() {
                continue;
            }
            let dn = disp(&phi.dst);
            // Coalesced: dst and every input already render as one name.
            if phi.inputs.iter().all(|i| disp(&i.value) == dn) {
                continue;
            }
            for inp in &phi.inputs {
                debug_assert!(inp.from_block.is_some(), "a printed body is entered above any loop: `with_an_entry_of_its_own`");
                let Some(&fi) = inp.from_block.and_then(|id| id_to_idx.get(&id)) else { continue };
                if disp(&inp.value) == dn {
                    continue; // this arm already agrees — no copy needed.
                }
                // An arm that brings no value brings nothing to copy: the
                // destination holds no value along it, which is what a name
                // left unassigned on a path says.
                let Some(held) = unset.held(&inp.value) else { continue };
                edge_copies.entry((fi, bi)).or_default().push((phi.dst.clone(), held));
            }
        }
    }
    if edge_copies.is_empty() {
        return (cfg, blocks, Vec::new());
    }
    let mut kept: Vec<(String, String)> = Vec::new();
    for copies in edge_copies.values_mut() {
        *copies = one_after_another(std::mem::take(copies), &disp, |of| {
            let name = unused_version(&blocks, of, &kept);
            kept.push((name.clone(), of.to_string()));
            name
        });
    }

    // Settled before an edge is split, on the blocks the liveness is of.
    let thrown: Vec<(usize, usize)> =
        edge_copies.keys().copied().filter(|&(from, to)| blocks[from].successors.iter().any(|s| s.to == blocks[to].start && s.kind == EH_EDGE)).collect();
    if !thrown.is_empty() && cfg.pads_are_entered_from_calls() {
        let (live_in, _) = liveness(&blocks);
        let given: Vec<((usize, usize), usize)> =
            thrown.into_iter().filter_map(|edge| Some((edge, before_the_call(&cfg, &blocks, &live_in, edge.0, &edge_copies[&edge])?))).collect();
        // A block has one edge to each pad, and a second pad's copies go after the first's.
        for (edge, call) in given {
            let copies = edge_copies.remove(&edge).expect("one of its keys");
            let va = blocks[edge.1].start;
            let copies = copies.into_iter().map(|(dst, held)| SsaStmt { va, stmt: MicroStmt::Assign { dst, value: held.read() } });
            blocks[edge.0].stmts.splice(call..call, copies);
        }
    }

    let mut next_id = blocks.iter().map(|b| b.id).max().unwrap_or(0) + 1;
    let mut synth = 0u64;
    for ((from_idx, to_idx), copies) in edge_copies {
        let to_start = blocks[to_idx].start;
        let copy_stmts: Vec<SsaStmt> = copies
            .into_iter()
            .map(|(dst, held)| SsaStmt { va: to_start, stmt: MicroStmt::Assign { dst, value: held.read() } })
            .collect();
        let distinct_succ: HashSet<u64> = cfg.blocks[from_idx].successors.iter().map(|s| s.to.get()).collect();

        if distinct_succ.len() <= 1 {
            // Non-critical: the copies run exactly when from -> to is taken.
            blocks[from_idx].stmts.extend(copy_stmts);
        } else {
            // Critical: split the edge with a fresh fall-through block.
            let new_start = Va(SYNTHETIC_VA_BASE + synth);
            synth += 1;
            let new_id = next_id;
            next_id += 1;
            let succ = vec![Successor { to: to_start, kind: "jmp".into(), confidence: 1.0 }];
            cfg.blocks.push(CfgBlock { id: new_id, start: new_start, end: new_start, terminator: "jmp".into(), successors: succ.clone(), insns: vec![] });
            blocks.push(SsaBlock { id: new_id, start: new_start, end: new_start, terminator: "jmp".into(), successors: succ, phis: vec![], stmts: copy_stmts, condition: None });
            for e in cfg.blocks[from_idx].successors.iter_mut().filter(|e| e.to == to_start) {
                e.to = new_start;
            }
            for e in blocks[from_idx].successors.iter_mut().filter(|e| e.to == to_start) {
                e.to = new_start;
            }
        }
    }
    (cfg, blocks, kept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssa::{Phi, PhiInput, SsaBlock, SsaStmt};
    use crate::typeinfer::RecoveredSignature;
    use n0xis_arch::{BinOp, MicroExpr, MicroStmt};
    use n0xis_contracts::Va;
    use n0xis_core_successor::mk;

    // A tiny block builder lives in a helper module below to keep these tests
    // readable.

    fn assign(dst: &str, value: MicroExpr) -> SsaStmt {
        SsaStmt { va: Va(0), stmt: MicroStmt::Assign { dst: dst.into(), value } }
    }

    fn empty_sig() -> RecoveredSignature {
        RecoveredSignature { params: vec![], ret: crate::typeinfer::ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 }
    }

    /// A minimal `CfgArtifact` mirroring the SSA blocks' ids/starts/successors
    /// — enough for `destruct_ssa`, which only reads `cfg.blocks`.
    fn mk_cfg(blocks: &[SsaBlock]) -> crate::ir::CfgArtifact {
        let cfg_blocks = blocks
            .iter()
            .map(|b| crate::ir::CfgBlock {
                id: b.id,
                start: b.start,
                end: b.end,
                terminator: b.terminator.clone(),
                successors: b.successors.clone(),
                insns: vec![],
            })
            .collect();
        crate::ir::CfgArtifact {
            start: blocks[0].start,
            end: blocks.last().unwrap().end,
            end_by: crate::ir::GraphEnd::Stated,
            block_count: blocks.len(),
            insn_count: 0,
            blocks: cfg_blocks,
            callsites: vec![],
            switches: vec![],
            frame: n0xis_arch::FrameInfo::default(),
            stats: crate::ir::CfgStats::default(),
        }
    }

    fn succ_to(va: u64, kind: &str) -> crate::ir::Successor {
        crate::ir::Successor { to: Va(va), kind: kind.into(), confidence: 1.0 }
    }

    #[test]
    fn a_critical_edge_phi_is_materialized_by_splitting_the_edge() {
        // Diamond with an *empty* then-arm, so the then-edge goes straight from
        // the cjmp block (0x1000, two successors) to the merge (0x1030) — a
        // critical edge. rax.6 = φ(rax.3 @0x1000, rax.5 @0x1010) is not
        // coalesced (empty name map), so destruction must define rax.6 on both
        // paths: the non-critical else-edge (0x1010, one successor) gets the
        // copy appended, and the critical then-edge is split by a new block.
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![succ_to(0x1030, "cjmp-true"), succ_to(0x1010, "cjmp-false")],
            phis: vec![],
            stmts: vec![assign("rax.3", MicroExpr::constant(7, 64))],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.0"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1010),
            end: Va(0x1018),
            terminator: "jmp".into(),
            successors: vec![succ_to(0x1030, "jmp")],
            phis: vec![],
            stmts: vec![assign("rax.5", MicroExpr::load(MicroExpr::var("rcx.0"), 64, false))],
            condition: None,
        };
        let b3 = SsaBlock {
            id: 3,
            start: Va(0x1030),
            end: Va(0x1038),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![Phi {
                var: "rax".into(),
                dst: "rax.6".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rax.3".into() }, PhiInput { from_block: Some(2), value: "rax.5".into() }],
            }],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(Some(MicroExpr::var("rax.6"))) }],
            condition: None,
        };
        let cfg = mk_cfg(&[b0.clone(), b2.clone(), b3.clone()]);
        let names: HashMap<String, String> = HashMap::new();
        let (dcfg, dblocks, _) = destruct_ssa(&cfg, &[b0, b2, b3], &names, &Arrivals { unlisted_entry: &|_| false, results_in: &[] });

        // A split block was appended (both views stay index-aligned).
        assert_eq!(dblocks.len(), 4);
        assert_eq!(dcfg.blocks.len(), 4);

        let is_copy = |s: &SsaStmt, d: &str, v: &str| matches!(&s.stmt, MicroStmt::Assign { dst, value } if dst == d && *value == MicroExpr::var(v));
        // The non-critical else-edge appended `rax.6 = rax.5` to block 0x1010 (index 1).
        assert!(dblocks[1].stmts.iter().any(|s| is_copy(s, "rax.6", "rax.5")), "{:?}", dblocks[1].stmts);
        // The split block (index 3) carries the then-edge copy `rax.6 = rax.3`.
        assert!(dblocks[3].stmts.iter().any(|s| is_copy(s, "rax.6", "rax.3")), "{:?}", dblocks[3].stmts);
        // The cjmp's true-edge was redirected off the merge, and the split block
        // falls through to it — in both the SSA and CFG views.
        assert!(!dblocks[0].successors.iter().any(|e| e.to == Va(0x1030)), "true edge must be redirected: {:?}", dblocks[0].successors);
        assert!(!dcfg.blocks[0].successors.iter().any(|e| e.to == Va(0x1030)), "cfg true edge must be redirected too");
        assert!(dblocks[3].successors.iter().any(|e| e.to == Va(0x1030)), "split block must fall through to the merge");
    }

    #[test]
    fn a_coalesced_phi_needs_no_edge_copies() {
        // When the phi's members all coalesce to one name, destruction inserts
        // nothing (the shared name is already defined by the real assignments).
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "jmp".into(),
            successors: vec![succ_to(0x1004, "jmp")],
            phis: vec![],
            stmts: vec![assign("rcx.1", MicroExpr::constant(3, 64))],
            condition: None,
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1004),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![succ_to(0x1004, "cjmp-true"), succ_to(0x1008, "cjmp-false")],
            phis: vec![Phi {
                var: "rcx".into(),
                dst: "rcx.2".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rcx.1".into() }, PhiInput { from_block: Some(1), value: "rcx.3".into() }],
            }],
            stmts: vec![assign("rcx.3", MicroExpr::binary(BinOp::Sub, MicroExpr::var("rcx.2"), MicroExpr::constant(1, 64)))],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.3"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1008),
            end: Va(0x1009),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(None) }],
            condition: None,
        };
        let cfg = mk_cfg(&[b0.clone(), b1.clone(), b2.clone()]);
        // The loop counter coalesces to one name -> the phi is satisfied.
        let names = coalesce_vars(&[b0.clone(), b1.clone(), b2.clone()], &empty_sig(), &HashSet::new());
        let (_dcfg, dblocks, _) = destruct_ssa(&cfg, &[b0, b1, b2], &names, &Arrivals { unlisted_entry: &|_| false, results_in: &[] });
        assert_eq!(dblocks.len(), 3, "no split blocks should be added for a coalesced phi");
    }

    #[test]
    fn a_loop_counter_phi_web_coalesces_to_one_name() {
        // block0: rcx.1 = 3 ; -> block1
        // block1 (loop head): phi rcx.2 = (rcx.1 from b0, rcx.3 from b1)
        //                      rcx.3 = rcx.2 - 1 ; cond rcx.3 != 0 ; -> b1 / b2
        // block2: ret
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "jmp".into(),
            successors: vec![mk(0x1004)],
            phis: vec![],
            stmts: vec![assign("rcx.1", MicroExpr::constant(3, 64))],
            condition: None,
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1004),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![mk(0x1004), mk(0x1008)],
            phis: vec![Phi {
                var: "rcx".into(),
                dst: "rcx.2".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rcx.1".into() }, PhiInput { from_block: Some(1), value: "rcx.3".into() }],
            }],
            stmts: vec![assign("rcx.3", MicroExpr::binary(BinOp::Sub, MicroExpr::var("rcx.2"), MicroExpr::constant(1, 64)))],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.3"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1008),
            end: Va(0x1009),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(None) }],
            condition: None,
        };
        let map = coalesce_vars(&[b0, b1, b2], &empty_sig(), &HashSet::new());
        // All three versions collapse to a single fresh name.
        let n1 = map.get("rcx.1").expect("rcx.1 coalesced");
        assert_eq!(map.get("rcx.2"), Some(n1));
        assert_eq!(map.get("rcx.3"), Some(n1));
        assert!(n1.starts_with('v'), "non-parameter loop var should be a fresh vN: {n1}");
    }

    /// What a register was entered with, and no parameter is named for, is no variable's
    /// value from the start: nothing in the text would say the variable has it. It is copied
    /// into the variable where the paths meet.
    #[test]
    fn what_a_register_was_entered_with_takes_no_variables_name() {
        let block = |id: usize, at: u64, terminator: &str, to: Vec<crate::ir::Successor>, phis, stmts| SsaBlock {
            id,
            start: Va(at),
            end: Va(at + 4),
            terminator: terminator.into(),
            successors: to,
            phis,
            stmts,
            condition: (terminator == "cjmp").then(|| MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.0"), MicroExpr::constant(0, 64))),
        };
        let meet = Phi {
            var: "rcx".into(),
            dst: "rcx.2".into(),
            inputs: vec![PhiInput { from_block: Some(0), value: "rcx.0".into() }, PhiInput { from_block: Some(1), value: "rcx.1".into() }],
        };
        let blocks = [
            block(0, 0x1000, "cjmp", vec![mk(0x1008), mk(0x1004)], vec![], vec![]),
            block(1, 0x1004, "fall", vec![mk(0x1008)], vec![], vec![assign("rcx.1", MicroExpr::constant(3, 64))]),
            block(2, 0x1008, "ret", vec![], vec![meet], vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(Some(MicroExpr::var("rcx.2"))) }]),
        ];
        let names = coalesce_vars(&blocks, &empty_sig(), &HashSet::new());
        assert_eq!(names.get("rcx.0"), None, "an entry value under a variable's name: {names:?}");
        assert!(names.contains_key("rcx.1") && names.get("rcx.1") == names.get("rcx.2"), "{names:?}");
        let (_, out, _) = destruct_ssa(&mk_cfg(&blocks), &blocks, &names, &Arrivals { unlisted_entry: &|_| false, results_in: &[] });
        let copied = |s: &SsaStmt| matches!(&s.stmt, MicroStmt::Assign { dst, value: MicroExpr::Var(v) } if dst == "rcx.2" && v == "rcx.0");
        assert!(out.iter().flat_map(|b| &b.stmts).any(copied), "nothing gives the variable what the register was entered with");
    }

    #[test]
    fn a_value_that_escapes_the_loop_is_not_coalesced() {
        // The lost-copy shape: rcx.2 (the phi dst) is *also* used after the
        // loop, so its live range overlaps rcx.3 — coalescing would be unsound,
        // and the pass must refuse (leave the versions un-renamed).
        // block0: rcx.1 = 3 ; -> b1
        // block1: phi rcx.2=(rcx.1@b0, rcx.3@b1); rcx.3 = rcx.2 - 1;
        //         cond rcx.3 != 0 ; -> b1 / b2
        // block2: return rcx.2    <-- rcx.2 escapes the loop
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "jmp".into(),
            successors: vec![mk(0x1004)],
            phis: vec![],
            stmts: vec![assign("rcx.1", MicroExpr::constant(3, 64))],
            condition: None,
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1004),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![mk(0x1004), mk(0x1008)],
            phis: vec![Phi {
                var: "rcx".into(),
                dst: "rcx.2".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rcx.1".into() }, PhiInput { from_block: Some(1), value: "rcx.3".into() }],
            }],
            stmts: vec![assign("rcx.3", MicroExpr::binary(BinOp::Sub, MicroExpr::var("rcx.2"), MicroExpr::constant(1, 64)))],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.3"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1008),
            end: Va(0x1009),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(Some(MicroExpr::var("rcx.2"))) }],
            condition: None,
        };
        let map = coalesce_vars(&[b0, b1, b2], &empty_sig(), &HashSet::new());
        // rcx.2 is live after the loop while rcx.3 is live across the back edge,
        // so they interfere → the class is refused, nothing coalesced.
        assert!(
            !map.contains_key("rcx.1") && !map.contains_key("rcx.2") && !map.contains_key("rcx.3"),
            "escaping value must not coalesce: {map:?}"
        );
    }

    #[test]
    fn a_counter_whose_pre_update_value_is_tested_is_not_coalesced() {
        // The subtle within-block hazard: the loop tests the *pre*-decrement
        // value (`if (rcx.2 != 0)`) but the decrement `rcx.3 = rcx.2 - 1`
        // executes first in the block. Coalescing rcx.2 and rcx.3 into one name
        // would make the test read the *decremented* value — a semantic change.
        // rcx.2 is still live at rcx.3's definition (it feeds the condition at
        // the block's end), so the statement-granularity interference check
        // must catch it and refuse. Block-boundary liveness alone would miss it.
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "jmp".into(),
            successors: vec![mk(0x1004)],
            phis: vec![],
            stmts: vec![assign("rcx.1", MicroExpr::constant(3, 64))],
            condition: None,
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1004),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![mk(0x1004), mk(0x1008)],
            phis: vec![Phi {
                var: "rcx".into(),
                dst: "rcx.2".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rcx.1".into() }, PhiInput { from_block: Some(1), value: "rcx.3".into() }],
            }],
            stmts: vec![assign("rcx.3", MicroExpr::binary(BinOp::Sub, MicroExpr::var("rcx.2"), MicroExpr::constant(1, 64)))],
            // The condition tests the PRE-decrement value rcx.2, not rcx.3.
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.2"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1008),
            end: Va(0x1009),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(None) }],
            condition: None,
        };
        let map = coalesce_vars(&[b0, b1, b2], &empty_sig(), &HashSet::new());
        assert!(
            !map.contains_key("rcx.1") && !map.contains_key("rcx.2") && !map.contains_key("rcx.3"),
            "pre-update-tested counter must not coalesce (would change the tested value): {map:?}"
        );
    }

    #[test]
    fn a_parameter_in_a_phi_web_keeps_its_parameter_name() {
        // rcx is a parameter (rcx.0). It is updated in a loop, so rcx.0/rcx.2/
        // rcx.3 form a phi web — the coalesced name must be the parameter name
        // `rcx`, not a fresh vN.
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "jmp".into(),
            successors: vec![mk(0x1004)],
            phis: vec![],
            stmts: vec![],
            condition: None,
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1004),
            end: Va(0x1008),
            terminator: "cjmp".into(),
            successors: vec![mk(0x1004), mk(0x1008)],
            phis: vec![Phi {
                var: "rcx".into(),
                dst: "rcx.2".into(),
                inputs: vec![PhiInput { from_block: Some(0), value: "rcx.0".into() }, PhiInput { from_block: Some(1), value: "rcx.3".into() }],
            }],
            stmts: vec![assign("rcx.3", MicroExpr::binary(BinOp::Sub, MicroExpr::var("rcx.2"), MicroExpr::constant(1, 64)))],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx.3"), MicroExpr::constant(0, 64))),
        };
        let b2 = SsaBlock {
            id: 2,
            start: Va(0x1008),
            end: Va(0x1009),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![],
            stmts: vec![SsaStmt { va: Va(0), stmt: MicroStmt::Return(None) }],
            condition: None,
        };
        let sig = RecoveredSignature {
            params: vec![crate::typeinfer::ParamInfo { reg: "rcx", name: "rcx".into(), ty: crate::typeinfer::CType { bits: 64, signed: false, name: None } }],
            ret: crate::typeinfer::ReturnType::Void,
            ret_registers: vec![],
            params_known: true, variadic: false, stack_from: 0,
        };
        let map = coalesce_vars(&[b0, b1, b2], &sig, &HashSet::new());
        assert_eq!(map.get("rcx.0").map(String::as_str), Some("rcx"));
        assert_eq!(map.get("rcx.2").map(String::as_str), Some("rcx"));
        assert_eq!(map.get("rcx.3").map(String::as_str), Some("rcx"));
    }

    #[test]
    fn an_arm_that_holds_nothing_is_copied_along_no_edge_and_a_read_of_it_says_so() {
        // b0: if (rdi) -> b1 else -> b2
        // b1: call; rcx.1, xmm0.1 clobbered; rdx.1 = 5           -> b3
        // b2: (nothing)                                          -> b3
        // b3: rcx.2 = φ(rcx.1, rcx.0); rdx.2 = φ(rdx.1, rdx.0); xmm0.2 = φ(xmm0.1, xmm0.0)
        //     sink(rcx.2, rdx.2, xmm0.1)
        // rcx holds nothing along either arm (a clobber, an entry the signature
        // does not take); rdx holds 5 along one; xmm0 is the float return
        // register, which after a call may be the call's result.
        let clobber = |r: &str| assign(r, MicroExpr::Unknown(n0xis_arch::CALL_CLOBBER.to_string()));
        let b0 = SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1004),
            terminator: "cjmp".into(),
            successors: vec![succ_to(0x1010, "cjmp-true"), succ_to(0x1020, "cjmp-false")],
            phis: vec![],
            stmts: vec![],
            condition: Some(MicroExpr::binary(BinOp::Ne, MicroExpr::var("rdi.0"), MicroExpr::constant(0, 64))),
        };
        let b1 = SsaBlock {
            id: 1,
            start: Va(0x1010),
            end: Va(0x1018),
            terminator: "jmp".into(),
            successors: vec![succ_to(0x1030, "jmp")],
            phis: vec![],
            stmts: vec![clobber("rcx.1"), clobber("xmm0.1"), assign("rdx.1", MicroExpr::constant(5, 64))],
            condition: None,
        };
        let b2 = SsaBlock { id: 2, start: Va(0x1020), end: Va(0x1024), terminator: "jmp".into(), successors: vec![succ_to(0x1030, "jmp")], phis: vec![], stmts: vec![], condition: None };
        let phi = |r: &str, from1: &str| Phi {
            var: r.into(),
            dst: format!("{r}.2"),
            inputs: vec![PhiInput { from_block: Some(1), value: from1.into() }, PhiInput { from_block: Some(2), value: format!("{r}.0") }],
        };
        let sink = MicroStmt::Call {
            target: CallTarget::Direct { va: Va(0x9000) },
            args: vec![MicroExpr::var("rcx.2"), MicroExpr::var("rdx.2"), MicroExpr::var("xmm0.1")],
            ret: None,
        };
        let b3 = SsaBlock {
            id: 3,
            start: Va(0x1030),
            end: Va(0x1038),
            terminator: "ret".into(),
            successors: vec![],
            phis: vec![phi("rcx", "rcx.1"), phi("rdx", "rdx.1"), phi("xmm0", "xmm0.1")],
            stmts: vec![SsaStmt { va: Va(0x1030), stmt: sink }],
            condition: None,
        };
        let blocks = [b0, b1, b2, b3];
        let cfg = mk_cfg(&blocks);
        // rdi is the one parameter; rcx, rdx and xmm0 could be ones and are not.
        let unlisted = |v: &str| ["rcx.0", "rdx.0", "xmm0.0"].contains(&v);
        let arrivals = Arrivals { unlisted_entry: &unlisted, results_in: &["xmm0"] };
        let (_dcfg, dblocks, _) = destruct_ssa(&cfg, &blocks, &HashMap::new(), &arrivals);

        let copies: Vec<(String, MicroExpr)> = dblocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, value: v @ MicroExpr::Var(_) } => Some((dst.clone(), v.clone())),
                _ => None,
            })
            .collect();
        // One copy: rdx's arm that holds 5, and xmm0's that may hold a result.
        // None out of the clobber of rcx nor out of an entry the signature does not take.
        assert_eq!(copies, vec![("rdx.2".to_string(), MicroExpr::var("rdx.1")), ("xmm0.2".to_string(), MicroExpr::var("xmm0.1"))]);
        let args = dblocks.iter().flat_map(|b| &b.stmts).find_map(|s| match &s.stmt {
            MicroStmt::Call { args, .. } => Some(args.clone()),
            _ => None,
        });
        let unknown = |s: &str| MicroExpr::Unknown(s.to_string());
        // rcx.2 held a clobber along one arm and the caller's leftover along the
        // other; rdx.2 holds 5 along one, so it stays a name; the float return
        // register read after a call is that call's, and stays a name.
        assert_eq!(args, Some(vec![unknown(UNSET_ON_EVERY_PATH), MicroExpr::var("rdx.2"), MicroExpr::var("xmm0.1")]));
    }

    /// `top: movzx eax,[rdi]; add rdi,1; test al,al; jne top; lea rax,[rdi-1]; ret`: the
    /// loop begins at the function's first instruction, and what it moves on is `rdi`.
    #[test]
    fn a_loop_at_the_first_instruction_moves_what_it_was_given() {
        use crate::Pass;
        let code = vec![0x0f, 0xb6, 0x07, 0x48, 0x83, 0xc7, 0x01, 0x84, 0xc0, 0x75, 0xf5, 0x48, 0x8d, 0x47, 0xff, 0xc3];
        let snap = n0xis_sources::Snapshot::builder().region(Va(0x1000), code.clone()).build();
        let arch = n0xis_arch::X64::new();
        let ctx = crate::Ctx::new(&snap, &arch);
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(0x1000), code.len())).unwrap();
        for style in [crate::DecompStyle::Ssa, crate::DecompStyle::Goto] {
            let input = crate::DecompInput { cfg: cfg.clone(), style, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
            let text = crate::DecompPass.run(&ctx, input).unwrap().pseudo.join("\n");
            assert!(!text.contains("rdi.1 = (rdi.0"), "each turn of the loop reads what the function was given: {text}");
            assert!(text.contains("v1 = (v1 + 0x1);") || text.contains("rdi.2 = (rdi.1 + 0x1);"), "the loop does not move what it reads: {text}");
        }
        let ssa = crate::SsaPass.run(&ctx, cfg).unwrap();
        let merged = ssa.blocks[0].phis.iter().find(|p| p.var == "rdi").expect("the loop merges rdi");
        assert_eq!(merged.inputs.len(), 2, "one value from outside and one from the loop");
        assert!(merged.inputs.iter().any(|i| i.from_block.is_none() && i.value == "rdi.0"));
    }
}

/// A minuscule `Successor` builder, only for tests (kept in its own module so
/// the `#[cfg(test)]` import above is a single clean path).
#[cfg(test)]
mod n0xis_core_successor {
    use crate::ir::Successor;
    use n0xis_contracts::Va;
    pub fn mk(to: u64) -> Successor {
        Successor { to: Va(to), kind: "edge".into(), confidence: 1.0 }
    }
}
