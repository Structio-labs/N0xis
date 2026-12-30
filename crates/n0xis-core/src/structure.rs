// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Control structuring — dominators + natural-loop detection +
//! `if`/`else`/`&&`/`||`/`for`/`while`/`do-while` reconstruction, ported from
//! the archived v0 template renderer
//! (v0's `pseudo.rs::render_structured`) onto our typed
//! IR. The algorithm itself is unchanged (dominators/post-dominators →
//! natural loops → recursive descent with an `until` stop-point and a
//! `loop_stack` for `continue`/`break`); what's different is *what* it
//! structures: v0 walked raw re-lifted instruction text with a mutable
//! "last compare" for conditions, this walks [`SsaBlock`]s whose
//! `condition` is already the exact expression [`crate::SsaPass`]
//! synthesized — so structuring never has to guess.
//!
//! Anything this pass can't classify (irreducible CFG, missing ipdom, …)
//! falls back to a plain `goto block_N;`, same as v0 — sound over pretty.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use n0xis_arch::{BinOp, MicroExpr, MicroStmt, Bits, JUMP_TARGET_VAR};

use crate::dom::{DomTree, block_graph};
use crate::ir::CfgArtifact;
use crate::render::{join_float_relations, negate_condition, render_condition, render_expr, render_stmt, RenderNames};
use crate::ssa::SsaBlock;
use crate::text_flow::TextFlow;

/// Result of structuring: the rendered lines plus telemetry mirroring v0's
/// flags (`has-loop`, `structured-partial`, …).
pub struct StructuredOutput {
    pub lines: Vec<String>,
    pub has_loop: bool,
    /// How many places the structurer gave up and fell back to a bare
    /// `goto` — 0 means a fully clean structuring.
    pub fallback_count: usize,
}

fn cjmp_arms(cfg: &CfgArtifact, succ: &[Vec<usize>], n: usize) -> (Option<usize>, Option<usize>) {
    let mut t_idx = None;
    let mut f_idx = None;
    for &s in &succ[n] {
        if let Some(edge) = cfg.blocks[n].successors.iter().find(|e| e.to == cfg.blocks[s].start) {
            match edge.kind.as_str() {
                "cjmp-true" => t_idx = Some(s),
                "cjmp-false" => f_idx = Some(s),
                _ => {}
            }
        }
    }
    (t_idx, f_idx)
}

fn collect_loop_body(header: usize, tail: usize, pred: &[Vec<usize>]) -> BTreeSet<usize> {
    let mut body = BTreeSet::new();
    body.insert(header);
    if header == tail {
        return body;
    }
    let mut stack = vec![tail];
    body.insert(tail);
    while let Some(u) = stack.pop() {
        for &p in &pred[u] {
            if body.insert(p) && p != header {
                stack.push(p);
            }
        }
    }
    body
}

/// If a rendered loop body's **last top-level statement** is an induction step,
/// return the body with that line removed plus the step text (no indent, no
/// trailing `;`) — for hoisting into a `for (; cond; step)` header. Recognizes
/// `++`/`--`/`+=`/`-=` and a self-referential `x = (x + k)` / `x = x - k` (the
/// shape our renderer emits — the step variable recurs on the right with a
/// `+`/`-`); self-reference excludes a call assignment `x = f(…)`. The step must
/// sit at the body's **outermost** indent (not nested inside an `if`), so a
/// counter update tucked in a branch is never mistaken for the loop step.
/// `None` leaves the loop as a `while` — sound over pretty.
fn split_trailing_step(body: &[String]) -> Option<(Vec<String>, String)> {
    let indent_of = |l: &str| l.len() - l.trim_start().len();
    let min_indent = body.iter().filter(|l| is_code_line(l)).map(|l| indent_of(l)).min()?;
    let last_idx = body.iter().rposition(|l| is_code_line(l))?;
    if indent_of(&body[last_idx]) != min_indent {
        return None;
    }
    let last = body[last_idx].trim().trim_end_matches(';').trim();
    if last.len() >= 96 {
        return None;
    }
    let is_step = last.ends_with("++")
        || last.ends_with("--")
        || last.contains(" += ")
        || last.contains(" -= ")
        || last.split_once(" = ").is_some_and(|(l, r)| {
            let l = l.trim();
            !l.is_empty() && r.contains(l) && (r.contains(" + ") || r.contains(" - "))
        });
    if !is_step {
        return None;
    }
    let mut rest = body.to_vec();
    rest.remove(last_idx);
    Some((rest, last.to_string()))
}

struct Ctx<'a> {
    cfg: &'a CfgArtifact,
    names: &'a RenderNames,
    succ: &'a [Vec<usize>],
    pred: &'a [Vec<usize>],
    ipdom: &'a [Option<usize>],
    is_header: &'a [bool],
    loop_body: &'a HashMap<usize, BTreeSet<usize>>,
    loop_back_edges: &'a HashMap<usize, Vec<usize>>,
    loop_exit: &'a HashMap<usize, Option<usize>>,
    body_lines: &'a [Vec<String>],
    /// By the block that jumps through the table.
    switch_indexes: &'a HashMap<usize, SwitchIndex>,
    /// The statements behind `body_lines`, for what a block's text does not say.
    blocks: &'a [SsaBlock],
    visited: Vec<bool>,
    loop_stack: Vec<usize>,
    /// Parallel to `loop_stack`: the block each active loop emits as its
    /// continuation — the block physically laid out immediately after the loop.
    /// This, not the globally-chosen `loop_exit`, is the only correct `break`
    /// target. A loop with more than one exit edge (a search/find loop whose
    /// found-path early-returns) picks one exit as `loop_exit`, but `emit_loop`
    /// lays out the header's *other* out-arm after the loop; a `break` keyed on
    /// `loop_exit` then lands on the wrong exit, collapsing the found-value exit
    /// onto the not-found sentinel. `break` fires only for the block named here;
    /// every other exit is lowered on its own control path (emitted inline).
    loop_cont: Vec<Leaves>,
    out: Vec<String>,
    indent: usize,
    fallback_count: usize,
    budget: usize,
    /// How many [`emit_node`] calls are open, up to `depth_limit`.
    depth: usize,
    depth_limit: usize,
    /// Blocks whose `// block_N:` anchor must survive, because a `goto` in the
    /// same function targets them. Empty on the first rendering pass — see
    /// [`structure`], which learns the set from that pass and renders again.
    keep_labels: &'a BTreeSet<usize>,
}

/// What leaves one loop.
#[derive(Clone, Copy)]
struct Leaves {
    /// The block laid out after it.
    to: Option<usize>,
    /// How many `switch` statements stand open inside it. There `break` leaves the
    /// `switch` and the loop goes on: an interpreter's dispatch printed it for every
    /// opcode it refuses, whose way out of the loop is where it says so, and the text
    /// went on to the next one.
    switches: usize,
}

impl Leaves {
    /// Set once each path of [`emit_loop`] knows the block it lays out after the loop.
    const NOT_SETTLED: Leaves = Leaves { to: None, switches: 0 };
}

/// How deep the descent over a function's structure may go. It recurses per
/// nested region and per region following another, and nothing else bounds that
/// but the function's own shape: past this, a block becomes a `goto` and is laid
/// out at the top level by the sweep that keeps every block, so the answer stays
/// whole and the process stays alive. Sized against [`crate::ANALYSIS_STACK_BYTES`]:
/// a level takes 4 to 8 KiB in a debug build (4 090 nested `if`s overflow 16 MiB
/// and fit in 32).
const MAX_EMIT_DEPTH: usize = 4096;

/// Nesting this deep is indented no further: past it an indent carries nothing a
/// reader can use, and on 4 000 nested loops it made a 12 000-line answer 96 MB.
/// Real code goes deeper than one might guess: a libc function renders past 64
/// levels on its way to `else if` folding, so a bound of 64 moved its text.
const MAX_INDENT: usize = 256;

fn pad(indent: usize) -> String {
    "    ".repeat(indent.min(MAX_INDENT))
}

fn cond_text(ctx: &Ctx, n: usize) -> String {
    match &ctx.blocks[n].condition {
        Some(e) => render_condition(e, ctx.names),
        None => "/*?*/".to_string(),
    }
}

fn negated_cond_text(ctx: &Ctx, n: usize) -> String {
    match &ctx.blocks[n].condition {
        Some(e) => render_condition(&negate_condition(e), ctx.names),
        None => "/*?*/".to_string(),
    }
}

fn emit_node(ctx: &mut Ctx, n: usize, until: Option<usize>) {
    if ctx.budget == 0 {
        ctx.out.push(format!("{}// (structural budget exhausted)", pad(ctx.indent)));
        ctx.fallback_count += 1;
        return;
    }
    ctx.budget -= 1;

    if Some(n) == until {
        return;
    }
    // `continue` goes to the innermost loop around it, and nowhere else. An edge
    // to the header of a loop further out said `continue;` too, and C reads that
    // as the inner loop's: gcc -O2's nested search with a `goto next` printed
    // `continue;` inside the inner `do { } while`, which runs the inner test where
    // the machine goes back to the outer header. That edge is a `goto` to the
    // outer header's label, which every loop form lays out where the header's
    // own code starts.
    if ctx.loop_stack.last() == Some(&n) {
        ctx.out.push(format!("{}continue;", pad(ctx.indent)));
        return;
    }
    if ctx.loop_stack.contains(&n) {
        ctx.out.push(format!("{}goto block_{n};", pad(ctx.indent)));
        ctx.fallback_count += 1;
        return;
    }
    if let Some(leaves) = ctx.loop_cont.last().filter(|l| l.to == Some(n)) {
        if leaves.switches > 0 {
            ctx.out.push(format!("{}goto block_{n};", pad(ctx.indent)));
            ctx.fallback_count += 1;
        } else {
            ctx.out.push(format!("{}break;", pad(ctx.indent)));
        }
        return;
    }
    if ctx.visited[n] {
        // A small, successor-free tail block (a shared `return`/epilogue reached
        // from several paths) is **tail-duplicated** inline instead of jumped to
        // — the standard transform for erasing the most common residual goto.
        // Sound: the block has no successors (nothing downstream to re-run or
        // re-enter), its body is straight-line, and every SSA value it reads was
        // valid at the original join, so it is equally valid inlined at this
        // predecessor. Not a fallback, so `fallback_count` is untouched.
        if is_duplicable_tail(ctx, n) {
            emit_block_body_and_terminator(ctx, n, until);
            return;
        }
        ctx.out.push(format!("{}goto block_{n};", pad(ctx.indent)));
        ctx.fallback_count += 1;
        return;
    }
    if ctx.depth >= ctx.depth_limit {
        ctx.out.push(format!("{}goto block_{n};", pad(ctx.indent)));
        ctx.fallback_count += 1;
        return;
    }
    ctx.visited[n] = true;

    ctx.depth += 1;
    if ctx.is_header[n] && !ctx.loop_stack.contains(&n) {
        emit_loop(ctx, n, until);
    } else {
        emit_block_body_and_terminator(ctx, n, until);
    }
    ctx.depth -= 1;
}

/// The most real (non-comment, non-blank) lines a shared tail *region* may hold
/// and still be duplicated inline — a shared epilogue is a handful of lines; a
/// larger shared region stays a `goto` rather than bloating every predecessor.
const MAX_DUP_LINES: usize = 8;
/// Depth cap on the linear tail chain, a belt-and-braces guard against a
/// pathological CFG (real epilogue chains are 1–3 blocks).
const MAX_DUP_DEPTH: usize = 6;

/// Real (non-comment, non-blank) rendered lines in block `n`.
fn real_line_count(ctx: &Ctx, n: usize) -> usize {
    ctx.body_lines[n].iter().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with("//")).count()
}

/// May block `n` be tail-duplicated inline where it would otherwise be reached by
/// a `goto`? True for a small **linear tail region** — a straight `jmp`/`fall`
/// chain that ends at a function exit (`ret`/`tail-call`, no successors) — with
/// no loop header on the way and a small total line count. These are exactly the
/// shared `return`/epilogue sequences that produce the bulk of residual gotos;
/// duplicating them is sound (no successors past the exit to re-run, no
/// back-edge, and every SSA value stays valid inlined at the predecessor).
/// Branch (`cjmp`/`switch`) regions are deliberately left as `goto` — simpler
/// and never a bloat risk.
fn is_duplicable_tail(ctx: &Ctx, n: usize) -> bool {
    region_lines(ctx, n, MAX_DUP_DEPTH).is_some()
}

/// The total rendered-line count of the acyclic tail region rooted at `n`, or
/// `None` if it is not duplicable — it hits a loop header/back-edge, a
/// non-terminating terminator, or exceeds [`MAX_DUP_LINES`]/[`MAX_DUP_DEPTH`].
/// A region is a straight `jmp`/`fall` chain **or a small `if`/`else` whose both
/// arms are themselves tail regions**, always ending at function exits
/// (`ret`/`tail-call`). Summing across a branch's two arms bounds the real bloat
/// (a diamond's shared merge is counted in both, conservatively).
fn region_lines(ctx: &Ctx, n: usize, depth: usize) -> Option<usize> {
    if depth == 0 || ctx.is_header[n] || ctx.loop_stack.contains(&n) {
        return None;
    }
    let mut total = real_line_count(ctx, n);
    match ctx.cfg.blocks[n].terminator.as_str() {
        "ret" | "tail-call" if ctx.succ[n].is_empty() => {}
        "jmp" | "fall" => total += region_lines(ctx, *ctx.succ[n].first()?, depth - 1)?,
        "cjmp" if ctx.succ[n].len() == 2 => {
            total += region_lines(ctx, ctx.succ[n][0], depth - 1)?;
            total += region_lines(ctx, ctx.succ[n][1], depth - 1)?;
        }
        _ => return None,
    }
    (total <= MAX_DUP_LINES).then_some(total)
}

fn emit_block_body_and_terminator(ctx: &mut Ctx, n: usize, until: Option<usize>) {
    for line in &ctx.body_lines[n] {
        ctx.out.push(format!("{}{}", pad(ctx.indent), line));
    }
    let is_switch = ctx.cfg.blocks[n].successors.iter().any(|s| s.kind == "switch-case");
    match ctx.cfg.blocks[n].terminator.as_str() {
        "ret" | "tail-call" => {
            // Body lift already pushed `return ...;`.
        }
        "int" | "trap" => ctx.out.push(format!("{}// int / abort", pad(ctx.indent))),
        "call-noreturn" => ctx.out.push(format!("{}// unreachable: call does not return", pad(ctx.indent))),
        "ijmp" if !is_switch => {
            ctx.out.push(format!("{}{UNRECOVERED_JUMP}", pad(ctx.indent)));
        }
        "jmp" | "fall" => {
            if let Some(&j) = ctx.succ[n].first() {
                emit_node(ctx, j, until);
            }
        }
        "cjmp" => emit_if_else(ctx, n, until),
        _ if is_switch => emit_switch(ctx, n, until),
        _ => {
            ctx.out.push(format!("{}// (unknown terminator)", pad(ctx.indent)));
            ctx.fallback_count += 1;
        }
    }
}

fn emit_if_else(ctx: &mut Ctx, n: usize, until: Option<usize>) {
    let cond = cond_text(ctx, n);
    let (t_idx, f_idx) = cjmp_arms(ctx.cfg, ctx.succ, n);
    let merge = ctx.ipdom[n];

    let (Some(t), Some(f)) = (t_idx, f_idx) else {
        ctx.out.push(format!("{}// (cjmp without resolved successors)", pad(ctx.indent)));
        ctx.fallback_count += 1;
        return;
    };

    // The short-circuit fold collapses a chain of comparison blocks into one
    // condition (`if (a && b)`) and marks the swallowed blocks visited without
    // emitting them — so their `// block_N:` anchors never exist. Right until a
    // `goto` elsewhere targets one: then the fold silently removes the only
    // label in the function while the jump to it stays. `keep_labels` names
    // exactly those blocks (learned from the previous rendering pass), and a
    // chain containing one is not folded.
    if let Some((folded_cond, body_arm, else_arm, eaten)) = try_short_circuit(ctx, n, &cond, t, f)
        .filter(|(_, _, _, eaten)| !eaten.iter().any(|b| ctx.keep_labels.contains(b)))
    {
        for b in &eaten {
            ctx.visited[*b] = true;
        }
        // Buffer both arms, exactly as the unfolded path below does, so an
        // empty arm gets the same cleanup. Emitting them straight into the
        // output made this the one shape that escaped it: a folded `||`
        // whose body sits in the *else* rendered as `if (a || b) { } else
        // { … }`. Measured against a second decompiler over 200 functions of
        // one C++ runtime — 20 of them here, none there.
        ctx.indent += 1;
        let body_lines = capture_arm(ctx, body_arm, merge);
        let else_lines = if Some(else_arm) != merge { capture_arm(ctx, else_arm, merge) } else { Vec::new() };
        ctx.indent -= 1;
        let p0 = pad(ctx.indent);
        let body_has = arm_has_code(&body_lines, ctx.keep_labels);
        let else_has = arm_has_code(&else_lines, ctx.keep_labels);
        if !body_has && !else_has {
            // Same as the unfolded path: a decision with nothing on either side.
            if let Some(m) = merge {
                emit_node(ctx, m, until);
            }
            return;
        }
        if !body_has && else_has {
            ctx.out.push(format!("{p0}if ({}) {{", folded_cond.negated(ctx.names)));
            ctx.out.extend(else_lines);
        } else {
            ctx.out.push(format!("{p0}if ({}) {{", folded_cond.text(ctx.names)));
            ctx.out.extend(body_lines);
            if else_has {
                ctx.out.push(format!("{p0}}} else {{"));
                ctx.out.extend(else_lines);
            }
        }
        ctx.out.push(format!("{p0}}}"));
        if let Some(m) = merge {
            emit_node(ctx, m, until);
        }
        return;
    }

    // Emit both arms into buffers first, so an *empty* arm can be cleaned up the
    // usual way: an empty then-arm inverts the condition
    // (`if (c) {} else { B }` → `if (!c) { B }`), and an empty else-arm is simply
    // dropped. Both are pure readability rewrites — the guarded body and the
    // condition's truth value are unchanged.
    ctx.indent += 1;
    let then_lines = capture_arm(ctx, t, merge);
    let else_lines = capture_arm(ctx, f, merge);
    ctx.indent -= 1;

    // Computed before the arms are moved into the output below.
    let both_diverge = arm_diverges(&then_lines) && arm_diverges(&else_lines);
    // An arm with no code line is dropped whole — right for an arm that renders
    // to nothing, wrong when it carries the label something jumps to. A block
    // whose statements are all noise (a bare `cmp`, an epilogue's
    // `add rsp,N; jmp rax`) renders to its anchor and nothing else, and
    // discarding the arm discarded the only `block_N:` in the function while
    // the `goto` to it stayed. There the label *is* the content.
    let pad0 = pad(ctx.indent);
    // Neither arm carries anything: the decision has no consequence in either
    // direction, and printing it claims a distinction the text does not make.
    // Both paths reach the merge, which is emitted below either way, so the
    // `if` is dropped whole rather than rendered as `if (c) { } else { }`.
    // (An arm that only holds a needed `block_N:` anchor counts as carrying
    // something — `arm_has_code` says so — and keeps the branch.)
    if !arm_has_code(&then_lines, ctx.keep_labels) && !arm_has_code(&else_lines, ctx.keep_labels) {
        if both_diverge {
            return;
        }
        if let Some(m) = merge {
            emit_node(ctx, m, until);
        }
        return;
    }
    if !arm_has_code(&then_lines, ctx.keep_labels) && arm_has_code(&else_lines, ctx.keep_labels) {
        ctx.out.push(format!("{pad0}if ({}) {{", negated_cond_text(ctx, n)));
        ctx.out.extend(else_lines);
        ctx.out.push(format!("{pad0}}}"));
    } else if arm_has_code(&then_lines, ctx.keep_labels) && !arm_has_code(&else_lines, ctx.keep_labels) {
        ctx.out.push(format!("{pad0}if ({cond}) {{"));
        ctx.out.extend(then_lines);
        ctx.out.push(format!("{pad0}}}"));
    } else {
        ctx.out.push(format!("{pad0}if ({cond}) {{"));
        ctx.out.extend(then_lines);
        // `else { if (…) … }` collapses to `else if (…)` when the else arm is
        // exactly one `if` spanning the whole block — the conventional else-if chain.
        if let Some(collapsed) = try_else_if(&else_lines, ctx.indent, ctx.keep_labels) {
            ctx.out.extend(collapsed);
        } else {
            ctx.out.push(format!("{pad0}}} else {{"));
            ctx.out.extend(else_lines);
            ctx.out.push(format!("{pad0}}}"));
        }
    }
    // Both arms leave (e.g. an enclosing loop's `continue` / `break`): the merge
    // is not reached by falling through this `if`, so emitting it here would nest
    // the loop's continuation *inside* the loop after a `break`, reading as
    // unreachable code. Leave it — the real exit edge reaches it, and the
    // no-code-loss sweep emits it as a top-level region if nothing else does.
    if both_diverge {
        return;
    }
    if let Some(m) = merge {
        emit_node(ctx, m, until);
    }
}

/// Emit one `if` arm (the subtree rooted at `arm`, stopping at `until`) into a
/// detached buffer, returning its lines. `visited`/`fallback_count` and all
/// other structuring state stay shared — only the output is captured — so the
/// caller can inspect the arm (e.g. is it empty?) before committing it.
/// Does a captured arm carry anything the reader needs? A statement, or the
/// `block_N:` anchor some `goto` targets — for the latter the label *is* the
/// content, and dropping the arm would strip the only definition of a label the
/// jump to it still names.
fn arm_has_code(ls: &[String], keep: &std::collections::BTreeSet<usize>) -> bool {
    ls.iter().any(|l| is_code_line(l))
        || ls.iter().filter_map(|l| anchor_block_id(l)).any(|n| keep.contains(&n))
}

fn capture_arm(ctx: &mut Ctx, arm: usize, until: Option<usize>) -> Vec<String> {
    let saved = std::mem::take(&mut ctx.out);
    emit_node(ctx, arm, until);
    std::mem::replace(&mut ctx.out, saved)
}

/// Does a captured arm's control flow *leave* — its last real line is a
/// `break`/`continue`/`return`/`goto`? If both arms of an `if/else` leave, control
/// never falls through past it, so its merge block is not this `if`'s
/// continuation and must not be emitted nested under it (it is reached by the
/// exit edge elsewhere, and the no-code-loss sweep emits it if nothing else does).
fn arm_diverges(lines: &[String]) -> bool {
    match lines.iter().rev().find(|l| is_code_line(l)) {
        Some(l) => {
            let t = l.trim();
            t == "break;" || t == "continue;" || t.starts_with("return") || t.starts_with("goto ") || t == UNRECOVERED_JUMP
        }
        None => false,
    }
}

/// The block id of a rendered `// block_N: …` anchor line, if that is what it is.
fn anchor_block_id(l: &str) -> Option<usize> {
    l.trim_start().strip_prefix("// block_")?.split(':').next()?.trim().parse().ok()
}

/// What a body says where control leaves through an indirect jump whose targets
/// were not read. **One text**: the structurer, the `goto` style and the count of
/// marks in `quality` all take it from here.
///
/// It is written as a comment and is a statement all the same: control leaves the
/// arm there, for a place the engine does not know. Read as a comment, an arm
/// holding only it was empty and dropped whole, and with it the only word that a
/// table was not read: an i686 `switch` printed `if (k > 10) { return -1; }` and
/// then each case's `eax = 0x64; return eax;` in a row, as if the first one were
/// what every other index returned, at `quality` 1.0.
pub(crate) const UNRECOVERED_JUMP: &str = "// indirect jump (unrecovered)";

/// What starts a block no branch the graph read leads to, before its address.
pub(crate) const UNREACHED_PREFIX: &str = "// no branch the engine read comes here: ";

/// A rendered line that is real code — not blank and not a `//` comment (a bare
/// `// block_N:` label does not make an arm non-empty), or the mark an unread
/// indirect jump leaves, which is where control goes ([`UNRECOVERED_JUMP`]).
fn is_code_line(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && (!t.starts_with("//") || t == UNRECOVERED_JUMP)
}

/// Net brace nesting a rendered pseudo-C line changes: `if (…) {` → +1, `}` →
/// −1, `} else {` → 0, `} while (…);` → −1. A brace inside a string literal is
/// text and is not counted. It was, on the grounds that a rendered expression
/// holds none: a literal with a `}` kept an `else if` from folding, and one with
/// a `{` could fold a statement after the `if` into the chain.
fn brace_delta(l: &str) -> i32 {
    let mut delta = 0;
    let mut in_literal = false;
    let mut chars = l.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_literal => {
                chars.next(); // the escaped character, a quote among them
            }
            '"' => in_literal = !in_literal,
            '{' if !in_literal => delta += 1,
            '}' if !in_literal => delta -= 1,
            _ => {}
        }
    }
    delta
}

/// If a captured else-arm is **exactly one `if` statement** spanning the whole
/// block (`else { if (c) {…} else {…} }`), return the lines that collapse it into
/// an `else if (c) …` chain — dedented one level, the leading `} else ` merged
/// onto the inner `if`, and the arm's own closing brace reused as the chain's.
/// `None` when the else arm is anything else (statements around the `if`, or not
/// an `if` at all), leaving the plain `else { … }` form. Pure text rewrite over
/// lines the renderer produced, so indentation and brace structure stay exact.
fn try_else_if(else_lines: &[String], indent: usize, keep_labels: &BTreeSet<usize>) -> Option<Vec<String>> {
    let first_code = else_lines.iter().position(|l| is_code_line(l))?;
    // The collapse drops this block's own `// block_N:` anchor, which is fine
    // until something jumps to it: 53 `goto block_N;` on one Qt build had no
    // label anywhere in the text because the block they targeted had been
    // folded into an `else if`. A label cannot go between `} else` and the
    // condition, so the block simply does not collapse when it is a target.
    if else_lines[..first_code].iter().filter_map(|l| anchor_block_id(l)).any(|n| keep_labels.contains(&n)) {
        return None;
    }
    if !else_lines[first_code].trim_start().starts_with("if (") {
        return None;
    }
    // The `if` must balance back to depth 0 exactly at the last code line — i.e.
    // it is the entire else body, with nothing (bar comments) after its close.
    let mut depth = 0i32;
    let mut closed_at = None;
    for (i, l) in else_lines.iter().enumerate() {
        depth += brace_delta(l);
        if i >= first_code && depth == 0 {
            closed_at = Some(i);
            break;
        }
    }
    let closed_at = closed_at?;
    if else_lines[closed_at + 1..].iter().any(|l| is_code_line(l)) {
        return None;
    }
    // Dedent one level (each line was rendered at `indent + 1`).
    let dedent = |l: &str| l.strip_prefix("    ").unwrap_or(l).to_string();
    let pad0 = pad(indent);
    // Drop the else-if condition block's own leading `// block_N:` label (it is
    // redundant once the block is the `else if` itself), keep the body's lines.
    let mut out = vec![format!("{pad0}}} else {}", else_lines[first_code].trim_start())];
    for l in &else_lines[first_code + 1..] {
        out.push(dedent(l));
    }
    Some(out)
}

/// Two branches folded into one condition.
enum Folded {
    /// One condition says both.
    One(MicroExpr),
    /// `(a) && (b)`, `(a) || (b)`: joined in the text only.
    Joined(String),
}

impl Folded {
    fn text(&self, names: &RenderNames) -> String {
        match self {
            Folded::One(e) => render_condition(e, names),
            Folded::Joined(text) => text.clone(),
        }
    }

    fn negated(&self, names: &RenderNames) -> String {
        match self {
            Folded::One(e) => render_condition(&negate_condition(e), names),
            // Not a field this holds, so it is spelled rather than re-derived: `!(a || b)`.
            Folded::Joined(text) => format!("!({text})"),
        }
    }
}

/// Fold a 2-block short-circuit chain rooted at `n` into `&&`/`||`, mirroring
/// v0's pattern: `B` must be a "pure guard" (a lone `cjmp` with no rendered
/// body lines — i.e. nothing but the comparison that became its condition)
/// reached only from `A`.
fn try_short_circuit(ctx: &Ctx, n: usize, cond_a: &str, t: usize, f: usize) -> Option<(Folded, usize, usize, Vec<usize>)> {
    let is_pure_guard = |b: usize| -> bool {
        if b == n || ctx.is_header[b] || ctx.cfg.blocks[b].terminator != "cjmp" {
            return false;
        }
        if ctx.pred[b].len() != 1 || ctx.pred[b][0] != n {
            return false;
        }
        ctx.body_lines[b].iter().all(|l| l.trim_start().starts_with("//") || l.trim().is_empty())
    };

    // `cond_a op b`, `b` negated where the guard's other arm is the shared one.
    let joined = |op: BinOp, b: usize, negated: bool| -> Folded {
        let cond_b = ctx.blocks[b].condition.as_ref().map(|e| if negated { negate_condition(e) } else { e.clone() });
        if let (Some(ea), Some(eb)) = (&ctx.blocks[n].condition, &cond_b)
            && let Some(one) = join_float_relations(op, ea, eb)
        {
            return Folded::One(one);
        }
        let cond_b = cond_b.map_or_else(|| "/*?*/".to_string(), |e| render_condition(&e, ctx.names));
        Folded::Joined(format!("({cond_a}) {} ({cond_b})", if op == BinOp::And { "&&" } else { "||" }))
    };

    if is_pure_guard(t) {
        let (bt, bf) = cjmp_arms(ctx.cfg, ctx.succ, t);
        if let (Some(bt), Some(bf)) = (bt, bf) {
            if bf == f {
                return Some((joined(BinOp::And, t, false), bt, f, vec![t]));
            }
            if bt == f {
                return Some((joined(BinOp::And, t, true), bf, f, vec![t]));
            }
        }
    }
    if is_pure_guard(f) {
        let (bt, bf) = cjmp_arms(ctx.cfg, ctx.succ, f);
        if let (Some(bt), Some(bf)) = (bt, bf) {
            if bt == t {
                return Some((joined(BinOp::Or, f, false), t, bf, vec![f]));
            }
            if bf == t {
                return Some((joined(BinOp::Or, f, true), t, bt, vec![f]));
            }
        }
    }
    None
}

/// What a table dispatch selects on: the value in the table read, and what the
/// code subtracted from a value to make it the table's index, if that value is
/// still to be had.
struct SwitchIndex {
    value: MicroExpr,
    subtracted: u128,
    /// How many bits of the value are looked at, where not all are.
    bits: Option<Bits>,
}

impl SwitchIndex {
    /// The value that comes to the table's entry `at`.
    fn label(&self, at: usize) -> u128 {
        let label = self.subtracted + at as u128;
        self.bits.filter(|bits| *bits < 128).map_or(label, |bits| label & ((1 << bits) - 1))
    }
}

/// How far a search through definitions goes. A dispatch computes its target from
/// its index in a few moves; a chain longer than this is not a table read.
const MAX_DISPATCH_DEFS: usize = 8;

/// The index each dispatch reads its table with, from the address it jumps to, by the block
/// that jumps.
///
/// `SwitchDispatch::index_reg` names a register, and a name is not a value:
/// `and $7,%edi; ...; jmp *(%rdx,%rdi,8)` printed `switch (rdi)` beside a correct
/// `rdi.1`, and the reader took the unmasked parameter. The IR keeps the jump's
/// address, so the operand the table is scaled by is the version the machine uses.
///
/// Found for all of them at once: each asks what the whole function assigns, and gathered
/// again for each of 314 tables that took minutes.
fn switch_indexes(cfg: &CfgArtifact, blocks: &[SsaBlock], pred: &[Vec<usize>], names: &RenderNames) -> HashMap<usize, SwitchIndex> {
    let read: Vec<(usize, &crate::switch::ResolvedSwitch)> = (0..blocks.len())
        .filter(|&n| cfg.blocks[n].successors.iter().any(|s| s.kind == "switch-case"))
        .filter_map(|n| Some((n, switch_of(cfg, n).filter(|s| s.resolved && !s.cases.is_empty())?)))
        .collect();
    if read.is_empty() {
        return HashMap::new();
    }
    let written = Written { blocks, names, defs: definitions(blocks), writes: OnceCell::new() };
    read.into_iter()
        .filter_map(|(n, sw)| {
            let index = rebase(&written, table_index(blocks, &written.defs, n, sw)?);
            names_hold(blocks, pred, names, n, &index.value).then_some((n, index))
        })
        .collect()
}

/// What a whole function assigns, gathered once.
struct Written<'a> {
    blocks: &'a [SsaBlock],
    names: &'a RenderNames,
    defs: HashMap<&'a str, &'a MicroExpr>,
    /// How many times each printed name is written.
    writes: OnceCell<HashMap<String, usize>>,
}

/// What only a table's dispatch reads, where the body prints a `switch` on the table's index
/// in its place: the address jumped to, and whatever is worked out for it alone. The `goto`
/// style prints no switched expression, and there these statements are what says it.
///
/// A name another statement reads stays, the table's own address among them. A load goes with
/// the rest: of the table, or of a value nothing then uses. A name a phi left is
/// assigned by a copy on each way in, and all of them go; a statement that does more than give
/// a value stays, see [`gives_only_a_value`].
fn targets_a_switch_replaced<'a>(cfg: &CfgArtifact, blocks: &'a [SsaBlock], indexes: &HashMap<usize, SwitchIndex>) -> BTreeSet<&'a str> {
    let mut out = BTreeSet::new();
    let selects: BTreeMap<usize, &SwitchIndex> = indexes.iter().filter(|&(&n, _)| cfg.blocks[n].terminator == "ijmp").map(|(&n, i)| (n, i)).collect();
    if selects.is_empty() {
        return out;
    }
    let mut reads = reads_in_the_text(blocks, |n| !selects.contains_key(&n));
    // What each `switch` prints is read there, and nowhere in the blocks.
    for index in selects.values() {
        crate::optimize::walk_expr_vars(&index.value, &mut |v| *reads.entry(v.to_string()).or_insert(0) += 1);
    }
    let mut defs: HashMap<&'a str, Vec<&'a MicroExpr>> = HashMap::new();
    for s in blocks.iter().flat_map(|b| &b.stmts).filter(|s| gives_only_a_value(&s.stmt)) {
        if let MicroStmt::Assign { dst, value } = &s.stmt {
            defs.entry(dst).or_default().push(value);
        }
    }
    let mut given_up: Vec<&'a MicroExpr> = selects.keys().filter_map(|&n| jump_target(&blocks[n])).collect();
    while let Some(value) = given_up.pop() {
        crate::optimize::walk_expr_vars(value, &mut |v| {
            if reads.get(v).copied().unwrap_or(0) == 0
                && let Some((&name, values)) = defs.get_key_value(v)
                && out.insert(name)
            {
                // Their own reads were the text's, and go with their lines.
                for value in values {
                    crate::optimize::walk_expr_vars(value, &mut |r| {
                        if let Some(n) = reads.get_mut(r) {
                            *n -= 1;
                        }
                    });
                }
                given_up.extend(values);
            }
        });
    }
    out
}

/// How many times the text of `blocks` reads each version. A phi, a write of the flags and
/// the address of a jump are no lines of it, and read something only where what they give is
/// read: past the cases of a `switch` the address jumped to meets itself in a phi nothing
/// reads, and the `add` that made it set flags nothing tests. `goes_by_it`: whether the jump
/// of a block is said by its address.
fn reads_in_the_text(blocks: &[SsaBlock], goes_by_it: impl Fn(usize) -> bool) -> HashMap<String, usize> {
    fn count(reads: &mut HashMap<String, usize>, v: &str) {
        *reads.entry(v.to_string()).or_insert(0) += 1;
    }
    let mut reads = HashMap::new();
    let mut unsaid: Vec<(&str, Vec<&str>)> = Vec::new();
    for (n, b) in blocks.iter().enumerate() {
        unsaid.extend(b.phis.iter().map(|p| (p.dst.as_str(), p.inputs.iter().map(|i| i.value.as_str()).collect())));
        for s in &b.stmts {
            let mut of_stmt: Vec<&str> = Vec::new();
            for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                crate::optimize::walk_expr_vars(e, &mut |v| of_stmt.push(v));
            }
            if let MicroStmt::Unlifted { reads, .. } = &s.stmt {
                of_stmt.extend(reads.regs().iter().map(|r| r.as_str()));
            }
            let jumps = assigns(&s.stmt).is_some_and(|dst| dst.split('.').next() == Some(JUMP_TARGET_VAR));
            match assigns(&s.stmt) {
                Some(dst) if crate::render::is_flags_var(dst) || jumps && !(b.terminator == "ijmp" && goes_by_it(n)) => unsaid.push((dst, of_stmt)),
                _ => of_stmt.into_iter().for_each(|v| count(&mut reads, v)),
            }
        }
        if let Some(cond) = &b.condition {
            crate::optimize::walk_expr_vars(cond, &mut |v| count(&mut reads, v));
        }
    }
    loop {
        let (read, left): (Vec<_>, Vec<_>) = unsaid.into_iter().partition(|(dst, _)| reads.contains_key(*dst));
        if read.is_empty() {
            return reads;
        }
        read.into_iter().flat_map(|(_, of)| of).for_each(|v| count(&mut reads, v));
        unsaid = left;
    }
}

/// Whether `stmt` assigns a value and working it out does nothing else: a call is made
/// whether or not its result is read.
fn gives_only_a_value(stmt: &MicroStmt) -> bool {
    fn calls(e: &MicroExpr) -> bool {
        matches!(e, MicroExpr::Call { .. }) || crate::typeinfer::expr_children(e).any(calls)
    }
    matches!(stmt, MicroStmt::Assign { value, .. } if !calls(value))
}

fn assigns(stmt: &MicroStmt) -> Option<&str> {
    match stmt {
        MicroStmt::Assign { dst, .. } => Some(dst),
        _ => None,
    }
}

/// The address block `b`'s indirect jump goes to.
fn jump_target(b: &SsaBlock) -> Option<&MicroExpr> {
    b.stmts.iter().rev().find_map(|s| match &s.stmt {
        MicroStmt::Assign { dst, value } if dst.split('.').next() == Some(JUMP_TARGET_VAR) => Some(value),
        _ => None,
    })
}

/// The switch whose jump is in block `n`.
fn switch_of(cfg: &CfgArtifact, n: usize) -> Option<&crate::switch::ResolvedSwitch> {
    let b = &cfg.blocks[n];
    cfg.switches.iter().find(|s| (b.start.get()..b.end.get()).contains(&s.at.get()))
}

/// The blocks with each read table's index as the condition of the block that jumps
/// through it: what coalescing is to take as read where the block ends, as the `switch`
/// printed there reads it. Without it `v2 = table[v2]; switch (v2)` was printed, the index
/// and the entry it picked under one name.
pub(crate) fn with_switches_read(cfg: &CfgArtifact, blocks: &[SsaBlock]) -> Vec<SsaBlock> {
    let mut out = blocks.to_vec();
    let defs = definitions(blocks);
    for sw in cfg.switches.iter().filter(|s| s.resolved) {
        let Some(n) = cfg.blocks.iter().position(|b| (b.start.get()..b.end.get()).contains(&sw.at.get())) else { continue };
        if let Some(block) = out.get_mut(n).filter(|b| b.condition.is_none()) {
            block.condition = table_index(blocks, &defs, n, sw);
        }
    }
    out
}

/// Each assigned version and what it is assigned.
fn definitions(blocks: &[SsaBlock]) -> HashMap<&str, &MicroExpr> {
    blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, value } => Some((dst.as_str(), value)),
            _ => None,
        })
        .collect()
}

/// The value block `n` reads `sw`'s table with, out of the address it jumps to. `None`
/// where that is not found: the register's last version there is no answer, since
/// `mov eax,[rdx+rax*4]` has written it since, and what it then holds is the entry, or the
/// address jumped to.
fn table_index(blocks: &[SsaBlock], defs: &HashMap<&str, &MicroExpr>, n: usize, sw: &crate::switch::ResolvedSwitch) -> Option<MicroExpr> {
    if !sw.read_by_an_index() {
        return None;
    }
    let target = jump_target(blocks.get(n)?)?;
    let entry_or_index = table_index_in(target, defs, sw.scale, MAX_DISPATCH_DEFS)?;
    let Some(first) = &sw.through else { return Some(entry_or_index.clone()) };
    // The table's index is an entry of the table before it, and the cases are that one's
    // indexes: what is switched on is what it was read with.
    let mut sum = target;
    for _ in 0..MAX_DISPATCH_DEFS {
        let MicroExpr::Var(v) = sum else { break };
        sum = defs.get(v.as_str())?;
    }
    let mut added = Vec::new();
    address_operands(sum, defs, &mut 0, &mut added);
    added.retain(|e| matches!(e, MicroExpr::Var(_)));
    let base = sw.label.map(|at| (at.0, added.as_slice()));
    index_read_through(entry_or_index, defs, first, base, MAX_DISPATCH_DEFS)
}

/// Whether each name `e` prints still holds, where block `n` ends, the version `e` reads.
/// The `switch` is printed after the block's statements and the index was read among
/// them: where versions of a register share a printed name, the entry or the address
/// jumped to may have taken the index's by then.
///
/// Asked of the last write of the name, up a chain of single predecessors; past a join
/// the name is what the coalescing gave it, which holds a version for as long as it is
/// read.
fn names_hold(blocks: &[SsaBlock], pred: &[Vec<usize>], names: &RenderNames, n: usize, e: &MicroExpr) -> bool {
    let mut read = BTreeSet::new();
    crate::ssa::collect_expr_vars(e, &mut read);
    read.iter().all(|v| {
        let shown = names.var_display(v);
        let mut b = n;
        for _ in 0..blocks.len() {
            let block = &blocks[b];
            let last = block.stmts.iter().rev().find_map(|s| match &s.stmt {
                MicroStmt::Assign { dst, .. } | MicroStmt::Call { ret: Some(dst), .. } if names.var_display(dst) == shown => Some(dst),
                _ => None,
            });
            if let Some(dst) = last.or_else(|| block.phis.iter().map(|p| &p.dst).find(|d| names.var_display(d) == shown)) {
                return dst == v;
            }
            match pred[b].as_slice() {
                [p] => b = *p,
                _ => return true,
            }
        }
        true
    })
}

/// Where a table is read inside `e`, following definitions: its scaled operand.
fn table_index_in<'e>(e: &'e MicroExpr, defs: &HashMap<&str, &'e MicroExpr>, scale: u32, depth: usize) -> Option<&'e MicroExpr> {
    match e {
        MicroExpr::Load { addr, .. } => {
            index_of_address(addr, defs, scale, depth).or_else(|| table_index_in(addr, defs, scale, depth))
        }
        MicroExpr::Var(v) if depth > 0 => table_index_in(defs.get(v.as_str())?, defs, scale, depth - 1),
        MicroExpr::Binary(_, l, r) => {
            table_index_in(l, defs, scale, depth).or_else(|| table_index_in(r, defs, scale, depth))
        }
        MicroExpr::Cast { expr: x, .. } | MicroExpr::Unary(_, x) | MicroExpr::AddrOf(x) => table_index_in(x, defs, scale, depth),
        _ => None,
    }
}

/// The index an entry of `first` was read with, from the entry: `e` is a load whose
/// address is the table's and one operand more. The addresses in it must add up to the
/// table's own, and there must be one other operand: a load of anything else, or an
/// address folded into a shape this does not read, is no answer, and the caller says
/// which register the index is in instead of printing the entry beside the cases.
///
/// `base`: the address the entries are offsets from, and the names the jump adds.
/// Taken once at the top of a function it is a merged value where a loop comes round, and
/// no definition says what it holds; the dispatch was read only as every way to it
/// carries that address, so the name added to an entry stands for it here.
fn index_read_through(e: &MicroExpr, defs: &HashMap<&str, &MicroExpr>, first: &n0xis_arch::IndexTable, base: Option<(u64, &[&MicroExpr])>, depth: usize) -> Option<MicroExpr> {
    match e {
        MicroExpr::Cast { expr, .. } => index_read_through(expr, defs, first, base, depth),
        MicroExpr::Var(v) if depth > 0 => index_read_through(defs.get(v.as_str())?, defs, first, base, depth - 1),
        MicroExpr::Load { addr, .. } => {
            let mut fixed = 0u64;
            let mut others = Vec::new();
            address_operands(addr, defs, &mut fixed, &mut others);
            if let Some((at, added)) = base
                && let Some(i) = others.iter().position(|o| added.contains(o))
            {
                others.remove(i);
                fixed = fixed.wrapping_add(at);
            }
            let [index] = others.as_slice() else { return None };
            if fixed != first.table.0 {
                return None;
            }
            match index {
                MicroExpr::Binary(BinOp::Mul, x, k) if first.entry_size > 1 => {
                    matches!(k.as_ref(), MicroExpr::Const { value, .. } if *value == i128::from(first.entry_size)).then(|| x.as_ref().clone())
                }
                _ if first.entry_size == 1 => Some((*index).clone()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The operands of a sum: what is constant in it, added up, and the others. A name is
/// a constant where its definition is.
fn address_operands<'e>(e: &'e MicroExpr, defs: &HashMap<&str, &'e MicroExpr>, fixed: &mut u64, others: &mut Vec<&'e MicroExpr>) {
    match e {
        MicroExpr::Binary(BinOp::Add, l, r) => {
            address_operands(l, defs, fixed, others);
            address_operands(r, defs, fixed, others);
        }
        MicroExpr::Const { value, .. } => *fixed = fixed.wrapping_add(*value as u64),
        // An address a `lea` states, as the value it is.
        MicroExpr::AddrOf(at) => address_operands(at, defs, fixed, others),
        MicroExpr::Var(v) => match defs.get(v.as_str()) {
            Some(MicroExpr::Const { value, .. }) => *fixed = fixed.wrapping_add(*value as u64),
            Some(MicroExpr::AddrOf(at)) if matches!(at.as_ref(), MicroExpr::Const { .. }) => address_operands(at, defs, fixed, others),
            _ => others.push(e),
        },
        _ => others.push(e),
    }
}

/// The index operand of `base + index * scale`. The scaled operand may have a name of
/// its own, where an instruction before the read worked it out.
fn index_of_address<'e>(addr: &'e MicroExpr, defs: &HashMap<&str, &'e MicroExpr>, scale: u32, depth: usize) -> Option<&'e MicroExpr> {
    let (op, l, r) = match addr {
        // What `lea` computes is arithmetic.
        MicroExpr::AddrOf(sum) => return index_of_address(sum, defs, scale, depth),
        MicroExpr::Binary(op, l, r) => (op, l, r),
        _ => return None,
    };
    match op {
        BinOp::Mul => match (l.as_ref(), r.as_ref()) {
            (x, MicroExpr::Const { value, .. }) | (MicroExpr::Const { value, .. }, x) if *value == i128::from(scale) => Some(x),
            _ => None,
        },
        BinOp::Shl => matches!(r.as_ref(), MicroExpr::Const { value, .. } if (0..8).contains(value) && 1 << *value == i128::from(scale)).then_some(l.as_ref()),
        BinOp::Add => {
            let named = |e: &'e MicroExpr| match e {
                MicroExpr::Var(v) if depth > 0 => index_of_address(defs.get(v.as_str())?, defs, scale, depth - 1),
                _ => index_of_address(e, defs, scale, depth),
            };
            named(l).or_else(|| named(r))
        }
        _ => None,
    }
}

/// `lea -0x61(%rdi),%eax` and a table from `'a'`: the table's index 0 is the value
/// `0x61`. Written over the value it came from, the case labels read as the code's
/// own, and `case 0x0:` under a name the reader has to subtract from no longer needs
/// the subtraction done. Only over a name written once, so that it holds the same
/// value here as where the subtraction read it; and only a positive amount, because
/// a label below zero says nothing clearer than the index does. Of the name are read
/// as many bits as the narrowest step on the way kept: `lea -1(%rbp),%edx; movzbl
/// %dl,%edx` looks at a byte, whatever stands above it in `rbp`.
fn rebase(written: &Written, index: MicroExpr) -> SwitchIndex {
    let mut width: Option<(bool, Bits)> = None;
    let mut e = &index;
    for _ in 0..MAX_DISPATCH_DEFS {
        match e {
            MicroExpr::Cast { signed, bits, expr } => {
                match width {
                    Some((_, kept)) if *bits >= kept => {}
                    // Below the width C computes in, a sign would make the labels past the
                    // middle negative.
                    Some(_) => width = Some((*signed && *bits >= 32, *bits)),
                    None => width = Some((*signed, *bits)),
                }
                e = expr;
            }
            MicroExpr::Var(v) => match written.defs.get(v.as_str()) {
                Some(def) => e = def,
                None => break,
            },
            // What `lea` computes is arithmetic, and how it subtracts.
            MicroExpr::AddrOf(inner) => e = inner,
            MicroExpr::Binary(op @ (BinOp::Sub | BinOp::Add), l, r) => {
                let MicroExpr::Const { value, .. } = r.as_ref() else { break };
                let k = if *op == BinOp::Sub { *value } else { -*value };
                let MicroExpr::Var(from) = l.as_ref() else { break };
                if k <= 0 || !written.once(from) {
                    break;
                }
                let value = match width {
                    Some((signed, bits)) => MicroExpr::Cast { signed, bits, expr: l.clone() },
                    None => l.as_ref().clone(),
                };
                return SwitchIndex { value, subtracted: k as u128, bits: width.map(|(_, bits)| bits) };
            }
            _ => break,
        }
    }
    SwitchIndex { value: index, subtracted: 0, bits: None }
}

impl Written<'_> {
    /// Is `name` one value everywhere it is printed? Coalescing gives versions of a
    /// register one printed name when they do not overlap, and then a later write of
    /// that name changes what an earlier version's read would see.
    fn once(&self, name: &str) -> bool {
        let writes = self.writes.get_or_init(|| {
            let mut writes = HashMap::new();
            for b in self.blocks {
                let by_stmt = b.stmts.iter().filter_map(|s| match &s.stmt {
                    MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                    MicroStmt::Call { ret: Some(dst), .. } => Some(dst.as_str()),
                    _ => None,
                });
                for dst in b.phis.iter().map(|p| p.dst.as_str()).chain(by_stmt) {
                    *writes.entry(self.names.var_display(dst)).or_insert(0) += 1;
                }
            }
            writes
        });
        let writes = writes.get(&self.names.var_display(name)).copied().unwrap_or(0);
        writes <= 1 && !(writes == 1 && name.ends_with(".0"))
    }
}

fn emit_switch(ctx: &mut Ctx, n: usize, until: Option<usize>) {
    let merge = ctx.ipdom[n];
    // The resolved jump-table dispatch for this block's indirect jump (its `at`
    // is the `ijmp`, which sits inside `[block.start, block.end)`), when the
    // switch pass recovered one. It gives the switched register and the table's
    // case→target map, turning the old `/* dispatcher */` / `/* block N */`
    // placeholders into real `switch (idx)` / `case K:` labels.
    let sw = switch_of(ctx.cfg, n);
    let index = ctx.switch_indexes.get(&n);
    let disp = match (index, sw.and_then(|s| s.index_reg.as_deref())) {
        // A table not read has no values to say: every target here would print as out
        // of range, and it is not that either.
        _ if sw.is_some_and(|s| !s.resolved || s.cases.is_empty()) => "/*table not read*/".to_string(),
        (Some(i), _) => render_expr(&i.value, ctx.names),
        (None, Some(reg)) if sw.is_some_and(|s| !s.read_by_an_index()) => format!("/*the entry of the table at the byte offset in {reg}*/"),
        // A register's name with no version is its value at no point in particular.
        // Nothing here says which one the table reads, and the text says so.
        (None, Some(reg)) => format!("/*index in {reg}*/"),
        (None, None) => "/* dispatcher */".to_string(),
    };
    // Cases no guard of the index bounds are only as many as the read found; the
    // body says what held it and why it stopped, before the cases it found.
    if let Some(note) = sw.and_then(crate::switch::ResolvedSwitch::unguarded_note) {
        ctx.out.push(format!("{}{note}", pad(ctx.indent)));
    }
    ctx.out.push(format!("{}switch ({disp}) {{", pad(ctx.indent)));
    let mut emitted: BTreeSet<usize> = BTreeSet::new();
    if let Some(leaves) = ctx.loop_cont.last_mut() {
        leaves.switches += 1;
    }
    for &s in &ctx.succ[n].to_vec() {
        if !emitted.insert(s) {
            continue;
        }
        // Every table index whose target is this successor becomes a `case`
        // (fall-through cases share a block, so a block can carry several); a
        // successor with no matching index is the out-of-range `default`.
        //
        // A block of copies on the edge, for the phis of the case it leads to, starts at
        // an address of its own that no table holds. Asked by that one, every case with
        // a phi read as out of range: one interpreter's dispatch printed 83 `default:`
        // labels and not one value. The table's entry is where the edge goes.
        let through_copies = crate::coalesce::is_synthetic_va(ctx.blocks[s].start);
        let target = match ctx.succ[s].as_slice() {
            [next] if through_copies => ctx.cfg.blocks[*next].start,
            _ => ctx.cfg.blocks[s].start,
        };
        match crate::switch::case_labels(sw, target) {
            crate::switch::CaseLabels::NotRead => ctx.out.push(format!("{}    case /* block {s} */:", pad(ctx.indent))),
            crate::switch::CaseLabels::Default => ctx.out.push(format!("{}    default:", pad(ctx.indent))),
            crate::switch::CaseLabels::Indexes(cases) => {
                for i in cases {
                    let label = index.map_or(i as u128, |index| index.label(i));
                    ctx.out.push(format!("{}    case 0x{label:x}:", pad(ctx.indent)));
                }
            }
        }
        ctx.indent += 2;
        emit_node(ctx, s, merge);
        ctx.out.push(format!("{}break;", pad(ctx.indent)));
        ctx.indent -= 2;
    }
    if let Some(leaves) = ctx.loop_cont.last_mut() {
        leaves.switches -= 1;
    }
    ctx.out.push(format!("{}}}", pad(ctx.indent)));
    if let Some(m) = merge {
        emit_node(ctx, m, until);
    }
}

/// The block whose branch decides a back edge, and the block of copies the edge
/// runs through when the header's phis needed them on it.
#[derive(Clone, Copy)]
struct LatchEdge {
    latch: usize,
    through: Option<usize>,
}

fn latch_of(ctx: &Ctx, back_edge_from: usize) -> LatchEdge {
    let b = back_edge_from;
    match ctx.pred[b].as_slice() {
        [p] if crate::coalesce::is_synthetic_va(ctx.blocks[b].start) => LatchEdge { latch: *p, through: Some(b) },
        _ => LatchEdge { latch: b, through: None },
    }
}

/// May the copies on a back edge go inside `do { } while (c)`, where they run before
/// the test and on the way out as well? The machine tests first and copies only
/// when it goes round. So the test must not read what they write, and neither may
/// anything after the loop: `rdx.2 = rdx.8; } while (rdx.8 != 0); return rdx.2;`
/// returns the zero that ended a gcd and not the divisor.
fn copies_may_join_the_body(ctx: &Ctx, latch: usize, through: Option<usize>, body: &BTreeSet<usize>) -> bool {
    let (Some(b), Some(cond)) = (through, &ctx.blocks[latch].condition) else { return true };
    let written: BTreeSet<String> = ctx.blocks[b]
        .stmts
        .iter()
        .filter_map(|s| match &s.stmt {
            MicroStmt::Assign { dst, .. } => Some(ctx.names.var_display(dst)),
            _ => None,
        })
        .collect();
    let reads_a_copy = |e: &MicroExpr| {
        let mut read = BTreeSet::new();
        crate::ssa::collect_expr_vars(e, &mut read);
        read.iter().any(|v| written.contains(&ctx.names.var_display(v)))
    };
    if reads_a_copy(cond) {
        return false;
    }
    !ctx.blocks.iter().enumerate().filter(|(i, _)| !body.contains(i)).any(|(_, block)| {
        block.condition.as_ref().is_some_and(reads_a_copy)
            || block.phis.iter().any(|p| p.inputs.iter().any(|i| written.contains(&ctx.names.var_display(&i.value))))
            || block.stmts.iter().any(|s| crate::optimize::stmt_read_exprs(&s.stmt).any(reads_a_copy))
    })
}

/// Does what the test at `h` reads have a value on the way in? True of a name
/// written outside the loop, an entry value, and a phi at the header. A name whose
/// only writes are inside the loop has none, and `while` is the one form that would
/// state otherwise: the reader takes the test to read something the first time.
fn test_reads_only_what_reaches_it(ctx: &Ctx, h: usize, body: &BTreeSet<usize>) -> bool {
    let Some(cond) = &ctx.blocks[h].condition else { return true };
    let mut read = BTreeSet::new();
    crate::ssa::collect_expr_vars(cond, &mut read);
    read.iter().all(|v| {
        if v.ends_with(".0") {
            return true;
        }
        let shown = ctx.names.var_display(v);
        let is_written = |dst: &str| ctx.names.var_display(dst) == shown;
        ctx.blocks[h].phis.iter().any(|p| is_written(&p.dst))
            || ctx.blocks.iter().enumerate().filter(|(i, _)| !body.contains(i)).any(|(_, b)| {
                b.phis.iter().any(|p| is_written(&p.dst))
                    || b.stmts.iter().any(|s| match &s.stmt {
                        MicroStmt::Assign { dst, .. } => is_written(dst),
                        MicroStmt::Call { ret: Some(dst), .. } => is_written(dst),
                        _ => false,
                    })
            })
    })
}

fn emit_loop(ctx: &mut Ctx, h: usize, until: Option<usize>) {
    ctx.loop_stack.push(h);
    ctx.loop_cont.push(Leaves::NOT_SETTLED);
    let exit = ctx.loop_exit.get(&h).copied().flatten();
    let term = ctx.cfg.blocks[h].terminator.clone();
    let body_set = ctx.loop_body.get(&h).cloned().unwrap_or_default();
    let back_edges = ctx.loop_back_edges.get(&h).cloned().unwrap_or_default();

    // A back-edge from a `cjmp` whose *other* arm leaves the loop is a
    // conditional latch: the loop's real termination test sits at the BOTTOM (a
    // rotated / bottom-test loop, gcc -O2's default shape for a search). The
    // header's own `cjmp` is then a value-carrying in-body exit — `if (a[i] < 0)
    // return i;` — NOT the loop's top test. Folding it into `while (cond) {
    // header_body; … }` moves that exit AFTER the latch's increment: an
    // off-by-one (returns index+1), and when the exit carries a live induction
    // value, the wrong value entirely. Detect it so the top-test fold defers to
    // the do/while reconstruction below, which keeps the header exit in-body
    // ahead of the step.
    //
    // A back edge that needed copies for the header's phis runs through a block
    // of its own, and the latch is the block before it.
    let latch_edge: Option<LatchEdge> = match back_edges.as_slice() {
        [b] => Some(latch_of(ctx, *b)),
        _ => None,
    };
    let has_conditional_exit_latch = back_edges.iter().any(|&b| {
        let latch = latch_of(ctx, b).latch;
        ctx.cfg.blocks[latch].terminator == "cjmp" && ctx.succ[latch].iter().any(|&s| !body_set.contains(&s))
    });

    if term == "cjmp" && !has_conditional_exit_latch {
        let (t_idx, f_idx) = cjmp_arms(ctx.cfg, ctx.succ, h);
        if let (Some(t), Some(f)) = (t_idx, f_idx) {
            let t_in = body_set.contains(&t);
            let f_in = body_set.contains(&f);
            if t_in ^ f_in {
                let cond_for_loop = if t_in { cond_text(ctx, h) } else { negated_cond_text(ctx, h) };
                let leave_cond = if t_in { negated_cond_text(ctx, h) } else { cond_text(ctx, h) };
                // `while (c) { H; B }` tests `c` before `H` runs. Where the header
                // has statements the machine runs them first, and the text is
                // wrong: `while (rdx.4 != 0) { rdx.4 = __urem(...` reads a name only
                // set inside it, and a countdown runs one iteration short. So the
                // test goes first only where it is first, and only where what it
                // reads has been written by then.
                let tests_first = real_line_count(ctx, h) == 0 && test_reads_only_what_reaches_it(ctx, h, &body_set);
                let inside = if t_in { t } else { f };
                let outside = if t_in { f } else { t };
                // The header's out-arm is the loop continuation; a `break`
                // inside the body targets exactly this block. Any *other* exit
                // (a second early-return edge) is not this block and so renders
                // on its own control path instead of collapsing to `break`.
                ctx.loop_cont.last_mut().expect("loop_cont pushed on entry").to = Some(outside);

                // Emit the loop body (header block + the in-loop arm) into a
                // buffer, then reformat: if its last top-level statement is an
                // induction step and the condition is clean, hoist that step
                // into a `for (; cond; step)`. This is a pure text reformat of an
                // already-correct `while` body — no CFG re-scoping — so unlike a
                // direct for-emission it cannot mis-structure a complex loop
                // (absorb trailing blocks, emit a `for` over an opaque cond).
                ctx.indent += 1;
                let header_lines: Vec<String> = ctx.body_lines[h].iter().map(|l| format!("{}{}", pad(ctx.indent), l)).collect();
                let saved = std::mem::take(&mut ctx.out);
                emit_node(ctx, inside, Some(h));
                let inside_lines = std::mem::replace(&mut ctx.out, saved);
                let body: Vec<String> = header_lines.iter().chain(&inside_lines).cloned().collect();
                ctx.indent -= 1;

                let pad0 = pad(ctx.indent);
                let for_form = if cond_for_loop.contains("/*") { None } else { split_trailing_step(&body) };
                if !tests_first {
                    ctx.out.push(format!("{pad0}while (1) {{"));
                    ctx.out.extend(header_lines);
                    ctx.out.push(format!("{}if ({leave_cond}) {{", pad(ctx.indent + 1)));
                    ctx.out.push(format!("{}break;", pad(ctx.indent + 2)));
                    ctx.out.push(format!("{}}}", pad(ctx.indent + 1)));
                    ctx.out.extend(inside_lines);
                    ctx.out.push(format!("{pad0}}}"));
                } else if let Some((body_wo_step, step)) = for_form {
                    // The header holds the test and nothing else, so its label is
                    // where the test is: before the loop. Inside, a `goto` to it
                    // from a loop further in skipped the test.
                    let (label, rest) = body_wo_step.split_at(header_lines.len());
                    ctx.out.extend(label.iter().map(|l| format!("{pad0}{}", l.trim_start())));
                    ctx.out.push(format!("{pad0}for (; {cond_for_loop}; {step}) {{"));
                    ctx.out.extend(rest.iter().cloned());
                    ctx.out.push(format!("{pad0}}}"));
                } else {
                    ctx.out.extend(header_lines.iter().map(|l| format!("{pad0}{}", l.trim_start())));
                    ctx.out.push(format!("{pad0}while ({cond_for_loop}) {{"));
                    ctx.out.extend(inside_lines);
                    ctx.out.push(format!("{pad0}}}"));
                }
                ctx.loop_stack.pop();
                ctx.loop_cont.pop();
                emit_node(ctx, outside, until);
                return;
            }
        }
    }

    // Bottom-test (`do`/`while`) detection: a single back-edge from a `cjmp`
    // latch that tests at the *bottom*. Reached either when the header is not a
    // cjmp, or when the header *is* a cjmp but an inner branch (both arms stay in
    // the loop) — the `term == "cjmp"` path above already returned if the header
    // itself was the loop's exit test, so getting here means the real test is the
    // latch below, which is exactly a `do`/`while`.
    if let Some(LatchEdge { latch: t, through }) = latch_edge
        && ctx.cfg.blocks[t].terminator == "cjmp"
        && copies_may_join_the_body(ctx, t, through, &body_set)
    {
        let (tt, tf) = cjmp_arms(ctx.cfg, ctx.succ, t);
        if let (Some(tt), Some(tf)) = (tt, tf) {
            let back = through.unwrap_or(h);
            let tt_back = tt == back;
            let tf_back = tf == back;
            let tt_out = !body_set.contains(&tt);
            let tf_out = !body_set.contains(&tf);
            let do_while_cond: Option<String> = if tt_back && tf_out {
                Some(cond_text(ctx, t))
            } else if tf_back && tt_out {
                Some(negated_cond_text(ctx, t))
            } else {
                None
            };
            if let Some(cond_for_loop) = do_while_cond {
                let outside = if tt_back && tf_out { tf } else { tt };
                // The latch's out-arm is the loop continuation and the only
                // `break` target; a value-carrying header exit (the found
                // path) is a different block and stays an inline exit.
                ctx.loop_cont.last_mut().expect("loop_cont pushed on entry").to = Some(outside);
                ctx.out.push(format!("{}do {{", pad(ctx.indent)));
                ctx.indent += 1;
                ctx.visited[t] = true;
                if t != h {
                    emit_block_body_and_terminator(ctx, h, Some(t));
                }
                if let Some(b) = through {
                    ctx.visited[b] = true;
                }
                for b in std::iter::once(t).chain(through) {
                    for line in &ctx.body_lines[b] {
                        ctx.out.push(format!("{}{}", pad(ctx.indent), line));
                    }
                }
                ctx.indent -= 1;
                ctx.out.push(format!("{}}} while ({cond_for_loop});", pad(ctx.indent)));
                ctx.loop_stack.pop();
                ctx.loop_cont.pop();
                emit_node(ctx, outside, until);
                return;
            }
        }
    }

    // Generic infinite-loop-with-break fallback. Its continuation — the block
    // laid out after `while (1) { … }` — is the chosen loop exit, so a `break`
    // in the body targets that block.
    ctx.loop_cont.last_mut().expect("loop_cont pushed on entry").to = exit;
    ctx.out.push(format!("{}while (1) {{", pad(ctx.indent)));
    ctx.indent += 1;
    emit_block_body_and_terminator(ctx, h, Some(h));
    ctx.indent -= 1;
    ctx.out.push(format!("{}}}", pad(ctx.indent)));
    ctx.loop_stack.pop();
    ctx.loop_cont.pop();
    if let Some(e) = exit {
        emit_node(ctx, e, until);
    }
}

/// Structure `blocks` (aligned by index with `cfg.blocks`) into pseudo-C, by the flow of
/// the text ([`TextFlow`]).
pub fn structure(cfg: &CfgArtifact, blocks: &[SsaBlock], names: &RenderNames) -> StructuredOutput {
    structure_within(cfg, blocks, names, MAX_EMIT_DEPTH)
}

fn structure_within(cfg: &CfgArtifact, blocks: &[SsaBlock], names: &RenderNames, depth_limit: usize) -> StructuredOutput {
    // Two passes, because whether a block needs a label is not known until the
    // whole function has been laid out: the `else if` collapse drops a block's
    // anchor, and only afterwards is it clear that something jumps there. The
    // first pass answers that question, the second acts on it. A function with
    // no such conflict renders once — the set comes back empty and the second
    // pass is skipped.
    // Iterated, because keeping one label changes the layout and can expose
    // another block in the same position. Bounded: each round can only *add*
    // to the set, so it either reaches a fixpoint or stops, and stopping leaves
    // the best rendering found rather than looping.
    const ROUNDS: usize = 4;
    let flow = TextFlow::of(cfg, blocks);
    let shape = Shape::of(&flow, names);
    let mut keep = BTreeSet::new();
    let mut out = structure_once(&flow, &shape, names, &keep, depth_limit);
    for _ in 0..ROUNDS {
        let missing = gotos_without_labels(&out.lines);
        if missing.is_empty() || missing.is_subset(&keep) {
            break;
        }
        keep.extend(missing);
        out = structure_once(&flow, &shape, names, &keep, depth_limit);
    }
    out
}

/// Block ids a `goto` targets that have no `// block_N:` anchor left in `lines`.
fn gotos_without_labels(lines: &[String]) -> BTreeSet<usize> {
    let mut labelled = BTreeSet::new();
    let mut wanted = BTreeSet::new();
    for l in lines {
        let t = l.trim_start();
        if let Some(r) = t.strip_prefix("// block_")
            && let Some(n) = r.split(':').next().and_then(|x| x.trim().parse::<usize>().ok())
        {
            labelled.insert(n);
        }
        if let Some(r) = t.strip_prefix("goto block_")
            && let Ok(n) = r.trim_end().trim_end_matches(';').trim().parse::<usize>()
        {
            wanted.insert(n);
        }
    }
    wanted.difference(&labelled).copied().collect()
}

/// What a function's text is laid out from, the same in each round of
/// [`structure_within`]: a round differs in the labels it keeps and in nothing else.
struct Shape {
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
    ipdom: Vec<Option<usize>>,
    is_header: Vec<bool>,
    loop_body: HashMap<usize, BTreeSet<usize>>,
    loop_back_edges: HashMap<usize, Vec<usize>>,
    loop_exit: HashMap<usize, Option<usize>>,
    switch_indexes: HashMap<usize, SwitchIndex>,
    body_lines: Vec<Vec<String>>,
}

impl Shape {
    fn of(flow: &TextFlow, names: &RenderNames) -> Shape {
        let TextFlow { cfg, blocks, pads } = flow;
        let n = cfg.blocks.len();
        let (succ, pred) = block_graph(cfg);
        let dom = DomTree::forward(n, &pred);
        // Only a *normal* return is a post-dominance exit. A `call-noreturn` / `int`
        // block aborts — it never reaches normal completion — so counting it as an
        // exit falsely breaks the post-dominance of a real shared tail (every
        // *returning* path reaches it, but the abort path does not). Excluding them
        // lets a block that all returning paths converge on become the merge and
        // structure as a clean fall-through instead of a `goto`, exactly as the
        // standard treatment (no-return paths are dropped from the CFG for structuring).
        let is_exit: Vec<bool> = cfg.blocks.iter().map(|b| matches!(b.terminator.as_str(), "ret" | "tail-call")).collect();
        let mut is_abort: Vec<bool> = cfg.blocks.iter().map(|b| matches!(b.terminator.as_str(), "call-noreturn" | "int" | "trap")).collect();
        // A function with no normal return (every path aborts) — let the aborts act
        // as exits so post-dominance stays defined instead of empty.
        if !is_exit.iter().any(|&e| e) {
            is_abort.iter_mut().for_each(|a| *a = false);
        }
        let pdom = DomTree::reverse(n, &succ, &is_exit, &is_abort);
        let ipdom = pdom.idom();

        let mut loop_body: HashMap<usize, BTreeSet<usize>> = HashMap::new();
        let mut loop_back_edges: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut is_header = vec![false; n];
        for (u, successors) in succ.iter().enumerate() {
            for &h in successors {
                if dom.dominates(h, u) {
                    is_header[h] = true;
                    loop_back_edges.entry(h).or_default().push(u);
                    let body = collect_loop_body(h, u, &pred);
                    loop_body.entry(h).or_default().extend(body);
                }
            }
        }
        let mut loop_exit: HashMap<usize, Option<usize>> = HashMap::new();
        for (&h, body) in &loop_body {
            let mut candidates: BTreeSet<usize> = BTreeSet::new();
            for &b in body {
                for &s in &succ[b] {
                    if !body.contains(&s) {
                        candidates.insert(s);
                    }
                }
            }
            let chosen = match ipdom[h] {
                Some(p) if candidates.contains(&p) => Some(p),
                _ => candidates.iter().next().copied(),
            };
            loop_exit.insert(h, chosen);
        }

        let switch_indexes = switch_indexes(cfg, blocks, &pred, names);
        let replaced = targets_a_switch_replaced(cfg, blocks, &switch_indexes);
        let body_lines: Vec<Vec<String>> = blocks
            .iter()
            .map(|b| {
                let header = if crate::coalesce::is_synthetic_va(b.start) {
                    format!("// block_{}: (edge split)", b.id)
                } else {
                    format!("// block_{}: {}", b.id, b.start)
                };
                let mut lines = vec![header];
                // The unwinder enters it, no instruction branches to it. Without saying so, a
                // pad reads as unexplained code hanging off the end of the function.
                if pads.contains(&b.start) {
                    lines.push("// ^ exception landing pad — entered by the unwinder, not by a branch".to_string());
                }
                lines.extend(b.stmts.iter().filter(|s| !(gives_only_a_value(&s.stmt) && assigns(&s.stmt).is_some_and(|dst| replaced.contains(dst)))).filter_map(|s| render_stmt(&s.stmt, names)));
                lines
            })
            .collect();
        Shape { ipdom: ipdom.to_vec(), succ, pred, is_header, loop_body, loop_back_edges, loop_exit, switch_indexes, body_lines }
    }
}

fn structure_once(flow: &TextFlow, shape: &Shape, names: &RenderNames, keep_labels: &BTreeSet<usize>, depth_limit: usize) -> StructuredOutput {
    let TextFlow { cfg, blocks, pads } = flow;
    let n = cfg.blocks.len();
    if n == 0 {
        return StructuredOutput { lines: Vec::new(), has_loop: false, fallback_count: 0 };
    }

    let mut ctx = Ctx {
        cfg,
        names,
        succ: &shape.succ,
        pred: &shape.pred,
        ipdom: &shape.ipdom,
        is_header: &shape.is_header,
        loop_body: &shape.loop_body,
        loop_back_edges: &shape.loop_back_edges,
        loop_exit: &shape.loop_exit,
        body_lines: &shape.body_lines,
        switch_indexes: &shape.switch_indexes,
        blocks,
        visited: vec![false; n],
        loop_stack: Vec::new(),
        loop_cont: Vec::new(),
        out: Vec::new(),
        indent: 1,
        fallback_count: 0,
        budget: n.saturating_mul(8) + 64,
        depth: 0,
        depth_limit,
        keep_labels,
    };
    emit_node(&mut ctx, 0, None);

    // No-code-loss sweep. The recursive descent starts at the entry and follows
    // structure; a block it never reaches — an irreducible multi-exit-loop
    // continuation, say — would otherwise be silently dropped, the one failure a
    // decompiler must never have. Emit every such block (with real content) as a
    // top-level region, its `// block_N:` header serving as the target for the
    // `goto block_N` the descent already emits. Iterated because emitting one
    // region can structure others; the visited flags guarantee termination.
    // `real_line_count > 0` skips a block whose statements all render to
    // nothing — a bare `cmp` (its only effect is flags, which the renderer
    // drops as noise) or an epilogue's `add rsp,N; jmp rax`. That is right
    // until a `goto` targets it: then the **label is the content**, and
    // without it the output carried a `goto` to a block it never printed.
    // `keep_labels` names exactly those, learned from the previous pass.
    // A block no edge reaches says so: its label goes when nothing jumps to it, and
    // what was left read as the next statements of the region before. Behind an
    // indirect jump whose targets were not read, an i686 `switch`'s cases printed
    // `eax = 0x64; return eax; eax = 0x142; return eax; ...` in a row, each as dead
    // code after the one before.
    for b in 0..n {
        if !ctx.visited[b] && (real_line_count(&ctx, b) > 0 || ctx.keep_labels.contains(&b)) {
            if b != 0 && ctx.pred[b].is_empty() && !pads.contains(&ctx.blocks[b].start) {
                ctx.out.push(format!("{}{UNREACHED_PREFIX}{}", pad(ctx.indent), ctx.blocks[b].start));
            }
            emit_node(&mut ctx, b, None);
        }
    }

    StructuredOutput { lines: ctx.out, has_loop: !shape.loop_body.is_empty(), fallback_count: ctx.fallback_count }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfgInput, CfgPass, Ctx as PassCtx, Pass, SsaPass};
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    fn structure_code(code: Vec<u8>) -> StructuredOutput {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = PassCtx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg.clone()).unwrap();
        let names = RenderNames::new(&cfg.callsites, &crate::UnnamedFunction::Address);
        structure(&cfg, &ssa.blocks, &names)
    }

    /// `add rax,rsi; jne` past all the rest, `levels` times, each `if` holding the
    /// next, then one more `add` and a `ret` they all join at.
    fn nested_ifs(levels: usize, depth_limit: usize) -> StructuredOutput {
        const LEVEL_BYTES: usize = 9;
        let mut code = Vec::new();
        for i in 0..levels {
            let rel = (levels - 1 - i) * LEVEL_BYTES + 3;
            code.extend([0x48, 0x01, 0xf0, 0x0f, 0x85]);
            code.extend((rel as i32).to_le_bytes());
        }
        code.extend([0x48, 0x01, 0xf0, 0xc3]);
        let window = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = PassCtx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), window)).unwrap();
        let ssa = SsaPass.run(&ctx, cfg.clone()).unwrap();
        let names = RenderNames::new(&cfg.callsites, &crate::UnnamedFunction::Address);
        structure_within(&cfg, &ssa.blocks, &names, depth_limit)
    }

    /// Past the bound a block is a `goto`, each `goto` has its label, and every
    /// statement is still in the answer once.
    #[test]
    fn nesting_past_the_bound_becomes_labelled_gotos() {
        let out = crate::on_analysis_stack(|| nested_ifs(1000, 100));
        let text = out.lines.join("\n");
        assert!(text.contains("goto block_"), "the bound fired: {}", &text[..text.len().min(400)]);
        assert!(out.fallback_count > 0, "and the answer says so");
        assert!(gotos_without_labels(&out.lines).is_empty(), "every goto has its label");
        assert!(!text.contains("structural budget"), "nothing was dropped");
        assert_eq!(text.matches("+ rsi.0").count(), 1001, "each `add` once");
    }

    /// Under the bound nothing of this: the same shape, nested all the way.
    #[test]
    fn nesting_under_the_bound_stays_nested() {
        let out = crate::on_analysis_stack(|| nested_ifs(1000, MAX_EMIT_DEPTH));
        let text = out.lines.join("\n");
        assert_eq!(out.fallback_count, 0, "{}", &text[..text.len().min(400)]);
        assert!(!text.contains("goto "));
        assert_eq!(text.matches("+ rsi.0").count(), 1001);
    }

    /// Indentation stops growing where it stops helping.
    #[test]
    fn deep_nesting_is_indented_no_further_than_the_cap() {
        let out = crate::on_analysis_stack(|| nested_ifs(1000, MAX_EMIT_DEPTH));
        let deepest = out.lines.iter().map(|l| l.len() - l.trim_start().len()).max().unwrap_or(0);
        assert_eq!(deepest, MAX_INDENT * 4);
    }

    /// Position of a substring, or a panic naming the missing text against the
    /// whole rendering — used by the multi-exit loop regressions so a failure
    /// shows *what* was expected and where it landed in the output.
    fn pos(text: &str, needle: &str) -> usize {
        text.find(needle).unwrap_or_else(|| panic!("expected {needle:?} in:\n{text}"))
    }

    // The three regressions below cover the multi-exit loop defect class: a
    // loop whose early-exit edge carries a loop-variant value (a search /
    // find / indexOf idiom). Each fixture is the *real* machine code a
    // compiler emitted for a `for(i…) if(pred) return i; return -1;` shape
    // (position-independent, so it structures identically at the test's base),
    // with the C source and the value the compiled program actually returns.
    // The recovered structure is checked against that ground truth, and each
    // assertion is calibrated: reverting the structuring fix fails it on its
    // own line (A1 reintroduces the mis-routed `break;`, A2/A3 collapse the
    // rotated loop back into a top-test `while` and lose the `do`).

    #[test]
    fn a_search_loops_found_exit_returns_the_index_not_the_sentinel() {
        // gcc -O0: int find_first_neg(int*a,int n){
        //   for(int i=0;i<n;i++) if(a[i]<0) return i; return -1; }
        // Ground truth (compiled + run): [5,-3,7]→1, [2,4,6]→-1.
        // The loop has TWO exits reconverging at a shared phi-return: the found
        // edge (a[i]<0) carries `i`, the exhaustion edge carries `-1`. The
        // found edge must reach the return on its own control path, NOT collapse
        // to a `break` that lands on the `-1` block.
        let code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xe8, 0x89, 0x75, 0xe4, 0xc7, 0x45, 0xfc, 0x00, 0x00,
            0x00, 0x00, 0xeb, 0x23, 0x8b, 0x45, 0xfc, 0x48, 0x98, 0x48, 0x8d, 0x14, 0x85, 0x00, 0x00, 0x00,
            0x00, 0x48, 0x8b, 0x45, 0xe8, 0x48, 0x01, 0xd0, 0x8b, 0x00, 0x85, 0xc0, 0x79, 0x05, 0x8b, 0x45,
            0xfc, 0xeb, 0x11, 0x83, 0x45, 0xfc, 0x01, 0x8b, 0x45, 0xfc, 0x3b, 0x45, 0xe4, 0x7c, 0xd5, 0xb8,
            0xff, 0xff, 0xff, 0xff, 0x5d, 0xc3,
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        // The pre-fix bug wired the found edge to the loop's `-1` exit with a
        // `break;`, dropping the `return i` (it became dead code after the loop).
        // The one `break;` is the exhaustion test's: the header's statements run
        // before it, so it cannot be a `while` condition.
        assert_eq!(text.matches("break;").count(), 1, "the found exit must not collapse to a break:\n{text}");
        assert!(pos(&text, "break;") < pos(&text, "rax.8 = (uint32_t)local_neg_4;"), "the one break is the exhaustion test's:\n{text}");
        assert!(pos(&text, ">= local_neg_1c") < pos(&text, "break;"), "the one break is the exhaustion test's:\n{text}");
        // The found value (`local_neg_4`, i.e. `i` at `[rbp-0x4]`) is loaded
        // onto the return path INSIDE the loop, before the exhaustion sentinel
        // `0xffffffff`.
        let found = pos(&text, "rax.8 = (uint32_t)local_neg_4;");
        let sentinel = pos(&text, "0xffffffff");
        assert!(found < sentinel, "the found index must be returned before the sentinel:\n{text}");
        assert_eq!(out.fallback_count, 0, "should structure cleanly:\n{text}");
    }

    #[test]
    fn a_rotated_search_loop_returns_the_pre_increment_index() {
        // gcc -O2: int find_first_neg(int*a,int n){
        //   for(int i=0;i<n;i++){ if(a[i]<0) return i; } return -1; }
        // Ground truth (compiled + run): [5,-3,7]→1, [2,4,6]→-1.
        // gcc rotated the loop: the exhaustion test (i!=n) sits at the bottom
        // latch, so this is a `do`/`while`, and the header's value-carrying exit
        // (return i) must stay in-body AHEAD of the increment. Folding it into a
        // top-test `while` moves the exit past the `i++` → returns i+1.
        let code = vec![
            0x89, 0xf2, 0x31, 0xc0, 0x85, 0xf6, 0x7f, 0x11, 0xeb, 0x1e, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00,
            0x48, 0x83, 0xc0, 0x01, 0x48, 0x39, 0xc2, 0x74, 0x0f, 0x8b, 0x0c, 0x87, 0x85, 0xc9, 0x79, 0xf0,
            0xc3, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3,
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(out.has_loop, "{text}");
        // A rotated loop with a conditional latch is a do/while, not a top-test
        // while (the pre-fix path folded the header exit and produced the +1).
        assert!(text.contains("do {"), "expected a do/while, not a top-test while:\n{text}");
        // The found exit returns the counter BEFORE the increment defines the
        // next version — `return rax.2;` precedes `rax.3 = (rax.2 + 0x1)`. That
        // ordering is exactly what makes the returned index pre-increment (no +1).
        let found = pos(&text, "return rax.2;");
        let step = pos(&text, "rax.3 = (rax.2 + 0x1);");
        assert!(found < step, "the found index must be returned before the increment:\n{text}");
    }

    #[test]
    fn a_middle_exit_scan_loop_has_no_off_by_one() {
        // gcc -O2: int walk_while(int*a,int n){
        //   int i=0; while(i<n && a[i]!=0) i++; return i; }
        // Ground truth (compiled + run): [1,1,0,4,5]→2 (first zero), [2,4,6]→3.
        // Same rotated shape: the `a[i]!=0` exit carries the current `i` and
        // must be returned before the latch's `i++`.
        let code = vec![
            0x31, 0xc0, 0x85, 0xf6, 0x7f, 0x25, 0xc3, 0x0f, 0x1f, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xc0, 0x01, 0x48, 0x83, 0xc7, 0x04, 0x39, 0xc6, 0x74, 0x0d, 0x8b, 0x17, 0x85, 0xd2, 0x75,
            0xef, 0xc3, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0xc3,
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(out.has_loop, "{text}");
        assert!(text.contains("do {"), "expected a do/while, not a top-test while:\n{text}");
        let found = pos(&text, "return rax.2;");
        let step = pos(&text, "rax.3 = (uint32_t)((uint32_t)rax.2 + 0x1);");
        assert!(found < step, "the middle-exit index must be returned before the increment:\n{text}");
    }

    #[test]
    fn arm_diverges_detects_leaving_control_flow() {
        let arm = |last: &str| vec!["    x = 1;".to_string(), format!("    {last}")];
        assert!(arm_diverges(&arm("break;")));
        assert!(arm_diverges(&arm("continue;")));
        assert!(arm_diverges(&arm("return 0x0;")));
        assert!(arm_diverges(&arm("goto block_7;")));
        // A plain assignment falls through — the merge IS this if's continuation.
        assert!(!arm_diverges(&arm("y = 2;")));
        // A trailing comment/label does not change the last *code* line's verdict.
        assert!(arm_diverges(&["    break;".to_string(), "    // block_9: 0x1234".to_string()]));
        assert!(!arm_diverges(&[]));
    }

    #[test]
    fn if_else_reconstructs_with_the_exact_condition() {
        // cmp rcx,0 ; je 0x100f ; mov rax,1 ; jmp 0x1016 ; mov rax,2 ; ret
        let code = vec![
            0x48, 0x83, 0xf9, 0x00, // 0x1000 cmp rcx, 0
            0x74, 0x09, // 0x1004 je 0x100f
            0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00, // 0x1006 mov rax, 1
            0xeb, 0x07, // 0x100d jmp 0x1016
            0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // 0x100f mov rax, 2
            0xc3, // 0x1016 ret
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(text.contains("if ((rcx.0 == 0x0)) {"), "{text}");
        assert!(text.contains("rax.1 = 0x1;"), "{text}");
        assert!(text.contains("} else {"), "{text}");
        assert!(text.contains("rax.2 = 0x2;"), "{text}");
        assert_eq!(out.fallback_count, 0, "should structure cleanly: {text}");
    }

    #[test]
    fn an_empty_then_arm_inverts_the_condition() {
        // test rcx,rcx ; je 0x1008 ; mov rax,rdx ; ret — the true edge goes
        // straight to the return (empty then), the work is on the false edge.
        // Structuring inverts to `if (rcx != 0) { … }` with no empty arm/else.
        let code = vec![0x48, 0x85, 0xc9, 0x74, 0x03, 0x48, 0x89, 0xd0, 0xc3];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(text.contains("if ((rcx.0 != 0x0))"), "condition should invert: {text}");
        assert!(!text.contains("} else {"), "no else arm expected: {text}");
        // No empty braced block (`{` immediately followed by `}`).
        for w in out.lines.windows(2) {
            assert!(!(w[0].trim_end().ends_with('{') && w[1].trim() == "}"), "no empty block: {text}");
        }
        assert_eq!(out.fallback_count, 0, "{text}");
    }

    #[test]
    fn split_trailing_step_hoists_only_a_top_level_induction_step() {
        // The `for`-header step is the last top-level statement, self-referential.
        let body = vec!["    v1 = (v1 + *rdi);".to_string(), "    rdi = (rdi + 0x8);".to_string()];
        let (rest, step) = split_trailing_step(&body).expect("should find the step");
        assert_eq!(step, "rdi = (rdi + 0x8)");
        assert_eq!(rest, vec!["    v1 = (v1 + *rdi);".to_string()]);
        // `++`/`+=` forms.
        assert_eq!(split_trailing_step(&["    i += 0x2;".to_string()]).unwrap().1, "i += 0x2");
        // A non-step last line (a plain store / call) is not a step.
        assert!(split_trailing_step(&["    rdi = (rdi + 0x8);".to_string(), "    *rcx = v1;".to_string()]).is_none());
        // A step nested one level deeper (inside an inner `if`, not the loop's own
        // step) must be refused — it is not at the body's outermost indent.
        let nested = vec!["    v1 = (v1 + *rdi);".to_string(), "    if ((x != 0x0)) {".to_string(), "        i = (i + 0x1);".to_string(), "    }".to_string()];
        assert!(split_trailing_step(&nested).is_none());
    }

    #[test]
    fn a_real_compiled_counting_for_loop_recovers_as_for() {
        // Ground-truth guard using a compiled pointer-walk shape the corpus test
        // covers end-to-end: a `while` whose body's last top-level line is the
        // induction step reformats to `for (; cond; step)`. Exercised here at the
        // helper level (the CFG-level recovery is verified on real binaries —
        // gcc/clang -O1/-O2 sum_array/count_down/every_other/ptr_sum).
        let body = vec!["    v2 = (v2 + *(uint64_t*)((rdi + (v1 * 0x8))));".to_string(), "    v1 = (v1 + 0x2);".to_string()];
        let (rest, step) = split_trailing_step(&body).unwrap();
        assert_eq!(step, "v1 = (v1 + 0x2)");
        assert_eq!(rest.len(), 1);
    }

    #[test]
    fn a_nested_else_if_collapses_into_an_else_if_chain() {
        // cmp rcx,1; je A ; cmp rcx,2; je B ; C: ret 30 ; A: ret 10 ; B: ret 20
        // The else arm is exactly one `if`, so it reads `else if`, not `else { if }`.
        let code = vec![
            0x48, 0x83, 0xf9, 0x01, // cmp rcx, 1
            0x74, 0x09, // je A (0x100f)
            0x48, 0x83, 0xf9, 0x02, // cmp rcx, 2
            0x74, 0x06, // je B (0x1012)
            0xb0, 0x1e, 0xc3, // C: mov al,30 ; ret
            0xb0, 0x0a, 0xc3, // A: mov al,10 ; ret
            0xb0, 0x14, 0xc3, // B: mov al,20 ; ret
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(text.contains("} else if ((rcx.0 == 0x2))"), "expected an else-if chain: {text}");
        // Braces stay balanced after the collapse.
        let balance: i32 = out.lines.iter().map(|l| l.matches('{').count() as i32 - l.matches('}').count() as i32).sum();
        assert_eq!(balance, 0, "braces must balance: {text}");
        assert_eq!(out.fallback_count, 0, "{text}");
    }

    #[test]
    fn a_bottom_test_loop_with_an_inner_if_becomes_a_do_while() {
        // do { if (rdx) rax++; rcx-- } while (rcx != 0). The loop header is
        // itself a `cjmp` (the inner `if`), and the real test is the bottom
        // latch — the case the `term != "cjmp"` gate used to miss, leaving a
        // `while (1)` + continue/break instead of this `do`/`while`.
        // test rdx,rdx ; je 0x1008 ; inc rax ; dec rcx ; jne 0x1000 ; ret
        let code = vec![
            0x48, 0x85, 0xd2, // 0x1000 test rdx, rdx  (header / inner if)
            0x74, 0x03, // 0x1003 je 0x1008
            0x48, 0xff, 0xc0, // 0x1005 inc rax
            0x48, 0xff, 0xc9, // 0x1008 dec rcx        (latch)
            0x75, 0xf3, // 0x100b jne 0x1000
            0xc3, // 0x100d ret
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(out.has_loop, "{text}");
        assert!(text.contains("do {"), "expected a do/while: {text}");
        assert!(text.contains("} while ((rcx.2 != 0x0));"), "expected the bottom test: {text}");
        assert!(text.contains("if ("), "the inner branch must survive inside the loop: {text}");
        assert!(!text.contains("while (1)"), "should not fall back to while(1): {text}");
        assert_eq!(out.fallback_count, 0, "{text}");
    }

    #[test]
    fn a_cross_edge_diamond_structures_without_a_goto() {
        // Two conditional edges converge on a shared block that returns — the
        // shape that used to leave a `goto`. Structuring now resolves it fully
        // (here the second guard folds into `||`, and the shared return is
        // reached cleanly), with no residual `goto` and no fallback.
        // test rcx,rcx ; je 0x100c ; test rdx,rdx ; je 0x100c ; jmp 0x100e ;
        // mov al,7 ; ret
        let code = vec![0x48, 0x85, 0xc9, 0x74, 0x07, 0x48, 0x85, 0xd2, 0x74, 0x02, 0xeb, 0x02, 0xb0, 0x07, 0xc3];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(!text.contains("goto"), "no residual goto expected: {text}");
        assert_eq!(out.fallback_count, 0, "should structure cleanly: {text}");
    }

    /// gcc -O2's `for i { for j { if (a[j] == i) goto next; s += a[j] ^ i; } s += 1; next:; }`:
    /// the found path goes back to the outer header from inside the inner
    /// `do { } while`. A `continue;` there is the inner loop's, and runs its test.
    const NESTED_SEARCH: [u8; 122] = [
        0x41, 0x89, 0xf0, 0x49, 0x89, 0xf9, 0x31, 0xc9, 0x31, 0xf6, 0x45, 0x85, 0xc0, 0x7e, 0x4c, 0x85, 0xd2, 0x7e, 0x5a, 0x89,
        0xd2, 0x49, 0x8d, 0x3c, 0x91, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x89, 0xca, 0xeb, 0x28, 0x0f, 0x1f, 0x44,
        0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x31, 0xc8, 0x48, 0x83, 0xc2, 0x04, 0x01, 0xc6, 0x48, 0x39, 0xfa, 0x74, 0x13, 0x8b, 0x02, 0x39,
        0xc8, 0x75, 0xed, 0x83, 0xc1, 0x01, 0x44, 0x39, 0xc1, 0x75, 0xc5, 0x89, 0xf0, 0xc3, 0x66, 0x90, 0x83, 0xc1, 0x01, 0x83,
        0xc6, 0x01, 0x44, 0x39, 0xc1, 0x75, 0xb5, 0xeb, 0xee, 0x83, 0xc1, 0x01, 0x83, 0xc6, 0x01, 0x41, 0x39, 0xc8, 0x75, 0x97,
        0xeb, 0xe1,
    ];

    /// A brace in a printed literal is text: it neither keeps an `else if` from
    /// folding nor closes an `if` that has already closed.
    #[test]
    fn a_brace_in_a_literal_does_not_nest() {
        let lines = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let whole = lines(&["        if (c) {", r#"            f("\"}");"#, "            g();", "        }"]);
        let folded = try_else_if(&whole, 1, &BTreeSet::new());
        assert_eq!(folded, Some(lines(&["    } else if (c) {", r#"        f("\"}");"#, "        g();", "    }"])));
        let followed = lines(&["        if (c) {", r#"            f(L"{");"#, "        }", r#"        g("}");"#]);
        assert_eq!(try_else_if(&followed, 1, &BTreeSet::new()), None, "a statement after the `if` is not part of it");
    }

    /// The lines inside each `do { ... } while`, nested ones included.
    fn do_while_bodies(lines: &[String]) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            if l.trim() != "do {" {
                continue;
            }
            let mut depth = 0i32;
            for (j, m) in lines[i..].iter().enumerate() {
                depth += brace_delta(m);
                if depth == 0 {
                    out.push(lines[i + 1..i + j].to_vec());
                    break;
                }
            }
        }
        out
    }

    /// The whole pipeline's text, optimizer included: the inner loop is a
    /// `do { } while` only once the copies are gone.
    fn decompiled(code: Vec<u8>) -> Vec<String> {
        let window = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = PassCtx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), window)).unwrap();
        let input = crate::DecompInput {
            cfg,
            style: crate::DecompStyle::Ssa,
            explain: false,
            strip_block_labels: false,
            var_names: Default::default(),
            var_types: Default::default(),
            struct_defs: Default::default(),
        };
        crate::DecompPass.run(&ctx, input).unwrap().pseudo
    }

    #[test]
    fn a_jump_to_an_outer_loop_header_is_not_the_inner_loops_continue() {
        let lines = decompiled(NESTED_SEARCH.to_vec());
        let text = lines.join("\n");
        let bodies = do_while_bodies(&lines);
        assert!(!bodies.is_empty(), "the inner loop is a do-while here: {text}");
        for body in &bodies {
            // A `continue;` belongs to the innermost loop around it: one inside a
            // loop nested in this do-while is that loop's, one inside an `if` is
            // the do-while's.
            let mut open: Vec<bool> = Vec::new();
            for l in body {
                let l = l.trim();
                assert!(!(l == "continue;" && !open.contains(&true)), "a continue inside the inner do-while: {text}");
                if l.starts_with('}') {
                    open.pop();
                }
                if l.ends_with('{') {
                    open.push(l.starts_with("while (") || l.starts_with("for (") || l == "do {");
                }
            }
        }
        // The edge is still there, as a jump to the outer header's label.
        let wanted: Vec<&str> = lines.iter().filter_map(|l| l.trim().strip_prefix("goto ")?.strip_suffix(';')).collect();
        assert!(!wanted.is_empty(), "{text}");
        for label in wanted {
            let labelled = |l: &String| l.trim().starts_with(&format!("{label}:")) || l.trim().starts_with(&format!("// {label}:"));
            assert!(lines.iter().any(labelled), "no label {label}: {text}");
        }
    }

    /// gcc -Os's `for i { j = 0; while (j < m) { if (a[j] == i) goto nx; s += a[j]; j++; } s ^= i; nx:; }`:
    /// both loops test first, and the found path goes from the inner one to the
    /// outer header, a `goto` to its label. That label was inside the outer `while`,
    /// after its test, and the jump skipped the test.
    #[test]
    fn a_goto_to_a_loop_that_tests_first_lands_on_its_test() {
        let code = vec![
            0x49, 0x89, 0xf8, 0x41, 0x89, 0xd1, 0x89, 0xf7, 0x31, 0xd2, 0x31, 0xc0, 0x39, 0xfa, 0x7d, 0x1d, 0x31, 0xc9, 0x41, 0x39,
            0xc9, 0x7e, 0x10, 0x48, 0xff, 0xc1, 0x41, 0x8b, 0x74, 0x88, 0xfc, 0x39, 0xd6, 0x74, 0x06, 0x01, 0xf0, 0xeb, 0xeb, 0x31,
            0xd0, 0xff, 0xc2, 0xeb, 0xdf, 0xc3,
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        let targets: BTreeSet<usize> = out
            .lines
            .iter()
            .filter_map(|l| l.trim().strip_prefix("goto block_")?.trim_end_matches(';').parse().ok())
            .collect();
        assert!(!targets.is_empty(), "{text}");
        let mut headers = 0;
        for n in targets {
            let at = out.lines.iter().position(|l| anchor_block_id(l) == Some(n)).unwrap_or_else(|| panic!("no label {n}: {text}"));
            let before = out.lines[..at].iter().rev().find(|l| is_code_line(l)).map(|l| l.trim());
            assert!(
                !before.is_some_and(|l| (l.starts_with("while (") && l != "while (1) {") || l.starts_with("for (")),
                "the label of block {n} is past its loop's test: {text}"
            );
            headers += usize::from(out.lines.get(at + 1).is_some_and(|l| l.trim().starts_with("while (")));
        }
        assert_eq!(headers, 1, "one goto is to the outer header, whose label is before its test: {text}");
    }

    #[test]
    fn a_top_test_loop_becomes_a_while() {
        // entry: cmp rcx,0 ; jle 0x100b (exit)      -- header
        // body:  dec rcx ; jmp back to header
        // exit:  ret
        //
        // 0x1000: cmp rcx, 0        48 83 f9 00
        // 0x1004: jle 0x100b        7e 05
        // 0x1006: dec rcx           48 ff c9
        // 0x1009: jmp 0x1000        eb f5
        // 0x100b: ret               c3
        let code = vec![
            0x48, 0x83, 0xf9, 0x00, // 0x1000 cmp rcx, 0
            0x7e, 0x05, // 0x1004 jle 0x100b
            0x48, 0xff, 0xc9, // 0x1006 dec rcx
            0xeb, 0xf5, // 0x1009 jmp 0x1000
            0xc3, // 0x100b ret
        ];
        let out = structure_code(code);
        let text = out.lines.join("\n");
        assert!(out.has_loop, "{text}");
        assert!(text.contains("while ("), "expected a while loop: {text}");
        assert_eq!(out.fallback_count, 0, "should structure cleanly: {text}");
    }

    /// A statement that makes a call is not taken out with the address of a jump, whatever name
    /// it assigns. The body is built by hand: the graph gives each version one value, the copies
    /// a phi leaves aside, and the rule does not rest on that.
    #[test]
    fn a_call_under_the_name_of_the_address_jumped_to_is_printed() {
        let code: Vec<u8> = vec![
            0x83, 0xff, 0x01, 0x77, 0x13, 0x89, 0xf8, // cmp edi,1; ja 0x1018; mov eax,edi
            0x48, 0x8d, 0x15, 0x12, 0, 0, 0, // lea rdx,[0x1020]
            0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0, // movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax
            0x90, 0x31, 0xc0, 0xc3, // 1017: nop; 1018: xor eax,eax; ret
            0x0f, 0x1f, 0x44, 0, 0, // the table's alignment
            0xf7, 0xff, 0xff, 0xff, 0xf8, 0xff, 0xff, 0xff, // 1020: 0x1017, 0x1018
        ];
        let (snap, arch) = (Snapshot::builder().region(Va(0x1000), code).build(), X64::new());
        let stated = [crate::StatedFunction::new(Va(0x1000), Va(0x1020), crate::origin::StatedBy::EhFrame)];
        let ctx = PassCtx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 32)).unwrap();
        let mut blocks = SsaPass.run(&ctx, cfg.clone()).unwrap().blocks;
        let dispatch = blocks.iter().find(|b| b.terminator == "ijmp").unwrap();
        let mut stmt = dispatch.stmts[0].clone();
        let Some(MicroExpr::Var(target)) = jump_target(dispatch).cloned() else {
            panic!("the jump goes by a register");
        };
        let of_a_call = MicroExpr::Call { target: n0xis_arch::CallTarget::Direct { va: Va(0x1100) }, args: vec![] };
        stmt.stmt = MicroStmt::Assign { dst: target.clone(), value: of_a_call };
        blocks[0].stmts.insert(0, stmt);
        let lines = structure(&cfg, &blocks, &RenderNames::new(&cfg.callsites, &crate::UnnamedFunction::Address)).lines;
        let of_target: Vec<&str> = lines.iter().map(|l| l.trim()).filter(|l| l.starts_with(&format!("{target} = "))).collect();
        assert!(lines.iter().any(|l| l.trim_start().starts_with("switch (")), "{lines:#?}");
        assert_eq!(of_target, [format!("{target} = sub_1100();")], "the call alone: {lines:#?}");
    }

    /// A byte of a string picks a case, and the fourth leaves the loop straight from the
    /// table. `break` there leaves the `switch`, and the text went on to the next byte.
    #[test]
    fn a_case_that_leaves_the_loop_is_no_break_of_the_switch() {
        let code: Vec<u8> = vec![
            0x0f, 0xb6, 0x07, 0x83, 0xf8, 0x03, 0x77, 0x2a, // movzx eax,byte [rdi]; cmp eax,3; ja 0x1032
            0x48, 0x8d, 0x15, 0x2d, 0, 0, 0, 0x48, 0x63, 0x0c, 0x82, 0x48, 0x01, 0xd1, 0xff, 0xe1, // through the table at 0x103c
            0x48, 0x83, 0xc6, 0x03, 0xeb, 0x09, // 0: add rsi,3; jmp 0x1027
            0x48, 0xd1, 0xe6, 0xeb, 0x04, // 1: shl rsi,1; jmp 0x1027
            0x48, 0x89, 0xf0, 0xc3, // 2: mov rax,rsi; ret
            0x48, 0xff, 0xc7, 0x0f, 0xb6, 0x07, 0x83, 0xf8, 0x03, 0x76, 0xd6, // 1027: inc rdi; the same test; jbe 0x1008
            0x48, 0x89, 0xf0, 0x48, 0x83, 0xf0, 0x55, 0xc3, 0x66, 0x90, // 1032, and case 3: mov rax,rsi; xor rax,0x55; ret
            0xdc, 0xff, 0xff, 0xff, 0xe2, 0xff, 0xff, 0xff, 0xe7, 0xff, 0xff, 0xff, 0xf6, 0xff, 0xff, 0xff,
        ];
        let lines = decompiled(code);
        let text = lines.join("\n");
        let case = lines.iter().position(|l| l.trim() == "case 0x3:").unwrap_or_else(|| panic!("{text}"));
        let label = lines[case + 1].trim().strip_prefix("goto ").and_then(|l| l.strip_suffix(';')).unwrap_or_else(|| panic!("the fourth case goes on with the loop:\n{text}"));
        let at = lines.iter().position(|l| l.contains(&format!("{label}:"))).unwrap_or_else(|| panic!("no {label}:\n{text}"));
        assert!(lines[at + 1].contains("^ 0x55"), "to where the refused byte goes:\n{text}");
    }
}
