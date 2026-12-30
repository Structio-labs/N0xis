// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What a branch asks of flags that two paths set.
//!
//! `cmp rsi,rdi; jne out; cmp dl,al; out: jne x`: at `out` the flags are of one compare or
//! of the other, and no one compare says what the second `jne` tests. The condition is a
//! value like any other: it is worked out after each compare, whose operands are at hand
//! there, and merged where the flags are. An inlined `strcmp` ends so, reading with `sbb`
//! the flags of whichever way its loop was left.
//!
//! Where one of the paths leaves flags nothing here reads (a call, the caller's own), the
//! condition stays unknown and says so.
//!
//! And what it asks of one compare with memory that is written before the branch: `cmp
//! dword [rdi],5; mov dword [rdi],7; je x`. Written where the branch is, the condition would
//! read the seven. It is worked out after the compare in the same way.

use std::collections::{BTreeSet, HashMap, HashSet};

use n0xis_arch::{Arch, BinOp, Bits, MicroExpr, MicroStmt, FLAGS_VAR};

use crate::ssa::{Phi, PhiInput, SsaBlock, SsaStmt};

/// The variable such a condition is given in. No register has the name.
const CONDITION_VAR: &str = "cond";

/// The condition `jcc` of the flags `value`, where that is what `flags` holds. Of a merge it
/// is only asked for here, and [`settle`] answers when the blocks are whole; of a compare
/// that reads memory likewise, and [`answer_where_nothing_wrote`] before that.
pub(crate) fn condition(arch: &dyn Arch, jcc: &str, flags: Option<&String>, defs: &HashMap<String, MicroExpr>) -> MicroExpr {
    let unknown = MicroExpr::Unknown("no-flags-reached".to_string());
    let value = flags.and_then(|n| defs.get(n)).unwrap_or(&unknown);
    let asked_of = |name: &String| MicroExpr::Unknown(format!("cond({jcc})@{name}"));
    match (arch.branch_condition(jcc, value), value, flags) {
        (MicroExpr::Unknown(_), MicroExpr::Unknown(v), Some(name)) if v.starts_with("phi(") => asked_of(name),
        (said, _, Some(name)) if is_whole(&said) && !loads(&said).is_empty() => asked_of(name),
        (said, ..) => said,
    }
}

/// Whether nothing in a condition is left unsaid, but for a question that is asked.
fn is_whole(e: &MicroExpr) -> bool {
    let mut whole = true;
    each(e, &mut |e| whole &= asked(e).is_some() || !matches!(e, MicroExpr::Unknown(_) | MicroExpr::OpaqueFlags { .. }));
    whole
}

/// What `e` reads of memory: each address, and how many bits there.
fn loads(e: &MicroExpr) -> Vec<(&MicroExpr, Bits)> {
    let mut out = Vec::new();
    each(e, &mut |e| {
        if let MicroExpr::Load { addr, bits, .. } = e {
            out.push((&**addr, *bits));
        }
    });
    out
}

/// Whether two accesses are shown to share no byte: a constant apart from one version of a
/// register, or both at fixed addresses.
fn apart((a, a_bits): (&MicroExpr, Bits), (b, b_bits): (&MicroExpr, Bits)) -> bool {
    fn place(e: &MicroExpr) -> Option<(Option<&str>, i128)> {
        match e {
            MicroExpr::Var(v) => Some((Some(v), 0)),
            MicroExpr::Const { value, .. } => Some((None, *value)),
            MicroExpr::Binary(op @ (BinOp::Add | BinOp::Sub), l, r) => {
                let (MicroExpr::Const { value, .. }, (base, off)) = (&**r, place(l)?) else { return None };
                Some((base, if *op == BinOp::Add { off + value } else { off - value }))
            }
            _ => None,
        }
    }
    let bytes = |bits: Bits| i128::from(bits.div_ceil(8));
    matches!((place(a), place(b)), (Some((of, x)), Some((also, y))) if of == also && !crate::frame::overlap(x, bytes(a_bits), y, bytes(b_bits)))
}

/// Whether `stmt` may write where one of `read` is.
fn may_write_over(stmt: &MicroStmt, read: &[(&MicroExpr, Bits)]) -> bool {
    match stmt {
        MicroStmt::Store { addr, bits, .. } => !read.iter().all(|r| apart(*r, (addr, *bits))),
        MicroStmt::Call { target, .. } => !target.is_a_hint(),
        MicroStmt::Unlifted { mem, .. } => mem.may_write(),
        MicroStmt::Assign { .. } | MicroStmt::Return(_) | MicroStmt::Nop => false,
    }
}

/// A reader of a condition: the block, the statement there or, past the last, its branch, and
/// what it asks.
type Reader = (usize, usize, String, String);

/// Writes the condition of a compare that reads memory where it is asked for, if nothing on
/// the way there may have written what the compare read. The others stay for [`settle`].
pub(crate) fn answer_where_nothing_wrote(blocks: &mut [SsaBlock], arch: &dyn Arch, defs: &HashMap<String, MicroExpr>) {
    // An answer may hold a question of its own, asked of an earlier compare.
    while answer_some(blocks, arch, defs) {}
}

fn answer_some(blocks: &mut [SsaBlock], arch: &dyn Arch, defs: &HashMap<String, MicroExpr>) -> bool {
    let mut readers: Vec<Reader> = Vec::new();
    let mut set: HashMap<&str, (usize, usize)> = HashMap::new();
    for (bi, b) in blocks.iter().enumerate() {
        let mut ask = |at: usize, e: &MicroExpr| {
            each(e, &mut |e| {
                if let Some((jcc, flags)) = asked(e).filter(|(_, flags)| !matches!(defs.get(*flags), Some(MicroExpr::Unknown(_)))) {
                    readers.push((bi, at, jcc.to_string(), flags.to_string()));
                }
            });
        };
        for (i, s) in b.stmts.iter().enumerate() {
            crate::optimize::stmt_read_exprs(&s.stmt).for_each(|e| ask(i, e));
            if let MicroStmt::Assign { dst, .. } = &s.stmt
                && crate::ssa::ssa_root(dst) == FLAGS_VAR
            {
                set.insert(dst, (bi, i));
            }
        }
        b.condition.iter().for_each(|c| ask(b.stmts.len(), c));
    }
    if readers.is_empty() {
        return false;
    }
    let mut paths: Option<Paths> = None;
    let written: BTreeSet<(&str, &str)> = readers
        .iter()
        .filter(|(b, at, jcc, flags)| {
            let (Some(from), Some(value)) = (set.get(flags.as_str()), defs.get(flags)) else { return true };
            let said = arch.branch_condition(jcc, value);
            let read = loads(&said);
            let any = |b: usize, stmts: std::ops::Range<usize>| blocks[b].stmts[stmts].iter().any(|s| may_write_over(&s.stmt, &read));
            if from.0 == *b && from.1 < *at {
                return any(*b, from.1 + 1..*at);
            }
            let whole = |b: usize| 0..blocks[b].stmts.len();
            any(from.0, from.1 + 1..blocks[from.0].stmts.len()) || any(*b, 0..*at) || paths.get_or_insert_with(|| Paths::of(blocks)).between(from.0, *b).into_iter().any(|b| any(b, whole(b)))
        })
        .map(|(_, _, jcc, flags)| (jcc.as_str(), flags.as_str()))
        .collect();
    let answer = |e: MicroExpr| match asked(&e) {
        Some((jcc, flags)) if !written.contains(&(jcc, flags)) => match defs.get(flags) {
            Some(value) if !matches!(value, MicroExpr::Unknown(_)) => arch.branch_condition(jcc, value),
            _ => e,
        },
        _ => e,
    };
    let mut any = false;
    for (b, at, ..) in readers.iter().filter(|(_, _, jcc, flags)| !written.contains(&(jcc.as_str(), flags.as_str()))) {
        any = true;
        let block = &mut blocks[*b];
        match block.stmts.get_mut(*at) {
            Some(s) => s.stmt = crate::optimize::map_stmt_exprs(&s.stmt, &mut |e| answer(e)),
            None => block.condition = block.condition.take().map(|c| crate::optimize::map_expr(&c, &mut |e| answer(e))),
        }
    }
    any
}

/// The edges of a function's blocks, both ways.
struct Paths {
    next: Vec<Vec<usize>>,
    before: Vec<Vec<usize>>,
}

impl Paths {
    fn of(blocks: &[SsaBlock]) -> Paths {
        let at: HashMap<u64, usize> = blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
        let next: Vec<Vec<usize>> = blocks.iter().map(|b| b.successors.iter().filter_map(|s| at.get(&s.to.0).copied()).collect()).collect();
        let mut before = vec![Vec::new(); blocks.len()];
        for (b, to) in next.iter().enumerate() {
            to.iter().for_each(|&t| before[t].push(b));
        }
        Paths { next, before }
    }

    /// The blocks a path from the end of `from` to the start of `to` may go through, one that
    /// does not come by `from` again.
    fn between(&self, from: usize, to: usize) -> Vec<usize> {
        let reach = |edges: &[Vec<usize>], start: usize| {
            let (mut seen, mut work) = (vec![false; edges.len()], edges[start].clone());
            while let Some(b) = work.pop() {
                if b != from && !std::mem::replace(&mut seen[b], true) {
                    work.extend(&edges[b]);
                }
            }
            seen
        };
        let (after, ahead) = (reach(&self.next, from), reach(&self.before, to));
        (0..self.next.len()).filter(|&b| after[b] && ahead[b]).collect()
    }
}

/// The condition and the flags [`condition`] left a question about.
fn asked(e: &MicroExpr) -> Option<(&str, &str)> {
    let MicroExpr::Unknown(text) = e else { return None };
    text.strip_prefix("cond(")?.split_once(")@")
}

fn each<'e>(e: &'e MicroExpr, f: &mut impl FnMut(&'e MicroExpr)) {
    f(e);
    crate::typeinfer::expr_children(e).for_each(|c| each(c, f));
}

/// Where a version of the flags is made.
enum Made<'b> {
    Merge(usize, &'b [PhiInput]),
    Set(usize, usize),
}

/// Answers every question [`condition`] left in the blocks.
pub(crate) fn settle(blocks: &mut [SsaBlock], arch: &dyn Arch, defs: &HashMap<String, MicroExpr>) {
    let mut open: BTreeSet<(String, String)> = BTreeSet::new();
    let ask = |e: &MicroExpr, open: &mut BTreeSet<(String, String)>| {
        each(e, &mut |e| {
            if let Some((jcc, flags)) = asked(e) {
                open.insert((jcc.to_string(), flags.to_string()));
            }
        });
    };
    for b in blocks.iter() {
        b.stmts.iter().flat_map(|s| crate::optimize::stmt_read_exprs(&s.stmt)).chain(&b.condition).for_each(|e| ask(e, &mut open));
    }
    if open.is_empty() {
        return;
    }
    let mut made: HashMap<&str, Made> = HashMap::new();
    for (bi, b) in blocks.iter().enumerate() {
        made.extend(b.phis.iter().map(|p| (p.dst.as_str(), Made::Merge(bi, &p.inputs))));
        made.extend(b.stmts.iter().enumerate().filter_map(|(i, s)| match &s.stmt {
            MicroStmt::Assign { dst, .. } => Some((dst.as_str(), Made::Set(bi, i))),
            _ => None,
        }));
    }
    // The condition one compare gives, where it gives the whole of it.
    let said = |jcc: &str, flags: &str| {
        Some(arch.branch_condition(jcc, defs.get(flags)?)).filter(is_whole)
    };
    // The variable each question is answered in, `None` where it has no answer.
    let mut answers: HashMap<(String, String), Option<String>> = HashMap::new();
    let mut count = 0;
    let mut merges: Vec<(usize, Phi)> = Vec::new();
    let mut sets: Vec<(usize, usize, MicroStmt)> = Vec::new();
    while let Some((jcc, flags)) = open.pop_first() {
        let key = |v: &str| (jcc.clone(), v.to_string());
        if answers.contains_key(&key(&flags)) {
            continue;
        }
        let mut parts: Vec<(&str, Option<MicroExpr>)> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut work: Vec<&str> = vec![&flags];
        let whole = loop {
            let Some(v) = work.pop() else { break true };
            if !seen.insert(v) {
                continue;
            }
            match (answers.get(&key(v)), made.get(v)) {
                (Some(Some(_)), _) => {}
                (None, Some(Made::Merge(_, inputs))) => {
                    work.extend(inputs.iter().map(|i| i.value.as_str()));
                    parts.push((v, None));
                }
                (None, Some(Made::Set(..))) => {
                    let Some(e) = said(&jcc, v) else { break false };
                    parts.push((v, Some(e)));
                }
                _ => break false,
            }
        };
        if !whole {
            answers.insert(key(&flags), None);
            continue;
        }
        for (v, _) in &parts {
            count += 1;
            answers.insert(key(v), Some(format!("{CONDITION_VAR}.{count}")));
        }
        let name = |v: &str| answers.get(&key(v)).cloned().flatten().expect("every part was just given a name");
        for (v, e) in parts {
            match (&made[v], e) {
                (Made::Merge(b, inputs), _) => {
                    let inputs = inputs.iter().map(|i| PhiInput { from_block: i.from_block, value: name(&i.value) }).collect();
                    merges.push((*b, Phi { var: CONDITION_VAR.to_string(), dst: name(v), inputs }));
                }
                (Made::Set(b, i), Some(value)) => {
                    ask(&value, &mut open);
                    sets.push((*b, *i, MicroStmt::Assign { dst: name(v), value }));
                }
                (Made::Set(..), None) => unreachable!("a compare is a part with what it says"),
            }
        }
    }
    drop(made);
    for (b, phi) in merges {
        blocks[b].phis.push(phi);
    }
    // From the last, so that the places of the others stay as they were.
    sets.sort_by_key(|(b, i, _)| std::cmp::Reverse((*b, *i)));
    for (b, i, stmt) in sets {
        let va = blocks[b].stmts[i].va;
        blocks[b].stmts.insert(i + 1, SsaStmt { va, stmt });
    }
    crate::optimize::for_each_block_expr_mut(blocks, |e| {
        let (jcc, flags) = asked(e)?;
        Some(match answers.get(&(jcc.to_string(), flags.to_string())) {
            Some(Some(name)) => MicroExpr::Var(name.clone()),
            _ => MicroExpr::Unknown(format!("cond({jcc})")),
        })
    });
}

#[cfg(test)]
mod tests {
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use crate::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, Pass};

    fn printed(code: &[u8]) -> String {
        let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), code.len())).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().pseudo.join("\n")
    }

    /// `cmp edi,1; jne out; cmp esi,2; out:`, and what reads the flags there.
    fn two_compares_then(rest: &[u8]) -> String {
        let mut code = vec![0x83, 0xff, 0x01, 0x75, 0x03, 0x83, 0xfe, 0x02];
        code.extend_from_slice(rest);
        printed(&code)
    }

    /// `jne no; mov eax,7; ret; no: xor eax,eax; ret`.
    const SEVEN_IF_EQUAL: [u8; 11] = [0x75, 0x06, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3];

    #[test]
    fn a_branch_on_the_flags_of_two_compares_tests_what_each_path_set() {
        let text = two_compares_then(&SEVEN_IF_EQUAL);
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let want = ["v1 = ((uint32_t)rdi.0 != 0x1);", "if (((uint32_t)rdi.0 == 0x1)) {", "v1 = ((uint32_t)rsi.0 != 0x2);", "}", "if (v1) {", "return 0x0;", "} else {", "return 0x7;"];
        assert!(lines.get(1..9).is_some_and(|l| l == want), "the condition is not what each path set: {text}");
    }

    #[test]
    fn a_value_made_of_the_flags_of_two_compares_reads_what_each_path_set() {
        // sbb eax,eax; or eax,1; ret
        let text = two_compares_then(&[0x19, 0xc0, 0x83, 0xc8, 0x01, 0xc3]);
        assert!(text.contains("v1 = ((uint32_t)rdi.0 < /*u*/ 0x1);") && text.contains("v1 = ((uint32_t)rsi.0 < /*u*/ 0x2);"), "the carry is not what each path set: {text}");
        assert!(text.contains("(0x0 - v1) | 0x1)"), "the value does not read it: {text}");
    }

    /// `cmp edi,1; jne out; call 0x1012; out: jne no ...`: what a call leaves in the flags is not known.
    #[test]
    fn flags_a_call_may_have_left_say_nothing() {
        let mut code = vec![0x83, 0xff, 0x01, 0x75, 0x05, 0xe8, 0x0b, 0x00, 0x00, 0x00];
        code.extend_from_slice(&SEVEN_IF_EQUAL);
        code.push(0xc3);
        let text = printed(&code);
        assert!(text.contains("if (/*cond(jne)*/) {"), "a condition is given of flags a call leaves: {text}");
    }

    /// `cmp dword [rdi],5; mov dword [rdi+at],7; jne ...`.
    fn written_before_the_branch(at: u8) -> String {
        let mut code = vec![0x83, 0x3f, 0x05, 0xc7, 0x47, at, 0x07, 0x00, 0x00, 0x00];
        code.extend_from_slice(&SEVEN_IF_EQUAL);
        printed(&code)
    }

    /// The condition was written where the branch is, and read the seven.
    #[test]
    fn a_compare_with_memory_is_worked_out_before_it_is_written() {
        let text = written_before_the_branch(0);
        let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("no `{what}`: {text}"));
        assert!(at("cond.1 = (*(uint32_t*)rdi.0 != 0x5);") < at("*(uint32_t*)rdi.0 = 0x7;") && at("= 0x7;") < at("if (cond.1) {"), "{text}");
    }

    #[test]
    fn a_compare_with_memory_beside_what_is_written_stays_in_its_branch() {
        let text = written_before_the_branch(8);
        assert!(text.contains("if ((*(uint32_t*)rdi.0 != 0x5)) {"), "{text}");
    }

    /// `cmp dword [rdi],5; ja out; mov dword [rdi],7; jne ...; out: ret`.
    #[test]
    fn what_a_block_between_writes_counts_as_well() {
        let mut code = vec![0x83, 0x3f, 0x05, 0x77, 0x11, 0xc7, 0x07, 0x07, 0x00, 0x00, 0x00];
        code.extend_from_slice(&SEVEN_IF_EQUAL);
        code.push(0xc3);
        let text = printed(&code);
        let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("no `{what}`: {text}"));
        assert!(at("cond.1 = (*(uint32_t*)rdi.0 != 0x5);") < at("*(uint32_t*)rdi.0 = 0x7;") && text.contains("if (cond.1) {"), "{text}");
    }
}
