// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What a call is given, from what its callee takes ([`crate::callee::Uses`]).
//!
//! The lift offers every call all the integer argument registers of the convention, since
//! the instruction says nothing of them. Here, before propagation, each call is given what
//! it passes: the registers its callee reads, whole and floating, in the order its
//! prototype or its body puts them.
//!
//! Where the callee cannot be known (a call through a pointer, a body read in part), the
//! registers themselves are asked: what each holds there and what else reads it
//! ([`Standing`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use n0xis_arch::{CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;

use crate::Ctx;
use crate::callee::{Callee, Read, Regs, Uses, Versions, callee_of};
use crate::floats::Reading;
use crate::ir::CfgArtifact;
use crate::prototypes::{Class, Prototype};
use crate::ssa::{RawFlow, SsaBlock};
use crate::typeinfer::abi_arg_regs;

/// Where an argument is, by the convention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Slot {
    /// The integer argument register at this position.
    Int(usize),
    Float(usize),
    /// The word of the stack at this index past the last register.
    Stack(usize),
}

/// Where each parameter of `p` is. Win64 gives a position one register, in whichever file
/// its type belongs to; System V counts each file on its own and the stack takes what is
/// over, a `long double` always.
pub(crate) fn slots_of(ctx: &Ctx, p: Prototype) -> Vec<Slot> {
    let (ints, floats) = (abi_arg_regs(ctx).len(), crate::ir::float_arg_registers(ctx).len());
    let shared = crate::ir::float_args_share_position(ctx);
    let (mut int, mut float, mut stack) = (0, 0, 0);
    p.params()
        .enumerate()
        .map(|(at, v)| {
            let slot = match v.class {
                Class::Float if shared && at < floats => Slot::Float(at),
                _ if shared && at < ints => Slot::Int(at),
                Class::Integer if !shared && int < ints => {
                    int += 1;
                    Slot::Int(int - 1)
                }
                Class::Float if !shared && float < floats => {
                    float += 1;
                    Slot::Float(float - 1)
                }
                _ => Slot::Stack(stack),
            };
            if let Slot::Stack(_) = slot {
                stack += if v.class == Class::LongDouble && !shared { 2 } else { 1 };
            }
            slot
        })
        .collect()
}

pub(crate) fn uses_of_prototype(ctx: &Ctx, p: Prototype) -> Uses {
    let mut uses = Uses { variadic: p.variadic(), ..Uses::default() };
    let read = |regs: &mut Regs, i: usize| regs.read |= 1 << i;
    for (slot, v) in slots_of(ctx, p).into_iter().zip(p.params()) {
        match slot {
            Slot::Int(i) => read(&mut uses.ints, i),
            Slot::Float(i) => {
                read(&mut uses.floats, i);
                uses.say_float_bits(i, Some(v.bits));
            }
            Slot::Stack(k) => {
                uses.words = uses.words.max(k + 1);
                if v.class == Class::Float {
                    uses.say_word_bits(k, v.bits);
                }
            }
        }
    }
    uses
}

/// What a parameter of this type, as a demangled name spells it, is passed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spelled {
    Integer,
    /// `__int128`: two integer registers.
    Wide,
    /// Of so many bits.
    Float(n0xis_arch::Bits),
    /// `long double`: the stack on System V, an address on Windows.
    LongDouble,
    /// A class or an enumeration by value: one register, two, or none, of either file.
    Unknown,
}

fn spelled(ty: &str) -> Spelled {
    let words: Vec<&str> = ty.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile" | "signed" | "unsigned" | "__restrict")).collect();
    let bare = words.join(" ");
    let builtin = ["bool", "char", "short", "int", "long", "long long", "long int", "short int", "long long int", "wchar_t", "char8_t", "char16_t", "char32_t", "__int64", "decltype(nullptr)", "std::nullptr_t"];
    if bare.ends_with(['*', '&']) || bare.contains("(*)") || bare.contains("(&)") || bare.contains("(&&)") || builtin.contains(&bare.as_str()) || bare.is_empty() {
        return Spelled::Integer;
    }
    match bare.as_str() {
        "float" => Spelled::Float(32),
        "double" => Spelled::Float(64),
        "long double" => Spelled::LongDouble,
        "__int128" => Spelled::Wide,
        _ => Spelled::Unknown,
    }
}

/// What a C++ function takes by the parameter list in its demangled name. The list is all
/// a caller writes and not all it passes: a member function takes `this` besides, and one
/// that returns a large object the address to put it at, and the name states neither. So
/// up to two integer registers past the listed ones stay not known, and what a class
/// passed by value takes. A constructor has a `this` and no result.
pub(crate) fn uses_of_name(ctx: &Ctx, name: &str) -> Option<Uses> {
    // A copy the compiler made for one caller takes what that copy takes.
    if name.contains("[clone") || name.contains(".constprop") || name.contains(".part.") || name.contains(".isra") {
        return None;
    }
    let (qualified, list) = crate::demangle::parameter_list(name)?;
    // `void (*f(int))(char)`: the list at the end is that of the function `f`
    // returns a pointer to, and says nothing of what `f` takes.
    if qualified.ends_with(')') && !qualified.ends_with("operator()") {
        return None;
    }
    let (ints, floats) = (abi_arg_regs(ctx).len(), crate::ir::float_arg_registers(ctx).len());
    if ints == 0 {
        return None;
    }
    let mut types = split_list(list);
    let variadic = types.last().is_some_and(|t| t == "...");
    types.retain(|t| t != "..." && t != "void");
    let types: Vec<Spelled> = types.iter().map(|t| spelled(t)).collect();
    let constructed = crate::classlayout::ctor_class_of(qualified).is_some();
    let method = constructed || name.trim_end().ends_with(" const");
    // Before the listed ones: `this`, the address of the result.
    let before = usize::from(method);
    let maybe_before = if constructed { 0 } else { usize::from(!method && qualified.contains("::")) + 1 };
    let range = |n: usize, more: usize, of: usize| {
        let (n, end) = (n.min(of), (n + more).min(of));
        Regs { read: Regs::first(n).read, maybe: Regs::first(end).read & !Regs::first(n).read, declared: 0 }
    };
    let of = |s: Spelled| types.iter().filter(|t| **t == s).count();
    let float_bits = |t: &Spelled| if let Spelled::Float(bits) = t { Some(*bits) } else { None };
    let float_count = types.iter().filter_map(float_bits).count();
    if crate::ir::float_args_share_position(ctx) {
        // A position is one register of one file, and an argument before the list that may
        // or may not be there moves every one after it.
        let n = before + types.len();
        let past = |n: usize| n.saturating_sub(ints);
        let (words, words_maybe) = (past(n), past(n + maybe_before));
        if float_count == 0 && of(Spelled::Unknown) == 0 {
            return Some(Uses { ints: range(n, maybe_before, ints), words, words_maybe, variadic, ..Uses::default() });
        }
        if maybe_before > 0 || of(Spelled::Unknown) > 0 {
            let all = range(0, n + maybe_before, ints);
            return Some(Uses { ints: all, floats: all, words, words_maybe, variadic, ..Uses::default() });
        }
        let mut uses = Uses { ints: range(n, 0, ints), words, words_maybe, variadic, ..Uses::default() };
        for (at, bits) in types.iter().enumerate().filter_map(|(i, t)| Some((i + before, float_bits(t)?))) {
            if at >= ints {
                uses.say_word_bits(at - ints, bits);
                continue;
            }
            uses.ints.read &= !(1 << at);
            uses.floats.read |= 1 << at;
            uses.say_float_bits(at, Some(bits));
        }
        return Some(uses);
    }
    let classes = of(Spelled::Unknown);
    let whole = before + of(Spelled::Integer) + 2 * of(Spelled::Wide);
    // What the registers have no room for, two words for a `long double`. A class by value
    // may be in memory whatever is in the registers, and may be any size.
    let past = |more: usize| (whole + more).saturating_sub(ints) + float_count.saturating_sub(floats) + 2 * of(Spelled::LongDouble);
    let words_maybe = if classes > 0 { crate::stack_args::Past::MOST } else { past(maybe_before) };
    let mut uses = Uses { ints: range(whole, maybe_before + 2 * classes, ints), floats: range(float_count, 2 * classes, floats), words: past(0), words_maybe, variadic, ..Uses::default() };
    // A class by value among them may take the registers before.
    if classes == 0 {
        types.iter().filter_map(float_bits).take(floats).enumerate().for_each(|(at, bits)| uses.say_float_bits(at, Some(bits)));
    }
    Some(uses)
}

/// The types of a parameter list, at its top-level commas: a template's own arguments and
/// a function pointer's carry theirs.
fn split_list(list: &str) -> Vec<String> {
    let (mut depth, mut out, mut one) = (0i32, Vec::new(), String::new());
    for c in list.chars() {
        match c {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(std::mem::take(&mut one).trim().to_string());
        } else {
            one.push(c);
        }
    }
    let last = one.trim();
    if !last.is_empty() {
        out.push(last.to_string());
    }
    out
}

/// The names `e` reads, but for those that only say where a load is from: these go to
/// `addressed`, with the distance the instruction adds.
fn reads_of<'e>(e: &'e MicroExpr, read: &mut BTreeSet<&'e str>, addressed: &mut Vec<(&'e str, i128)>) {
    match e {
        MicroExpr::Var(v) => {
            read.insert(v);
        }
        MicroExpr::Load { addr, .. } => place_of(addr, read, addressed),
        _ => crate::typeinfer::expr_children(e).for_each(|c| reads_of(c, read, addressed)),
    }
}

fn place_of<'e>(addr: &'e MicroExpr, read: &mut BTreeSet<&'e str>, addressed: &mut Vec<(&'e str, i128)>) {
    match offset_from(addr) {
        Some(at) => addressed.push(at),
        None => reads_of(addr, read, addressed),
    }
}

/// `v` or `v + k`, as the name and the distance, whichever instruction adds: `lea` wraps
/// what it makes.
fn offset_from(e: &MicroExpr) -> Option<(&str, i128)> {
    use n0xis_arch::BinOp::{Add, Sub};
    match e {
        MicroExpr::Var(v) => Some((v, 0)),
        MicroExpr::AddrOf(made) => offset_from(made),
        MicroExpr::Binary(op @ (Add | Sub), l, r) => match (l.as_ref(), r.as_ref()) {
            (MicroExpr::Var(v), MicroExpr::Const { value, .. }) => Some((v, if *op == Sub { -*value } else { *value })),
            _ => None,
        },
        _ => None,
    }
}

/// Was a value set to `e` not set for an access `off` past it, and from which name could
/// that have been made? It is another register's value, or a small distance from it, and the
/// instruction that reads or writes there adds a distance of its own: from the other register
/// it would have been as short. What such a value is for is what else takes it.
/// `add rdi,8; mov [rdi-8],rax; jmp f` sets `rdi` for `f`.
fn needless_for(e: &MicroExpr, off: i128) -> Option<&str> {
    offset_from(e).filter(|&(_, by)| by == 0 || i8::try_from(by + off).is_ok()).map(|(from, _)| from)
}

/// What is passed in a place whose callee does not read it, where no value can be meant. It
/// prints as a zero that says so: nothing depends on the value, and a call with an empty
/// place, `f(/*not read*/, 2)`, is no C.
pub(crate) const NOT_READ: &str = "not read";

/// What an argument register holds where a call is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nothing that could be meant: what an earlier call left on some path to here.
    Nothing,
    /// What the function was given there, untouched.
    AsItCame,
    /// A value this body put there, which something besides a call reads too, or which an
    /// instruction wrote beside the one it was used for (`div` leaves a remainder).
    Held,
    /// A value this body put there and nothing but a call can read.
    SetForACall,
}

/// The values of one function before propagation, as [`Standing`] asks of them.
pub(crate) struct Values<'b> {
    blocks: &'b [SsaBlock],
    versions: Versions<'b>,
    defs: HashMap<&'b str, Def<'b>>,
    /// What each version was assigned.
    values: HashMap<&'b str, &'b MicroExpr>,
    /// The versions something other than a call's list of registers reads.
    read: BTreeSet<&'b str>,
    /// The calls whose callee is known to read a version: a value set before a branch for
    /// the call on one side stands at the call on the other side too.
    taken: HashMap<String, BTreeSet<(usize, usize)>>,
}

enum Def<'b> {
    Phi(Vec<&'b str>),
    /// What a call left in a register it does not change: put there for that call or for
    /// something before it, and not for the next.
    Kept(&'b str),
    /// Written alone, and beside another register by the same instruction.
    Alone,
    Beside,
    Clobber,
}

fn base(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

fn is_real_call(target: &CallTarget) -> bool {
    !matches!(target, CallTarget::Intrinsic(_))
}

impl<'b> Values<'b> {
    /// `offered` are the versions standing in the argument registers at the calls: what is
    /// computed for one of them is computed for something.
    pub(crate) fn new(cfg: &CfgArtifact, blocks: &'b [SsaBlock], arg_regs: &[&str]) -> Values<'b> {
        let mut writes: BTreeMap<Va, BTreeSet<&str>> = BTreeMap::new();
        for s in blocks.iter().flat_map(|b| &b.stmts) {
            if let MicroStmt::Assign { dst, value } = &s.stmt
                && base(dst) != n0xis_arch::FLAGS_VAR
                && !matches!(value, MicroExpr::Unknown(u) if u == n0xis_arch::CALL_CLOBBER)
                // At the address of the pad's first instruction, and none of its writes.
                && !crate::landing_pad::is_the_unwinders(value)
            {
                writes.entry(s.va).or_default().insert(base(dst));
            }
        }
        let mut defs: HashMap<&str, Def> = HashMap::new();
        let mut reads: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut assigned: HashMap<&str, &MicroExpr> = HashMap::new();
        let mut work: Vec<&str> = Vec::new();
        let mut read: BTreeSet<&str> = BTreeSet::new();
        let mut addressed: Vec<(&str, i128)> = Vec::new();
        // Up to which of `addressed` each statement's are.
        let mut made_at: Vec<(usize, usize, usize)> = Vec::new();
        let mut set_in: HashMap<&str, usize> = HashMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            for p in &b.phis {
                defs.insert(&p.dst, Def::Phi(p.inputs.iter().map(|i| i.value.as_str()).collect()));
            }
            for (si, s) in b.stmts.iter().enumerate() {
                match &s.stmt {
                    MicroStmt::Assign { dst, value } => {
                        let mut vars = BTreeSet::new();
                        reads_of(value, &mut vars, &mut addressed);
                        let def = match value {
                            MicroExpr::Unknown(u) if u == n0xis_arch::CALL_CLOBBER => Def::Clobber,
                            // The unwinder's, in the register of an argument whether or not
                            // a call in the pad passes one.
                            v if crate::landing_pad::is_the_selector(v) => Def::Clobber,
                            // The copy of a register into itself ([`crate::callee::keep_what_callees_leave`]).
                            MicroExpr::Var(v) if base(v) == base(dst) => Def::Kept(v),
                            _ if writes.get(&s.va).is_some_and(|w| w.len() > 1) => Def::Beside,
                            _ => Def::Alone,
                        };
                        defs.insert(dst, def);
                        if arg_regs.contains(&base(dst)) {
                            work.push(dst);
                        }
                        reads.insert(dst, vars);
                        assigned.insert(dst, value);
                        set_in.insert(dst, bi);
                    }
                    MicroStmt::Call { target, args, ret } => {
                        if let Some(r) = ret {
                            defs.insert(r, Def::Beside);
                        }
                        if let CallTarget::Indirect(t) = target {
                            vars_of(t, &mut read);
                        }
                        if !is_real_call(target) {
                            args.iter().for_each(|a| vars_of(a, &mut read));
                        }
                    }
                    MicroStmt::Store { addr, value, .. } => {
                        place_of(addr, &mut read, &mut addressed);
                        reads_of(value, &mut read, &mut addressed);
                    }
                    other => crate::optimize::stmt_read_exprs(other).for_each(|e| reads_of(e, &mut read, &mut addressed)),
                }
                made_at.push((addressed.len(), bi, si));
            }
            if let Some(c) = &b.condition {
                reads_of(c, &mut read, &mut addressed);
            }
            made_at.push((addressed.len(), bi, b.stmts.len()));
        }
        let versions = Versions::of(cfg, blocks);
        // The other register has to hold that value still: `mov rsi,rax; mov rax,[rax];
        // mov [rsi],rdi` keeps in `rsi` what `rax` is about to lose, for the store. One changed
        // in place had it until then. And an address carried over a branch to the access is kept
        // for it, whatever would have been as short: compilers share one that several paths use.
        let had = |v: &str, from: &str, n: usize| {
            let (_, b, at) = made_at[made_at.partition_point(|&(end, ..)| end <= n)];
            if set_in.get(v) != Some(&b) {
                return false;
            }
            base(from) == base(v) || versions.before(b, at, base(from)).as_deref() == Some(from)
        };
        let needless = |v: &str, off: i128, n: usize| arg_regs.contains(&base(v)) && assigned.get(v).and_then(|e| needless_for(e, off)).is_some_and(|from| had(v, from, n));
        read.extend(addressed.iter().enumerate().filter(|&(n, &(v, off))| !needless(v, off, n)).map(|(_, &(v, _))| v));
        // What a value that is itself wanted was made of is read; what a flag nothing
        // tests was made of is not. A join that is read hands that on to what it joins.
        let mut wanted: BTreeSet<&str> = work.iter().copied().collect();
        work.extend(read.iter().copied());
        while let Some(v) = work.pop() {
            let through = match defs.get(v) {
                Some(Def::Phi(inputs)) if read.contains(v) => inputs.as_slice(),
                Some(Def::Kept(from)) if read.contains(v) => std::slice::from_ref(from),
                _ => &[],
            };
            for r in through.iter().copied().chain(reads.get(v).into_iter().flatten().copied()) {
                let new = wanted.insert(r);
                if read.insert(r) || new {
                    work.push(r);
                }
            }
        }
        Values { blocks, versions, defs, values: assigned, read, taken: HashMap::new() }
    }

    /// The version of `reg` the call at statement `at` of block `b` is made over. In a block
    /// the entry does not reach nothing above says what stands there, and the lift's own list
    /// of the registers, renamed with everything else, does: an arm of a jump nothing resolved
    /// passes on what it was entered with, and that printed as an argument nobody knows.
    fn version(&self, b: usize, at: usize, reg: &str) -> Option<String> {
        self.versions.before(b, at, reg).or_else(|| {
            let MicroStmt::Call { args, .. } = &self.blocks.get(b)?.stmts.get(at)?.stmt else { return None };
            args.iter().find_map(|a| match a {
                MicroExpr::Var(v) if base(v) == reg => Some(v.clone()),
                _ => None,
            })
        })
    }

    /// The version of `reg` at statement `at` of block `b`, and what it is.
    pub(crate) fn at(&self, b: usize, at: usize, reg: &str) -> Option<(String, Standing)> {
        let version = self.version(b, at, reg)?;
        let elsewhere = self.taken.get(&version).is_some_and(|by| by.iter().any(|&call| call != (b, at)));
        let standing = match self.standing(&version) {
            Standing::SetForACall if elsewhere => Standing::Held,
            standing => standing,
        };
        Some((version, standing))
    }

    /// Where `reg` at a call holds what an earlier call left there, and nothing reads what
    /// that one left in the integer result register: the call, and its marker over `reg`.
    fn result_left_in(&self, b: usize, at: usize, reg: &str) -> Option<((usize, usize), (usize, usize))> {
        let version = self.version(b, at, reg)?;
        if !matches!(self.defs.get(version.as_str()), Some(Def::Clobber)) {
            return None;
        }
        let (bi, marker) = self.versions.written_at(reg, &version)?;
        let stmts = &self.blocks[bi].stmts;
        let call = stmts[..marker].iter().rposition(|s| s.va == stmts[marker].va && matches!(&s.stmt, MicroStmt::Call { ret: Some(r), .. } if !self.read.contains(r.as_str())))?;
        Some(((bi, call), (bi, marker)))
    }

    /// Note what the call at statement `at` of block `b` reads for certain.
    fn note_taken(&mut self, b: usize, at: usize, uses: &Uses, ints: &[&str], floats: &[&str]) {
        for (float, regs) in [(false, ints), (true, floats)] {
            for (i, reg) in regs.iter().enumerate() {
                if uses.of(float, i) == Read::Yes
                    && let Some(version) = self.version(b, at, reg)
                {
                    self.taken.entry(version).or_default().insert((b, at));
                }
            }
        }
    }

    fn standing(&self, version: &str) -> Standing {
        let mut seen = BTreeSet::new();
        let mut work = vec![version];
        let mut out: Option<Standing> = None;
        let mut kept = false;
        while let Some(v) = work.pop() {
            if !seen.insert(v.to_string()) {
                continue;
            }
            let one = match self.defs.get(v) {
                Some(Def::Phi(inputs)) => {
                    work.extend(inputs.iter().copied());
                    continue;
                }
                Some(Def::Kept(from)) => {
                    kept = true;
                    work.push(from);
                    continue;
                }
                Some(Def::Clobber) => return Standing::Nothing,
                Some(Def::Beside) => Standing::Held,
                Some(Def::Alone) if self.read.contains(v) => Standing::Held,
                Some(Def::Alone) => Standing::SetForACall,
                None if v.ends_with(".0") => Standing::AsItCame,
                // What a register held where a block no branch reaches was entered: from
                // where, and whether for this call, nothing says.
                None => Standing::Held,
            };
            // Of the values paths bring, the least certain speaks for all.
            out = Some(match out {
                None => one,
                Some(have) if have == one => have,
                Some(_) => Standing::Held,
            });
        }
        match out.unwrap_or(Standing::Nothing) {
            Standing::SetForACall if kept => Standing::Held,
            standing => standing,
        }
    }

    /// Whether `version` is the address `place` names ([`Self::place`]).
    fn is_at(&self, version: &str, place: (&str, i128)) -> bool {
        let (name, off) = match self.defs.get_key_value(version) {
            Some((v, _)) => self.place(v, 0),
            None => (version, 0),
        };
        (name, off) == place
    }

    /// Whether `version` is a copy of `of`, whole or in part.
    fn is_made_of(&self, version: &str, of: &str) -> bool {
        let mut e = match self.values.get(version) {
            Some(e) => *e,
            None => return false,
        };
        while let MicroExpr::Cast { expr, .. } = e {
            e = expr;
        }
        matches!(e, MicroExpr::Var(v) if v == of)
    }

    /// The constant `version` was set to.
    fn constant(&self, version: &str) -> Option<i128> {
        self.values.get(version).and_then(|e| match e {
            MicroExpr::Const { value, .. } => Some(*value),
            MicroExpr::Cast { expr, .. } => match expr.as_ref() {
                MicroExpr::Const { value, .. } => Some(*value),
                _ => None,
            },
            _ => None,
        })
    }

    /// How wide a floating-point number `version` is, by what it was set to: a load of so
    /// many bits, what an operation gives, a copy of either.
    fn float_bits(&self, version: &str) -> Option<Reading> {
        let mut version = version;
        for _ in 0..8 {
            match self.values.get(version)? {
                MicroExpr::Var(from) => version = from,
                MicroExpr::Load { bits: bits @ (32 | 64), .. } => return Some(Reading::as_loaded(*bits)),
                MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } => return crate::floats::result_bits(name).map(Reading::said),
                _ => return None,
            }
        }
        None
    }

    /// `version` through the copies it was made by, as a value nothing copied and a distance.
    fn place(&self, version: &'b str, off: i128) -> (&'b str, i128) {
        let mut at = (version, off);
        for _ in 0..16 {
            match self.values.get(at.0).and_then(|e| offset_from(e)) {
                Some((v, by)) => at = (v, at.1 + by),
                None => break,
            }
        }
        at
    }

    /// Where the word `e` is, if it was loaded.
    fn loaded_from(&self, e: &'b MicroExpr) -> Option<(&'b str, i128)> {
        let e = match e {
            MicroExpr::Var(v) => {
                let (from, 0) = self.place(v, 0) else { return None };
                *self.values.get(from)?
            }
            e => e,
        };
        match e {
            MicroExpr::Load { addr, .. } => offset_from(addr).map(|(v, off)| self.place(v, off)),
            _ => None,
        }
    }

    /// The object whose method a call through `target` runs: `target` is an entry of a
    /// table, and the table's address is the first word of that object. A pointer kept in
    /// the object itself is no method, and says nothing of what it is given.
    fn object_of_the_method(&self, target: &'b MicroExpr) -> Option<(&'b str, i128)> {
        let (table, _) = self.loaded_from(target)?;
        match self.values.get(table)? {
            MicroExpr::Load { addr, .. } => offset_from(addr).map(|(v, off)| self.place(v, off)),
            _ => None,
        }
    }

    /// Whether `version` was made to compute where a call through `target` goes: it is the
    /// pointer called, or an address in the image the pointer was read from. The object a
    /// method is found through is neither: `obj->table->f(obj)` passes it too. Nor is one
    /// the pointer itself was kept in: `obj->f(obj)` was printed as given nothing.
    fn makes_the_target(&self, version: &str, target: &'b MicroExpr) -> bool {
        if matches!(target, MicroExpr::Var(v) if v == version) {
            return true;
        }
        if self.constant(version).is_none() && !matches!(self.defs.get(version), Some(Def::Alone | Def::Beside)) {
            return false;
        }
        let kept_in = |e: &MicroExpr| matches!(e, MicroExpr::Load { addr, .. } if offset_from(addr).is_some_and(|(v, _)| v == version));
        if kept_in(target) && self.constant(version).is_none() {
            return false;
        }
        let mut direct = BTreeSet::new();
        vars_of(target, &mut direct);
        if direct.contains(version) {
            return true;
        }
        let mut seen = direct.clone();
        let mut work: Vec<&str> = direct.into_iter().collect();
        while let Some(v) = work.pop() {
            let mut vars = BTreeSet::new();
            self.values.get(v).into_iter().for_each(|e| vars_of(e, &mut vars));
            work.extend(vars.into_iter().filter(|r| seen.insert(r)));
        }
        seen.contains(version) && self.constant(version).is_some()
    }
}

/// The name an argument that is only possible goes by in the list of a call: an intrinsic
/// over its value, so that the value keeps its name and its place in the body, printed in
/// a comment and told from what is certain by everything that reads the list.
pub(crate) const POSSIBLE: &str = "__maybe_in_";

fn possible(place: &str, value: MicroExpr) -> MicroExpr {
    MicroExpr::Call { target: CallTarget::Intrinsic(format!("{POSSIBLE}{place}")), args: vec![value] }
}

/// The register a possible argument stands in, and its value.
pub(crate) fn as_possible(e: &MicroExpr) -> Option<(&str, &MicroExpr)> {
    match e {
        MicroExpr::Call { target: CallTarget::Intrinsic(name), args } => name.strip_prefix(POSSIBLE).zip(args.first()),
        _ => None,
    }
}

/// Give every call in `blocks` (SSA, before propagation) what it passes. `own` is what the
/// function in hand takes itself: an entry value it does not take is nobody's argument.
/// `settled` are the calls something else already gave their arguments, by block and
/// statement.
///
/// Before propagation and not at print, so that a value set for no one is dropped with
/// what computed it, a value used once is written where it is used, and every reader of
/// the blocks sees one list.
///
/// A store that put an argument on the stack, and that nothing else can read, is the
/// argument and no statement of its own.
pub(crate) fn give_calls_their_arguments(ctx: &Ctx, cfg: &CfgArtifact, blocks: &mut [SsaBlock], flow: &RawFlow, own: &Uses, settled: &BTreeSet<(usize, usize)>) {
    let ints = abi_arg_regs(ctx);
    if ints.is_empty() {
        return;
    }
    let floats = crate::ir::float_arg_registers(ctx);
    let all: Vec<&str> = ints.iter().chain(floats).copied().collect();
    let raw = blocks.to_vec();
    let mut values = Values::new(cfg, &raw, &all);
    let id = crate::typeinfer::ctx_identity(ctx);
    let mut calls = Vec::new();
    for (bi, b) in raw.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let MicroStmt::Call { target, .. } = &s.stmt else { continue };
            if !is_real_call(target) || settled.contains(&(bi, si)) {
                continue;
            }
            let callee = callee_of(ctx, cfg, target);
            let uses = crate::callee::uses_of(ctx, id.as_deref(), callee, crate::callee::depth(&id));
            values.note_taken(bi, si, &uses, &ints, floats);
            calls.push((bi, si, target, callee, uses));
        }
    }
    // A result known to be floating is the vector register's, also where it is returned as it
    // is: the lift has every call and every `ret` name the integer one.
    let mut returned_in: HashMap<&str, &str> = HashMap::new();
    let given = |target: &CallTarget| crate::callee::float_result(ctx, cfg, target).is_some();
    // Where the integer register holds something else at the `ret`, the check of the stack's
    // guard or what a number was made from, the result is what stands in the floating one.
    let passed = !flow.returns.floats.calls.is_empty() && crate::callee::passes_on_a_float(ctx, cfg, flow).is_some();
    let floating: Vec<(usize, usize)> = calls.iter().filter(|(_, _, target, ..)| given(target)).map(|&(bi, si, ..)| (bi, si)).collect();
    if let (false, Some(float)) = (floating.is_empty(), crate::ir::float_return_registers(ctx).0) {
        let returned = |s: &MicroStmt| matches!(s, MicroStmt::Return(Some(MicroExpr::Var(_))));
        let mut read: BTreeSet<&str> = BTreeSet::new();
        for b in &raw {
            b.stmts.iter().filter(|s| !returned(&s.stmt) && crate::callee::call_target_of(&s.stmt).is_none()).flat_map(|s| crate::optimize::stmt_read_exprs(&s.stmt)).chain(&b.condition).for_each(|e| vars_of(e, &mut read));
        }
        // A merge of the integer one may be what is returned; past a floating result it is read
        // only where something reads what it makes.
        let mut merges: Vec<&crate::ssa::Phi> = raw.iter().flat_map(|b| &b.phis).collect();
        loop {
            let (now, later): (Vec<_>, Vec<_>) = merges.into_iter().partition(|p| !passed || read.contains(p.dst.as_str()));
            merges = later;
            if now.is_empty() {
                break;
            }
            read.extend(now.iter().flat_map(|p| &p.inputs).map(|i| i.value.as_str()));
        }
        for (bi, si) in floating {
            let MicroStmt::Call { ret: Some(whole), .. } = &raw[bi].stmts[si].stmt else { continue };
            let left = |s: &crate::ssa::SsaStmt| s.va == raw[bi].stmts[si].va && matches!(&s.stmt, MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } if u == n0xis_arch::CALL_CLOBBER && base(dst) == float);
            let Some(marker) = (si..raw[bi].stmts.len()).find(|&i| left(&raw[bi].stmts[i])).filter(|_| !read.contains(whole.as_str())) else { continue };
            let MicroStmt::Assign { dst: float, .. } = &raw[bi].stmts[marker].stmt else { continue };
            name_result(blocks, bi, (si, marker), whole, float);
            returned_in.insert(whole, float);
        }
    }
    // `f(g(x))` of two that work in floating point: nothing between the calls reads the
    // register, so it is the second that says the first gives its result there.
    for &(bi, si, _, _, uses) in &calls {
        if uses.of(true, 0) == Read::Yes
            && let Some((call, marker)) = floats.first().and_then(|reg| values.result_left_in(bi, si, reg))
            && let Some(MicroStmt::Assign { dst: float, .. }) = raw[marker.0].stmts.get(marker.1).map(|s| &s.stmt)
            && let MicroStmt::Call { ret: Some(whole), .. } = &raw[call.0].stmts[call.1].stmt
        {
            name_result(blocks, call.0, (call.1, marker.1), whole, float);
            returned_in.insert(whole, float);
        }
    }
    // What is returned of a result follows it.
    for s in blocks.iter_mut().flat_map(|b| &mut b.stmts).filter(|_| !returned_in.is_empty()) {
        if let MicroStmt::Return(Some(MicroExpr::Var(v))) = &mut s.stmt
            && let Some(float) = returned_in.get(v.as_str())
        {
            *v = float.to_string();
        }
    }
    if passed {
        for at in &flow.float_at_ret {
            if let Some(MicroStmt::Return(Some(e @ MicroExpr::Var(_)))) = blocks[at.block].stmts.last_mut().map(|s| &mut s.stmt)
                && raw[at.block].terminator != "tail-call"
            {
                *e = MicroExpr::Var(at.version.clone());
            }
        }
    }
    let mut outgoing = Outgoing::new(ctx, cfg, &raw, flow, &values);
    for (bi, si, target, callee, uses) in calls {
        let words = outgoing.as_mut().map(|o| o.given_at(bi, si, &uses)).unwrap_or_default();
        let call = AtCall { ctx, values: &values, ints: &ints, floats, own, at: (bi, si), target, uses, words };
        let given = match callee {
            Callee::Library(p) => call.by_prototype(p),
            _ => call.by_registers(),
        };
        if let MicroStmt::Call { args, .. } = &mut blocks[bi].stmts[si].stmt {
            *args = given;
        }
    }
    for (bi, si) in outgoing.map(|o| o.only_arguments(blocks)).unwrap_or_default() {
        blocks[bi].stmts[si].stmt = MicroStmt::Nop;
    }
}

/// The call at statement `call` of block `b` gives its result in `float` and not in `whole`,
/// which the statement at `marker` then leaves undefined.
fn name_result(blocks: &mut [SsaBlock], b: usize, (call, marker): (usize, usize), whole: &str, float: &str) {
    if let MicroStmt::Call { ret, .. } = &mut blocks[b].stmts[call].stmt {
        *ret = Some(float.to_string());
    }
    if let MicroStmt::Assign { dst, .. } = &mut blocks[b].stmts[marker].stmt {
        *dst = whole.to_string();
    }
}

/// What stands in one word of the stack where a call is made.
#[derive(Clone, Debug)]
struct Word {
    value: MicroExpr,
    /// The store that put it there for this call alone: after the call before it, to a
    /// place nothing here loads from or points to.
    set_for_this_call: bool,
}

/// The words of the stack each call is made over ([`crate::stack_args::Past`]).
struct Outgoing<'a, 'b> {
    ctx: &'a Ctx<'a>,
    past: crate::stack_args::Past,
    sp: &'static str,
    blocks: &'b [SsaBlock],
    flow: &'a RawFlow,
    values: &'a Values<'b>,
    leaves: Vec<bool>,
    /// What a place is carried through, read once: a function that realigns its stack or
    /// loses it at a landing pad asks for a root at each call it makes from there.
    moves: std::cell::OnceCell<crate::ssa::Moves<'b>>,
    /// What is loaded and stored, but for what only [`Outgoing::takes_away`] loads, and the
    /// versions that point somewhere: the same whatever the frame is placed from.
    accesses: std::cell::OnceCell<crate::stack_args::Accesses<'b>>,
    pointers: std::cell::OnceCell<HashSet<&'b str>>,
    /// The frame placed from the stack pointer at entry, and from what a realignment left
    /// it at (`and rsp,-32`), past which the offset from entry is lost and a call's
    /// arguments are still a constant away. By the version they are placed from.
    frames: HashMap<String, Placed>,
    /// The stores that became arguments, with the frame and the offset each is at, and the
    /// words read out of the frame instead.
    became: Vec<((usize, usize), String, i128)>,
    read_back: BTreeSet<(String, i128)>,
}

struct Placed {
    at: crate::ssa::Frame,
    /// But for what only [`Outgoing::takes_away`] loads.
    loaded: BTreeSet<i128>,
    stored: BTreeSet<i128>,
    pointed: BTreeSet<i128>,
}

impl<'a, 'b> Outgoing<'a, 'b> {
    fn new(ctx: &'a Ctx<'a>, cfg: &CfgArtifact, blocks: &'b [SsaBlock], flow: &'a RawFlow, values: &'a Values<'b>) -> Option<Outgoing<'a, 'b>> {
        let past = crate::stack_args::Past::of(ctx)?;
        let sp = ctx.arch.stack_pointer()?;
        let leaves = (0..blocks.len()).map(|i| cfg.blocks.get(i).is_some_and(|b| b.terminator == "tail-call")).collect();
        Some(Outgoing { ctx, past, sp, blocks, flow, values, leaves, moves: std::cell::OnceCell::new(), accesses: std::cell::OnceCell::new(), pointers: std::cell::OnceCell::new(), frames: HashMap::new(), became: Vec::new(), read_back: BTreeSet::new() })
    }

    /// The version the stack pointer at `version` is placed from.
    fn placed(&mut self, version: &str) -> String {
        let word_bytes = self.ctx.arch.pointer_size();
        let (blocks, sp, values) = (self.blocks, self.sp, self.values);
        let moves = self.moves.get_or_init(|| crate::ssa::Moves::of(blocks, word_bytes));
        let accesses = self.accesses.get_or_init(|| crate::stack_args::Accesses::of(blocks, word_bytes, &|s| Self::takes_away(s).is_none_or(|(dst, _)| values.read.contains(dst))));
        let pointers = self.pointers.get_or_init(|| crate::ssa::pointers(blocks, sp));
        let place = |at: crate::ssa::Frame| Placed { loaded: accesses.loaded(&at), stored: accesses.stored(&at), pointed: at.placed().filter(|(v, _)| pointers.contains(v)).map(|(_, off)| off).collect(), at };
        let entry = format!("{sp}.0");
        let from_entry = self.frames.entry(entry.clone()).or_insert_with(|| place(moves.offsets_from(&entry)));
        if from_entry.at.get(version).is_some() {
            return entry;
        }
        let root = moves.root(version).to_string();
        self.frames.entry(root.clone()).or_insert_with(|| place(moves.offsets_from(&root)));
        root
    }

    /// The words the call at statement `si` of block `bi` is made over: those its callee
    /// takes, and past them those set for it.
    fn given_at(&mut self, bi: usize, si: usize, uses: &Uses) -> Vec<Word> {
        let Some(version) = self.values.versions.before(bi, si, self.sp) else { return Vec::new() };
        let root = self.placed(&version);
        let from_entry = root == format!("{}.0", self.sp);
        let placed = &self.frames[&root];
        let Some(call_sp) = placed.at.get(&version) else { return Vec::new() };
        let last = !self.blocks[bi].stmts[si + 1..].iter().any(|s| crate::callee::call_target_of(&s.stmt).is_some());
        let tail = self.leaves[bi] && last && from_entry && call_sp == 0;
        let mut out = Vec::new();
        for k in 0..crate::stack_args::Past::MOST {
            let at = self.past.at_call(call_sp, tail, k);
            let elsewhere = |offsets: &BTreeSet<i128>| self.past.holds(offsets, at);
            let put = stored_before(&self.blocks[bi], si, &placed.at, at);
            let only_this = !tail && !elsewhere(&placed.loaded) && !elsewhere(&placed.pointed);
            let taken = uses.of_word(k) == Read::Yes;
            // `push rbx` at the top keeps the caller's register, and what a call is given
            // would lie under it.
            let keeps = matches!(&put, Some((_, MicroExpr::Var(v))) if self.flow.saved.contains(v));
            if !taken && (keeps || !(only_this && put.is_some() && uses.of_word(k) == Read::Unknown)) {
                break;
            }
            let word = match put {
                // A value that is itself a load is what stood there when it was stored. Of
                // the word it is read back, which is for the memory rules to follow.
                Some((store, value)) if !reads_memory(&value) => {
                    if only_this && taken {
                        self.became.push(((bi, store), root.clone(), at));
                    }
                    Word { value, set_for_this_call: only_this }
                }
                _ if tail && self.past.untouched(self.flow, k) => Word { value: MicroExpr::Var(self.past.entry(k)), set_for_this_call: false },
                _ if elsewhere(&placed.stored) || elsewhere(&placed.pointed) => {
                    self.read_back.insert((root.clone(), at));
                    let bits = uses.word_bits(k).or_else(|| widest_store(self.blocks, &placed.at, at)).unwrap_or(self.past.bits());
                    let addr = match at - call_sp {
                        0 => MicroExpr::Var(version.clone()),
                        off => MicroExpr::Binary(n0xis_arch::BinOp::Add, Box::new(MicroExpr::Var(version.clone())), Box::new(MicroExpr::Const { value: off, bits: self.past.bits() })),
                    };
                    Word { value: MicroExpr::load(addr, bits, false), set_for_this_call: put.is_some() && only_this }
                }
                _ => Word { value: MicroExpr::Unknown(format!("stack argument {}", self.past.regs + k)), set_for_this_call: false },
            };
            out.push(word);
        }
        out
    }

    /// `pop rcx` after a call takes a word off the stack, and into a register nothing reads.
    /// What it loads, and where from.
    fn takes_away(s: &MicroStmt) -> Option<(&str, &MicroExpr)> {
        match s {
            MicroStmt::Assign { dst, value: MicroExpr::Load { addr, .. } } => Some((dst, addr)),
            _ => None,
        }
    }

    /// The stores that are arguments and nothing else, once every call in `given` has what it
    /// passes, and the loads that only take them away.
    fn only_arguments(self, given: &[SsaBlock]) -> Vec<(usize, usize)> {
        if self.became.is_empty() {
            return Vec::new();
        }
        let mut used: BTreeSet<&str> = BTreeSet::new();
        for b in given {
            used.extend(b.phis.iter().flat_map(|p| &p.inputs).map(|i| i.value.as_str()));
            b.stmts.iter().flat_map(|s| crate::optimize::stmt_read_exprs(&s.stmt)).chain(&b.condition).for_each(|e| vars_of(e, &mut used));
        }
        let loads: Vec<((usize, usize), &str, &MicroExpr)> = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(bi, b)| b.stmts.iter().enumerate().filter_map(move |(si, s)| Self::takes_away(&s.stmt).map(|(dst, addr)| ((bi, si), dst, addr))))
            .collect();
        let mut out = Vec::new();
        for (store, root, at) in &self.became {
            let placed = &self.frames[root];
            let away: Vec<_> = loads.iter().filter(|(_, _, addr)| placed.at.offset_of(addr) == Some(*at)).collect();
            if !self.read_back.contains(&(root.clone(), *at)) && away.iter().all(|(_, dst, _)| !used.contains(dst)) {
                out.push(*store);
                out.extend(away.iter().map(|(load, _, _)| *load));
            }
        }
        out
    }
}

/// The last store to the word at `want` before statement `at` of `block`, and what it put
/// there. None past a call: a callee owns its arguments and may have changed them.
fn stored_before(block: &SsaBlock, at: usize, frame: &crate::ssa::Frame, want: i128) -> Option<(usize, MicroExpr)> {
    for (i, s) in block.stmts[..at].iter().enumerate().rev() {
        match &s.stmt {
            MicroStmt::Store { addr, value, bits } if *bits <= 64 && frame.offset_of(addr) == Some(want) => return Some((i, value.clone())),
            // Over a part of it, or over it and the next.
            MicroStmt::Store { addr, bits, .. } if frame.offset_of(addr).is_some_and(|off| off < want + 8 && want < off + i128::from(*bits) / 8) => return None,
            s if crate::callee::call_target_of(s).is_some() => return None,
            _ => {}
        }
    }
    None
}

/// How wide the word at `want` is stored anywhere here.
fn widest_store(blocks: &[SsaBlock], frame: &crate::ssa::Frame, want: i128) -> Option<n0xis_arch::Bits> {
    let bits = blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| match &s.stmt {
        MicroStmt::Store { addr, bits, .. } if frame.offset_of(addr) == Some(want) => Some(*bits),
        _ => None,
    });
    bits.max().filter(|b| *b <= 64)
}

fn reads_memory(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Load { .. } | MicroExpr::Call { .. } | MicroExpr::Unknown(_)) || crate::typeinfer::expr_children(e).any(reads_memory)
}

/// One call, and what is asked to say what it passes.
struct AtCall<'a, 'b> {
    ctx: &'a Ctx<'a>,
    values: &'a Values<'b>,
    ints: &'a [&'a str],
    floats: &'a [&'a str],
    own: &'a Uses,
    at: (usize, usize),
    target: &'b CallTarget,
    uses: Uses,
    /// The words of the stack it is made over: [`Outgoing::given_at`].
    words: Vec<Word>,
}

impl AtCall<'_, '_> {
    fn register(&self, float: bool, at: usize) -> Option<&str> {
        if float { self.floats.get(at).copied() } else { self.ints.get(at).copied() }
    }

    /// The version in that register and what it is.
    fn holds(&self, float: bool, at: usize) -> Option<(String, Standing)> {
        self.values.at(self.at.0, self.at.1, self.register(float, at)?)
    }

    fn standing(&self, float: bool, at: usize) -> Standing {
        self.holds(float, at).map_or(Standing::Nothing, |(_, s)| s)
    }

    fn value(&self, float: bool, at: usize) -> MicroExpr {
        let value = self.holds(float, at).map_or_else(|| MicroExpr::Unknown("argument".into()), |(v, _)| MicroExpr::Var(v));
        match self.register(float, at) {
            reg if float => crate::floats::passed_as(value, self.float_bits(at), reg.filter(|_| self.uses.of(true, at) == Read::Unknown)),
            _ => value,
        }
    }

    /// How wide the callee takes it. A `float` past the named parameters of a variadic
    /// function is passed as a `double`.
    fn float_bits(&self, at: usize) -> Option<Reading> {
        let of = self.uses.of(true, at);
        let unnamed = self.uses.variadic && of != Read::Yes;
        // One it takes with no width known prints as a `double` in its own line, and does here.
        let as_its_line = unnamed || matches!(of, Read::Yes | Read::Declared);
        self.uses.float_bits(at).or(as_its_line.then_some(64)).map(Reading::said).or_else(|| self.values.float_bits(&self.holds(true, at)?.0))
    }

    /// Whether what stands there could have been passed: a value of this body, or one it
    /// was given and takes.
    fn could_be(&self, float: bool, at: usize) -> bool {
        match self.standing(float, at) {
            Standing::Nothing => false,
            Standing::AsItCame => self.own.of(float, at) == Read::Yes,
            Standing::Held | Standing::SetForACall => true,
        }
    }

    /// Whether the call certainly passes that register: its callee reads it, or does not
    /// say and the register was set for a call and nothing else reads it.
    fn certain(&self, float: bool, at: usize) -> bool {
        match self.uses.of(float, at) {
            Read::Yes => true,
            // What the caller set for something else too is not vouched for by a name: a
            // compiler that sees every caller drops an argument and leaves the name.
            // One whose body was not read whole is not that.
            // One that stands as it came is passed where this function takes it.
            Read::Declared => match self.standing(float, at) {
                Standing::SetForACall => true,
                Standing::AsItCame => self.own.of(float, at) == Read::Yes,
                Standing::Held => self.uses.may_read(float, at),
                Standing::Nothing => false,
            },
            Read::No => false,
            Read::Unknown => self.standing(float, at) == Standing::SetForACall || float && self.counted_vectors().is_some_and(|n| at < n) || !float && self.this() == Some(at),
        }
    }

    /// The register that holds the object a method is called on, where the call finds the
    /// method through it. That is the first argument, or the second after the address of a
    /// large result.
    fn this(&self) -> Option<usize> {
        let CallTarget::Indirect(target) = self.target else { return None };
        let object = self.values.object_of_the_method(target)?;
        (0..2).find(|&at| self.holds(false, at).is_some_and(|(v, standing)| standing != Standing::Nothing && self.values.is_at(&v, object)))
    }

    /// How many vector registers a System V call to a variadic function says it uses: the
    /// caller puts the count in `al`.
    fn counted_vectors(&self) -> Option<usize> {
        if !self.uses.variadic || crate::ir::float_args_share_position(self.ctx) {
            return None;
        }
        let al = crate::ir::abi_return_register(self.ctx)?;
        let (version, _) = self.values.at(self.at.0, self.at.1, &al)?;
        usize::try_from(self.values.constant(&version)?).ok().filter(|n| *n <= self.floats.len())
    }

    /// A position below one that is passed, which its callee does not read or does not say
    /// it reads. It was passed: a convention fills its registers in order. What stands
    /// there is what was passed. Where nothing does, a callee that does not read the place
    /// is given [`NOT_READ`], and one that does not say is given what is there: a register an
    /// earlier call left.
    fn below(&self, float: bool, at: usize) -> MicroExpr {
        let unknown = matches!(self.uses.of(float, at), Read::Unknown | Read::Declared);
        if self.could_be(float, at) || unknown && self.standing(float, at) == Standing::AsItCame {
            self.value(float, at)
        } else {
            MicroExpr::Unknown(if unknown { n0xis_arch::CALL_CLOBBER } else { NOT_READ }.into())
        }
    }

    fn by_prototype(&self, p: Prototype) -> Vec<MicroExpr> {
        let slots = slots_of(self.ctx, p);
        let mut out: Vec<MicroExpr> = slots
            .iter()
            .enumerate()
            .map(|(at, slot)| match *slot {
                Slot::Int(i) => self.value(false, i),
                Slot::Float(i) => self.value(true, i),
                Slot::Stack(k) => self.word(k).unwrap_or_else(|| MicroExpr::Unknown(format!("stack argument {at}"))),
            })
            .collect();
        if p.variadic() {
            let named = |float: bool| slots.iter().filter_map(|s| match *s { Slot::Int(i) if !float => Some(i + 1), Slot::Float(i) if float => Some(i + 1), _ => None }).max().unwrap_or(0);
            let shared = crate::ir::float_args_share_position(self.ctx);
            let from = if shared { (slots.len(), slots.len()) } else { (named(false), named(true)) };
            out.extend(self.unsaid(from, slots.iter().filter(|s| matches!(s, Slot::Stack(_))).count()));
        }
        out
    }

    fn by_registers(&self) -> Vec<MicroExpr> {
        self.unsaid((0, 0), 0)
    }

    /// The value in word `k` of the stack.
    fn word(&self, k: usize) -> Option<MicroExpr> {
        let by_value = |w: &Word| match &w.value {
            MicroExpr::Var(v) if v.starts_with("xmm") => self.values.float_bits(v),
            _ => None,
        };
        self.words.get(k).map(|w| crate::floats::passed_as(w.value.clone(), self.uses.word_bits(k).map(Reading::said).or_else(|| by_value(w)), None))
    }

    /// How many words of the stack the call certainly passes: the ones its callee takes,
    /// and where it does not say, those set for this call alone, once the registers they
    /// come after are full. Below that such a word is a local nothing reads, or a
    /// structure passed by value.
    fn certain_words(&self) -> usize {
        let taken = (0..self.words.len()).take_while(|&k| self.uses.of_word(k) == Read::Yes).count();
        let set = (taken..self.words.len()).take_while(|&k| self.words[k].set_for_this_call).count();
        let full = |float: bool| {
            let regs = if float { self.floats } else { self.ints };
            !regs.is_empty() && (0..regs.len()).all(|i| self.certain(float, i))
        };
        let after_full = match crate::ir::float_args_share_position(self.ctx) {
            true => (0..self.ints.len()).all(|i| self.could_be(false, i) || self.could_be(true, i)),
            false => full(false) || full(true),
        };
        if taken > 0 || after_full { taken + set } else { 0 }
    }

    /// The registers from `from` (of the integer file, of the floating one) and the words
    /// of the stack from `from_word` that the call certainly passes, in order, and after
    /// them the ones it may pass.
    fn unsaid(&self, from: (usize, usize), from_word: usize) -> Vec<MicroExpr> {
        let mut out = Vec::new();
        let words = self.certain_words();
        let mut taken: BTreeSet<(bool, usize)> = BTreeSet::new();
        if crate::ir::float_args_share_position(self.ctx) {
            let count = self.ints.len();
            let end = (from.0..count).filter(|&i| self.certain(false, i) || self.certain(true, i)).max().map_or(from.0, |i| i + 1);
            // The fifth argument is on the stack, after four in registers.
            let end = if words > from_word { count.max(from.0) } else { end };
            for i in from.0..end {
                let float = self.which_file(i);
                match float {
                    Some(float) => {
                        // A variadic call passes a `double` in both.
                        taken.extend([(false, i), (true, i)]);
                        out.push(if self.certain(float, i) { self.value(float, i) } else { self.below(float, i) });
                    }
                    None => out.push(MicroExpr::Unknown("not known".into())),
                }
            }
        } else {
            for (float, from, regs) in [(false, from.0, self.ints), (true, from.1, self.floats)] {
                let end = (from..regs.len()).filter(|&i| self.certain(float, i)).max().map_or(from, |i| i + 1);
                for i in from..end {
                    taken.insert((float, i));
                    out.push(if self.certain(float, i) { self.value(float, i) } else { self.below(float, i) });
                }
            }
        }
        out.extend((from_word..words).filter_map(|k| self.word(k)));
        for (float, from, regs) in [(false, from.0, self.ints), (true, from.1, self.floats)] {
            for (i, reg) in regs.iter().enumerate().skip(from) {
                if taken.contains(&(float, i)) || !matches!(self.uses.of(float, i), Read::Unknown | Read::Declared) || !self.could_be(float, i) {
                    continue;
                }
                let Some((version, _)) = self.holds(float, i) else { continue };
                if !matches!(self.target, CallTarget::Indirect(t) if self.values.makes_the_target(&version, t)) {
                    out.push(possible(reg, MicroExpr::Var(version)));
                }
            }
        }
        for (k, word) in self.words.iter().enumerate().skip(from_word.max(words)) {
            out.push(possible(&format!("stack word {k}"), word.value.clone()));
        }
        out
    }

    /// On a convention where a position is one register of either file, which it is at `i`,
    /// as far as that is known: `Some(true)` for the floating one.
    fn which_file(&self, i: usize) -> Option<bool> {
        let read = |float| self.uses.of(float, i) == Read::Yes;
        let set = |float| self.certain(float, i);
        let could = |float| self.could_be(float, i);
        if read(true) || read(false) {
            return Some(read(true));
        }
        // Both are set only for a callee that is variadic, or that nothing declares: it is
        // given a `double` in the two registers of its position.
        if set(false) && set(true) || set(false) && self.holds(false, i).zip(self.holds(true, i)).is_some_and(|((int, _), (float, _))| self.values.is_made_of(&int, &float)) {
            return Some(true);
        }
        match ((set(false), set(true)), (could(false), could(true))) {
            ((true, false), _) => Some(false),
            ((false, true), _) => Some(true),
            ((false, false), (_, false)) => Some(false),
            ((false, false), (false, true)) => Some(true),
            _ => None,
        }
    }
}

fn vars_of<'e>(e: &'e MicroExpr, out: &mut BTreeSet<&'e str>) {
    if let MicroExpr::Var(v) = e {
        out.insert(v);
    }
    crate::typeinfer::expr_children(e).for_each(|c| vars_of(c, out));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Pass;
    use n0xis_arch::X64;
    use n0xis_sources::{MemorySource, Snapshot, SourceError};

    /// Nothing to read, on the convention named.
    struct Convention(Snapshot, &'static str);
    impl MemorySource for Convention {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, SourceError> {
            self.0.read(va, len)
        }
        fn abi_name(&self) -> &'static str {
            self.1
        }
        fn contains(&self, va: Va) -> bool {
            self.0.contains(va)
        }
        fn identity(&self) -> Option<n0xis_sources::SourceId> {
            self.0.identity()
        }
        fn label(&self) -> String {
            self.0.label()
        }
    }

    fn convention(abi: &'static str) -> Convention {
        Convention(Snapshot::builder().region(Va(0x1000), vec![0xc3]).build(), abi)
    }

    pub(crate) const F: u64 = 0x1000;
    const G: u64 = 0x1100;

    /// `strtol` built for one year of the language is `__isoc23_strtol`, and glibc's headers
    /// declare both by one line. No table has the longer name, and its three arguments
    /// printed as only possible.
    #[test]
    fn a_name_for_a_year_of_the_language_has_the_plain_ones_prototype() {
        let (linux, windows, arch) = (convention("sysv"), convention("win64"), X64::new());
        let of = |source: &Convention, name: &str| crate::prototypes::imported(&Ctx::new(source, &arch), name);
        for (name, plain) in [("__isoc23_strtol", "strtol"), ("__isoc23_strtoull", "strtoull"), ("__isoc99_sscanf", "sscanf"), ("__isoc23_vfscanf", "vfscanf")] {
            let line = of(&linux, &format!("libc.so.6!{plain}")).expect("a function of the table");
            assert_eq!(of(&linux, &format!("libc.so.6!{name}")), Some(line), "{name} is {plain}");
            assert_eq!(of(&windows, &format!("libc.so.6!{name}")), None, "{name} is no name of the other system");
        }
        for name in ["libc.so.6!__isoc23_", "libc.so.6!__isoc23_no_such_function", "libc.so.6!isoc23_strtol", "libother.so.1!__isoc23_strtol"] {
            assert_eq!(of(&linux, name), None, "{name}");
        }
    }

    /// `f` at `F` and what it calls at `G`, and the function at `va` as it prints.
    pub(crate) fn printed(abi: &'static str, f: &[u8], g: &[u8], va: u64) -> crate::PseudoFunction {
        printed_with(abi, f, g, va, None)
    }

    /// `G` under a name.
    struct Named(&'static str);
    impl n0xis_sources::SymbolProvider for Named {
        // What is known of a callee is kept by this, and other names give another answer.
        fn symbol_fingerprint(&self) -> String {
            self.0.into()
        }
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }
        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }
        fn symbol_at(&self, va: Va) -> Option<n0xis_contracts::Symbol> {
            use n0xis_contracts::SymKind;
            let (module, name, kind) = self.0.split_once('!').map_or(("", self.0, SymKind::Function), |(m, n)| (m, n, SymKind::Import));
            (va.0 == G).then(|| n0xis_contracts::Symbol { va, module: module.into(), name: name.into(), kind })
        }
    }

    fn printed_with(abi: &'static str, f: &[u8], g: &[u8], va: u64, name: Option<&'static str>) -> crate::PseudoFunction {
        printed_by(&X64::new(), abi, f, g, va, name)
    }

    fn printed_by(arch: &X64, abi: &'static str, f: &[u8], g: &[u8], va: u64, name: Option<&'static str>) -> crate::PseudoFunction {
        let mut bytes = vec![0xcc; 0x200];
        bytes[..f.len()].copy_from_slice(f);
        bytes[0x100..0x100 + g.len()].copy_from_slice(g);
        let source = Convention(Snapshot::builder().region(Va(F), bytes).build(), abi);
        let named = Named(name.unwrap_or_default());
        let ctx = Ctx::new(&source, arch);
        let ctx = if name.is_some() { ctx.with_symbols(&named) } else { ctx };
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(va), 0x100)).unwrap();
        let input = crate::DecompInput { cfg, style: crate::DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        crate::DecompPass.run(&ctx, input).unwrap()
    }

    fn call_g(code: &mut Vec<u8>) {
        code.push(0xe8);
        code.extend((G as i32 - (F as i32 + code.len() as i32 + 4)).to_le_bytes());
    }

    /// `mov rax,[rsp+8]; add rax,[rsp+0x10]; ret` takes two words over the return address,
    /// after the six in registers, which it may have and does not read: neither showed.
    /// `push 8; push 7; call` gives it them, and the pushes are no writes to a local.
    #[test]
    fn words_past_the_registers_are_parameters_and_arguments() {
        let g = [0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x03, 0x44, 0x24, 0x10, 0xc3];
        let callee = printed("sysv", &[0xc3], &g, G);
        assert!(callee.signature.contains("(uint64_t arg6, uint64_t arg7)"), "{}", callee.signature);
        assert!(callee.pseudo.join("\n").contains("return (arg6 + arg7);"), "{}", callee.pseudo.join("\n"));
        let mut f = vec![0x6a, 0x08, 0x6a, 0x07];
        call_g(&mut f);
        f.extend([0x48, 0x83, 0xc4, 0x10, 0xc3]);
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(0x7, 0x8)") && !text.contains("local_"), "{text}");
    }

    /// Win64 has four words of home space under the fifth argument, and a fifth argument
    /// means there are four before it.
    #[test]
    fn the_fifth_argument_on_win64_is_past_the_home_space() {
        let g = [0x48, 0x8b, 0x44, 0x24, 0x28, 0xc3]; // mov rax,[rsp+0x28]; ret
        let callee = printed("win64", &[0xc3], &g, G);
        assert!(callee.signature.contains("(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9, uint64_t arg4)"), "{}", callee.signature);
        // sub rsp,0x28; mov qword [rsp+0x20],5; the four registers; call g; add rsp,0x28; ret
        let mut f = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0];
        let registers = [0xb9, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0x41, 0xb8, 3, 0, 0, 0, 0x41, 0xb9, 4, 0, 0, 0];
        f.extend(registers);
        call_g(&mut f);
        f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        let text = printed("win64", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(0x1, 0x2, 0x3, 0x4, 0x5)") && !text.contains("local_"), "{text}");
        // Through a pointer nothing says how many: all five were set for this call.
        let mut f = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0xc8, 0x48, 0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0];
        f.extend(registers);
        f.extend([0xff, 0x10, 0x48, 0x83, 0xc4, 0x28, 0xc3]); // call [rax], which was rcx
        let text = printed("win64", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(0x1, 0x2, 0x3, 0x4, 0x5)"), "{text}");
    }

    /// `G` reads through its fifth argument, which lies on the stack, so what is passed there
    /// is a pointer, as one passed in a register is.
    #[test]
    fn what_a_callee_reads_through_is_a_pointer_wherever_it_is_passed() {
        let g = [0x48, 0x8b, 0x44, 0x24, 0x28, 0x8b, 0x00, 0xc3]; // mov rax,[rsp+0x28]; mov eax,[rax]; ret
        // sub rsp,0x28; mov [rsp+0x20],rcx; call g; add rsp,0x28; ret
        let mut f = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x4c, 0x24, 0x20];
        call_g(&mut f);
        f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        let caller = printed("win64", &f, &g, F);
        assert!(caller.signature.contains("(void *rcx"), "{}", caller.signature);
    }

    /// `call [rbx]; mov esi,2; call G`, and `G` reads `esi` alone: what the first call left in
    /// `rdi` is passed and does not matter, and the place was empty. A callee nobody knows may
    /// read it, and is not said not to.
    #[test]
    fn a_place_the_callee_does_not_read_is_a_value_that_says_so() {
        let g = [0x89, 0xf0, 0xc3]; // mov eax,esi; ret
        let mut f = vec![0x53, 0x48, 0x89, 0xfb, 0xff, 0x13, 0xbe, 2, 0, 0, 0]; // push rbx; mov rbx,rdi; call [rbx]; mov esi,2
        let unknown = [f.as_slice(), &[0xff, 0x53, 0x08, 0x5b, 0xc3]].concat(); // call [rbx+8]; pop rbx; ret
        call_g(&mut f);
        f.extend([0x5b, 0xc3]);
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(0 /*not read*/, 0x2)"), "{text}");
        let text = printed("sysv", &unknown, &g, F).pseudo.join("\n");
        assert!(text.contains("(/*call-clobbered*/, 0x2"), "{text}");
    }

    /// `addsd xmm0,[rsp+8]; ret`: the ninth `double`, pushed by its caller, whose `pop rcx`
    /// only takes it off the stack.
    #[test]
    fn a_double_on_the_stack_is_a_double() {
        let g = [0xf2, 0x0f, 0x58, 0x44, 0x24, 0x08, 0xc3];
        let callee = printed("sysv", &[0xc3], &g, G);
        assert!(callee.signature.contains("(double xmm0, double arg6)"), "{}", callee.signature);
        // mov rax,2.5; push rax; call g; pop rcx; ret
        let mut f = vec![0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0x04, 0x40, 0x50];
        call_g(&mut f);
        f.extend([0x59, 0xc3]);
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(xmm0, 2.5)") && !text.contains("local_"), "{text}");
    }

    /// A clone gcc makes of a variadic function that is always asked for four: it keeps
    /// those four of the five registers, and starts its `va_list` with the first unnamed
    /// one, the save area and the first word on the stack. That word read as a parameter.
    #[test]
    fn what_starts_an_argument_list_says_where_the_named_ones_end() {
        let g = [
            0x48, 0x83, 0xec, 0x58, 0x48, 0x89, 0x54, 0x24, 0x30, 0x48, 0x8d, 0x54, 0x24, 0x20, 0x48, 0x89, 0x74, 0x24, 0x28, 0x48, 0x89, 0x4c, 0x24, 0x38, 0x4c, 0x89, 0x44, 0x24,
            0x40, 0x48, 0x8d, 0x44, 0x24, 0x60, 0xc7, 0x04, 0x24, 0x08, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x89, 0x54, 0x24, 0x10, 0x03,
            0x44, 0x24, 0x28, 0x03, 0x44, 0x24, 0x38, 0x03, 0x44, 0x24, 0x40, 0x48, 0x83, 0xc4, 0x58, 0xc3,
        ];
        let callee = printed("sysv", &[0xc3], &g, G);
        assert!(callee.signature.contains("...)") && !callee.signature.contains("arg6"), "{}", callee.signature);
        // mov edi,4; mov esi,10; mov edx,20; mov ecx,30; mov r8d,40; xor eax,eax; call g; ret
        let mut f = vec![0xbf, 4, 0, 0, 0, 0xbe, 10, 0, 0, 0, 0xba, 20, 0, 0, 0, 0xb9, 30, 0, 0, 0, 0x41, 0xb8, 40, 0, 0, 0, 0x31, 0xc0];
        call_g(&mut f);
        f.push(0xc3);
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("(0x4, 0xa, 0x14, 0x1e, 0x28)"), "{text}");
    }

    /// `add qword [rsp+8],1; mov rax,[rsp+8]; ret` changes its parameter in place: what it
    /// gives back is made of what it was given.
    #[test]
    fn a_word_written_over_was_given_first() {
        let g = [0x48, 0x83, 0x44, 0x24, 0x08, 0x01, 0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
        let callee = printed("sysv", &[0xc3], &g, G);
        assert!(callee.signature.contains("(uint64_t arg6)"), "{}", callee.signature);
        assert!(callee.pseudo.join("\n").contains("return (arg6 + 0x1);"), "{}", callee.pseudo.join("\n"));
    }

    /// MSVC's check of the stack's cookie, `cmp; jne fail; ret; fail: report`: what stands
    /// in `rax` over it is the function's result, and it printed `void`.
    #[test]
    fn a_result_survives_a_call_that_leaves_its_register_alone() {
        let g = [0x48, 0x83, 0xf9, 0x55, 0x75, 0x01, 0xc3, 0x0f, 0x0b]; // cmp rcx,0x55; jne 1f; ret; 1: ud2
        let mut f = vec![0x48, 0x8d, 0x47, 0x03, 0xb9, 0x55, 0, 0, 0]; // lea rax,[rdi+3]; mov ecx,0x55
        call_g(&mut f);
        f.push(0xc3);
        let kept = printed("sysv", &f, &g, F);
        assert!(kept.signature.starts_with("uint64_t ") && kept.signature.contains("(uint64_t rdi)"), "{}", kept.signature);
        let text = kept.pseudo.join("\n");
        assert!(text.contains("rax.1 = (rdi + 0x3);") && text.contains("return rax.1;"), "{text}");
        // One that writes `rax` on the way back leaves its own there.
        let g = [0x31, 0xc0, 0x48, 0x83, 0xf9, 0x55, 0x75, 0x01, 0xc3, 0x0f, 0x0b];
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(!text.contains("rdi + 0x3"), "{text}");
        // `xor eax,eax` before a call may be the count a variadic call is given and no result:
        // the text does not claim either.
        let g = [0x48, 0xc7, 0x07, 1, 0, 0, 0, 0xc3]; // mov qword [rdi],1; ret
        let mut f = vec![0x31, 0xc0];
        call_g(&mut f);
        f.push(0xc3);
        let said = printed("sysv", &f, &g, F).signature;
        assert!(said.starts_with("/*unknown*/ "), "{said}");
    }

    /// clang makes room with `push rax` and gives it back with `pop rax`, and gcc takes the
    /// thread's guard away in `rax`: neither is a result.
    #[test]
    fn what_a_frame_leaves_in_rax_is_no_result() {
        // push rax; mov qword [rdi],1; pop rax; ret
        let f = [0x50, 0x48, 0xc7, 0x07, 1, 0, 0, 0, 0x58, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("void "), "{said}");
        // mov rax,fs:0x28; mov [rsp-8],rax; mov qword [rdi],1; mov rax,[rsp-8]; sub rax,fs:0x28; jne 1f; ret; 1: ud2
        let guard = [0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0];
        let mut f = guard.to_vec();
        f.extend([0x48, 0x89, 0x44, 0x24, 0xf8, 0x48, 0xc7, 0x07, 1, 0, 0, 0, 0x48, 0x8b, 0x44, 0x24, 0xf8]);
        f.extend([0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0, 0x75, 0x01, 0xc3, 0x0f, 0x0b]);
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("void "), "{said}");
    }

    /// `if (p) return g(p); *q = 1;` with the stack's guard checked in `rax` before both:
    /// where the check is made the register holds no result, so the function has none, though
    /// `g` returns one. It was said to return what `g` does.
    #[test]
    fn a_guard_checked_in_the_result_register_says_there_is_none() {
        // sub rsp,0x18; mov rax,fs:0x28; mov [rsp+8],rax; test rdi,rdi; je 1f;
        // mov rax,[rsp+8]; sub rax,fs:0x28; jne 2f; add rsp,0x18; jmp g;
        // 1: mov qword [rsi],1; mov rax,[rsp+8]; sub rax,fs:0x28; jne 2f; add rsp,0x18; ret; 2: ud2
        let check = [0x48, 0x8b, 0x44, 0x24, 0x08, 0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0, 0x75];
        let mut f = vec![0x48, 0x83, 0xec, 0x18, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x85, 0xff, 0x74, 0x19];
        f.extend(check);
        f.extend([0x25, 0x48, 0x83, 0xc4, 0x18, 0xe9, 0xd0, 0, 0, 0, 0x48, 0xc7, 0x06, 1, 0, 0, 0]);
        f.extend(check);
        f.extend([0x05, 0x48, 0x83, 0xc4, 0x18, 0xc3, 0x0f, 0x0b]);
        let g = [0x48, 0x8b, 0x07, 0xc3]; // mov rax,[rdi]; ret
        assert!(printed("sysv", &[0xc3], &g, G).signature.starts_with("uint64_t "));
        let said = printed("sysv", &f, &g, F);
        assert!(said.signature.starts_with("void ") && said.pseudo.iter().any(|l| l.trim() == "sub_1100(rdi);"), "{}", said.pseudo.join("\n"));
    }

    /// `double f(double *p) { ...; return g(p); }` with the guard checked after the call, as gcc
    /// does and as clang: `rax` holds the check, and the result is what `g` left in `xmm0`.
    /// It was `void f(..)`, with the result dropped.
    #[test]
    fn a_double_a_call_gives_is_returned_past_the_check_of_the_guard() {
        let g = [0xf2, 0x0f, 0x10, 0x07, 0xc3]; // movsd xmm0,[rdi]; ret
        let gcc: &[u8] = &[0x48, 0x8b, 0x44, 0x24, 0x08, 0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0]; // mov rax,[rsp+8]; sub rax,fs:0x28
        let clang: &[u8] = &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x3b, 0x44, 0x24, 0x08]; // mov rax,fs:0x28; cmp rax,[rsp+8]
        for check in [gcc, clang] {
            // sub rsp,0x18; mov rax,fs:0x28; mov [rsp+8],rax; call g; <check>; jne 1f; add rsp,0x18; ret; 1: ud2
            let mut f = vec![0x48, 0x83, 0xec, 0x18, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0x08];
            call_g(&mut f);
            f.extend(check);
            f.extend([0x75, 0x05, 0x48, 0x83, 0xc4, 0x18, 0xc3, 0x0f, 0x0b]);
            let said = printed("sysv", &f, &g, F);
            let text = said.pseudo.join("\n");
            assert!(said.signature.starts_with("double ") && text.contains("return xmm0") && text.contains("= sub_1100(rdi)"), "{text}");
        }
    }

    /// `x = p[0]; *q = x;` on one way back and `x = p[1];` on the other, `x` returned past the
    /// check of the guard: the first is read, the second is made for the caller alone. Asked of
    /// every way it was a number something reads, and the function `void`.
    #[test]
    fn a_number_made_only_to_be_returned_on_one_way_is_the_result_of_all() {
        // sub rsp,0x18; mov rax,fs:0x28; mov [rsp+8],rax; test rdi,rdi; je 1f;
        // movsd xmm0,[rsi]; cvttsd2si rcx,xmm0; mov [rdi],rcx; jmp 2f; 1: movsd xmm0,[rsi+8];
        // 2: mov rax,fs:0x28; cmp rax,[rsp+8]; jne 3f; add rsp,0x18; ret; 3: ud2
        let mut f = vec![0x48, 0x83, 0xec, 0x18, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x85, 0xff, 0x74, 0x0e];
        f.extend([0xf2, 0x0f, 0x10, 0x06, 0xf2, 0x48, 0x0f, 0x2c, 0xc8, 0x48, 0x89, 0x0f, 0xeb, 0x05, 0xf2, 0x0f, 0x10, 0x46, 0x08]);
        f.extend([0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x3b, 0x44, 0x24, 0x08, 0x75, 0x05, 0x48, 0x83, 0xc4, 0x18, 0xc3, 0x0f, 0x0b]);
        let said = printed("sysv", &f, &[0xc3], F);
        let text = said.pseudo.join("\n");
        assert!(said.signature.starts_with("double ") && text.contains("v1 = *(double*)rsi;") && text.contains("return v1;"), "{text}");
    }

    /// The same with a `ret` for each: `rax` holds what the first was made of, and was what the
    /// function returned there, a `double` on one way and an integer on the other.
    #[test]
    fn a_function_returns_in_one_register_on_every_way() {
        // test rdi,rdi; je 1f; movsd xmm0,[rsi]; cvttsd2si rax,xmm0; mov [rdx],rax; ret; 1: movsd xmm0,[rsi+8]; ret
        let f = [0x48, 0x85, 0xff, 0x74, 0x0d, 0xf2, 0x0f, 0x10, 0x06, 0xf2, 0x48, 0x0f, 0x2c, 0xc0, 0x48, 0x89, 0x02, 0xc3, 0xf2, 0x0f, 0x10, 0x46, 0x08, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F);
        let text = said.pseudo.join("\n");
        assert!(said.signature.starts_with("double ") && text.contains("return xmm0.1;") && !text.contains("return rax"), "{text}");
    }

    /// `while (n--) x *= x; return x;` gives what it was given where `n` is 0, and it was `void`:
    /// a number was looked for that the function makes on every way.
    #[test]
    fn a_number_given_back_as_it_came_on_one_way_is_the_result_too() {
        // test rdi,rdi; je 2f; 1: mulsd xmm0,xmm0; lea rax,[rdi-1]; mov rdi,rax; test rax,rax; jne 1b; 2: ret
        let f = [0x48, 0x85, 0xff, 0x74, 0x10, 0xf2, 0x0f, 0x59, 0xc0, 0x48, 0x8d, 0x47, 0xff, 0x48, 0x89, 0xc7, 0x48, 0x85, 0xc0, 0x75, 0xf0, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F);
        let text = said.pseudo.join("\n");
        assert!(said.signature.starts_with("double ") && text.contains("return xmm0;"), "{text}");
    }

    /// `return c ? a : b;` made of a branch and a move: both are there from the start, and one
    /// name for the two left `return b;`.
    #[test]
    fn two_parameters_that_meet_keep_two_names() {
        // test rdi,rdi; je 1f; mov rdx,rsi; 1: mov rax,rdx; ret
        let f = [0x48, 0x85, 0xff, 0x74, 0x03, 0x48, 0x89, 0xf2, 0x48, 0x89, 0xd0, 0xc3];
        let text = printed("sysv", &f, &[0xc3], F).pseudo.join("\n");
        assert!(text.contains("if ((rdi == 0x0))") && text.contains("= rsi;") && text.contains("= rdx;"), "{text}");
    }

    /// `*p = q[0];` and `return *p = q[0];` are the same bytes where the number is a `double`,
    /// and it is left open. Sixteen bytes copied through the register are no number.
    #[test]
    fn a_number_stored_and_left_in_its_register_may_be_the_result() {
        // <load>; <store>; mov rax,[rsp-8]; sub rax,fs:0x28; jne 1f; ret; 1: ud2
        let past = |copy: &[u8]| {
            let mut f = copy.to_vec();
            f.extend([0x48, 0x8b, 0x44, 0x24, 0xf8, 0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0, 0x75, 0x01, 0xc3, 0x0f, 0x0b]);
            printed("sysv", &f, &[0xc3], F).signature
        };
        let number = past(&[0xf2, 0x0f, 0x10, 0x06, 0xf2, 0x0f, 0x11, 0x07]); // movsd xmm0,[rsi]; movsd [rdi],xmm0
        assert!(number.starts_with("/*unknown*/ "), "{number}");
        let bytes = past(&[0x0f, 0x10, 0x06, 0x0f, 0x11, 0x07]); // movups xmm0,[rsi]; movups [rdi],xmm0
        assert!(bytes.starts_with("void "), "{bytes}");
    }

    /// What something stored is made of was made for that. `f->n += k;` on two halves at once,
    /// `movd xmm0,[rdi]; paddw xmm1,xmm0; movd [rdi],xmm1`, returned a `float`, and so did a
    /// function that reads sixteen bytes into the register on a way that needs them no more.
    #[test]
    fn a_vector_something_stored_is_made_of_is_no_result() {
        // test rdi,rdi; je 1f; movd xmm0,[rdi]; movd xmm1,[rsi]; paddw xmm1,xmm0; movd [rdi],xmm1; 1: ret
        let halves = [0x48, 0x85, 0xff, 0x74, 0x10, 0x66, 0x0f, 0x6e, 0x07, 0x66, 0x0f, 0x6e, 0x0e, 0x66, 0x0f, 0xfd, 0xc8, 0x66, 0x0f, 0x7e, 0x0f, 0xc3];
        let said = printed("sysv", &halves, &[0xc3], F).signature;
        assert!(said.starts_with("void "), "{said}");
        // movdqu xmm0,[rsi]; test rdi,rdi; je 1f; movups [rdi],xmm0; ret; 1: movdqu xmm0,[rsi+0x10]; ret
        let sixteen = [0xf3, 0x0f, 0x6f, 0x06, 0x48, 0x85, 0xff, 0x74, 0x04, 0x0f, 0x11, 0x07, 0xc3, 0xf3, 0x0f, 0x6f, 0x46, 0x10, 0xc3];
        let said = printed("sysv", &sixteen, &[0xc3], F).signature;
        assert!(said.starts_with("void "), "{said}");
    }

    /// A sum its loop stores on each round, `p[i] = s += q[i];`, stands in the register at the
    /// end, returned or not: the bytes are the same. It was a `double` for certain.
    #[test]
    fn a_sum_its_loop_stores_may_be_the_result() {
        // xorpd xmm0,xmm0; 1: movapd xmm1,xmm0; addsd xmm1,[rsi]; movsd [rdi],xmm1; add rdi,8; add rsi,8;
        // movapd xmm0,xmm1; cmp rdi,rdx; jne 1b; ret
        let mut f = vec![0x66, 0x0f, 0x57, 0xc0, 0x66, 0x0f, 0x28, 0xc8, 0xf2, 0x0f, 0x58, 0x0e, 0xf2, 0x0f, 0x11, 0x0f, 0x48, 0x83, 0xc7, 0x08, 0x48, 0x83, 0xc6, 0x08];
        f.extend([0x66, 0x0f, 0x28, 0xc1, 0x48, 0x39, 0xd7, 0x75, 0xe3, 0xc3]);
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("/*unknown*/ "), "{said}");
    }

    /// `while (n--) { x += x; if (x == x) *p = a; }` leaves `x` in its register, returned or not,
    /// and where the loop is not entered it is what the function was given. It was `void`, with
    /// `x` a `double`: only what the loop merges is added, by `addss`.
    #[test]
    fn a_number_a_loop_makes_of_the_one_given_may_be_the_result() {
        // test edi,edi; je 2f; 1: addss xmm0,xmm0; ucomiss xmm0,xmm1; jp 3f; mov [rsi],edx; 3: sub edi,1; jne 1b; 2: ret
        let f = [0x85, 0xff, 0x74, 0x10, 0xf3, 0x0f, 0x58, 0xc0, 0x0f, 0x2e, 0xc1, 0x7a, 0x02, 0x89, 0x16, 0x83, 0xef, 0x01, 0x75, 0xf0, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("/*unknown*/ ") && said.contains("float xmm0") && !said.contains("double"), "{said}");
        // test edi,edi; je 2f; 1: movss [rsi],xmm0; add rsi,4; sub edi,1; jne 1b; 2: ret: nothing is made.
        let f = [0x85, 0xff, 0x74, 0x0d, 0xf3, 0x0f, 0x11, 0x06, 0x48, 0x83, 0xc6, 0x04, 0x83, 0xef, 0x01, 0x75, 0xf3, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("void ") && said.contains("float xmm0"), "{said}");
    }

    /// `return a - counter;` with `counter` a variable of the thread is no check of the guard,
    /// which is at one place there: it was `void`.
    #[test]
    fn a_variable_of_the_thread_taken_away_is_no_check_of_the_guard() {
        let f = [0x48, 0x89, 0xf8, 0x64, 0x48, 0x2b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff, 0xc3]; // mov rax,rdi; sub rax,fs:-8; ret
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("uint64_t "), "{said}");
    }

    /// `return n ? g(p) : *i;` of a `double`, with one `ret` for both: the integer the number
    /// is made from stands in `rax` on one way, and on the other nothing does. It was
    /// `uint64_t`; with the guard checked before the `ret`, `void`.
    #[test]
    fn an_integer_a_number_is_made_from_is_not_the_result_beside_a_call_that_gives_one() {
        let g = [0xf2, 0x0f, 0x10, 0x07, 0xc3]; // movsd xmm0,[rdi]; ret
        let guard: &[u8] = &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x48, 0x3b, 0x44, 0x24, 0x08, 0x75, 0x01]; // mov rax,fs:0x28; cmp rax,[rsp+8]; jne 3f
        for check in [&[][..], guard] {
            let mut f = vec![0x48, 0x85, 0xf6, 0x74, 0x07]; // test rsi,rsi; je 1f
            call_g(&mut f);
            f.extend([0xeb, 0x0a, 0x8b, 0x07, 0x66, 0x0f, 0xef, 0xc0, 0xf2, 0x0f, 0x2a, 0xc0]); // jmp 2f; 1: mov eax,[rdi]; pxor xmm0,xmm0; cvtsi2sd xmm0,eax
            f.extend(check); // 2:
            f.extend([0xc3, 0x0f, 0x0b]); // ret; 3: ud2
            let said = printed("sysv", &f, &g, F);
            let text = said.pseudo.join("\n");
            assert!(said.signature.starts_with("double ") && text.contains("v1 = sub_1100(rdi)") && text.contains("return v1;"), "{text}");
        }
    }

    /// `if (p) return g(p);` of a function whose other way back leaves the register of a
    /// result as the caller had it: it has none. It was said to return what `g` does, or a
    /// number made for a store. A way that ends in another function is still one.
    #[test]
    fn a_way_back_that_gives_what_the_caller_had_says_there_is_no_result() {
        let g = [0x48, 0x8b, 0x07, 0xc3]; // mov rax,[rdi]; ret
        let mut calls = vec![0x48, 0x85, 0xff, 0x75, 0x01, 0xc3, 0xe9]; // test rdi,rdi; jne 1f; ret; 1: jmp g
        calls.extend((G as i32 - (F as i32 + calls.len() as i32 + 4)).to_le_bytes());
        // test rdi,rdi; je 1f; lea rax,[rdi+rdi*2]; mov [rdi],rax; nop; 1: ret
        let stores = [0x48, 0x85, 0xff, 0x74, 0x08, 0x48, 0x8d, 0x04, 0x7f, 0x48, 0x89, 0x07, 0x90, 0xc3];
        for f in [&calls[..], &stores] {
            let said = printed("sysv", f, &g, F);
            assert!(said.signature.starts_with("void ") && !said.pseudo.iter().any(|l| l.contains("rax.0")), "{}", said.pseudo.join("\n"));
        }
        // test rdi,rdi; je 1f; add rax,rdi; nop; 1: ret: something is passed in the register.
        let given = [0x48, 0x85, 0xff, 0x74, 0x04, 0x48, 0x01, 0xf8, 0x90, 0xc3];
        let said = printed("sysv", &given, &g, F).signature;
        assert!(!said.starts_with("void "), "{said}");
    }

    /// A block `malloc` gave, written to and stored nowhere, is returned, or it is lost; and
    /// so is a length nobody looked at, or `strlen` was called for nothing. Of a block that is
    /// stored, a length that is compared and what `puts` gives, the code does not say.
    #[test]
    fn what_would_be_lost_otherwise_is_returned() {
        let called = |before: &[u8], after: &[u8]| {
            let mut f = before.to_vec();
            call_g(&mut f);
            f.extend(after);
            f
        };
        // sub rsp,8; mov edi,0x20; call g; test rax,rax; je 1f; mov qword [rax],0; 1: add rsp,8; ret
        let written = called(&[0x48, 0x83, 0xec, 0x08, 0xbf, 0x20, 0, 0, 0], &[0x48, 0x85, 0xc0, 0x74, 0x07, 0x48, 0xc7, 0x00, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x08, 0xc3]);
        // push rbx; mov rbx,rdi; mov edi,0x20; call g; mov [rbx],rax; pop rbx; ret
        let stored = called(&[0x53, 0x48, 0x89, 0xfb, 0xbf, 0x20, 0, 0, 0], &[0x48, 0x89, 0x03, 0x5b, 0xc3]);
        // sub rsp,8; call g; add rsp,8; ret
        let left = called(&[0x48, 0x83, 0xec, 0x08], &[0x48, 0x83, 0xc4, 0x08, 0xc3]);
        for (f, name, returned) in [
            (&written, "libc.so.6!malloc", true),
            (&stored, "libc.so.6!malloc", false),
            (&left, "libc.so.6!strlen", true),
            (&written, "libc.so.6!strlen", false),
            (&left, "libc.so.6!puts", false),
        ] {
            let said = printed_with("sysv", f, &[0xff, 0xe0], F, Some(name)).signature;
            assert!(!said.starts_with("void "), "{name}: {said}");
            assert_eq!(!said.starts_with("/*unknown*/ "), returned, "{name}: {said}");
        }
        // 32-bit code, sub esp,0xc; call g; test eax,eax; je 1f; mov dword [eax],0; 1: add esp,0xc; ret: a pointer is 32 bits there.
        let narrow = called(&[0x83, 0xec, 0x0c], &[0x85, 0xc0, 0x74, 0x06, 0xc7, 0x00, 0, 0, 0, 0, 0x83, 0xc4, 0x0c, 0xc3]);
        let said = printed_by(&X64::x86(), "sysv", &narrow, &[0xff, 0xe0], F, Some("libc.so.6!malloc")).signature;
        assert!(said.starts_with("uint32_t "), "{said}");
    }

    /// What a call gave, with something added on one way, `double s = g(p); if (n) s += *q;
    /// return s;`, is the result: adding to it is no use of it for something else. It was
    /// `void`. And so is one kept on the stack over another call and loaded back; stored for
    /// good, it is none.
    #[test]
    fn what_a_call_gave_is_the_result_after_more_is_made_of_it() {
        let g = [0xf2, 0x0f, 0x10, 0x07, 0xc3]; // movsd xmm0,[rdi]; ret
        let begin = |f: &mut Vec<u8>| {
            f.extend([0x53, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0xf3]); // push rbx; sub rsp,0x10; mov rbx,rsi
            call_g(f);
            f.extend([0x48, 0x85, 0xdb]); // test rbx,rbx
        };
        let end = [0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3]; // add rsp,0x10; pop rbx; ret
        let mut added = Vec::new();
        begin(&mut added);
        added.extend([0x74, 0x04, 0xf2, 0x0f, 0x58, 0x03]); // je 1f; addsd xmm0,[rbx]; 1:
        added.extend(end);
        let mut kept = Vec::new();
        begin(&mut kept);
        kept.extend([0x74, 0x15, 0x48, 0x89, 0xdf, 0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08]); // je 1f; mov rdi,rbx; movsd [rsp+8],xmm0
        kept.extend([0xe8, 0x50, 0x10, 0x00, 0x00, 0x90]); // call somewhere unknown; nop
        kept.extend([0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08]); // movsd xmm0,[rsp+8]; 1:
        kept.extend(end);
        for f in [&added, &kept] {
            let said = printed("sysv", f, &g, F);
            let text = said.pseudo.join("\n");
            let name = text.lines().find_map(|l| l.trim().strip_suffix(" = sub_1100(rdi);")).unwrap_or("none");
            assert!(said.signature.starts_with("double ") && text.contains(&format!("return {name};")), "{text}");
        }
        // push rax; test rsi,rsi; je 1f; pop rax; jmp g; 1: movsd xmm0,[rdi]; movaps xmm1,xmm0; unpckhpd xmm1,xmm0; pop rax; ret:
        // a pair, whose second half is made of the first.
        let mut pair = vec![0x50, 0x48, 0x85, 0xf6, 0x74, 0x06, 0x58, 0xe9];
        pair.extend((G as i32 - (F as i32 + pair.len() as i32 + 4)).to_le_bytes());
        pair.extend([0xf2, 0x0f, 0x10, 0x07, 0x0f, 0x28, 0xc8, 0x66, 0x0f, 0x15, 0xc8, 0x58, 0xc3]);
        let said = printed("sysv", &pair, &g, F).signature;
        assert!(said.starts_with("double "), "{said}");
        let mut stored = Vec::new();
        begin(&mut stored);
        stored.extend([0x74, 0x04, 0xf2, 0x0f, 0x11, 0x03]); // je 1f; movsd [rbx],xmm0; 1:
        stored.extend(end);
        let said = printed("sysv", &stored, &g, F).signature;
        assert!(!said.starts_with("double "), "{said}");
    }

    /// `operator delete(void*, unsigned long)` does not read the size, and every caller
    /// passes one: the name declares it. Without a name nothing says there is a second.
    #[test]
    fn a_parameter_the_name_declares_is_passed_though_the_body_ignores_it() {
        let g = [0x48, 0x8b, 0x07, 0xc3]; // mov rax,[rdi]; ret
        let mut f = vec![0xbf, 1, 0, 0, 0, 0xbe, 2, 0, 0, 0]; // mov edi,1; mov esi,2
        call_g(&mut f);
        f.push(0xc3);
        let text = |name| printed_with("sysv", &f, &g, F, name).pseudo.join("\n");
        assert!(text(Some("_Z4dropPvm")).contains("(0x1, 0x2)"), "{}", text(Some("_Z4dropPvm")));
        assert!(text(None).contains("(0x1)"), "{}", text(None));
    }

    /// `call g; addsd xmm0,xmm0; ret` and `call g; call g; ret`: what is read of the vector
    /// register after a call is the call's result, and so is what the next one is given.
    #[test]
    fn a_floating_result_is_the_calls() {
        let g = [0xf2, 0x0f, 0x58, 0xc0, 0xc3]; // addsd xmm0,xmm0; ret
        for (after, name) in [(vec![0xf2, 0x0f, 0x58, 0xc0], "added"), (Vec::new(), "passed on")] {
            let mut f = Vec::new();
            call_g(&mut f);
            if after.is_empty() {
                call_g(&mut f);
            }
            f.extend(after);
            f.push(0xc3);
            let p = printed("sysv", &f, &g, F);
            let text = p.pseudo.join("\n");
            assert!(p.signature.starts_with("double ") && text.contains("sub_1100(xmm0)") && !text.contains("clobbered"), "{name}: {text}");
            assert!(!text.contains("rax"), "{name}: {text}");
        }
    }

    /// `double f(int n) { return g(n); }`: an instruction reads `edi` for a number only the
    /// call takes. Before anybody said the call takes it, both were dropped, and the
    /// function took nothing.
    #[test]
    fn what_a_floating_argument_is_made_of_is_a_parameter() {
        let g = [0xf2, 0x0f, 0x58, 0xc0, 0xc3]; // addsd xmm0,xmm0; ret
        let mut f = vec![0xf2, 0x0f, 0x2a, 0xc7]; // cvtsi2sd xmm0,edi
        call_g(&mut f);
        f.push(0xc3);
        let p = printed("sysv", &f, &g, F);
        assert!(p.signature.contains("(uint64_t rdi)"), "{}", p.signature);
        let g = [0x0f, 0x57, 0xc0, 0x48, 0x89, 0xf8, 0xc3]; // xorps xmm0,xmm0; mov rax,rdi; ret: it takes no such number
        let p = printed("sysv", &f, &g, F);
        assert!(!p.pseudo.join("\n").contains("cvtsi2sd"), "{}", p.pseudo.join("\n"));
    }

    /// `test edi,edi; je 1f; xorps xmm1,xmm1; 1: call [rsi]`: on one path `xmm1` is what it
    /// was at entry, and joined with a value it was read as a number made of one. Every
    /// destructor that calls through a pointer took eight of them.
    #[test]
    fn a_join_makes_no_number_of_what_came_in() {
        let f = [0x85, 0xff, 0x74, 0x03, 0x0f, 0x57, 0xc9, 0xff, 0x16, 0x31, 0xc0, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(!said.contains("xmm") && said.contains("rdi"), "{said}");
    }

    /// An error handler that calls itself and never comes back: `movsd xmm0,[rsi]; call self;
    /// ud2`. Whether it takes the number was asked while it was itself being lifted, and that
    /// lift asked again: the recursion had no end, and a function that reached one through
    /// its callees ran out of memory.
    #[test]
    fn a_callee_asked_about_while_it_is_lifted_asks_nothing_itself() {
        let mut f = vec![0xf2, 0x0f, 0x10, 0x07]; // movsd xmm0,[rdi]
        call_g(&mut f);
        f.push(0xc3);
        let mut g = vec![0xf2, 0x0f, 0x10, 0x06, 0xe8]; // movsd xmm0,[rsi]; call g
        g.extend((-(g.len() as i32 + 4)).to_le_bytes());
        g.extend([0x0f, 0x0b]);
        let text = printed("sysv", &f, &g, F).pseudo.join("\n");
        assert!(text.contains("sub_1100("), "{text}");
    }

    /// A method found through its object is called on it: `mov rdi,[rdi+0x18]; mov
    /// rax,[rdi]; jmp [rax+8]` printed `(*..)(/* maybe: rdi.1 */)`, the register being read
    /// for the table too. A pointer kept in the object says nothing of what it is given, and
    /// a table that is not the object's first word is not found through this object.
    #[test]
    fn a_method_found_through_its_object_is_given_it() {
        let last = |abi, f: &[u8]| {
            let text = printed(abi, f, &[0xc3], F).pseudo;
            text.iter().find(|l| l.contains("(*")).unwrap_or_else(|| panic!("{text:#?}")).trim().to_string()
        };
        let line = last("sysv", &[0x48, 0x8b, 0x7f, 0x18, 0x48, 0x8b, 0x07, 0xff, 0x60, 0x08]);
        assert!(line.ends_with("(rdi.1);"), "the object is passed: {line}");
        // mov rcx,[rcx+0x18]; mov rax,[rcx]; jmp [rax+8]
        let line = last("win64", &[0x48, 0x8b, 0x49, 0x18, 0x48, 0x8b, 0x01, 0xff, 0x60, 0x08]);
        assert!(line.ends_with("(rcx.1);"), "{line}");
        // mov rax,[rdi]; mov rax,[rax+8]; jmp rax: as it came, the entry read apart.
        let line = last("sysv", &[0x48, 0x8b, 0x07, 0x48, 0x8b, 0x40, 0x08, 0xff, 0xe0]);
        assert!(line.ends_with("(rdi);"), "{line}");
        // sub rsp,0x28; mov rsi,[rdi+0x18]; mov rax,[rsi]; mov rdi,rsp; call [rax+8]; add rsp,0x28; ret
        let line = last("sysv", &[0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x77, 0x18, 0x48, 0x8b, 0x06, 0x48, 0x89, 0xe7, 0xff, 0x50, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
        assert!(line.contains(")(&local_") && line.ends_with(", rsi.1);"), "the address of the result, and the object: {line}");
        // mov rax,[rdi+0x10]; add rdi,0x10; jmp [rax+8]: the second base of the object.
        let line = last("sysv", &[0x48, 0x8b, 0x47, 0x10, 0x48, 0x83, 0xc7, 0x10, 0xff, 0x60, 0x08]);
        assert!(line.ends_with(")(((uint8_t*)rdi + 0x10));") || line.ends_with("(rdi.1);"), "{line}");
        // mov rdi,[rdi+0x18]; jmp [rdi+8]: a pointer in the object itself.
        let line = last("sysv", &[0x48, 0x8b, 0x7f, 0x18, 0xff, 0x67, 0x08]);
        assert!(line.contains("maybe: rdi.1"), "what a kept pointer is given is not known: {line}");
        // mov rax,[rdi+0x10]; jmp [rax+8]: found through a word that is not its first.
        let line = last("sysv", &[0x48, 0x8b, 0x47, 0x10, 0xff, 0x60, 0x08]);
        assert!(line.contains("maybe: rdi"), "the table is another object's: {line}");
    }

    /// `add rdi,8; mov [rdi-8],rax; jmp drop`, and `drop()` states no `this`: the address is
    /// the call's, for the store beside it is as short from what `rdi` was. One that was
    /// loaded and is read for itself may be only that.
    #[test]
    fn an_address_no_access_needed_is_the_calls() {
        let line = |f: &[u8]| {
            let mut f = f.to_vec();
            let rel = G as i32 - (F as i32 + f.len() as i32 + 5);
            f.push(0xe9);
            f.extend(rel.to_le_bytes());
            let text = printed_with("sysv", &f, &[0xff, 0xe0], F, Some("libx.so.1!Dyn::drop()")).pseudo;
            text.iter().find(|l| l.contains("drop")).unwrap_or_else(|| panic!("{text:#?}")).trim().to_string()
        };
        for set in [[0x48, 0x83, 0xc7, 0x08, 0x48, 0x89, 0x47, 0xf8], [0x48, 0x8d, 0x7f, 0x08, 0x48, 0x89, 0x47, 0xf8]] {
            let set = line(&set); // The second is lea rdi,[rdi+8].
            assert!(!set.contains("maybe") && !set.ends_with("()();") && !set.ends_with("drop();"), "the address is set for the call: {set}");
        }
        let read = line(&[0x48, 0x8b, 0x7f, 0x08, 0x48, 0x89, 0x47, 0x10]); // mov rdi,[rdi+8]; mov [rdi+0x10],rax
        assert!(read.contains("maybe: rdi.1"), "{read}");
        // mov rdi,rsi; mov [rdi+8],rax: from `rsi` the store is as short.
        let copied = line(&[0x48, 0x89, 0xf7, 0x48, 0x89, 0x47, 0x08]);
        assert!(copied.contains("(rsi /* maybe also: rsi */)"), "the copy is for the call, and what was copied may be passed after it: {copied}");
        // mov rdi,rsi; mov rsi,[rsi]; mov [rdi],rsi: `rsi` is gone where the store is made.
        let kept = line(&[0x48, 0x89, 0xf7, 0x48, 0x8b, 0x36, 0x48, 0x89, 0x37]);
        assert!(kept.contains("maybe: "), "the copy was made for the store: {kept}");
        // add rdi,0x400; mov [rdi+8],rax: the address made the access shorter.
        let anchor = line(&[0x48, 0x81, 0xc7, 0, 4, 0, 0, 0x48, 0x89, 0x47, 0x08]);
        assert!(anchor.contains("maybe: rdi.1"), "the address had a use of its own: {anchor}");
        // lea r8,[rsi+0x10]; test edx,edx; je +3; mov [r8],rax; movzx edx,word [r8]; mov rdi,[rdx*8+0x2000];
        // mov rcx,[rdi]; jmp [rcx+0x10]: kept for what the paths have in common, and with it the
        // table's own address was an argument.
        let shared = [0x4c, 0x8d, 0x46, 0x10, 0x85, 0xd2, 0x74, 0x03, 0x49, 0x89, 0, 0x41, 0x0f, 0xb7, 0x10, 0x48, 0x8b, 0x3c, 0xd5, 0, 0x20, 0, 0, 0x48, 0x8b, 0x0f, 0xff, 0x61, 0x10];
        let text = printed("sysv", &shared, &[0xc3], F).pseudo;
        let shared = text.iter().find(|l| l.contains("(*")).unwrap_or_else(|| panic!("{text:#?}")).trim();
        assert!(shared.contains(")(rdi.1 /* maybe also: "), "an address kept across a branch is no argument for that: {shared}");
    }

    /// `void say(p) { puts(p); }`: `puts` gives an `int` nobody asked for, and what its
    /// caller gives is not known by it. A result that something reads is the call's still.
    #[test]
    fn a_librarys_result_left_in_the_register_is_not_known_to_be_returned() {
        let sub = |last: &[u8]| {
            let mut f = vec![0x48, 0x83, 0xec, 0x08]; // sub rsp,8; call puts; ...; add rsp,8; ret
            call_g(&mut f);
            f.extend(last);
            f.extend([0x48, 0x83, 0xc4, 0x08, 0xc3]);
            printed_with("sysv", &f, &[0xff, 0xe0], F, Some("libc.so.6!puts"))
        };
        let left = sub(&[]);
        assert!(left.signature.starts_with("/*unknown*/"), "{}", left.signature);
        let read = sub(&[0x83, 0xc0, 0x01]); // add eax,1
        assert!(!read.signature.starts_with("/*unknown*/") && read.pseudo.join("\n").contains("puts("), "{}", read.pseudo.join("\n"));
    }

    /// `for (p = v; p != v + 40; p += 8) *p = 0;` with the end counted past the frame: the
    /// function compares with that address and reads nothing there. Passed on, the same
    /// address is a structure the caller put on the stack.
    #[test]
    fn where_a_loop_ends_is_no_word_of_the_callers() {
        // sub rsp,0x18; mov rax,rsp; lea rsi,[rsp+0x28]; 1: mov [rax],0; add rax,8; cmp rax,rsi; jne 1b; add rsp,0x18; ret
        let f = [
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0xe0, 0x48, 0x8d, 0x74, 0x24, 0x28, //
            0x48, 0xc7, 0x00, 0, 0, 0, 0, 0x48, 0x83, 0xc0, 0x08, 0x48, 0x39, 0xf0, 0x75, 0xf0, 0x48, 0x83, 0xc4, 0x18, 0xc3,
        ];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(!said.contains("arg"), "{said}");
        // lea rdi,[rsp+8]; call g; ret; g: mov rax,[rdi]; ret
        let mut f = vec![0x48, 0x8d, 0x7c, 0x24, 0x08];
        call_g(&mut f);
        f.push(0xc3);
        let said = printed("sysv", &f, &[0x48, 0x8b, 0x07, 0xc3], F).signature;
        assert!(said.contains("arg6"), "{said}");
    }

    /// `f`, with the calls of `tried` unwinding to `pad`.
    fn with_pad(f: &[u8], tried: std::ops::Range<u64>, pad: u64) -> crate::PseudoFunction {
        let mut bytes = vec![0xcc; 0x200];
        bytes[..f.len()].copy_from_slice(f);
        let source = Convention(Snapshot::builder().region(Va(F), bytes).build(), "sysv");
        let arch = X64::new();
        let eh = [crate::EhRegion { try_start: Va(F + tried.start), try_end: Va(F + tried.end), landing_pad: Va(F + pad), pushed_arguments: false, entered: crate::PadEntry::WithTheException }];
        let ctx = Ctx::new(&source, &arch).with_eh(&eh);
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(F), 0x100)).unwrap();
        let input = crate::DecompInput { cfg, style: crate::DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        crate::DecompPass.run(&ctx, input).unwrap()
    }

    /// A local cleaned up after a throw, in a function whose block goes on from the call to
    /// its `ret`: `[rsp+8]` of the pad is that local, and counted from the end of the block
    /// it was the caller's first word on the stack. Two parameters nobody passes.
    #[test]
    fn a_local_a_landing_pad_reads_is_no_parameter() {
        // test rdi,rdi; je 1f; push rbx; sub rsp,0x20; mov qword [rsp+8],1; call [rdi]; add rsp,0x20; pop rbx; ret
        // pad: mov rdi,[rsp+8]; call rdi; ud2; 1: ret
        let f = [
            0x48, 0x85, 0xff, 0x74, 0x1f, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0xc7, 0x44, 0x24, 0x08, 1, 0, 0, 0, 0xff, 0x17, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3, //
            0x48, 0x8b, 0x7c, 0x24, 0x08, 0xff, 0xd7, 0x0f, 0x0b, 0xc3,
        ];
        let said = with_pad(&f, 19..21, 27);
        let text = said.pseudo.join("\n");
        assert!(text.contains("landing pad") && !said.signature.contains("arg") && !text.contains("arg"), "{text}");
    }

    /// `float r = (*p->f)(p); *q = r;` with an object to destroy: the landing pad reads `rax`,
    /// the exception the unwinder hands it, and that is no read of what the call gave.
    #[test]
    fn what_a_landing_pad_reads_is_not_what_the_call_gave() {
        // push rbx; mov rbx,rsi; call [rdi]; jmp 1f; pad: mov [rbx+8],rax; ud2; 1: movss [rbx],xmm0; pop rbx; ret
        let f = [0x53, 0x48, 0x89, 0xf3, 0xff, 0x17, 0xeb, 0x06, 0x48, 0x89, 0x43, 0x08, 0x0f, 0x0b, 0xf3, 0x0f, 0x11, 0x03, 0x5b, 0xc3];
        let text = with_pad(&f, 4..6, 8).pseudo.join("\n");
        assert!(text.contains("landing pad") && text.contains("xmm0.1 = (*") && !text.contains("stack word"), "{text}");
    }

    /// `cvtsi2ss` writes one lane and keeps the rest, of which the two lanes looked at in the
    /// end hold nothing: what was in the register at entry is no parameter.
    #[test]
    fn what_a_lane_write_keeps_and_nothing_reads_is_no_parameter() {
        // cvtsi2ss xmm3,edi; movss xmm1,[rsi]; unpcklps xmm3,xmm1; mulps xmm3,xmm3; cvtps2pd xmm0,xmm3; movups [rsi],xmm0; ret
        let f = [0xf3, 0x0f, 0x2a, 0xdf, 0xf3, 0x0f, 0x10, 0x0e, 0x0f, 0x14, 0xd9, 0x0f, 0x59, 0xdb, 0x0f, 0x5a, 0xc3, 0x0f, 0x11, 0x06, 0xc3];
        let of = |f: &[u8]| printed("sysv", f, &[0xc3], F).signature;
        assert!(!of(&f).contains("xmm") && !of(&f).contains("double") && of(&f).contains("rsi"), "a register kept and not looked at is taken: {}", of(&f));
        // The same with all four lanes stored.
        let whole = [&f[..14], &[0x0f, 0x11, 0x1e, 0xc3]].concat();
        assert!(of(&whole).contains("xmm3"), "{}", of(&whole));
    }

    /// `do x = x + *a; while (n-- && (x = x * x, 1)); return x`: each round reads the sum of
    /// the one before, and nothing else does.
    #[test]
    fn a_running_sum_is_the_result() {
        // pxor xmm0,xmm0; 1: addsd xmm0,[rdi]; sub esi,1; jb 2f; mulsd xmm0,xmm0; jmp 1b; 2: ret
        let f = [0x66, 0x0f, 0xef, 0xc0, 0xf2, 0x0f, 0x58, 0x07, 0x83, 0xee, 1, 0x72, 6, 0xf2, 0x0f, 0x59, 0xc0, 0xeb, 0xf1, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("double "), "{said}");
    }

    /// `g(50.5); *p = 1;` gives nothing: what is still in `xmm0` after a call that leaves it
    /// alone was the call's.
    #[test]
    fn an_argument_left_in_its_register_is_no_result() {
        let g = [0xf2, 0x0f, 0x11, 0x06, 0xc3]; // movsd [rsi],xmm0; ret
        let mut f = vec![0x53, 0x48, 0x89, 0xfb, 0xf2, 0x0f, 0x10, 0x07]; // push rbx; mov rbx,rdi; movsd xmm0,[rdi]
        call_g(&mut f);
        f.extend([0x48, 0xc7, 0x03, 1, 0, 0, 0, 0x5b, 0xc3]); // mov qword [rbx],1; pop rbx; ret
        let said = printed("sysv", &f, &g, F).signature;
        assert!(said.starts_with("void "), "{said}");
    }

    /// `add rsp,0x20; pop rbx; ret` takes off the stack what it did not put there: the end
    /// of a function, and what it loads is no argument.
    #[test]
    fn the_end_of_a_function_takes_no_words() {
        let end = printed("sysv", &[0xc3], &[0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3], G);
        assert!(end.signature.contains("(void)"), "{}", end.signature);
    }

    /// `movapd xmm2,xmm1; movapd xmm1,xmm0; movapd xmm0,xmm2; jmp g` hands both on, crossed.
    #[test]
    fn floating_values_handed_on_crossed_are_parameters() {
        let g = [0xf2, 0x0f, 0x5c, 0xc1, 0xc3]; // subsd xmm0,xmm1; ret
        let mut f = vec![0x66, 0x0f, 0x28, 0xd1, 0x66, 0x0f, 0x28, 0xc8, 0x66, 0x0f, 0x28, 0xc2, 0xe9];
        f.extend((G as i32 - (F as i32 + f.len() as i32 + 4)).to_le_bytes());
        let passes = printed("sysv", &f, &g, F);
        assert!(passes.signature.contains("(double xmm0, double xmm1)"), "{}", passes.signature);
        assert!(passes.pseudo.join("\n").contains("(xmm1, xmm0)"), "{}", passes.pseudo.join("\n"));
    }

    /// `return g(c ? a : b);` with a branch: neither was a parameter, and the call was given
    /// `/*no value on any path*/`.
    #[test]
    fn floating_values_one_of_which_is_handed_on_are_parameters() {
        let g = [0xf2, 0x0f, 0x58, 0xc0, 0xc3]; // addsd xmm0,xmm0; ret
        // test rdi,rdi; je 1f; <then>; 1: movapd xmm0,xmm1; jmp g
        let one_of = |then: &[u8]| {
            let mut f = vec![0x48, 0x85, 0xff, 0x74, then.len() as u8];
            f.extend(then);
            f.extend([0x66, 0x0f, 0x28, 0xc1, 0xe9]);
            f.extend((G as i32 - (F as i32 + f.len() as i32 + 4)).to_le_bytes());
            printed("sysv", &f, &g, F)
        };
        let two = one_of(&[0x66, 0x0f, 0x28, 0xc8]); // movapd xmm1,xmm0
        let text = two.pseudo.join("\n");
        assert!(two.signature.contains("double xmm0, double xmm1)") && !text.contains("no value"), "{text}");
        let zero = one_of(&[0x66, 0x0f, 0x57, 0xc9]); // xorpd xmm1,xmm1
        assert!(zero.signature.contains("double xmm1)"), "{}", zero.signature);
    }

    /// `if (c == 0) return x; if (c < 9) return y; return z;` of three `double`s, which come in
    /// the first three registers: two moves, and nothing says of what kind.
    #[test]
    fn one_of_the_numbers_given_is_the_result() {
        // test rdi,rdi; je 1f; movapd xmm0,xmm1; cmp rdi,8; jbe 1f; movapd xmm0,xmm2; 1: ret
        let f = [0x48, 0x85, 0xff, 0x74, 0x0e, 0x66, 0x0f, 0x28, 0xc1, 0x48, 0x83, 0xff, 0x08, 0x76, 0x04, 0x66, 0x0f, 0x28, 0xc2, 0xc3];
        let said = printed("sysv", &f, &[0xc3], F).signature;
        assert!(said.starts_with("double ") && said.contains("double xmm0, double xmm1, double xmm2"), "{said}");
    }

    /// `div` leaves the quotient in the result's register where the remainder is asked for, and
    /// `mul` the low half of a product whose high half is: neither is made to be returned.
    #[test]
    fn half_of_a_division_nobody_asked_for_is_no_result() {
        // *p = a % b;
        let said = printed("sysv", &[0x48, 0x89, 0xd1, 0x48, 0x89, 0xf8, 0x31, 0xd2, 0x48, 0xf7, 0xf6, 0x48, 0x89, 0x11, 0xc3], &[0xc3], F).signature;
        assert!(said.starts_with("/*unknown*/ "), "{said}");
        // *p = a / 1000: mov rax,rdi; shr rax,3; movabs rdx,0x20c49ba5e353f7cf; mul rdx; shr rdx,4; mov [rsi],rdx; ret
        let said = printed("sysv", &[0x48, 0x89, 0xf8, 0x48, 0xc1, 0xe8, 0x03, 0x48, 0xba, 0xcf, 0xf7, 0x53, 0xe3, 0xa5, 0x9b, 0xc4, 0x20, 0x48, 0xf7, 0xe2, 0x48, 0xc1, 0xea, 0x04, 0x48, 0x89, 0x16, 0xc3], &[0xc3], F).signature;
        assert!(said.starts_with("/*unknown*/ "), "{said}");
        // return a / b;
        let said = printed("sysv", &[0x48, 0x89, 0xf8, 0x31, 0xd2, 0x48, 0xf7, 0xf6, 0xc3], &[0xc3], F).signature;
        assert!(said.starts_with("uint64_t "), "{said}");
        // `if (a / 10 != b) return y - y; return *p = x + x;`: the number on both ways.
        let two = printed("sysv", &[0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48, 0xf7, 0xe7, 0x48, 0xc1, 0xea, 0x03, 0x48, 0x39, 0xd6, 0x74, 0x09, 0xf2, 0x0f, 0x5c, 0xc9, 0x66, 0x0f, 0x28, 0xc1, 0xc3, 0xf2, 0x0f, 0x58, 0xc0, 0xf2, 0x0f, 0x11, 0x01, 0xc3], &[0xc3], F);
        let text = two.pseudo.join("\n");
        assert!(two.signature.starts_with("double ") && !text.contains("return rax"), "{text}");
    }

    /// What a name gives: the integer registers read for certain, the ones that may be,
    /// the floating ones, by position.
    fn said(abi: &'static str, name: &str) -> Option<(u64, u64, u64, u64)> {
        let snap = convention(abi);
        let arch = X64::new();
        uses_of_name(&Ctx::new(&snap, &arch), name).map(|u| (u.ints.read, u.ints.maybe, u.floats.read, u.floats.maybe))
    }

    /// The lift offers every argument register at every call, and
    /// `QPixmap::QPixmap()(rdi.1, rsi, rdx, rcx.2)` was three arguments of the caller's
    /// own. A constructor's name states its arity: a `this` and the listed ones. An
    /// ordinary function's leaves open a `this` and the address of a large result.
    #[test]
    fn a_name_states_the_registers_its_function_takes() {
        for abi in ["sysv", "win64"] {
            let said = |name| said(abi, name);
            assert_eq!(said("QPixmap::QPixmap()"), Some((0b1, 0, 0, 0)), "this only");
            assert_eq!(said("QFont::QFont(QString const&, int)"), Some((0b111, 0, 0, 0)), "this + 2");
            assert_eq!(said("QList<QPair<int, int> >::QList(int, int)"), Some((0b111, 0, 0, 0)),
                       "a template argument's comma is not a parameter separator");
            assert_eq!(said("QPixmap::~QPixmap()"), Some((0b1, 0, 0, 0)), "a destructor too");
            assert_eq!(said("QPixmap::isNull()"), Some((0, 0b11, 0, 0)), "an ordinary method may have both, and lists none");
            assert_eq!(said("QPixmap::isNull() const"), Some((0b1, 0b10, 0, 0)), "a const one has a this");
            assert_eq!(said("f(int, char*)"), Some((0b11, 0b100, 0, 0)), "a plain function may return a large object");
            assert_eq!(said("sub_1400"), None, "an unnamed callee has nothing to read");
            assert_eq!(said("f(int) [clone .constprop.0]"), None, "a copy made for one caller is another function");
            assert_eq!(said("log(char const*, ...)"), Some((0b1, 0b10, 0, 0)), "the dots are no parameter of the list");
            let (snap, arch) = (convention(abi), X64::new());
            let more_follow = |name| uses_of_name(&Ctx::new(&snap, &arch), name).expect("a list").variadic;
            assert!(more_follow("log(char const*, ...)") && !more_follow("log(char const*)"), "and they say that more may follow");
        }
        assert_eq!(said("sysv", "V::set(double, int, float)"), Some((0b1, 0b110, 0b11, 0)), "each file by its own count");
        assert_eq!(said("win64", "V::V(double, int, float)"), Some((0b101, 0, 0b1010, 0)), "a position is one register");
        assert_eq!(said("win64", "V::set(double)"), Some((0, 0b111, 0, 0b111)), "a this that may be there moves the rest");
        assert_eq!(said("sysv", "f(Point, int)"), Some((0b1, 0b1110, 0, 0b11)), "a class by value takes none, one or two");
    }

    /// Where a prototype puts each argument, on the two conventions.
    #[test]
    fn a_prototype_puts_its_arguments_where_the_convention_does() {
        use Slot::{Float, Int, Stack};
        let at = |abi, line| {
            let snap = convention(abi);
            let arch = X64::new();
            slots_of(&Ctx::new(&snap, &arch), Prototype::of_line(line))
        };
        assert_eq!(at("sysv", "gdfp>v"), [Float(0), Int(0), Float(1), Int(1)]);
        assert_eq!(at("win64", "gdfp>v"), [Float(0), Int(1), Float(2), Int(3)]);
        assert_eq!(at("sysv", "ddddddddg>v"), [Int(0), Int(1), Int(2), Int(3), Int(4), Int(5), Stack(0), Stack(1), Float(0)]);
        assert_eq!(at("win64", "ddddg>v"), [Int(0), Int(1), Int(2), Int(3), Stack(0)]);
        assert_eq!(at("sysv", "xdx>x"), [Stack(0), Int(0), Stack(2)]);
        assert_eq!(at("win64", "xd>x"), [Int(0), Int(1)]);
    }
}

#[cfg(all(test, feature = "oracle"))]
mod measure {
    //! How often the rule for a callee nobody knows is right, on calls whose callee is
    //! known: its answer is put aside, the rule is asked, and the two are compared.
    //!
    //!     N0XIS_RULE_FILES='label=image=functions.txt ...' cargo test -p n0xis-core \
    //!         --features oracle the_rule_for_an_unknown_callee -- --nocapture
    //!
    //! `functions.txt` lists function addresses, one a line in hex.
    use super::*;
    use crate::callee::{Callee, Read, callee_of, own_uses, uses_of};
    use crate::{CfgInput, CfgPass, OptimizePass, Pass, SsaPass};
    use n0xis_sources::ImageSource;

    #[derive(Default)]
    struct Count {
        right: usize,
        wrong: usize,
        shown: Vec<String>,
    }

    #[test]
    fn the_rule_for_an_unknown_callee() {
        let Ok(files) = std::env::var("N0XIS_RULE_FILES") else { return };
        for entry in files.split_whitespace() {
            let mut parts = entry.split('=');
            let (label, image, list) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
            let source = ImageSource::load(std::path::Path::new(image)).unwrap();
            let arch = n0xis_arch::X64::new();
            let mut ctx = Ctx::new(&source, &arch);
            ctx.symbols = Some(&source);
            let mut counts: BTreeMap<(&str, &str, &str), Count> = BTreeMap::new();
            let mut missed: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            let (mut calls, mut functions) = (0, 0);
            for line in std::fs::read_to_string(list).unwrap().lines() {
                let va = Va(u64::from_str_radix(line.trim().trim_start_matches("0x"), 16).unwrap());
                let Ok(cfg) = CfgPass.run(&ctx, CfgInput::new(va, 0x8000)) else { continue };
                let Ok(ssa) = SsaPass.run(&ctx, cfg.clone()) else { continue };
                let Ok(opt) = OptimizePass.run(&ctx, ssa.clone()) else { continue };
                functions += 1;
                let own = own_uses(&ctx, &cfg, &opt.blocks, &opt.raw_flow);
                let (ints, floats) = (abi_arg_regs(&ctx), crate::ir::float_arg_registers(&ctx));
                let shared = crate::ir::float_args_share_position(&ctx);
                let all: Vec<&str> = ints.iter().chain(floats).copied().collect();
                let values = Values::new(&cfg, &ssa.blocks, &all);
                let id = crate::typeinfer::ctx_identity(&ctx);
                let mut outgoing = Outgoing::new(&ctx, &cfg, &ssa.blocks, &ssa.raw_flow, &values).unwrap();
                for (bi, b) in ssa.blocks.iter().enumerate() {
                    for (si, s) in b.stmts.iter().enumerate() {
                        let MicroStmt::Call { target, .. } = &s.stmt else { continue };
                        if !is_real_call(target) {
                            continue;
                        }
                        let callee = callee_of(&ctx, &cfg, target);
                        let uses = uses_of(&ctx, id.as_deref(), callee, 4);
                        if uses.open || uses.variadic || uses.ints.maybe | uses.floats.maybe != 0 {
                            continue;
                        }
                        calls += 1;
                        let truth = if matches!(callee, Callee::Library(_)) { "header" } else { "body" };
                        let words = outgoing.given_at(bi, si, &Uses::UNKNOWN);
                        let hidden = AtCall { ctx: &ctx, values: &values, ints: &ints, floats, own: &own, at: (bi, si), target, uses: Uses::UNKNOWN, words };
                        let certain = hidden.certain_words();
                        for k in 0..uses.words.max(hidden.words.len()) {
                            let how = match k {
                                k if k < certain => "set for it",
                                k if k < hidden.words.len() => "maybe",
                                _ => "nothing seen",
                            };
                            let c = counts.entry(("stack", how, truth)).or_default();
                            if k < uses.words { c.right += 1 } else { c.wrong += 1 }
                            if (k < uses.words) != (k < certain) && c.shown.len() < 5000 {
                                c.shown.push(format!("{:#x}#{k}", s.va.0));
                            }
                        }
                        let standing = |regs: &[&str]| -> Vec<Standing> { regs.iter().map(|r| values.at(bi, si, r).map_or(Standing::Nothing, |(_, s)| s)).collect() };
                        let held = [("int", standing(&ints), false), ("float", standing(floats), true)];
                        let top = |float: bool| held.iter().filter(|h| shared || h.2 == float).flat_map(|h| h.1.iter().enumerate()).filter(|(_, s)| **s == Standing::SetForACall).map(|(i, _)| i).max();
                        for (class, regs, float) in &held {
                            for (i, &st) in regs.iter().enumerate() {
                                // One position, two registers: the one set for the call is printed.
                                if shared && st != Standing::SetForACall && held.iter().any(|h| h.2 != *float && h.1.get(i) == Some(&Standing::SetForACall)) {
                                    continue;
                                }
                                let reads = uses.of(*float, i) == Read::Yes;
                                let own_param = own.of(*float, i) == Read::Yes;
                                let how = match st {
                                    Standing::SetForACall => "set for it",
                                    Standing::Nothing if reads => {
                                        missed.entry(class).or_default().push(format!("{:#x}#{i}", s.va.0));
                                        continue;
                                    }
                                    Standing::Nothing => continue,
                                    _ if top(*float).is_some_and(|t| i < t) => match st {
                                        Standing::Held => "below, held",
                                        _ if own_param => "below, own parameter",
                                        _ => "below, as it came",
                                    },
                                    Standing::Held => "maybe, held",
                                    _ if own_param => "maybe, own parameter",
                                    _ => "maybe, as it came",
                                };
                                let c = counts.entry((class, how, truth)).or_default();
                                if reads { c.right += 1 } else { c.wrong += 1 }
                                if !reads && c.shown.len() < 5000 {
                                    c.shown.push(format!("{:#x}#{i}", s.va.0));
                                }
                            }
                        }
                    }
                }
            }
            println!("{label}: {functions} functions, {calls} calls with a callee known whole");
            for ((class, how, truth), c) in counts {
                println!("  {class:5} {how:21} {truth:6} read {:6}  not read {:6}  {}", c.right, c.wrong, c.shown.join(" "));
            }
            for (class, at) in missed {
                println!("  {class:5} nothing there         any    read {:6}  not read {:6}  {}", 0, at.len(), at.join(" "));
            }
        }
    }
}
