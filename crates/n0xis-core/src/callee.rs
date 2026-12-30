// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What a function called from here takes, asked of its own body.
//!
//! The lift passes every argument register at every call, because a call in the
//! bytes does not say how many are meant. Each question here has the same three
//! answers: the callee is known and says so; it is known only in part, or stands
//! behind something unknown, and says so; or nothing can be said. A function that
//! forwards a register it never touched to something unknown takes at least what
//! it reads, and that is all that can be claimed of it.
//!
//! The answers are a pure function of the callee and of how far down it is asked,
//! so they are memoised on both: [`DEPTH`] ends a cycle as well, without a set of
//! functions on the way down whose contents would make the answer depend on who
//! asked first.
//!
//! Being pure, the answers are also kept between processes ([`with_kept_answers`]):
//! a command line runs one process per function, and every one of them asked the same
//! callees again, which doubled the time of a body.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use n0xis_arch::{CallTarget, MicroExpr, MicroStmt};
use n0xis_contracts::Va;
use serde::{Deserialize, Serialize};

use crate::callers::{Transfers, Wanted};
use crate::ir::{CfgArtifact, CfgInput, CfgPass};
use crate::prototypes::Prototype;
use crate::signatures::{KnownSignature, known_signature};
use crate::ssa::{Defines, RawFlow, SsaBlock};
use crate::typeinfer::{CALLEE_SCAN_SIZE, abi_arg_regs, collect_definite_param_regs, ctx_identity};
use crate::{Ctx, OptimizePass, Pass, SsaPass};

/// How many calls down a question goes.
const DEPTH: u8 = 4;

/// How far a question goes for a source of this identity: one with none (a live process)
/// keeps no memo, and asking further down would analyse the same callees again for every
/// path to them.
pub(crate) fn depth(id: &Option<String>) -> u8 {
    if id.is_some() { DEPTH } else { 1 }
}

/// How many arguments a function takes, in the positions of the integer argument
/// registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Takes {
    /// Exactly this many: every path through it was read and nothing it forwards
    /// to is unknown.
    Exactly(usize),
    /// This many read here; beyond that its body does not say.
    AtLeast(usize),
}

impl Takes {
    pub(crate) fn floor(self) -> usize {
        match self {
            Takes::Exactly(n) | Takes::AtLeast(n) => n,
        }
    }
}

/// Of one file of argument registers, by position in the convention's order: the ones a
/// function reads, and the ones it hands on as they came to something that does not say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Regs {
    /// Not read by the body, and in the parameter list the function's name states, or before
    /// the first argument a variadic one leaves unnamed: a caller passes it all the same.
    /// `operator delete(void*, unsigned long)` ignores the size.
    pub declared: u64,
    pub read: u64,
    pub maybe: u64,
}

impl Regs {
    pub(crate) fn first(n: usize) -> Regs {
        Regs { read: if n >= 64 { u64::MAX } else { (1 << n) - 1 }, ..Regs::default() }
    }

    /// One past the highest position read.
    fn floor(self) -> usize {
        (64 - self.read.leading_zeros()) as usize
    }
}

fn bit(at: usize) -> u64 {
    if at < 64 { 1 << at } else { 0 }
}

/// What a function reads of what it is given: **the** one answer its own signature and
/// every call to it are printed from. Per register and not a count, since `f(a, b, c)`
/// whose body ignores `b` leaves whatever was in the second register to be read as an
/// argument, and since the floating registers are a file of their own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Uses {
    pub ints: Regs,
    pub floats: Regs,
    /// Which of the floating ones hold a `float`, and which a `double`. One in neither is
    /// of a width nothing said.
    pub single: u64,
    pub double: u64,
    /// The words of the stack past the registers', on a convention that has both
    /// ([`crate::stack_args::Past`]): so many are given, and up to `words_maybe` may be. A
    /// count, since a word is given only where every one below it is.
    pub words: usize,
    pub words_maybe: usize,
    /// As `single` and `double`, of the words.
    pub word_single: u64,
    pub word_double: u64,
    /// Of the words of the stack, on a convention that passes everything there.
    pub slots: usize,
    /// It may read more than this says: a jump not resolved, a body not read to its end.
    pub open: bool,
    /// What it reads past the last of these depends on what each call says it passed.
    pub variadic: bool,
}

/// What [`Uses`] says of one register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Read {
    Yes,
    /// Passed by what the name states, and not read ([`Regs::declared`]).
    Declared,
    No,
    Unknown,
}

impl Uses {
    /// Nothing known.
    pub(crate) const UNKNOWN: Uses = Uses { ints: Regs { declared: 0, read: 0, maybe: 0 }, floats: Regs { declared: 0, read: 0, maybe: 0 }, single: 0, double: 0, words: 0, words_maybe: 0, word_single: 0, word_double: 0, slots: 0, open: true, variadic: false };

    /// What a body shows, filled in by what its name states: the registers either has. What
    /// the name leaves open counts where the body was not read whole. A body that takes
    /// more than its name states, or another register, is right: a compiler that sees every
    /// caller changes what a function is given and leaves the name.
    fn with(self, by_name: Uses) -> Uses {
        let part = self.open || self.ints.maybe | self.floats.maybe != 0;
        let join = |body: Regs, name: Regs| {
            let declared = (body.declared | name.read) & !body.read;
            if part {
                // Of a body read in part the name is not denied: both are said, and a caller
                // that has nothing in the register gives none.
                return Regs { read: body.read, declared, maybe: (name.maybe | declared) & !body.read };
            }
            // The name does not say whether there is a `this`: with one, the last it lists is
            // a register further on, the first of those it leaves open. One alone is for the
            // address of a large result, which a body cannot do without reading.
            let last = if name.maybe.count_ones() > 1 { name.maybe & name.maybe.wrapping_neg() } else { 0 };
            Regs { read: body.read, declared, maybe: last & !(body.read | declared) }
        };
        let words = self.words.max(by_name.words);
        let mut both = Uses {
            ints: join(self.ints, by_name.ints),
            floats: join(self.floats, by_name.floats),
            words,
            words_maybe: if part { by_name.words_maybe.max(words) } else { words },
            word_single: self.word_single | by_name.word_single,
            word_double: self.word_double | by_name.word_double,
            open: false,
            variadic: self.variadic || by_name.variadic,
            ..self
        };
        for at in 0..64 {
            if both.float_bits(at).is_none() {
                both.say_float_bits(at, by_name.float_bits(at));
            }
        }
        both
    }

    /// How wide the floating argument in that register is, where something says.
    pub(crate) fn float_bits(&self, at: usize) -> Option<n0xis_arch::Bits> {
        match (self.single & bit(at) != 0, self.double & bit(at) != 0) {
            (true, false) => Some(32),
            (false, true) => Some(64),
            _ => None,
        }
    }

    pub(crate) fn say_word_bits(&mut self, k: usize, bits: n0xis_arch::Bits) {
        match bits {
            32 => self.word_single |= bit(k),
            64 => self.word_double |= bit(k),
            _ => {}
        }
    }

    /// Whether word `k` past the registers is given.
    pub(crate) fn of_word(&self, k: usize) -> Read {
        if k < self.words {
            Read::Yes
        } else if self.open || self.variadic || k < self.words_maybe {
            Read::Unknown
        } else {
            Read::No
        }
    }

    /// How wide the floating number in word `k` is, where one is known to be there.
    pub(crate) fn word_bits(&self, k: usize) -> Option<n0xis_arch::Bits> {
        match (self.word_single & bit(k) != 0, self.word_double & bit(k) != 0) {
            (true, false) => Some(32),
            (false, true) => Some(64),
            _ => None,
        }
    }

    pub(crate) fn say_float_bits(&mut self, at: usize, bits: Option<n0xis_arch::Bits>) {
        match bits {
            Some(32) => self.single |= bit(at),
            Some(64) => self.double |= bit(at),
            _ => {}
        }
    }

    pub(crate) fn of(&self, float: bool, at: usize) -> Read {
        let regs = if float { self.floats } else { self.ints };
        if regs.read & bit(at) != 0 || !float && at < self.slots {
            Read::Yes
        } else if regs.declared & bit(at) != 0 {
            Read::Declared
        } else if self.open || self.variadic || regs.maybe & bit(at) != 0 {
            Read::Unknown
        } else {
            Read::No
        }
    }

    /// How many whole registers it takes by the last of those it does not read.
    pub(crate) fn taken_unread(&self) -> usize {
        Regs { read: self.ints.declared, ..Regs::default() }.floor()
    }

    /// Whether the body was not read far enough to say it does not read that register.
    pub(crate) fn may_read(&self, float: bool, at: usize) -> bool {
        (if float { self.floats } else { self.ints }).maybe & bit(at) != 0
    }

    /// The count, for what is asked in positions: of the integer registers, or of either
    /// file where the two share theirs (`shared`).
    fn takes(&self, shared: bool) -> Takes {
        let floats = if shared { self.floats } else { Regs::default() };
        let n = self.slots.max(self.ints.floor()).max(floats.floor());
        let above = |r: Regs| n < 64 && r.maybe >> n != 0;
        if self.open || self.variadic || above(self.ints) || above(floats) { Takes::AtLeast(n) } else { Takes::Exactly(n) }
    }
}

/// Who a call goes to, as far as the image says.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Callee {
    /// An import, by the library's own headers ([`crate::prototypes`]).
    Library(Prototype),
    Known(&'static KnownSignature),
    /// A function of this image under a name the table of names lists. Its body speaks,
    /// and the table only for what the body leaves open: a program has a `send` of its own.
    Named { sig: &'static KnownSignature, body: Va },
    /// A body whose return the image declares ([`crate::declared`]): what it gives
    /// back is the declaration's; what it takes is still its body's to show.
    Declared { body: Va, returns: Returned },
    /// A printf-family call whose format is known here: this many, read off the format.
    Counted(usize),
    /// Another module's function, by the parameter list of its C++ name.
    Mangled(Uses),
    Body(Va),
    Unknown,
}

impl Callee {
    /// The function of this image it is, where it is one.
    fn body(self) -> Option<Va> {
        match self {
            Callee::Body(va) | Callee::Declared { body: va, .. } | Callee::Named { body: va, .. } => Some(va),
            Callee::Library(_) | Callee::Mangled(_) | Callee::Known(_) | Callee::Counted(_) | Callee::Unknown => None,
        }
    }
}

/// What a declared callee gives back.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Returned {
    Nothing,
    /// In the integer return register, this much of it.
    Register(Defines),
    /// A value, not in the integer return register (a float).
    Elsewhere,
}

/// A register that came in and goes on into a call.
#[derive(Clone, Copy, Debug)]
struct Forward {
    /// Of the floating registers; of the integer ones, or a word of the stack, otherwise.
    float: bool,
    /// The position it came in at.
    pos: usize,
    callee: Callee,
    /// The position it is passed at.
    at: usize,
    /// It is passed in a floating register.
    to_float: bool,
    /// Not it but a number made of it is passed there: an instruction here read it, and for
    /// a call that takes the number. `f(double)` called as `f((double)n)` is given `n`.
    made: bool,
    /// What is passed there may also be nobody's ([`crate::ssa::GivenOn::always`]).
    at_times: bool,
    /// The bits of it that are passed, where a write to the rest of the register
    /// replaced the others ([`crate::demand::kept_only_for_calls`]); all of them
    /// otherwise.
    part: Option<u128>,
}

/// What a function's own body says, before anything it calls is asked.
#[derive(Clone, Debug, Default)]
struct Shape {
    /// The registers this body itself reads.
    ints: u64,
    floats: u64,
    /// See [`Uses::single`].
    single: u64,
    double: u64,
    /// See [`Uses::words`].
    words: usize,
    word_single: u64,
    word_double: u64,
    /// The calls that leave with the words where they came, and which of them this body
    /// wrote over.
    words_passed: Vec<(Callee, u64)>,
    /// How many words of the stack, on a convention that passes everything there.
    slots: usize,
    /// The registers a call takes as they came in.
    forwards: Vec<Forward>,
    /// Something in it reads what cannot be listed: an unresolved jump, an instruction
    /// not lifted whose reads are only a bound, a body cut by the window.
    open: bool,
    /// It keeps its unnamed arguments where `va_arg` finds them.
    variadic: bool,
    /// The whole registers before the first of those: C asks for one named parameter at
    /// least, and the function takes them whether or not it reads them.
    named: u64,
    /// Whether a path computes what it returns.
    returns_value: bool,
    /// And computes it for nothing else.
    only_returned: bool,
    /// [`crate::ssa::ReturnEvidence::kept_as_well`].
    kept_as_well: bool,
    /// Whose result a path returns untouched.
    returns_of: Vec<Callee>,
    /// Whose floating result it may pass on ([`crate::ssa::ReturnEvidence::floats`]).
    floats_of: Vec<Callee>,
    /// Beside a value it makes itself.
    floats_and_made: bool,
    /// How wide the floating-point number is that it computes and returns, if it does.
    returns_float: Option<n0xis_arch::Bits>,
    /// It has a `ret`.
    returns_at_all: bool,
    /// How much of the return register the paths that compute a value define
    /// ([`crate::ssa::ReturnEvidence::defines`]).
    defines: Option<Defines>,
}

/// What a function gives back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Gives {
    Value,
    Nothing,
    /// A path returns what something unknown left in the register.
    Unknown,
}

#[derive(Default)]
struct Memo {
    /// Apart, here and below, for the form whose lift asked its callees and the one whose
    /// did not ([`Ctx::lift_asks_callees`]).
    shapes: HashMap<(u64, bool), Option<Arc<Shape>>>,
    uses: HashMap<(u64, u8, bool), Uses>,
    gives: HashMap<(u64, u8, bool), Gives>,
    /// How much of the return register each defines; `None` is "not known", an answer
    /// like the others.
    defines: HashMap<(u64, u8), Option<Defines>>,
    comes_back: HashMap<(u64, u8), bool>,
    flows: HashMap<u64, Option<Flow>>,
    /// The bits each function's own body looks at of each argument register
    /// ([`own_looks`]).
    looks: HashMap<(u64, bool), Option<Arc<Vec<u128>>>>,
    /// The volatile registers a call to each function can change, where its own
    /// instructions are all of it ([`closed_clobbers`]).
    clobbers: HashMap<u64, Option<Arc<BTreeSet<String>>>>,
    /// Whether each function asked about is a stack probe ([`is_probe`]).
    probes: HashMap<u64, bool>,
    /// The direct calls and jumps of the image, once somebody asked for them.
    transfers: Option<Option<Arc<Transfers>>>,
    /// What the callers of each function do with its result ([`wanted`]).
    wanted: HashMap<u64, Wanted>,
    /// Whether what an earlier process kept for this image was taken in.
    taken_in: bool,
    /// How many answers the store holds, as far as this process knows: more here
    /// is something to keep.
    kept: usize,
}

impl Memo {
    /// The answers, not the shapes and graphs they were worked out from: those are
    /// cheap beside the questions and large beside the answers.
    fn answers(&self) -> usize {
        self.uses.keys().filter(|(.., asked)| *asked).count() + self.gives.keys().filter(|(.., asked)| *asked).count() + self.comes_back.len() + self.defines.len()
    }
}

static MEMO: Mutex<Option<(String, Memo)>> = Mutex::new(None);

/// Bound on memo entries, one a question; past it, an answer is worked out each time.
const MEMO_MAX: usize = 200_000;

fn with_memo<R>(id: &str, f: impl FnOnce(&mut Memo) -> R) -> R {
    let mut guard = MEMO.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.as_ref().is_none_or(|(have, _)| have != id) {
        *guard = Some((id.to_string(), Memo::default()));
    }
    f(&mut guard.as_mut().expect("just set").1)
}

/// The answers about an image's functions, as kept between processes: what each takes
/// and gives back, and whether it comes back, at each depth they were asked. Opaque:
/// they are read and written only here, so a store holds nothing it can get wrong.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeptAnswers {
    uses: Vec<(u64, u8, Uses)>,
    gives: Vec<(u64, u8, Gives)>,
    comes_back: Vec<(u64, u8, bool)>,
    #[serde(default)]
    defines: Vec<(u64, u8, Option<Defines>)>,
}

impl KeptAnswers {
    /// How many answers it holds.
    pub fn len(&self) -> usize {
        self.uses.len() + self.gives.len() + self.comes_back.len() + self.defines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where the answers about one image are kept between processes. `identity` is what
/// they are answers about in this process: the image, its names and the decoder
/// (`ctx_identity`). It says nothing of the engine that worked them out, which the
/// store's key has to add, since another build may answer otherwise.
pub trait AnswerStore {
    fn load(&self, identity: &str) -> Option<KeptAnswers>;
    fn store(&self, identity: &str, answers: &KeptAnswers);
}

/// Run `f` with what an earlier process found about this image taken in first, and
/// what `f` found besides kept after. A source with no identity keeps nothing, as
/// in the memo. The store is read once a process for an image, and written when
/// there is something new; a store that cannot be read is an empty one, since every
/// answer can be worked out again.
pub fn with_kept_answers<R>(ctx: &Ctx, store: &dyn AnswerStore, f: impl FnOnce() -> R) -> R {
    let Some(id) = ctx_identity(ctx) else { return f() };
    if !with_memo(&id, |m| m.taken_in) {
        let kept = store.load(&id).unwrap_or_default();
        with_memo(&id, |m| {
            m.taken_in = true;
            m.kept = kept.len();
            for (va, depth, t) in kept.uses {
                if m.uses.len() < MEMO_MAX {
                    m.uses.entry((va, depth, true)).or_insert(t);
                }
            }
            for (va, depth, g) in kept.gives {
                if m.gives.len() < MEMO_MAX {
                    m.gives.entry((va, depth, true)).or_insert(g);
                }
            }
            for (va, depth, d) in kept.defines {
                if m.defines.len() < MEMO_MAX {
                    m.defines.entry((va, depth)).or_insert(d);
                }
            }
            for (va, depth, b) in kept.comes_back {
                if m.comes_back.len() < MEMO_MAX {
                    m.comes_back.entry((va, depth)).or_insert(b);
                }
            }
        });
    }
    let out = f();
    let fresh = with_memo(&id, |m| {
        (m.taken_in && m.answers() > m.kept).then(|| {
            m.kept = m.answers();
            KeptAnswers {
                uses: m.uses.iter().filter(|((.., asked), _)| *asked).map(|(&(va, d, _), &t)| (va, d, t)).collect(),
                gives: m.gives.iter().filter(|((.., asked), _)| *asked).map(|(&(va, d, _), &g)| (va, d, g)).collect(),
                comes_back: m.comes_back.iter().map(|(&(va, d), &b)| (va, d, b)).collect(),
                defines: m.defines.iter().map(|(&(va, d), &w)| (va, d, w)).collect(),
            }
        })
    });
    if let Some(answers) = fresh {
        store.store(&id, &answers);
    }
    out
}

/// A call's callee, by the names the graph resolved for it. A call through a PLT to a
/// function this image defines is that function.
pub(crate) fn callee_of(ctx: &Ctx, cfg: &CfgArtifact, target: &CallTarget) -> Callee {
    let (name, va) = name_and_body(cfg, target);
    if let Some(p) = name.and_then(|n| crate::prototypes::imported(ctx, n)) {
        return Callee::Library(p);
    }
    let sig = name.and_then(|n| known_signature(n.rsplit('!').next().unwrap_or(n)));
    match (sig, va) {
        (Some(sig), Some(va)) if name.is_some_and(|n| !n.contains('!')) => {
            return Callee::Named { sig, body: ctx.symbols.and_then(|s| s.thunk_to(va)).unwrap_or(va) };
        }
        (Some(sig), _) => return Callee::Known(sig),
        (None, _) => {}
    }
    if let Some(uses) = name.and_then(|n| n.split_once('!')).and_then(|(_, n)| crate::interface::uses_of_name(ctx, &crate::demangle::demangle(n))) {
        return Callee::Mangled(uses);
    }
    let Some(va) = va else { return Callee::Unknown };
    let body = ctx.symbols.and_then(|s| s.thunk_to(va)).unwrap_or(va);
    let word = ctx.arch.pointer_size().map(|bytes| n0xis_arch::Bits::from(bytes) * 8);
    let returns = crate::declared::declared_at(ctx, va).zip(word).and_then(|(d, word)| match &d.ret {
        n0xis_contracts::DeclaredType::Void => Some(Returned::Nothing),
        n0xis_contracts::DeclaredType::Scalar(s) if s.is_float() => Some(Returned::Elsewhere),
        ret => crate::declared::defines(ret, word).map(Returned::Register),
    });
    match returns {
        Some(returns) => Callee::Declared { body, returns },
        None => Callee::Body(body),
    }
}

/// The row of the table of names that speaks for the callee at `va` under `name`: of an
/// import by its name, of a function of this image only where its body does not say what
/// it is. A program's own `send` is not the library's, and its arguments are not a socket
/// and a buffer.
pub(crate) fn listed_prototype(ctx: &Ctx, name: &str, va: Option<Va>) -> Option<&'static KnownSignature> {
    let sig = known_signature(name.rsplit('!').next().unwrap_or(name))?;
    // A call to one is given what its format asks for, by the name.
    if format_position(name).is_some() {
        return Some(sig);
    }
    let own = va.filter(|_| !name.contains('!')).map(|va| ctx.symbols.and_then(|s| s.thunk_to(va)).unwrap_or(va));
    let id = ctx_identity(ctx);
    own.is_none_or(|body| said_by_name(ctx, id.as_deref(), sig, body, depth(&id))).then_some(sig)
}

fn name_and_body<'c>(cfg: &'c CfgArtifact, target: &CallTarget) -> (Option<&'c str>, Option<Va>) {
    match target {
        CallTarget::Direct { va } => (cfg.callsites.iter().find(|c| c.target == Some(*va)).and_then(|c| c.target_name.as_deref()), Some(*va)),
        CallTarget::Indirect(t) => match t.as_ref() {
            MicroExpr::Load { addr, .. } => match addr.as_ref() {
                MicroExpr::Const { value, .. } => {
                    let slot = u64::try_from(*value).ok();
                    let site = cfg.callsites.iter().find(|c| c.via_slot.map(|s| s.0) == slot);
                    (site.and_then(|c| c.target_name.as_deref()), site.and_then(|c| c.target))
                }
                _ => (None, None),
            },
            _ => (None, None),
        },
        CallTarget::Intrinsic(_) => (None, None),
    }
}

/// Which argument of a printf-family function is its format, by the name an import
/// or the image's own tables give it. `v*` forms take a `va_list` and are not here.
fn format_position(name: &str) -> Option<usize> {
    let bare = name.rsplit('!').next().unwrap_or(name);
    Some(match bare.rsplit("__").next().filter(|_| bare.contains("libc_so")).unwrap_or(bare) {
        "printf" | "__mingw_printf" => 0,
        "fprintf" | "sprintf" | "dprintf" | "asprintf" | "__mingw_fprintf" | "__mingw_sprintf" | "__printf_chk" => 1,
        "snprintf" | "_snprintf" | "__mingw_snprintf" | "__fprintf_chk" | "__dprintf_chk" | "__asprintf_chk" => 2,
        "__sprintf_chk" => 3,
        "__snprintf_chk" => 4,
        _ => return None,
    })
}

/// Which register file a conversion's argument comes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conversion {
    Int,
    /// A 64-bit integer (`%lld`, `%jd`, `%I64d`): one register like any, two words on
    /// a 32-bit stack.
    Wide,
    Float,
}

impl Conversion {
    /// The bytes it takes on the stack: a `double` and a 64-bit integer are eight
    /// whatever the word, and anything narrower is promoted to one.
    fn stack_bytes(self, word: i128) -> i128 {
        match self {
            Conversion::Int => word,
            Conversion::Wide | Conversion::Float => word.max(8),
        }
    }
}

/// The arguments a format asks for, in order. `None` for what cannot be counted: a
/// positional `%1$d` may read one twice, `%Lf` comes on the stack at a width of its own,
/// and an unknown conversion could mean anything.
fn conversions(format: &[u8]) -> Option<Vec<Conversion>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < format.len() {
        if format[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if format.get(i) == Some(&b'%') {
            i += 1;
            continue;
        }
        let mut wide = false;
        // The Microsoft size prefix, where glibc reads a flag: `%I64d` is 64 bits, `%I32d`
        // and `%Id` a word.
        let mut size_prefix = |i: &mut usize| {
            if format[*i..].starts_with(b"I64") {
                wide = true;
                *i += 3;
            } else if format[*i..].starts_with(b"I32") {
                *i += 3;
            }
        };
        size_prefix(&mut i);
        while matches!(format.get(i), Some(b'#' | b'0' | b'-' | b' ' | b'+' | b'\'' | b'I')) {
            i += 1;
        }
        for _ in 0..2 {
            if format.get(i) == Some(&b'*') {
                out.push(Conversion::Int);
                i += 1;
            }
            while format.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if format.get(i) == Some(&b'$') {
                return None;
            }
            if format.get(i) == Some(&b'.') {
                i += 1;
            } else {
                break;
            }
        }
        size_prefix(&mut i);
        let mut longs = 0;
        while let Some(&c @ (b'h' | b'l' | b'q' | b'j' | b'z' | b't')) = format.get(i) {
            // `ll`, `q` and `j` are 64 bits on every target; `l` is a word on both 32-bit
            // ABIs, and `z` and `t` are.
            longs += usize::from(c == b'l');
            wide |= matches!(c, b'q' | b'j');
            i += 1;
        }
        wide |= longs >= 2;
        match format.get(i)? {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' if wide => out.push(Conversion::Wide),
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'c' | b's' | b'p' | b'n' => out.push(Conversion::Int),
            b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G' => out.push(Conversion::Float),
            b'm' => {}
            _ => return None,
        }
        i += 1;
    }
    Some(out)
}

/// The most a format is read for: past this it is data that merely starts like text.
const LONGEST_FORMAT: usize = 4096;

/// The C string at `va`, with what a format holds and nothing else, whatever comes
/// before it: a linker merges one string into the tail of another, so a format may start
/// inside a longer one, and it need not be long enough to pass for text on its own.
fn format_at(ctx: &Ctx, va: u64) -> Option<Vec<u8>> {
    let bytes = (0..=6).rev().find_map(|shift| ctx.source.read(Va(va), LONGEST_FORMAT >> shift).ok().filter(|b| b.contains(&0)))?;
    let text = &bytes[..bytes.iter().position(|b| *b == 0)?];
    text.iter().all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') || b >= 0x80).then(|| text.to_vec())
}

/// The value a name was given a constant address, directly or by a copy.
fn constant_address(e: &MicroExpr, assigns: &HashMap<&str, &MicroExpr>, depth: u8) -> Option<u64> {
    match e {
        MicroExpr::Const { value, .. } => u64::try_from(*value).ok(),
        MicroExpr::AddrOf(inner) => constant_address(inner, assigns, depth),
        MicroExpr::Var(v) if depth > 0 => constant_address(assigns.get(v.as_str())?, assigns, depth - 1),
        _ => None,
    }
}

fn assigns_of(blocks: &[SsaBlock]) -> HashMap<&str, &MicroExpr> {
    blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| if let MicroStmt::Assign { dst, value } = &s.stmt { Some((dst.as_str(), value)) } else { None }).collect()
}

/// A call to a printf-family function whose format is a string this image holds.
struct FormatCall {
    /// How many arguments stand before the conversions', the format last.
    fixed: usize,
    address: u64,
    conversions: Vec<Conversion>,
    text: Vec<u8>,
}

fn format_call(ctx: &Ctx, cfg: &CfgArtifact, target: &CallTarget, args: &[MicroExpr], assigns: &HashMap<&str, &MicroExpr>) -> Option<FormatCall> {
    let at = format_position(name_and_body(cfg, target).0?)?;
    let address = constant_address(args.get(at)?, assigns, 4)?;
    let text = format_at(ctx, address)?;
    Some(FormatCall { fixed: at + 1, address, conversions: conversions(&text)?, text })
}

/// Where the arguments of a call are, past what its registers hold: which integer
/// registers and vector registers take them on this convention, and where the stack
/// ones start.
struct ArgLayout {
    ints: usize,
    floats: usize,
    /// Win64 gives a position one register in whichever file; System V counts each file.
    shared: bool,
    /// Bytes from the stack pointer at a call to its first stack argument.
    shadow: i128,
    word: i128,
}

fn arg_layout(ctx: &Ctx, ints: usize) -> ArgLayout {
    let shared = crate::ir::float_args_share_position(ctx);
    ArgLayout {
        ints,
        floats: crate::ir::float_arg_registers(ctx).len(),
        shared,
        shadow: if shared { 0x20 } else { 0 },
        word: i128::from(ctx.arch.pointer_size().unwrap_or(8)),
    }
}

/// Where one of a format's arguments is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Int(usize),
    Float(usize),
    /// Bytes past the first stack argument, and what it is.
    Stack(i128, Conversion),
}

/// How many positions a printf-family call is given by its format: registers by
/// position, and on a stack convention, words.
fn counted(layout: &ArgLayout, fc: &FormatCall) -> usize {
    let places = places(layout, fc.fixed, &fc.conversions);
    if layout.ints == 0 {
        let end = places.iter().filter_map(|p| if let Place::Stack(at, c) = p { Some(at + c.stack_bytes(layout.word)) } else { None }).max();
        return end.map_or(fc.fixed, |e| usize::try_from(e / layout.word).unwrap_or(fc.fixed));
    }
    places.iter().filter_map(|p| if let Place::Int(i) = p { Some(i + 1) } else { None }).max().unwrap_or(fc.fixed)
}

fn places(layout: &ArgLayout, fixed: usize, conversions: &[Conversion]) -> Vec<Place> {
    // The arguments before the format's that the registers do not hold are on the
    // stack first: all of them on a stack convention.
    let (mut int, mut float) = (fixed, 0);
    let mut stack = layout.word * fixed.saturating_sub(layout.ints) as i128;
    conversions
        .iter()
        .map(|c| {
            let place = match c {
                _ if layout.shared && int >= layout.ints => None,
                Conversion::Int | Conversion::Wide if int < layout.ints => Some(Place::Int(int)),
                Conversion::Float if layout.shared => Some(Place::Float(int)),
                Conversion::Float if float < layout.floats => Some(Place::Float(float)),
                _ => None,
            };
            match place {
                Some(Place::Int(_)) => int += 1,
                Some(Place::Float(_)) if layout.shared => int += 1,
                Some(Place::Float(_)) => float += 1,
                _ => {
                    let at = stack;
                    stack += c.stack_bytes(layout.word);
                    return Place::Stack(at, *c);
                }
            }
            place.expect("a register place")
        })
        .collect()
}

/// Which version of a register stands where: the writes of each register in the order of
/// the statements, read once and asked at any of them. A function of ten thousand
/// statements asks at each of its calls.
pub(crate) struct Versions<'b> {
    blocks: &'b [SsaBlock],
    idom: Vec<Option<usize>>,
    /// By register.
    writes: HashMap<&'b str, Vec<Write<'b>>>,
}

/// The block, the statement and the version it writes.
type Write<'b> = ((usize, usize), &'b str);

impl<'b> Versions<'b> {
    /// Of `blocks`, built from the graph `cfg`.
    pub(crate) fn of(cfg: &CfgArtifact, blocks: &'b [SsaBlock]) -> Versions<'b> {
        let mut writes: HashMap<&str, Vec<Write>> = HashMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                if let MicroStmt::Assign { dst, .. } | MicroStmt::Call { ret: Some(dst), .. } = &s.stmt {
                    writes.entry(crate::ssa::ssa_root(dst)).or_default().push(((bi, si), dst));
                }
            }
        }
        Versions { blocks, idom: crate::dom::idom_of(cfg), writes }
    }

    /// The block and the statement that write `version` of register `reg`.
    pub(crate) fn written_at(&self, reg: &str, version: &str) -> Option<(usize, usize)> {
        self.writes.get(reg)?.iter().find(|(_, v)| *v == version).map(|(place, _)| *place)
    }

    /// The version of register `reg` standing just before statement `at` of block `b`:
    /// the last write before it in the block, else the block's phi, else what stands at
    /// the end of its immediate dominator, and so up the tree. SSA puts a phi wherever the
    /// paths into a block bring different versions, so a block with none has one version on
    /// every path. Up a chain of single predecessors only, a call after a join was given
    /// nothing: gcc's CRT main lost `movl $0x8,(%esp); call __amsg_exit`'s argument, and
    /// two more of its calls once a call that does not return took an edge away.
    pub(crate) fn before(&self, mut b: usize, at: usize, reg: &str) -> Option<String> {
        self.blocks.get(b)?;
        let writes = self.writes.get(reg).map_or(&[][..], Vec::as_slice);
        let last = |b: usize, at: usize| {
            let k = writes.partition_point(|(place, _)| *place < (b, at)).checked_sub(1)?;
            (writes[k].0.0 == b).then_some(writes[k].1)
        };
        if let Some(v) = last(b, at) {
            return Some(v.to_string());
        }
        for _ in 0..self.blocks.len() {
            if let Some(p) = self.blocks[b].phis.iter().find(|p| p.var == reg) {
                return Some(p.dst.clone());
            }
            match self.idom.get(b).copied().flatten() {
                Some(d) => b = d,
                None if b == 0 => return Some(format!("{reg}.0")),
                // A block the entry does not reach: nothing stands there.
                None => return None,
            }
            self.blocks.get(b)?;
            if let Some(v) = last(b, usize::MAX) {
                return Some(v.to_string());
            }
        }
        None
    }
}

/// Every real call in these blocks, statement or folded into an expression.
pub(crate) fn for_each_call<'b>(blocks: &'b [SsaBlock], f: &mut impl FnMut(&'b CallTarget, &'b [MicroExpr])) {
    fn walk<'b>(e: &'b MicroExpr, f: &mut impl FnMut(&'b CallTarget, &'b [MicroExpr])) {
        if let MicroExpr::Call { target, args } = e
            && !matches!(target, CallTarget::Intrinsic(_))
        {
            f(target, args);
        }
        for c in crate::typeinfer::expr_children(e) {
            walk(c, f);
        }
    }
    for b in blocks {
        for s in &b.stmts {
            if let MicroStmt::Call { target, args, .. } = &s.stmt
                && !matches!(target, CallTarget::Intrinsic(_))
            {
                f(target, args);
            }
            for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                walk(e, f);
            }
        }
        if let Some(c) = &b.condition {
            walk(c, f);
        }
    }
}

/// Is this bare argument the register of its own position as it came in?
fn own_slot(pos: usize, a: &MicroExpr, arg_regs: &[&str]) -> bool {
    matches!(a, MicroExpr::Var(v) if arg_regs.get(pos).is_some_and(|r| v.strip_suffix(".0") == Some(*r)))
}

/// What the function itself reads, and what it passes on untouched.
fn read_here(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow, arg_regs: &[&str]) -> (BTreeSet<String>, Vec<Forward>) {
    // A byte written into a register for a call to take keeps the rest of what came
    // in, and whether that is read is for the callee to say.
    let kept = crate::demand::kept_only_for_calls(blocks, ctx.arch.stack_pointer(), arg_regs);
    let mut used = collect_definite_param_regs(kept.as_ref().map_or(blocks, |(without, _)| without), flow);
    used.extend(flow.moved.iter().cloned());
    // Propagation drops a store nothing loads, and storing it did read the register.
    used.extend(flow.stored_at.keys().filter(|e| !flow.saved.contains(*e)).cloned());
    used.extend(flow.stored_part.keys().cloned());
    let mut forwards = Vec::new();
    let assigns = assigns_of(blocks);
    let layout = arg_layout(ctx, arg_regs.len());
    for s in blocks.iter().flat_map(|b| &b.stmts) {
        let Some((target, args)) = call_of_stmt(&s.stmt) else { continue };
        let Some(fc) = format_call(ctx, cfg, target, args, &assigns) else { continue };
        // A double a format asks for and nothing here set: that is a parameter too. A call
        // folded into what is returned takes the `ret`'s address, after its own.
        let Some(passed) = flow.floats_passed.iter().filter(|p| p.at <= s.va && p.target == *target).max_by_key(|p| p.at) else { continue };
        for p in places(&layout, fc.fixed, &fc.conversions) {
            if let Place::Float(i) = p {
                used.extend(passed.holds.iter().filter(|g| g.at == i).map(|g| format!("{}.0", crate::ir::float_arg_registers(ctx)[g.from])));
            }
        }
    }
    for_each_call(blocks, &mut |target, args| {
        let callee = match format_call(ctx, cfg, target, args, &assigns) {
            Some(fc) => Callee::Counted(counted(&layout, &fc)),
            None => callee_of(ctx, cfg, target),
        };
        for (pos, a) in args.iter().enumerate() {
            if own_slot(pos, a, arg_regs) {
                forwards.push(Forward { float: false, pos, callee, at: pos, to_float: false, made: false, at_times: false, part: None });
            }
        }
    });
    for p in &flow.floats_passed {
        let callee = callee_of(ctx, cfg, &p.target);
        forwards.extend(p.holds.iter().map(|g| Forward { float: true, pos: g.from, callee, at: g.at, to_float: true, made: false, at_times: !g.always, part: None }));
        for (at, entry) in &p.made_of {
            let place = |regs: &[&str]| regs.iter().position(|r| entry.strip_suffix(".0") == Some(*r));
            if let Some((float, pos)) = place(arg_regs).map(|i| (false, i)).or_else(|| Some((true, place(crate::ir::float_arg_registers(ctx))?))) {
                forwards.push(Forward { float, pos, callee, at: *at, to_float: true, made: true, at_times: false, part: None });
            }
        }
    }
    for k in kept.iter().flat_map(|(_, goes)| goes) {
        if let Some(pos) = arg_regs.iter().position(|r| k.entry.strip_suffix(".0") == Some(*r)) {
            forwards.push(Forward { float: false, pos, callee: callee_of(ctx, cfg, k.target), at: k.argument, to_float: false, made: false, at_times: false, part: Some(k.bits) });
        }
    }
    forwards.sort_by_key(|f| std::cmp::Reverse(f.pos));
    (used, forwards)
}

/// The positions of `regs` whose entry value is in `used`.
fn positions(used: &BTreeSet<String>, regs: &[&str]) -> u64 {
    regs.iter().enumerate().filter(|(_, r)| used.contains(&format!("{r}.0"))).fold(0, |m, (i, _)| m | bit(i))
}

/// How many arguments, for what is asked in positions.
fn takes_of(ctx: &Ctx, id: Option<&str>, callee: Callee, depth: u8) -> Takes {
    uses_of(ctx, id, callee, depth).takes(crate::ir::float_args_share_position(ctx))
}

pub(crate) fn uses_of(ctx: &Ctx, id: Option<&str>, callee: Callee, depth: u8) -> Uses {
    match callee {
        Callee::Library(p) => crate::interface::uses_of_prototype(ctx, p),
        Callee::Known(sig) => counted_uses(ctx, sig.params.len(), sig.variadic),
        Callee::Named { sig, body } => match said_by_name(ctx, id, sig, body, depth) {
            true => uses_of(ctx, id, Callee::Known(sig), depth),
            false => uses_of_body(ctx, id, body, depth),
        },
        Callee::Counted(n) => counted_uses(ctx, n, false),
        Callee::Mangled(uses) => uses,
        Callee::Unknown => Uses::UNKNOWN,
        Callee::Body(va) | Callee::Declared { body: va, .. } => uses_of_body(ctx, id, va, depth),
    }
}

/// So many whole arguments: in the registers there are, and past them on the stack.
fn counted_uses(ctx: &Ctx, n: usize, variadic: bool) -> Uses {
    match abi_arg_regs(ctx).len() {
        0 => Uses { ints: Regs::first(n), variadic, ..Uses::default() },
        regs => Uses { ints: Regs::first(n.min(regs)), words: n.saturating_sub(regs), variadic, ..Uses::default() },
    }
}

/// Whether the prototype a name goes by has to speak for the body under it: the body was
/// not read whole, and reads nothing the prototype does not have.
fn said_by_name(ctx: &Ctx, id: Option<&str>, sig: &KnownSignature, body: Va, depth: u8) -> bool {
    let uses = uses_of_body(ctx, id, body, depth);
    uses.open && uses.floats.read == 0 && uses.takes(false).floor() <= sig.params.len()
}

fn uses_of_body(ctx: &Ctx, id: Option<&str>, va: Va, depth: u8) -> Uses {
    if depth == 0 {
        return Uses::UNKNOWN;
    }
    if let Some(id) = id
        && let Some(t) = with_memo(id, |m| m.uses.get(&(va.0, depth, ctx.lift_asks_callees)).copied())
    {
        return t;
    }
    let answer = match shape_of(ctx, id, va) {
        None => Uses::UNKNOWN,
        Some(shape) => resolve(ctx, id, &shape, depth),
    };
    // What the body does not read, or does not say, its name's own parameter list may.
    let named = || crate::ir::symbol_on_entry(ctx, va).and_then(|s| crate::interface::uses_of_name(ctx, &crate::demangle::demangle(&s.name)));
    let answer = match named() {
        Some(by_name) => answer.with(by_name),
        None => answer,
    };
    if let Some(id) = id {
        with_memo(id, |m| {
            if m.uses.len() < MEMO_MAX {
                m.uses.insert((va.0, depth, ctx.lift_asks_callees), answer);
            }
        });
    }
    answer
}

fn resolve(ctx: &Ctx, id: Option<&str>, shape: &Shape, depth: u8) -> Uses {
    let mut uses = Uses {
        ints: Regs { read: shape.ints, declared: shape.named & !shape.ints, ..Regs::default() },
        floats: Regs { read: shape.floats, ..Regs::default() },
        single: shape.single,
        double: shape.double,
        words: shape.words,
        words_maybe: 0,
        word_single: shape.word_single,
        word_double: shape.word_double,
        slots: shape.slots,
        open: shape.open,
        variadic: shape.variadic,
    };
    for f in &shape.forwards {
        let have = if f.float { &uses.floats } else { &uses.ints };
        let known = have.read & bit(f.pos) != 0 || !f.float && f.pos < uses.slots;
        if known && !(f.float && !f.made && uses.float_bits(f.pos).is_none()) {
            continue;
        }
        let callee = uses_of(ctx, id, f.callee, depth - 1);
        // Handed on as it came to one whose name declares it and whose body does not read
        // it: given here too, or dropped by a compiler that saw both and left the name.
        let said = match callee.of(f.to_float, f.at) {
            Read::Unknown | Read::Declared if f.made => Read::Yes,
            Read::Declared => Read::Unknown,
            said => said,
        };
        if f.float && !f.made && said == Read::Yes {
            uses.say_float_bits(f.pos, callee.float_bits(f.at));
        }
        if known {
            continue;
        }
        let reads = said == Read::Yes && (f.to_float || reads_part(ctx, id, f, depth - 1));
        let have = if f.float { &mut uses.floats } else { &mut uses.ints };
        if reads {
            have.read |= bit(f.pos);
        } else if said == Read::Unknown && !f.at_times {
            have.maybe |= bit(f.pos);
        }
    }
    // The room its own words take is the callee's too, so a jump there passes no more of them
    // than the function was given: one that writes none and passes four was given four.
    for (callee, written) in &shape.words_passed {
        let theirs = uses_of(ctx, id, *callee, depth - 1);
        uses.words = uses.words.max(theirs.words);
        uses.words_maybe = uses.words_maybe.max(theirs.words_maybe);
        uses.word_single |= theirs.word_single & !written;
        uses.word_double |= theirs.word_double & !written;
    }
    uses
}

/// Whether the callee of `f`, known to take that argument, looks at any of the bits
/// passed to it.
fn reads_part(ctx: &Ctx, id: Option<&str>, f: &Forward, depth: u8) -> bool {
    f.part.is_none_or(|bits| bits & looks_at(ctx, id, f.callee, f.at, depth) != 0)
}

/// The bits `callee` looks at of its argument `at`, asked down as [`takes_of`] is.
/// All of them wherever something of it is not seen.
fn looks_at(ctx: &Ctx, id: Option<&str>, callee: Callee, at: usize, depth: u8) -> u128 {
    let Some(va) = callee.body() else { return u128::MAX };
    let Some(shape) = (depth > 0).then(|| shape_of(ctx, id, va)).flatten() else { return u128::MAX };
    let Some(own) = own_looks(ctx, id, va) else { return u128::MAX };
    let mut looks = own.get(at).copied().unwrap_or(u128::MAX);
    for f in shape.forwards.iter().filter(|f| !f.float && f.pos == at) {
        if f.made {
            return u128::MAX;
        }
        if uses_of(ctx, id, f.callee, depth - 1).of(false, f.at) == Read::Yes {
            looks |= f.part.unwrap_or(u128::MAX) & looks_at(ctx, id, f.callee, f.at, depth - 1);
        }
    }
    // It takes the argument for a reason this does not see.
    if looks == 0 { u128::MAX } else { looks }
}

/// The bits the body at `va` itself looks at of each argument register, what it
/// passes to calls left out; a register it moves or stores is looked at whole.
fn own_looks(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Arc<Vec<u128>>> {
    if let Some(id) = id
        && let Some(l) = with_memo(id, |m| m.looks.get(&(va.0, ctx.lift_asks_callees)).cloned())
    {
        return l;
    }
    let ask = || {
        let body = body_of(ctx, id, va)?;
        let opt = &body.opt;
        let whole = |entry: &String| opt.raw_flow.moved.contains(entry) || opt.raw_flow.stored_at.contains_key(entry);
        let looks = abi_arg_regs(ctx).into_iter().map(|r| format!("{r}.0"));
        let seen = crate::demand::looked_at_unasked(&opt.blocks, ctx.arch.stack_pointer());
        Some(Arc::new(looks.map(|entry| if whole(&entry) { u128::MAX } else { seen(&entry) }).collect()))
    };
    let looks: Option<Arc<Vec<u128>>> = ask();
    if let Some(id) = id {
        with_memo(id, |m| {
            if m.looks.len() < MEMO_MAX {
                m.looks.insert((va.0, ctx.lift_asks_callees), looks.clone());
            }
        });
    }
    looks
}

fn shape_of(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Arc<Shape>> {
    if let Some(id) = id
        && let Some(s) = with_memo(id, |m| m.shapes.get(&(va.0, ctx.lift_asks_callees)).cloned())
    {
        return s;
    }
    let shape = analyse(ctx, id, va).map(Arc::new);
    if let Some(id) = id {
        with_memo(id, |m| {
            if m.shapes.len() < MEMO_MAX {
                m.shapes.insert((va.0, ctx.lift_asks_callees), shape.clone());
            }
        });
    }
    shape
}

/// The volatile registers a call to the function at `va` can change, normalized,
/// where the function's own instructions are all of it: its writes as the decoder lists
/// them ([`crate::summary::volatile_writes`]) on the paths that come back
/// ([`blocks_that_come_back`]). `None` is "any of them".
fn closed_clobbers(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Arc<BTreeSet<String>>> {
    if let Some(id) = id
        && let Some(c) = with_memo(id, |m| m.clobbers.get(&va.0).cloned())
    {
        return c;
    }
    // The graph first, which is kept: nearly every function calls something on its way
    // back, and is answered without its instructions being read again.
    // Of a source that keeps no answers only a leaf is asked, read once.
    let read = || {
        let plain = Ctx { noreturn_on_demand: false, ..*ctx };
        CfgPass.run(&plain, CfgInput::new(va, CALLEE_SCAN_SIZE)).ok().filter(|cfg| cfg.start == va && !cfg.blocks.is_empty())
    };
    let whole = || {
        let cfg = read().filter(crate::summary::writes_are_all_of_it)?;
        Some(Arc::new(crate::summary::volatile_writes(ctx, &cfg).iter().map(|r| ctx.arch.normalize_reg(r)).collect()))
    };
    let of_the_paths = |id| blocks_that_come_back(ctx, id, va).and_then(|on_the_way| {
        let cfg = read()?;
        // A jump out of the function on one side of a branch is a call site, and no edge.
        let leaves = |b: &crate::ir::CfgBlock| b.terminator == "cjmp" && b.successors.len() < 2;
        let blocks: Vec<&crate::ir::CfgBlock> = on_the_way.iter().filter_map(|&i| cfg.blocks.get(i)).collect();
        if cfg.end_by.is_cut() || blocks.iter().any(|b| leaves(b)) {
            return None;
        }
        Some(Arc::new(crate::summary::volatile_writes_of(ctx, blocks).iter().map(|r| ctx.arch.normalize_reg(r)).collect()))
    });
    let found = id.map_or_else(whole, of_the_paths);
    if let Some(id) = id {
        with_memo(id, |m| {
            if m.clobbers.len() < MEMO_MAX {
                m.clobbers.insert(va.0, found.clone());
            }
        });
    }
    found
}

/// Is the function at `va` one that touches the pages of its caller's stack and changes
/// nothing for it ([`crate::alloca::probes_the_stack`])? Another image's is known by name.
pub(crate) fn is_probe(ctx: &Ctx, va: Va) -> bool {
    let id = ctx_identity(ctx);
    if let Some(id) = &id
        && let Some(known) = with_memo(id, |m| m.probes.get(&va.0).copied())
    {
        return known;
    }
    let imported = || crate::ir::entry_symbol(ctx, va).is_some_and(|(sym, from)| matches!(from, crate::NameFrom::Import { .. }) && crate::alloca::is_probes_name(&sym.name));
    let answer = crate::alloca::probes_the_stack(ctx, va, CALLEE_SCAN_SIZE) || imported();
    if let Some(id) = &id {
        with_memo(id, |m| {
            if m.probes.len() < MEMO_MAX {
                m.probes.insert(va.0, answer);
            }
        });
    }
    answer
}

/// What the callers of the function at `va` do with its result ([`crate::callers`]).
fn wanted(ctx: &Ctx, id: Option<&str>, va: Va) -> Wanted {
    let (Some(id), Some(reg)) = (id, crate::ir::abi_return_register(ctx)) else { return Wanted::NotSaid };
    if let Some(known) = with_memo(id, |m| m.wanted.get(&va.0).copied()) {
        return known;
    }
    let all = with_memo(id, |m| m.transfers.clone()).unwrap_or_else(|| {
        let all = Transfers::of(ctx).map(Arc::new);
        with_memo(id, |m| m.transfers = Some(all.clone()));
        all
    });
    let answer = all.map_or(Wanted::NotSaid, |all| all.wanted(ctx, va, &reg));
    with_memo(id, |m| {
        if m.wanted.len() < MEMO_MAX {
            m.wanted.insert(va.0, answer);
        }
    });
    answer
}

/// What the function at `va` gives, with what its callers do beside what its body says. One
/// that reads the result shows that there is one, where the body left it open. Where each
/// drops it and the body has only the result of a call of its own, which it may be dropping
/// too, nobody has said that it returns one.
fn with_its_callers(ctx: &Ctx, id: Option<&str>, va: Va, own_value: bool, by_body: Gives) -> Gives {
    match by_body {
        Gives::Unknown if wanted(ctx, id, va) == Wanted::Read => Gives::Value,
        Gives::Value if !own_value && wanted(ctx, id, va) == Wanted::Dropped => Gives::Unknown,
        said => said,
    }
}

/// The blocks of the function at `va` that lie on a path from its entry which may come
/// back, as indexes into its graph, where none of them calls anything that comes back and
/// each path ends in a `ret`: what is written there is all a caller can see changed. A
/// path that ends in a call that never returns changes nothing for the caller, and a check
/// of the stack's cookie has one: `cmp; jne fail; ret; fail: call report`.
fn blocks_that_come_back(ctx: &Ctx, id: &str, va: Va) -> Option<Vec<usize>> {
    let flow = flow_of(ctx, id, va)?;
    let ends = |t: &Va| !comes_back(ctx, id, *t, DEPTH - 1);
    let (mut seen, mut work, mut out) = (vec![false; flow.1.len()], vec![flow.0], Vec::new());
    while let Some(i) = work.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let b = &flow.1[i];
        if b.calls.iter().any(ends) {
            continue;
        }
        if b.calls_out {
            return None;
        }
        match &b.exit {
            FlowExit::Ends => continue,
            FlowExit::Tail(Some(t)) if ends(t) => continue,
            FlowExit::Returns => {}
            FlowExit::Goes(next) => work.extend(next.iter().copied()),
            FlowExit::Tail(_) | FlowExit::MayReturn => return None,
        }
        out.push(i);
    }
    Some(out)
}

/// A register a direct call's callee does not write keeps its value across the
/// call: the marker the lift puts on every register the convention lets a callee
/// change goes, where the callee's own instructions show it is not changed and
/// something after the call reads it. gcc allocates registers across a call to a
/// function in the same unit by what that function clobbers, and keeps a value in
/// `r9` over it: the body printed `r9.2`, a name nothing defines, where the machine
/// reads what was there before the call.
///
/// Only on proof: a callee that calls anything, leaves by a jump not read, or was
/// not read to its end keeps every marker. Only on x86-64, whose call leaves the
/// return address on the stack: where the call itself writes a register (`lr`),
/// the callee's instructions are not all of what changes.
///
/// A later call's argument list is no read here: the lift gives every call all the
/// convention's argument registers, and which of them a callee takes is settled
/// later by its count. Counted as reads they made a kept register an argument of the
/// next call whose count is not known (`luaV_equalobj` given 6 where it takes 3), and
/// made every call site ask its callee, a third more time on a decompile.
///
/// The register a result is left in is one like the others, whatever reads it after: a
/// function's `ret` does. `mov rax,rbx; mov rcx,[cookie]; xor rcx,rsp; call check; ret`
/// returned what the check gives, which is nothing, and the function printed `void`.
///
/// And where the floating result register is read after a call that may change it, and the
/// integer one is not, what is read is the call's result: the lift gives every call the
/// integer one, and `atan(x) + 1.0` added one to a register nothing defines.
///
/// Whether a callee takes a number or gives one is read off its own SSA form, made by this
/// same step: that one is made without asking, and what would be asked is left as the lift
/// has it ([`Ctx::lift_asks_callees`]).
pub(crate) fn keep_what_callees_leave(ctx: &Ctx, cfg: &CfgArtifact, lifted: &mut crate::lift::LiftedFunction) {
    if ctx.arch.name() != "x86-64" {
        return;
    }
    let marked = |s: &crate::lift::LiftedStmt| match &s.stmt {
        MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } if u == n0xis_arch::CALL_CLOBBER => Some(ctx.arch.normalize_reg(dst)),
        _ => None,
    };
    if !lifted.blocks.iter().flat_map(|b| &b.stmts).any(|s| marked(s).is_some()) {
        return;
    }
    let live_out = registers_read_after(ctx, cfg, lifted);
    let id = ctx_identity(ctx);
    let below = ctx.asking_nothing();
    let takes_a_float = |callee: Va| !ctx.lift_asks_callees || uses_of(&below, id.as_deref(), callee_of(&below, cfg, &CallTarget::Direct { va: callee }), depth(&id)).of(true, 0) != Read::No;
    let float_result = crate::ir::float_return_registers(ctx).0.map(|r| ctx.arch.normalize_reg(r));
    let result = crate::ir::abi_return_register(ctx);
    // A `ret` reads the floating one too where this function put something there.
    let makes_a_float = lifted.blocks.iter().flat_map(|b| &b.stmts).any(|s| marked(s).is_none() && matches!(&s.stmt, MicroStmt::Assign { dst, .. } if float_result == Some(ctx.arch.normalize_reg(dst))));
    for (i, block) in lifted.blocks.iter_mut().enumerate() {
        let calls: HashMap<Va, Va> = block
            .stmts
            .iter()
            .filter_map(|s| match &s.stmt {
                MicroStmt::Call { target: CallTarget::Direct { va }, .. } => Some((s.va, *va)),
                _ => None,
            })
            .collect();
        if !block.stmts.iter().any(|s| marked(s).is_some()) {
            continue;
        }
        // Each call whose floating result is read, and the marker over that register.
        let mut floating: Vec<(usize, usize)> = Vec::new();
        let mut marker: Option<(usize, Va)> = None;
        let mut written: HashMap<Va, Option<Arc<BTreeSet<String>>>> = HashMap::new();
        // Read backwards: a marker is worth asking about where what follows it reads it.
        let mut read: BTreeMap<String, bool> = live_out.get(i).cloned().unwrap_or_default();
        let mut keep = vec![true; block.stmts.len()];
        for (k, s) in block.stmts.iter().enumerate().rev() {
            if let Some(reg) = marked(s)
                && (read.contains_key(&reg) || makes_a_float && float_result.as_ref() == Some(&reg))
            {
                let beside_a_lane = read.remove(&reg);
                let read_after = beside_a_lane.is_some();
                if let Some(&callee) = calls.get(&s.va) {
                    let changes = written.entry(callee).or_insert_with(|| closed_clobbers(ctx, id.as_deref(), callee));
                    // What only the `ret` would read may have been the call's argument, where it
                    // takes one there: `f(50.5); return;` is no `return 50.5`.
                    let argument = || !read_after && takes_a_float(callee);
                    keep[k] = changes.as_ref().is_none_or(|w| w.contains(&reg)) || argument();
                }
                if keep[k] && beside_a_lane == Some(false) && float_result.as_ref() == Some(&reg) {
                    marker = Some((k, s.va));
                }
                continue;
            }
            if matches!(s.stmt, MicroStmt::Call { .. })
                && let Some((at, _)) = marker.take().filter(|(_, va)| *va == s.va)
                // Where both are read the callee may still say: an `fnstsw %ax` writes part of
                // `rax` and so reads the rest, and that is no use of what `atan` left there.
                && (result.as_ref().is_some_and(|r| !read.contains_key(r))
                    || matches!(&s.stmt, MicroStmt::Call { target, .. } if ctx.lift_asks_callees && float_given(&below, id.as_deref(), callee_of(&below, cfg, target), depth(&id)).is_some()))
            {
                floating.push((k, at));
            }
            step_back(ctx, &s.stmt, &mut read);
        }
        // What the callee leaves is the value from before the call: the marker becomes
        // a copy of the register into itself, so the version after the call says it
        // came through one.
        for (s, keep) in block.stmts.iter_mut().zip(keep) {
            if !keep && let MicroStmt::Assign { dst, value } = &mut s.stmt {
                *value = MicroExpr::Var(dst.clone());
            }
        }
        for (call, marker) in floating {
            let (before, after) = block.stmts.split_at_mut(marker);
            if let (MicroStmt::Call { ret: Some(ret), .. }, MicroStmt::Assign { dst, .. }) = (&mut before[call].stmt, &mut after[0].stmt) {
                std::mem::swap(ret, dst);
            }
        }
        // The integer result's register has no marker, since the call is given it.
        let mut stmts = Vec::with_capacity(block.stmts.len());
        for mut s in std::mem::take(&mut block.stmts) {
            let mut copy = None;
            if let MicroStmt::Call { target: CallTarget::Direct { va }, ret, .. } = &mut s.stmt
                && ret.is_some()
                && *ret == result
                && let Some(reg) = &result
                && closed_clobbers(ctx, id.as_deref(), *va).is_some_and(|w| !w.contains(&ctx.arch.normalize_reg(reg)))
                // One that gives a floating number gives it in the other register, and the
                // lift's form is what says so where nothing here reads it but the `ret`.
                && ctx.lift_asks_callees
                && float_given(&below, id.as_deref(), Callee::Body(*va), depth(&id)).is_none()
            {
                *ret = None;
                copy = Some(crate::lift::LiftedStmt { va: s.va, stmt: MicroStmt::Assign { dst: reg.clone(), value: MicroExpr::Var(reg.clone()) } });
            }
            stmts.push(s);
            stmts.extend(copy);
        }
        block.stmts = stmts;
    }
}

/// `read` before `stmt`, from `read` after it: what it writes is not read before it,
/// what it reads is. A call's argument list is not a read (see
/// [`keep_what_callees_leave`]); its target, where computed, is. Nor is a `ret`, which the
/// lift has return the integer register whatever the function gives.
///
/// With each register, whether all that reads it is a write of one lane, which keeps the
/// rest of it ([`n0xis_arch::lane_merge`]): `cvtsi2sd xmm0,ebx` after a call is no use of
/// a number the call gave there.
fn step_back(ctx: &Ctx, stmt: &MicroStmt, read: &mut BTreeMap<String, bool>) {
    let written = match stmt {
        MicroStmt::Assign { dst, .. } | MicroStmt::Call { ret: Some(dst), .. } => Some(ctx.arch.normalize_reg(dst)),
        _ => None,
    };
    if let Some(w) = written {
        read.remove(&w);
    }
    let exprs: Vec<&MicroExpr> = match stmt {
        MicroStmt::Call { target: CallTarget::Indirect(t), .. } => vec![t],
        MicroStmt::Call { .. } | MicroStmt::Return(_) => Vec::new(),
        other => crate::optimize::stmt_read_exprs(other).collect(),
    };
    let kept = match stmt {
        MicroStmt::Assign { value, .. } => n0xis_arch::lane_merge(value),
        _ => None,
    };
    let (kept, exprs) = kept.map_or((None, exprs), |(kept, written, _)| (Some(kept), vec![written]));
    for (e, beside_a_lane) in kept.map(|e| (e, true)).into_iter().chain(exprs.into_iter().map(|e| (e, false))) {
        let mut vars = BTreeSet::new();
        crate::ssa::collect_expr_vars(e, &mut vars);
        note_reads(vars.iter().map(|v| (ctx.arch.normalize_reg(v), beside_a_lane)), read);
    }
}

/// A register read in two places is read beside a lane where both of them read it so.
fn note_reads(reads: impl Iterator<Item = (String, bool)>, into: &mut BTreeMap<String, bool>) {
    for (reg, beside_a_lane) in reads {
        into.entry(reg).and_modify(|b| *b &= beside_a_lane).or_insert(beside_a_lane);
    }
}

/// For each lifted block, the registers some path from its end reads before writing,
/// by [`step_back`]: the usual liveness, to a fixed point over the graph's edges.
fn registers_read_after(ctx: &Ctx, cfg: &CfgArtifact, lifted: &crate::lift::LiftedFunction) -> Vec<BTreeMap<String, bool>> {
    let index: HashMap<u64, usize> = cfg.blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
    let succ: Vec<Vec<usize>> = cfg.blocks.iter().map(|b| b.successors.iter().filter_map(|s| index.get(&s.to.0).copied()).collect()).collect();
    let n = lifted.blocks.len().min(cfg.blocks.len());
    let mut live_in: Vec<BTreeMap<String, bool>> = vec![BTreeMap::new(); n];
    let mut live_out = live_in.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let mut out = BTreeMap::new();
            for &s in succ[i].iter().filter(|&&s| s < n) {
                note_reads(live_in[s].iter().map(|(reg, b)| (reg.clone(), *b)), &mut out);
            }
            let mut inn = out.clone();
            for s in lifted.blocks[i].stmts.iter().rev() {
                step_back(ctx, &s.stmt, &mut inn);
            }
            if inn != live_in[i] {
                live_in[i] = inn;
                changed = true;
            }
            live_out[i] = out;
        }
    }
    live_out
}

/// A function as its callers ask about it: its graph, and its optimized form with the
/// words it was given on the stack named ([`crate::stack_args::name_words`]).
pub(crate) struct Body {
    pub(crate) cfg: CfgArtifact,
    pub(crate) opt: crate::OptArtifact,
}

/// The bodies asked for last, the newest at the back. What a callee takes, which bits it
/// looks at and what types its parameters have are three questions with an answer each in
/// a memo, all read off the one form, and a caller asks them one after another.
#[derive(Default)]
struct Bodies {
    id: String,
    kept: std::collections::VecDeque<((u64, bool), Arc<Body>)>,
    insns: usize,
}

static BODIES: Mutex<Option<Bodies>> = Mutex::new(None);

/// How many instructions the bodies kept may have between them: a form is some hundreds
/// of bytes an instruction.
const BODIES_MAX_INSNS: usize = 32_768;

/// The body of the function at `va`, `None` where it is not one that starts there.
pub(crate) fn body_of(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Arc<Body>> {
    let key = (va.0, ctx.lift_asks_callees);
    if let Some(id) = id {
        let mut guard = BODIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(b) = guard.as_mut().filter(|b| b.id == id)
            && let Some(at) = b.kept.iter().rposition(|(k, _)| *k == key)
            && let Some(found) = b.kept.remove(at)
        {
            let body = found.1.clone();
            b.kept.push_back(found);
            return Some(body);
        }
    }
    let cfg = CfgPass.run(ctx, CfgInput::new(va, CALLEE_SCAN_SIZE)).ok()?;
    if cfg.start != va {
        return None;
    }
    let mut ssa = SsaPass.run(ctx, cfg.clone()).ok()?;
    crate::stack_args::name_words(ctx, &mut ssa.blocks, &ssa.raw_flow);
    let mut opt = OptimizePass.run(ctx, ssa).ok()?;
    opt.delta = Vec::new();
    let body = Arc::new(Body { cfg, opt });
    if let Some(id) = id {
        let mut guard = BODIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let b = guard.get_or_insert_default();
        if b.id != id {
            *b = Bodies { id: id.to_string(), ..Bodies::default() };
        }
        b.insns += body.cfg.insn_count;
        b.kept.push_back((key, body.clone()));
        while b.insns > BODIES_MAX_INSNS
            && let Some((_, oldest)) = b.kept.pop_front()
        {
            b.insns -= oldest.cfg.insn_count;
        }
    }
    Some(body)
}

fn analyse(ctx: &Ctx, id: Option<&str>, va: Va) -> Option<Shape> {
    let body = body_of(ctx, id, va)?;
    let Body { cfg, opt } = &*body;
    let taken = what_it_takes(ctx, cfg, &opt.blocks, &opt.raw_flow);
    let returns = &opt.raw_flow.returns;
    let others = |calls: &[CallTarget]| calls.iter().map(|t| callee_of(ctx, cfg, t)).filter(|c| c.body() != Some(va)).collect();
    let (returns_of, floats_of) = (others(&returns.calls), others(&returns.floats.calls));
    let only_returned = made_for_the_caller(ctx, cfg, returns);
    let returns_float = opt.float_return.then(|| crate::typeinfer::float_return_bits(&opt.blocks, &|e| match e {
        MicroExpr::Var(v) => {
            let at = crate::ir::float_arg_registers(ctx).iter().position(|r| v.strip_suffix(".0") == Some(*r))?;
            Uses { single: taken.single, double: taken.double, ..Uses::default() }.float_bits(at)
        }
        _ => None,
    }));
    Some(Shape { returns_float, returns_value: returns.value, only_returned, kept_as_well: returns.kept_as_well(), returns_of, floats_of, floats_and_made: returns.floats.and_made, returns_at_all: returns.any, defines: returns.defines, ..taken })
}

/// The half of a [`Shape`] that says what the function is given.
fn what_it_takes(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow) -> Shape {
    let arg_regs = abi_arg_regs(ctx);
    let float_regs = crate::ir::float_arg_registers(ctx);
    let (mut used, mut forwards) = read_here(ctx, cfg, blocks, flow, &arg_regs);
    let stack = stack_shape(ctx, cfg, blocks, flow);
    if let Some((_, f, _)) = &stack {
        forwards.extend(f.iter().copied());
    }
    let unnamed_from = unnamed_arguments_from(ctx, blocks, flow, &arg_regs);
    if let Some(from) = unnamed_from {
        // What it keeps there it may or may not read, by what the caller said.
        let copied: BTreeSet<&str> = flow.moved.iter().map(String::as_str).collect();
        for r in &arg_regs[from..] {
            let entry = format!("{r}.0");
            if !copied.contains(entry.as_str()) {
                used.remove(&entry);
            }
        }
        // The vector registers are kept beside them, whole, all eight, whichever of them
        // hold an argument: what the body does with one besides is what says it is read.
        let entries: BTreeSet<String> = float_regs.iter().map(|r| format!("{r}.0")).filter(|e| flow.stored_at.contains_key(e)).collect();
        if !entries.is_empty() {
            let mut besides = blocks.to_vec();
            for b in &mut besides {
                b.stmts.retain(|s| !matches!(&s.stmt, MicroStmt::Store { value: MicroExpr::Var(v), .. } if entries.contains(v)));
            }
            let read = collect_definite_param_regs(&besides, flow);
            used.retain(|e| !entries.contains(e) || copied.contains(e.as_str()) || read.contains(e) || flow.stored_part.contains_key(e));
        }
    }
    let floats = positions(&used, float_regs);
    // By what the body does with it, and by the width it is stored at.
    let (mut single, mut double) = (0, 0);
    for (i, reg) in float_regs.iter().enumerate().filter(|(i, _)| floats & bit(*i) != 0) {
        let entry = format!("{reg}.0");
        let stored = || flow.stored_part.get(&entry).copied().or_else(|| crate::typeinfer::float_param_stored(blocks, &entry));
        let signed = || crate::floats::signed_param_bits(blocks, &entry, ctx.image?);
        match crate::typeinfer::float_param_bits(blocks, &entry).or_else(signed).or_else(stored) {
            Some(32) => single |= bit(i),
            Some(64) => double |= bit(i),
            _ => {}
        }
    }
    let (mut words, mut word_single, mut word_double, mut words_passed) = (0, 0, 0, Vec::new());
    if let (Some(past), Some(sp)) = (crate::stack_args::Past::of(ctx), ctx.arch.stack_pointer()) {
        words = past.taken(blocks, flow, sp, unnamed_from.is_some());
        for k in 0..words {
            match crate::typeinfer::float_param_bits(blocks, &past.entry(k)) {
                Some(32) => word_single |= bit(k),
                Some(64) => word_double |= bit(k),
                _ => {}
            }
        }
        let written = (0..crate::stack_args::Past::MOST).filter(|k| past.holds(&flow.frame.stored, past.own(*k))).fold(0, |m, k| m | bit(k));
        words_passed = crate::stack_args::tails(ctx, cfg, blocks).into_iter().map(|t| (callee_of(ctx, cfg, t), written)).collect();
    }
    Shape {
        ints: positions(&used, &arg_regs),
        floats,
        single,
        double,
        words,
        word_single,
        word_double,
        words_passed,
        slots: stack.as_ref().map_or(0, |(n, _, _)| *n),
        forwards,
        open: reads_what_cannot_be_listed(cfg, blocks) || flow.frame.unwinds || stack.is_some_and(|(_, _, open)| open),
        variadic: unnamed_from.is_some(),
        // A position on Win64 is of either class, and which one is not said there. One that
        // keeps no whole register, since it asks for `double`s only, says nothing of them.
        named: unnamed_from.filter(|&n| n < arg_regs.len() && !crate::ir::float_args_share_position(ctx)).map_or(0, |n| Regs::first(n).read),
        ..Shape::default()
    }
}

/// What the function in hand reads of what it is given, by the same reading as a caller of
/// it goes by.
pub(crate) fn own_uses(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow) -> Uses {
    if let Some(known) = flow.own {
        return known;
    }
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    resolve(ctx, id.as_deref(), &what_it_takes(ctx, cfg, blocks, flow), depth + 1)
}

/// How far down a tail jump's slots are offered to its callee: past this a function
/// that only passes its arguments on is counted short.
const TAIL_SLOTS: usize = 16;

/// The stack convention's half of [`read_here`] ([`crate::stack_args`]): the slots a
/// body reads, the ones a tail jump passes on as they came, and whether a pointer into
/// them is taken. `None` on a register convention.
/// The slots read, the positions passed on and to whom, and whether a pointer into them is taken.
type StackShape = (usize, Vec<Forward>, bool);

fn stack_shape(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow) -> Option<StackShape> {
    let own = crate::stack_args::own_args(ctx, cfg, blocks, flow)?;
    let passed = |t, k| Forward { float: false, pos: k, callee: callee_of(ctx, cfg, t), at: k, to_float: false, made: false, at_times: false, part: None };
    let mut forwards: Vec<Forward> =
        own.tails.iter().flat_map(|t| (0..TAIL_SLOTS).filter(|k| !own.written.contains(k)).map(move |k| (t, k))).map(|(t, k)| passed(t, k)).collect();
    forwards.sort_by_key(|f| std::cmp::Reverse(f.pos));
    Some((own.read, forwards, own.open))
}

/// How many stack arguments the function in hand takes, by what it reads and what
/// it passes on in place. `None` on a register convention.
pub(crate) fn stack_params(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow) -> Option<Takes> {
    let (read, forwards, open) = stack_shape(ctx, cfg, blocks, flow)?;
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    let shape = Shape { slots: read, forwards, open, ..Shape::default() };
    Some(resolve(ctx, id.as_deref(), &shape, depth + 1).takes(false))
}

/// The position a variadic function's unnamed arguments start at, from where it keeps
/// them for `va_arg`. `luaL_error(L, fmt, ...)` stores `rdx`, `rcx`, `r8`, `r9` so, and
/// read as parameters they gave it six, and with it everything that passes it along.
///
/// System V: what `va_start` writes says it outright ([`named_by_va_start`]). Where that is
/// not found, the last argument registers stored as they came, each in the word after the
/// one before, by a function that tests `al` (how many vector registers a call to a
/// variadic function used), or makes a pointer to its first stack argument (what
/// `va_start` puts beside the save area; gcc tests no `al` where only integers are asked
/// for), or all of them. The unoptimized spill of ordinary parameters runs the other way,
/// and two parameters put in an array do neither.
///
/// Win64: every convention's function may store its registers in the home slots above the
/// return address, and an unoptimized one with four parameters stores all four. What only
/// a variadic one does is make a pointer to the home of its first unnamed argument
/// (`va_start`) and load none of the homes from there on by itself; or, with that pointer
/// gone since nothing used it, store the homes past the named ones and not the first: a
/// spill of parameters starts at the first.
fn unnamed_arguments_from(ctx: &Ctx, blocks: &[SsaBlock], flow: &RawFlow, arg_regs: &[&str]) -> Option<usize> {
    let word = i128::from(ctx.arch.pointer_size()?);
    let at = |pos: usize| flow.stored_at.get(&format!("{}.0", arg_regs[pos])).copied();
    let last = arg_regs.len().checked_sub(1)?;
    let vectors = crate::ir::abi_return_register(ctx).map(|r| format!("{r}.0"));
    let tested = |b: &SsaBlock| {
        let mut read = BTreeSet::new();
        b.condition.iter().for_each(|c| crate::ssa::collect_expr_vars(c, &mut read));
        vectors.as_ref().is_some_and(|v| read.contains(v))
    };
    if crate::ir::float_args_share_position(ctx) {
        let home = |pos: usize| word * (pos as i128 + 1);
        let kept = |pos: usize| at(pos) == Some(home(pos)) && !flow.frame.loaded.contains(&home(pos));
        let run = (0..=last).rev().take_while(|&pos| kept(pos)).last()?;
        let pointed = (run.max(1)..=last).find(|&from| flow.frame.pointed.contains(&home(from)));
        return pointed.or_else(|| (0 < run && run < last).then_some(run));
    }
    // One that asks for nothing but `double`s keeps the vector registers alone, all of them.
    let of = |reg: &&str| flow.stored_at.get(&format!("{reg}.0")).copied();
    let kept: Option<Vec<i128>> = crate::ir::float_arg_registers(ctx).iter().map(of).collect();
    if at(last).is_none() && kept.is_some_and(|k| !k.is_empty() && k.windows(2).all(|w| w[1] == w[0] + 2 * word)) && blocks.iter().any(tested) {
        return Some(arg_regs.len());
    }
    let overflow = flow.frame.pointed.range(word..).next().is_some();
    if overflow && let Some(named) = named_by_va_start(ctx, blocks) {
        return Some(named.min(arg_regs.len()));
    }
    let mut from = last;
    let mut off = at(last)?;
    while from > 0 && at(from - 1) == Some(off - word) {
        from -= 1;
        off -= word;
    }
    (from == 0 || from < last && (overflow || blocks.iter().any(tested))).then_some(from)
}

/// How many whole argument registers are named, by the `va_list` a System V function
/// starts: a word that says how far into the save area the first unnamed one is, a word
/// for the vector registers, a pointer to the first argument on the stack and one to the
/// save area. An optimizer that knows how many it will be asked for keeps only those
/// registers, so the save area alone does not say it: `f(4, a, b, c, d)` kept four of the
/// five, and the pointer to the stack read as a sixth parameter nobody passes.
fn named_by_va_start(ctx: &Ctx, blocks: &[SsaBlock]) -> Option<usize> {
    let frame = crate::ssa::frame_offsets(blocks, ctx.arch.stack_pointer()?, ctx.arch.pointer_size());
    let (mut counts, mut on_the_stack, mut kept) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for s in blocks.iter().flat_map(|b| &b.stmts) {
        let MicroStmt::Store { addr, value, .. } = &s.stmt else { continue };
        let Some(at) = frame.offset_of(addr) else { continue };
        match (value, frame.offset_of(value)) {
            // The two counts are written as one word by some compilers.
            (MicroExpr::Const { value, .. }, _) if value & 0xffff_ffff <= 48 && value & 7 == 0 => counts.push((at, (value & 0xffff_ffff) as usize / 8)),
            (_, Some(to)) if to > 0 => drop(on_the_stack.insert(at)),
            (_, Some(_)) => drop(kept.insert(at)),
            _ => {}
        }
    }
    counts.into_iter().filter(|(at, _)| on_the_stack.contains(&(at + 8)) && kept.contains(&(at + 16))).map(|(_, named)| named).min()
}

fn reads_what_cannot_be_listed(cfg: &CfgArtifact, blocks: &[SsaBlock]) -> bool {
    let window = cfg.end.0.saturating_sub(cfg.start.0) >= CALLEE_SCAN_SIZE as u64;
    let jump = cfg.leaves_by_an_unresolved_jump();
    let unlifted = blocks.iter().any(|b| b.stmts.iter().any(|s| matches!(&s.stmt, MicroStmt::Unlifted { reads, .. } if reads.exact().is_none())));
    window || jump || unlifted
}

/// The entry values of the function in hand that are its parameters ([`own_uses`]). A
/// register a call takes untouched, on its way to something unknown, stays out: the lift
/// passes every register at every call, and counting those made nearly every function
/// take all of them.
pub(crate) fn params_read(ctx: &Ctx, cfg: &CfgArtifact, blocks: &[SsaBlock], flow: &RawFlow, arg_regs: &[&str]) -> BTreeSet<String> {
    let uses = own_uses(ctx, cfg, blocks, flow);
    let of = |regs: Regs, names: &[&str]| -> Vec<String> { names.iter().enumerate().filter(|(i, _)| regs.read & bit(*i) != 0).map(|(_, r)| format!("{r}.0")).collect() };
    let mut out: BTreeSet<String> = of(uses.ints, arg_regs).into_iter().collect();
    out.extend(of(uses.floats, crate::ir::float_arg_registers(ctx)));
    out
}

fn gives_of(ctx: &Ctx, id: Option<&str>, callee: Callee, depth: u8) -> Gives {
    match callee {
        Callee::Library(p) => p.returns().map_or(Gives::Nothing, |_| Gives::Value),
        Callee::Named { sig, body } => gives_of(ctx, id, if said_by_name(ctx, id, sig, body, depth) { Callee::Known(sig) } else { Callee::Body(body) }, depth),
        Callee::Known(sig) if sig.ret.is_some() => Gives::Value,
        Callee::Known(_) => Gives::Nothing,
        Callee::Declared { returns: Returned::Nothing, .. } => Gives::Nothing,
        Callee::Declared { .. } => Gives::Value,
        Callee::Counted(_) => Gives::Value,
        Callee::Unknown | Callee::Mangled(_) => Gives::Unknown,
        Callee::Body(_) if depth == 0 => Gives::Unknown,
        Callee::Body(va) => {
            if let Some(id) = id
                && let Some(g) = with_memo(id, |m| m.gives.get(&(va.0, depth, ctx.lift_asks_callees)).copied())
            {
                return g;
            }
            let answer = match shape_of(ctx, id, va) {
                None => Gives::Unknown,
                // It never comes back, so a caller's `return f();` says nothing of a
                // value: `int g() { return error(); }` has one in its source.
                Some(s) if !s.returns_at_all => Gives::Unknown,
                Some(s) => with_its_callers(ctx, id, va, s.only_returned, weigh(s.returns_value, s.only_returned, s.kept_as_well, || join_gives(ctx, id, &s.returns_of, depth - 1))),
            };
            if let Some(id) = id {
                with_memo(id, |m| {
                    if m.gives.len() < MEMO_MAX {
                        m.gives.insert((va.0, depth, ctx.lift_asks_callees), answer);
                    }
                });
            }
            answer
        }
    }
}

/// How wide the floating-point number is that a callee returns, where it returns one: by
/// the library's header, or by its body, through the calls whose result it passes on.
fn float_given(ctx: &Ctx, id: Option<&str>, callee: Callee, depth: u8) -> Option<n0xis_arch::Bits> {
    match callee {
        Callee::Library(p) => p.returns().filter(|v| v.class == crate::prototypes::Class::Float).map(|v| v.bits),
        Callee::Named { body: va, .. } | Callee::Declared { body: va, .. } | Callee::Body(va) if depth > 0 => {
            let shape = shape_of(ctx, id, va)?;
            shape.returns_float.or_else(|| passed_float(ctx, id, PassedOn { value: shape.returns_value, only_returned: shape.only_returned, ints: &shape.returns_of, floats: &shape.floats_of, and_made: shape.floats_and_made }, depth - 1))
        }
        _ => None,
    }
}

/// The same of a function that passes such a number on, by the calls that leave their integer
/// result at its returns and by what each way back leaves in the floating register. A number
/// made here that nothing else reads was made for the caller, as [`crate::ssa`] has it of a
/// function that makes one on each way. With none, the integer register says: a path that
/// returns what a call gave in the floating one has nothing there, so what another path
/// computed in it is not the result either.
fn passed_float(ctx: &Ctx, id: Option<&str>, by: PassedOn, depth: u8) -> Option<n0xis_arch::Bits> {
    let floats = || one_float(ctx, id, by.floats, depth);
    match (by.ints.is_empty(), by.floats.is_empty()) {
        _ if by.only_returned => None,
        (_, false) if by.and_made => floats(),
        (false, false) => one_float(ctx, id, by.ints, depth).and_then(|_| floats()),
        _ if by.value => None,
        (true, _) => floats(),
        (false, true) => one_float(ctx, id, by.ints, depth),
    }
}

/// What [`passed_float`] is asked by: see [`crate::ssa::ReturnEvidence`].
struct PassedOn<'a> {
    value: bool,
    only_returned: bool,
    ints: &'a [Callee],
    floats: &'a [Callee],
    and_made: bool,
}

/// The same of a result that is one of several callees'.
fn one_float(ctx: &Ctx, id: Option<&str>, callees: &[Callee], depth: u8) -> Option<n0xis_arch::Bits> {
    let mut each = callees.iter().map(|c| float_given(ctx, id, *c, depth));
    let first = each.next()??;
    each.all(|b| b == Some(first)).then_some(first)
}

/// How wide the floating-point number is that a call returns, where it returns one.
pub(crate) fn float_result(ctx: &Ctx, cfg: &CfgArtifact, target: &CallTarget) -> Option<n0xis_arch::Bits> {
    let id = ctx_identity(ctx);
    float_given(ctx, id.as_deref(), callee_of(ctx, cfg, target), depth(&id))
}

/// How wide the floating-point number is that the function in hand passes on from the
/// calls it returns the results of: `return atan(x);` computes nothing itself.
pub(crate) fn passes_on_a_float(ctx: &Ctx, cfg: &CfgArtifact, flow: &RawFlow) -> Option<n0xis_arch::Bits> {
    let id = ctx_identity(ctx);
    let others = |calls: &[CallTarget]| -> Vec<Callee> { calls.iter().map(|t| callee_of(ctx, cfg, t)).filter(|c| c.body() != Some(cfg.start)).collect() };
    let returns = &flow.returns;
    passed_float(ctx, id.as_deref(), PassedOn { value: returns.value, only_returned: made_for_the_caller(ctx, cfg, returns), ints: &others(&returns.calls), floats: &others(&returns.floats.calls), and_made: returns.floats.and_made }, depth(&id))
}

/// One path that gives a value makes it a function that does; one that nothing can
/// say about makes it unknown, and not void, since a void answer here is a claim
/// that no caller reads a result, about a function that may well have one.
fn join_gives(ctx: &Ctx, id: Option<&str>, callees: &[Callee], depth: u8) -> Gives {
    let mut unknown = false;
    for &c in callees {
        match gives_of(ctx, id, c, depth) {
            // What a library's function gives is mostly dropped: a `void` function whose
            // last call is a `printf` or a `memcpy` was said to return an `int32_t`, 33 of
            // the 241 of one set of programs, against 4 that do return it.
            Gives::Value if matches!(c, Callee::Library(_)) => unknown = true,
            Gives::Value => return Gives::Value,
            Gives::Unknown => unknown = true,
            Gives::Nothing => {}
        }
    }
    if unknown { Gives::Unknown } else { Gives::Nothing }
}

/// What the function in hand gives back, from what its returns hold: a computed value
/// is a return; an entry value or a call's marker is none; a call's result is what
/// that callee gives.
pub(crate) fn function_gives(ctx: &Ctx, cfg: &CfgArtifact, flow: &RawFlow) -> Gives {
    // A constructor and a destructor return `void` in the C++ ABI of every system but
    // Windows, where they return `this`: what stands in the register is what the last thing
    // they did left there, and it printed as their result. The mangled name says it, and
    // not the readable one alone: `history::history()` may be a function of a namespace.
    let mangled = |s: &str| s.contains("_ZN") && ["C1E", "C2E", "C1I", "C2I", "D0E", "D1E", "D2E"].iter().any(|k| s.contains(k));
    if ctx.arch.name() == "x86-64"
        && ctx.source.abi_name() == "sysv"
        && let Some(own) = crate::ir::symbol_on_entry(ctx, cfg.start)
        && mangled(&own.name)
        && crate::classlayout::ctor_class_in(&own.name).is_some()
    {
        return Gives::Nothing;
    }
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    let callees: Vec<Callee> = flow.returns.calls.iter().map(|t| callee_of(ctx, cfg, t)).filter(|c| c.body() != Some(cfg.start)).collect();
    let only_returned = made_for_the_caller(ctx, cfg, &flow.returns);
    let by_body = weigh(flow.returns.value, only_returned, flow.returns.kept_as_well(), || join_gives(ctx, id.as_deref(), &callees, depth));
    with_its_callers(ctx, id.as_deref(), cfg.start, only_returned, by_body)
}

/// How much of the return register a callee defines, or `None` where that is not known:
/// a callee with no body here, one that never comes back, one too far down. A callee
/// the prototype table names defines what its declared return type holds, and an
/// extension to it: an import's result is the caller's to trust as declared.
fn defines_of(ctx: &Ctx, id: Option<&str>, callee: Callee, depth: u8) -> Option<Defines> {
    if let Callee::Library(p) = callee {
        // The tables are of a 64-bit system, and `malloc` gives 32 bits on a 32-bit one.
        let word = ctx.arch.pointer_size().map_or(64, |bytes| n0xis_arch::Bits::from(bytes) * 8);
        return p.returns().filter(|v| v.class == crate::prototypes::Class::Integer).map(|v| Defines { bits: v.bits.min(word), signed: v.signed, extended: false, whole: true, over: None });
    }
    if let Callee::Named { sig, body } = callee {
        let by_name = said_by_name(ctx, id, sig, body, depth);
        return defines_of(ctx, id, if by_name { Callee::Known(sig) } else { Callee::Body(body) }, depth);
    }
    if let Callee::Known(sig) = callee {
        let word = ctx.arch.pointer_size().map(|bytes| n0xis_arch::Bits::from(bytes) * 8)?;
        let (bits, signed) = crate::signatures::declared_width(sig.ret?, word)?;
        return Some(Defines { bits, signed, extended: false, whole: true, over: None });
    }
    if let Callee::Declared { returns, .. } = callee {
        return match returns {
            Returned::Register(d) => Some(d),
            Returned::Nothing | Returned::Elsewhere => None,
        };
    }
    let Callee::Body(va) = callee else { return None };
    if depth == 0 {
        return None;
    }
    if let Some(id) = id
        && let Some(d) = with_memo(id, |m| m.defines.get(&(va.0, depth)).copied())
    {
        return d;
    }
    let answer = shape_of(ctx, id, va).filter(|s| s.returns_at_all).and_then(|s| join_defines(ctx, id, s.defines, &s.returns_of, depth - 1));
    if let Some(id) = id {
        with_memo(id, |m| {
            if m.defines.len() < MEMO_MAX {
                m.defines.insert((va.0, depth), answer);
            }
        });
    }
    answer
}

/// A function's return paths joined ([`Defines::join`]): what its own writes define,
/// and for each call whose result a path returns untouched, what that callee defines.
/// One callee that cannot say makes the whole not known, and not the full register:
/// that default printed `uint64_t` over 8-bit results on every function that passes
/// one on. The exception is a path here that defines a byte and leaves the rest, since
/// no write is narrower and whatever the callee defines, the function defines a byte.
fn join_defines(ctx: &Ctx, id: Option<&str>, own: Option<Defines>, callees: &[Callee], depth: u8) -> Option<Defines> {
    let mut acc = own;
    let mut not_known = false;
    let word = ctx.arch.pointer_size().map_or(64, |bytes| n0xis_arch::Bits::from(bytes) * 8);
    for &c in callees {
        match defines_of(ctx, id, c, depth) {
            Some(d) => acc = Some(d.join_onto(acc, word)),
            None => not_known = true,
        }
    }
    acc.filter(|a| !a.is_of_no_type(word) && (!not_known || (a.bits <= 8 && !a.whole)))
}

/// How much of the return register the function in hand defines, the companion of
/// [`function_gives`] and asked the same way.
pub(crate) fn function_defines(ctx: &Ctx, cfg: &CfgArtifact, flow: &RawFlow) -> Option<Defines> {
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    let callees: Vec<Callee> = flow.returns.calls.iter().map(|t| callee_of(ctx, cfg, t)).filter(|c| c.body() != Some(cfg.start)).collect();
    join_defines(ctx, id.as_deref(), flow.returns.defines, &callees, depth)
}

/// Whether some way back leaves in the register of a result what can only be meant for the
/// caller: a value made for the `ret` and nothing else, or the result of a library function
/// that is lost where nobody has it, as this function would have it if it returned nothing.
fn made_for_the_caller(ctx: &Ctx, cfg: &CfgArtifact, returns: &crate::ssa::ReturnEvidence) -> bool {
    let lost = |t: &CallTarget, read: bool| match callee_of(ctx, cfg, t) {
        Callee::Library(p) => p.is_lost_unless_returned(read),
        _ => false,
    };
    returns.only_returned || returns.alone.iter().any(|(t, read)| lost(t, *read))
}

/// A value computed for the return and nothing else is one. One that something else
/// reads as well, and a callee's value is as good as its own answer, may be what was
/// left in the register: the rule "computed means returned" read 210 of 212 void
/// functions of one C image as returning a value, and "read elsewhere means void" would
/// say void of functions that return what they just stored. So it says it cannot tell.
///
/// Nor can it of what a call gave, where this function does something with it besides:
/// `p->next = find(k);` leaves the same bytes as with a `return` before it.
fn weigh(value: bool, only_returned: bool, kept_as_well: bool, callees: impl FnOnce() -> Gives) -> Gives {
    if only_returned {
        return Gives::Value;
    }
    match callees() {
        Gives::Nothing if value => Gives::Unknown,
        Gives::Value if kept_as_well => Gives::Unknown,
        other => other,
    }
}

/// A function that gives nothing: its `ret` returns nothing, whatever the lift said it
/// read, and a result folded into the `ret` is a call that still has to happen.
pub(crate) fn settle_void_returns(blocks: &mut [SsaBlock]) {
    for b in blocks.iter_mut() {
        let mut stmts = Vec::with_capacity(b.stmts.len());
        for mut s in std::mem::take(&mut b.stmts) {
            match &s.stmt {
                MicroStmt::Return(Some(MicroExpr::Call { target, args })) => {
                    let call = MicroStmt::Call { target: target.clone(), args: args.clone(), ret: None };
                    stmts.push(crate::ssa::SsaStmt { stmt: call, ..s.clone() });
                    s.stmt = MicroStmt::Return(None);
                }
                MicroStmt::Return(Some(MicroExpr::Var(_))) => s.stmt = MicroStmt::Return(None),
                _ => {}
            }
            stmts.push(s);
        }
        b.stmts = stmts;
    }
}

/// `rax.1 = f();` with nothing reading `rax.1` is `f();`: a call whose result this body
/// does not use says so, and it is no assignment to look for a reader of.
pub(crate) fn drop_unread_results(blocks: &mut [SsaBlock]) {
    let mut read = BTreeSet::new();
    for b in blocks.iter() {
        for p in &b.phis {
            read.extend(p.inputs.iter().map(|i| i.value.clone()));
        }
        for s in &b.stmts {
            for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                crate::ssa::collect_expr_vars(e, &mut read);
            }
        }
        if let Some(c) = &b.condition {
            crate::ssa::collect_expr_vars(c, &mut read);
        }
    }
    for b in blocks.iter_mut() {
        for s in &mut b.stmts {
            if let MicroStmt::Call { ret, target, .. } = &mut s.stmt
                && !matches!(target, CallTarget::Intrinsic(_))
                && ret.as_ref().is_some_and(|r| !read.contains(r))
            {
                *ret = None;
            }
        }
    }
}

/// A function's graph for that question: its entry block and every block.
type Flow = Arc<(usize, Vec<FlowBlock>)>;

/// One block of a function's graph as the question of whether it comes back reads it.
#[derive(Clone, Debug)]
struct FlowBlock {
    /// Who it calls, in order, where the image says.
    calls: Vec<Va>,
    /// It calls something, named or not.
    calls_out: bool,
    /// Where what it calls may throw to, whether or not it comes back itself.
    pads: Vec<usize>,
    exit: FlowExit,
}

#[derive(Clone, Debug)]
enum FlowExit {
    /// A `ret`.
    Returns,
    /// An exit that cannot be shown to end.
    MayReturn,
    /// Ends here for certain.
    Ends,
    /// A jump out, as good as a call there.
    Tail(Option<Va>),
    Goes(Vec<usize>),
}

fn flow_of(ctx: &Ctx, id: &str, va: Va) -> Option<Flow> {
    if let Some(f) = with_memo(id, |m| m.flows.get(&va.0).cloned()) {
        return f;
    }
    // Built with nothing asked: this graph is what the asking walks.
    let plain = Ctx { noreturn_on_demand: false, ..*ctx };
    let flow = CfgPass.run(&plain, CfgInput::new(va, CALLEE_SCAN_SIZE)).ok().filter(|c| c.start == va && !c.blocks.is_empty()).map(|cfg| {
        let by_start: HashMap<u64, usize> = cfg.blocks.iter().enumerate().map(|(i, b)| (b.start.0, i)).collect();
        // Blocks are in address order, and a `.cold` part folded in sits below the
        // entry: index 0 was where `_Unwind_Resume` is called, and a function that
        // returns read as one that never does.
        let entry = by_start.get(&va.0).copied().unwrap_or(0);
        Arc::new((
            entry,
            cfg.blocks
                .iter()
                .map(|b| FlowBlock {
                    // Calls only: the call sites also list a conditional jump out of the
                    // function, which only one branch takes. Read as a call on the path,
                    // a jump into a `.cold` assertion stopped a 12 KiB function that returns.
                    calls: cfg
                        .callsites
                        .iter()
                        .filter(|c| c.from >= b.start && c.from < b.end)
                        .filter(|c| b.insns.iter().any(|i| i.va == c.from && i.flow == n0xis_arch::InsnKind::Call))
                        .filter_map(|c| c.target)
                        .collect(),
                    calls_out: b.insns.iter().any(|i| i.flow == n0xis_arch::InsnKind::Call),
                    pads: b.successors.iter().filter(|s| s.kind == crate::ir::EH_EDGE).filter_map(|s| by_start.get(&s.to.0).copied()).collect(),
                    exit: match b.terminator.as_str() {
                        "ret" => FlowExit::Returns,
                        "call-noreturn" | "trap" => FlowExit::Ends,
                        "tail-call" if crate::noreturn_ipa::tail_call_is_noreturn(b, &Default::default()) => FlowExit::Ends,
                        "tail-call" => FlowExit::Tail(b.insns.last().and_then(|i| i.target)),
                        "fall" | "jmp" | "cjmp" if !b.successors.is_empty() => {
                            match b.successors.iter().map(|s| by_start.get(&s.to.0).copied()).collect::<Option<Vec<usize>>>() {
                                Some(next) => FlowExit::Goes(next),
                                None => FlowExit::MayReturn,
                            }
                        }
                        _ => FlowExit::MayReturn,
                    },
                })
                .collect::<Vec<_>>(),
        ))
    });
    with_memo(id, |m| {
        if m.flows.len() < MEMO_MAX {
            m.flows.insert(va.0, flow.clone());
        }
    });
    flow
}

/// Does the function at `va` provably never come back? From its own graph, whose calls
/// are asked the same one level further down. The answer is global to the function and
/// so has to be proof: any exit that cannot be shown to end means it may return, and so
/// do running out of depth and a cycle, which runs out of depth.
pub(crate) fn never_returns(ctx: &Ctx, va: Va) -> bool {
    // A source with no identity keeps no memo, and this would rebuild every graph on
    // the way down for every call.
    let Some(id) = ctx_identity(ctx) else { return false };
    !comes_back(ctx, &id, va, DEPTH)
}

/// Walks the paths with no call on them first, and a call is asked only when no such
/// path is left: most functions have a `ret` that asks nothing, and asking every callee
/// of every function on the way down cost 15 times the rest of a body.
fn comes_back(ctx: &Ctx, id: &str, va: Va, depth: u8) -> bool {
    if depth == 0 {
        return true;
    }
    let va = ctx.symbols.and_then(|s| s.thunk_to(va)).unwrap_or(va);
    if let Some(back) = with_memo(id, |m| m.comes_back.get(&(va.0, depth)).copied()) {
        return back;
    }
    let back = match flow_of(ctx, id, va) {
        None => true,
        Some(flow) => walk_flow(ctx, id, flow.0, &flow.1, depth),
    };
    with_memo(id, |m| {
        if m.comes_back.len() < MEMO_MAX {
            m.comes_back.insert((va.0, depth), back);
        }
    });
    back
}

fn walk_flow(ctx: &Ctx, id: &str, entry: usize, flow: &[FlowBlock], depth: u8) -> bool {
    let mut seen = vec![false; flow.len()];
    let mut free = vec![entry];
    let mut with_calls = Vec::new();
    loop {
        let (i, ask) = match (free.pop(), with_calls.pop()) {
            (Some(i), held) => {
                with_calls.extend(held);
                (i, false)
            }
            (None, Some(i)) => (i, true),
            (None, None) => return false,
        };
        if !ask && seen[i] {
            continue;
        }
        seen[i] = true;
        let b = &flow[i];
        free.extend(b.pads.iter().copied().filter(|p| !seen[*p]));
        if !ask && !b.calls.is_empty() {
            with_calls.push(i);
            continue;
        }
        if ask && b.calls.iter().any(|c| !comes_back(ctx, id, *c, depth - 1)) {
            continue;
        }
        match &b.exit {
            FlowExit::Returns | FlowExit::MayReturn => return true,
            FlowExit::Ends => {}
            FlowExit::Tail(None) => return true,
            FlowExit::Tail(Some(t)) => {
                if comes_back(ctx, id, *t, depth - 1) {
                    return true;
                }
            }
            FlowExit::Goes(next) => free.extend(next.iter().copied().filter(|n| !seen[*n])),
        }
    }
}

/// The call a statement makes, on its own or folded into what it assigns or returns.
fn call_of_stmt(s: &MicroStmt) -> Option<(&CallTarget, &[MicroExpr])> {
    match s {
        MicroStmt::Call { target, args, .. }
        | MicroStmt::Assign { value: MicroExpr::Call { target, args }, .. }
        | MicroStmt::Return(Some(MicroExpr::Call { target, args })) => Some((target, args)),
        _ => None,
    }
}

/// Who the call a statement makes goes to.
pub(crate) fn call_target_of(s: &MicroStmt) -> Option<&CallTarget> {
    call_of_stmt(s).map(|(t, _)| t).filter(|t| !matches!(t, CallTarget::Intrinsic(_)))
}

fn args_of_stmt(s: &mut MicroStmt) -> Option<&mut Vec<MicroExpr>> {
    match s {
        MicroStmt::Call { args, .. } | MicroStmt::Assign { value: MicroExpr::Call { args, .. }, .. } | MicroStmt::Return(Some(MicroExpr::Call { args, .. })) => Some(args),
        _ => None,
    }
}

/// Give a printf-family call what its format asks for: registers by the convention, then
/// the stack, where a push or a store into the outgoing area becomes the argument it is and
/// stops printing as a write to a local. The format prints as its text at the call.
pub(crate) fn settle_format_calls(ctx: &Ctx, cfg: &CfgArtifact, blocks: &mut [SsaBlock], raw: &[SsaBlock], formats: &mut HashMap<u64, String>) -> BTreeSet<(usize, usize)> {
    let snapshot = blocks.to_vec();
    let assigns = assigns_of(&snapshot);
    let raw_assigns = assigns_of(raw);
    let arg_regs = abi_arg_regs(ctx);
    let layout = arg_layout(ctx, arg_regs.len());
    let sp = ctx.arch.stack_pointer();
    // Stack arguments are read off the form before propagation: to the pass that clears
    // stores nothing here loads, the outgoing area is such a store.
    let frame = sp.map(|sp| crate::ssa::frame_offsets(raw, sp, ctx.arch.pointer_size())).unwrap_or_default();
    // Few functions have such a call.
    let (raw_versions, versions) = (std::cell::OnceCell::new(), std::cell::OnceCell::new());
    let mut used_stores: Vec<(usize, Va)> = Vec::new();
    let mut settled = BTreeSet::new();
    let mut format_names: BTreeSet<String> = BTreeSet::new();
    for (bi, b) in snapshot.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let Some((target, args)) = call_of_stmt(&s.stmt) else { continue };
            let Some(fc) = format_call(ctx, cfg, target, args, &assigns) else { continue };
            formats.insert(fc.address, crate::decomp::c_literal(&fc.text));
            let format_arg = &args[fc.fixed - 1];
            if let MicroExpr::Var(v) = format_arg {
                format_names.insert(v.clone());
            }
            let mut new_args: Vec<MicroExpr> = args[..fc.fixed - 1].to_vec();
            // Through every copy: a format two calls share is kept in a saved register, and
            // each call copies it from there.
            let mut text = format_arg;
            for _ in 0..8 {
                let MicroExpr::Var(v) = text else { break };
                let Some(made) = assigns.get(v.as_str()) else { break };
                text = made;
            }
            new_args.push(text.clone());
            let raw_at = raw.get(bi).map_or(0, |r| raw_call_at(r, s.va));
            let call_sp = sp.and_then(|sp| raw_versions.get_or_init(|| Versions::of(cfg, raw)).before(bi, raw_at, sp)).and_then(|v| frame.get(&v));
            for p in places(&layout, fc.fixed, &fc.conversions) {
                new_args.push(match p {
                    Place::Int(i) => args.get(i).cloned().unwrap_or_else(|| MicroExpr::Unknown("argument".into())),
                    Place::Float(i) => crate::ir::float_arg_registers(ctx)
                        .get(i)
                        .and_then(|r| versions.get_or_init(|| Versions::of(cfg, &snapshot)).before(bi, si, r))
                        // A `float` past the named parameters is passed as a `double`.
                        .map_or_else(|| MicroExpr::Unknown("vector argument".into()), |v| crate::floats::passed_as(MicroExpr::Var(v), Some(crate::floats::Reading::said(64)), None)),
                    Place::Stack(at, c) => {
                        let want = call_sp.map(|o| o + layout.shadow + at);
                        let found = want.zip(raw.get(bi)).and_then(|(want, r)| stored_argument(r, raw_at, &frame, want, &assigns, &raw_assigns));
                        match found {
                            // A `double` stored as two words is not one value here.
                            Some((va, value, bits)) if !(c.stack_bytes(layout.word) > layout.word && bits < 64) => {
                                used_stores.push((bi, va));
                                value
                            }
                            _ => MicroExpr::Unknown(format!("stack argument at {at:#x}")),
                        }
                    }
                });
            }
            if let Some(a) = args_of_stmt(&mut blocks[bi].stmts[si].stmt) {
                *a = new_args;
                settled.insert((bi, si));
            }
        }
    }
    for (bi, va) in used_stores {
        for s in blocks[bi].stmts.iter_mut().filter(|s| s.va == va && matches!(s.stmt, MicroStmt::Store { .. })) {
            s.stmt = MicroStmt::Nop;
        }
    }
    // The format's register, now that the text stands at the call.
    let mut read = BTreeSet::new();
    for b in blocks.iter() {
        for p in &b.phis {
            read.extend(p.inputs.iter().map(|i| i.value.clone()));
        }
        for s in &b.stmts {
            for e in crate::optimize::stmt_read_exprs(&s.stmt) {
                crate::ssa::collect_expr_vars(e, &mut read);
            }
        }
        if let Some(c) = &b.condition {
            crate::ssa::collect_expr_vars(c, &mut read);
        }
    }
    for b in blocks.iter_mut() {
        for s in &mut b.stmts {
            if matches!(&s.stmt, MicroStmt::Assign { dst, .. } if format_names.contains(dst) && !read.contains(dst)) {
                s.stmt = MicroStmt::Nop;
            }
        }
    }
    settled
}

/// Where, in the raw form of a block, the call a statement at `va` makes stands. A call
/// folded into what is returned takes the `ret`'s address, so it is the last call at or
/// before `va`, and what comes before it is what was done for it.
fn raw_call_at(raw: &SsaBlock, va: Va) -> usize {
    raw.stmts
        .iter()
        .rposition(|x| x.va <= va && call_target_of(&x.stmt).is_some())
        .unwrap_or_else(|| raw.stmts.iter().position(|x| x.va >= va).unwrap_or(raw.stmts.len()))
}

/// What a call was given in the stack slot at frame offset `want`: the last store
/// there before it ([`crate::stack_args::slot_store`]), with the store's address and
/// width. A value only that store read may be gone from `blocks` with it, and is
/// taken from the raw form.
fn stored_argument(
    raw_block: &SsaBlock,
    raw_at: usize,
    frame: &crate::ssa::Frame,
    want: i128,
    assigns: &HashMap<&str, &MicroExpr>,
    raw_assigns: &HashMap<&str, &MicroExpr>,
) -> Option<(Va, MicroExpr, n0xis_arch::Bits)> {
    let (va, value, bits) = crate::stack_args::slot_store(raw_block, raw_at, frame, want)?;
    let value = match &value {
        MicroExpr::Var(v) if !assigns.contains_key(v.as_str()) => raw_assigns.get(v.as_str()).map_or(value.clone(), |e| (*e).clone()),
        _ => value,
    };
    Some((va, value, bits))
}

/// On the stack convention a call is lifted with no arguments, since none is in a
/// register: give it the words stored at the stack pointer it calls with, as many as
/// its callee takes ([`crate::stack_args`]). A callee that does not say how many takes
/// at least the run of slots stored to before it that nothing here reads back; a slot
/// read back is a local, not an argument. A tail jump's slot nothing stored to is the
/// caller's own argument, passed on as it came. A store that became an argument stops
/// printing as a write, unless something here reads the slot.
fn settle_stack_args(ctx: &Ctx, cfg: &CfgArtifact, blocks: &mut [SsaBlock], raw: &[SsaBlock]) {
    let (Some(word), Some(sp)) = (crate::stack_args::stack_word(ctx), ctx.arch.stack_pointer()) else { return };
    let frame = crate::ssa::frame_offsets(raw, sp, ctx.arch.pointer_size());
    let loaded = crate::stack_args::loaded_offsets(raw, &frame);
    let versions = Versions::of(cfg, raw);
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    let snapshot = blocks.to_vec();
    let assigns = assigns_of(&snapshot);
    let raw_assigns = assigns_of(raw);
    let mut moves = None;
    let mut realigned: HashMap<String, (crate::ssa::Frame, BTreeSet<i128>)> = HashMap::new();
    let mut used_stores: Vec<(usize, Va)> = Vec::new();
    for (bi, b) in snapshot.iter().enumerate() {
        let Some(r) = raw.get(bi) else { continue };
        let tail_block = cfg.blocks.get(bi).is_some_and(|c| c.terminator == "tail-call");
        let last_call = b.stmts.iter().rposition(|s| call_target_of(&s.stmt).is_some());
        for (si, s) in b.stmts.iter().enumerate() {
            let Some(target) = call_target_of(&s.stmt) else { continue };
            let raw_at = raw_call_at(r, s.va);
            let Some(version) = versions.before(bi, raw_at, sp) else { continue };
            // Past a realignment (`and $-8,%esp`, mingw's with a `double` in the frame) the
            // offset from entry is lost; what the call is given is still a constant away
            // from what that left.
            let (frame, loaded, entry) = if frame.get(&version).is_some() {
                (&frame, &loaded, true)
            } else {
                let moves = moves.get_or_insert_with(|| crate::ssa::Moves::of(raw, ctx.arch.pointer_size()));
                let (f, l) = realigned.entry(moves.root(&version).to_string()).or_insert_with_key(|root| {
                    let f = moves.offsets_from(root);
                    let l = crate::stack_args::loaded_offsets(raw, &f);
                    (f, l)
                });
                (&*f, &*l, false)
            };
            let Some(call_sp) = frame.get(&version) else { continue };
            let tail = entry && tail_block && Some(si) == last_call;
            let slot = |k: usize| crate::stack_args::call_slot(word, call_sp, tail, k);
            let stored = |k: usize| stored_argument(r, raw_at, frame, slot(k), &assigns, &raw_assigns);
            // A printf-family call is given its format here and the rest by the format.
            let formatted = name_and_body(cfg, target).0.and_then(format_position);
            let count = match (formatted, takes_of(ctx, id.as_deref(), callee_of(ctx, cfg, target), depth)) {
                (Some(at), _) => at + 1,
                (None, Takes::Exactly(n)) => n,
                // A tail jump's slots are the caller's arguments: read as this body's own,
                // written again as the callee's, and the ones not written passed on as they
                // came. Up to the last one written is what it is given. Asked as for a call
                // (a slot read and then stored to is a local), an i386 jump through an
                // object's slot with both rewritten was given none.
                (None, Takes::AtLeast(n)) if tail => n.max((0..TAIL_SLOTS).rev().find(|&k| stored(k).is_some()).map_or(0, |k| k + 1)),
                (None, Takes::AtLeast(n)) => n.max((0..TAIL_SLOTS).take_while(|&k| stored(k).is_some() && !loaded.contains(&slot(k))).count()),
            };
            let args = (0..count)
                .map(|k| match stored(k) {
                    Some((va, value, _)) => {
                        if !loaded.contains(&slot(k)) {
                            used_stores.push((bi, va));
                        }
                        value
                    }
                    None => match crate::stack_args::param_slot(word, slot(k)) {
                        Some(own) if tail => MicroExpr::Var(crate::stack_args::arg_entry(own)),
                        _ => MicroExpr::Unknown(format!("stack argument {k}")),
                    },
                })
                .collect();
            if let Some(a) = args_of_stmt(&mut blocks[bi].stmts[si].stmt) {
                *a = args;
            }
        }
    }
    for (bi, va) in used_stores {
        for s in blocks[bi].stmts.iter_mut().filter(|s| s.va == va && matches!(s.stmt, MicroStmt::Store { .. })) {
            s.stmt = MicroStmt::Nop;
        }
    }
}

/// Give every call in these blocks what it is passed, on a convention that passes on the
/// stack; where registers carry arguments [`crate::interface`] has done it. In the IR the
/// body is rendered from and not at print, so that every style and everything read off the
/// rendered blocks agree.
pub(crate) fn settle_call_args(ctx: &Ctx, cfg: &CfgArtifact, blocks: &mut [SsaBlock], raw: &[SsaBlock], formats: &mut HashMap<u64, String>) {
    if !abi_arg_regs(ctx).is_empty() {
        return;
    }
    settle_stack_args(ctx, cfg, blocks, raw);
    settle_format_calls(ctx, cfg, blocks, raw, formats);
    let id = ctx_identity(ctx);
    let depth = depth(&id);
    let settle = |target: &CallTarget, args: &mut Vec<MicroExpr>| {
        // What its format asked for is what it was given, above.
        let formatted = name_and_body(cfg, target).0.is_some_and(|n| format_position(n).is_some()) && args.iter().any(|a| matches!(a, MicroExpr::Const { .. } | MicroExpr::AddrOf(_)));
        if !matches!(target, CallTarget::Intrinsic(_)) && !formatted
            && let Takes::Exactly(n) = takes_of(ctx, id.as_deref(), callee_of(ctx, cfg, target), depth)
        {
            args.truncate(n);
            args.extend((args.len()..n).map(|k| MicroExpr::Unknown(format!("stack argument {k}"))));
        }
    };
    for b in blocks.iter_mut() {
        for s in &mut b.stmts {
            if let MicroStmt::Call { target, args, .. } = &mut s.stmt {
                settle(target, args);
            }
            s.stmt = crate::optimize::map_stmt_exprs(&s.stmt, &mut |e| match e {
                MicroExpr::Call { target, mut args } => {
                    settle(&target, &mut args);
                    MicroExpr::Call { target, args }
                }
                other => other,
            });
        }
        if let Some(c) = b.condition.take() {
            b.condition = Some(crate::optimize::map_expr(&c, &mut |e| match e {
                MicroExpr::Call { target, mut args } => {
                    settle(&target, &mut args);
                    MicroExpr::Call { target, args }
                }
                other => other,
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecompInput, DecompPass, DecompStyle};
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    const F: u64 = 0x1000;
    const G: u64 = 0x1100;
    const H: u64 = 0x1200;

    /// `call G`, from where this instruction lands in `code` of the function at `F`.
    fn call(code: &mut Vec<u8>, to: u64) {
        let rel = to as i64 - (F as i64 + code.len() as i64 + 5);
        code.push(0xe8);
        code.extend_from_slice(&(rel as i32).to_le_bytes());
    }

    fn image(f: Vec<u8>, g: &[u8], h: &[u8]) -> Snapshot {
        let mut bytes = vec![0xcc; 0x300];
        bytes[..f.len()].copy_from_slice(&f);
        bytes[0x100..0x100 + g.len()].copy_from_slice(g);
        bytes[0x200..0x200 + h.len()].copy_from_slice(h);
        Snapshot::builder().region(Va(F), bytes).build()
    }

    fn body(snap: &Snapshot) -> crate::PseudoFunction {
        let arch = X64::new();
        let ctx = Ctx::new(snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap()
    }

    fn param_count(snap: &Snapshot) -> usize {
        let sig = body(snap).signature;
        let inner = &sig[sig.find('(').unwrap() + 1..sig.rfind(')').unwrap()];
        if inner.trim().is_empty() || inner.trim() == "void" { 0 } else { inner.split(',').count() }
    }

    const RET: &[u8] = &[0xc3];
    // mov eax,[rcx]; ret
    const READS_FIRST: &[u8] = &[0x8b, 0x01, 0xc3];

    /// `call g; add eax,r8d; ret`: `r8` read after the call, as gcc's register
    /// allocation across a call to a function in its unit leaves it.
    fn reads_r8_after_a_call() -> Vec<u8> {
        let mut f = Vec::new();
        call(&mut f, G);
        f.extend([0x44, 0x01, 0xc0, 0xc3]);
        f
    }

    /// A leaf that writes `eax` from `ecx` and nothing else keeps `r8`: what is read
    /// after the call is what came in, a third parameter, and no name is left
    /// undefined. With the marker, the body read `r8.1`, which nothing assigns.
    #[test]
    fn a_register_a_leaf_callee_does_not_write_keeps_its_value() {
        // lea eax,[rcx+rcx*2]; ret
        let snap = image(reads_r8_after_a_call(), &[0x8d, 0x04, 0x49, 0xc3], RET);
        let text = body(&snap).pseudo.join("\n");
        assert!(!text.contains("r8.1"), "{text}");
        assert_eq!(param_count(&snap), 3, "{text}");
    }

    /// A marker is asked about only where something after the call reads it, and a
    /// later call's argument list is no read: `mov edx,7; mov ecx,1; call g;
    /// mov ecx,r8d; call h; ret`, with `g` a leaf that writes only `eax` and `h`
    /// leaving by `jmp rax`. `r8` is read after `call g` and `g` does not write it, so
    /// its marker goes; `rdx` is read by nothing after it but the argument list the
    /// lift gives `call h`, so its marker is not asked about and stays.
    ///
    /// What a body prints does not show it: a register only a later call's list
    /// holds is no argument there either way ([`args_kept`]'s `carried`). Asked about,
    /// every call site asked its callee, a third more time on a decompile (fd PE, 40
    /// functions: median 0.028 s to 0.038 s), so the rule is held here, on the lift.
    #[test]
    fn a_marker_nothing_after_the_call_reads_is_not_asked_about() {
        let mut f = vec![0xba, 0x07, 0x00, 0x00, 0x00, 0xb9, 0x01, 0x00, 0x00, 0x00];
        call(&mut f, G);
        let after_g = F + f.len() as u64;
        f.extend([0x44, 0x89, 0xc1]);
        call(&mut f, H);
        f.push(0xc3);
        // lea eax,[rcx+rcx*2]; ret / jmp rax
        let snap = image(f, &[0x8d, 0x04, 0x49, 0xc3], &[0xff, 0xe0]);
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        let mut lifted = crate::lift::LiftPass.run(&ctx, cfg.clone()).unwrap();
        let marked_at_g = |lifted: &crate::lift::LiftedFunction| -> BTreeSet<String> {
            lifted
                .blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .filter(|s| s.va.0 == after_g - 5)
                .filter_map(|s| match &s.stmt {
                    MicroStmt::Assign { dst, value: MicroExpr::Unknown(u) } if u == n0xis_arch::CALL_CLOBBER => Some(ctx.arch.normalize_reg(dst)),
                    _ => None,
                })
                .collect()
        };
        let before = marked_at_g(&lifted);
        assert!(before.contains("rdx") && before.contains("r8"), "the lift marks both at `call g`: {before:?}");
        keep_what_callees_leave(&ctx, &cfg, &mut lifted);
        let after = marked_at_g(&lifted);
        assert!(!after.contains("r8"), "r8 is read after the call and g leaves it: {after:?}");
        assert!(after.contains("rdx"), "only `call h`'s list holds rdx: {after:?}");
    }

    /// Kept only on proof: a callee that writes `r8`, calls anything, or leaves by a
    /// jump through a register (what runs next is not read here) leaves it unknown.
    #[test]
    fn a_register_a_callee_writes_or_may_write_is_not_kept() {
        // xor r8d,r8d; mov eax,ecx; ret
        let writes = image(reads_r8_after_a_call(), &[0x45, 0x31, 0xc0, 0x89, 0xc8, 0xc3], RET);
        // call h; ret, where h only returns
        let calls = image(reads_r8_after_a_call(), &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3], RET);
        // jmp rax: whatever runs next is not read, and writes what it writes
        let leaves = image(reads_r8_after_a_call(), &[0xff, 0xe0], RET);
        for snap in [writes, calls, leaves] {
            let text = body(&snap).pseudo.join("\n");
            // Not kept, and said so: the read names no version nothing assigns (D13).
            assert!(text.contains("/*call-clobbered*/") && !text.contains("r8.0") && !text.contains("r8)"), "{text}");
        }
    }

    /// `mov rbx,rcx; call g; mov rcx,rbx; call g` reads its first argument, and after
    /// propagation it is two calls with a bare `rcx.0`, which proves nothing there.
    /// `g` reads nothing, so what says so is the copy and not the callee.
    #[test]
    fn a_value_moved_to_a_call_is_a_parameter() {
        let mut f = vec![0x53, 0x48, 0x89, 0xcb];
        call(&mut f, G);
        f.extend([0x48, 0x89, 0xd9]);
        call(&mut f, G);
        f.extend([0x5b, 0xc3]);
        assert_eq!(param_count(&image(f, RET, RET)), 1);
    }

    /// `sub rsp,0x28; call g; add rsp,0x28; ret`: the register stands in its own slot
    /// and only the callee can say whether that is a value.
    #[test]
    fn a_register_passed_on_as_it_came_is_a_parameter_when_the_callee_reads_it() {
        let forwards = || {
            let mut f = vec![0x48, 0x83, 0xec, 0x28];
            call(&mut f, G);
            f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
            f
        };
        assert_eq!(param_count(&image(forwards(), READS_FIRST, RET)), 1, "the callee reads it");
        assert_eq!(param_count(&image(forwards(), RET, RET)), 0, "the callee does not");
    }

    /// `setae r8b` before a call: the rest of `r8` is read where the callee reads it.
    #[test]
    fn a_byte_written_for_a_call_makes_no_parameter_of_the_rest_of_the_register() {
        const READS_LOW_R8: &[u8] = &[0x41, 0x0f, 0xb6, 0xc0, 0xc3]; // movzx eax,r8b; ret
        const READS_R8: &[u8] = &[0x4c, 0x89, 0xc0, 0xc3]; // mov rax,r8; ret
        let with = |after: &[u8]| {
            // cmp ecx,edx ; setae r8b
            let mut f = vec![0x39, 0xd1, 0x41, 0x0f, 0x93, 0xc0];
            f.extend(after);
            call(&mut f, G);
            f.push(0xc3);
            f
        };
        let direct = |g: &[u8]| param_count(&image(with(&[]), g, RET));
        assert_eq!(direct(RET), 2, "the callee takes nothing");
        assert_eq!(direct(READS_LOW_R8), 2, "the callee reads the byte written");
        assert_eq!(direct(READS_R8), 3, "the callee reads all of it");
        // jmp H, from G: two calls down.
        let rel = (H as i32 - (G as i32 + 5)).to_le_bytes();
        let jump = [0xe9, rel[0], rel[1], rel[2], rel[3]];
        let through = |h: &[u8]| param_count(&image(with(&[]), &jump, h));
        assert_eq!((through(RET), through(READS_LOW_R8), through(READS_R8)), (2, 2, 3));
        // mov r8b,1 on one path, and the byte of either path on to a callee.
        let joined = |g: &[u8]| {
            // cmp ecx,edx ; je +3 ; mov r8b,1 ; and r8b,3
            let mut f = vec![0x39, 0xd1, 0x74, 0x03, 0x41, 0xb0, 0x01, 0x41, 0x80, 0xe0, 0x03];
            call(&mut f, G);
            f.push(0xc3);
            param_count(&image(f, g, RET))
        };
        assert_eq!(joined(READS_R8), 3, "the byte that came in is used on one path");
        // mov rcx,r8: the whole register goes on as the first argument.
        assert_eq!(param_count(&image(with(&[0x4c, 0x89, 0xc1]), &[0x48, 0x89, 0xc8, 0xc3], RET)), 3, "moved, and all of it read");
    }

    /// `mov cl,1` after a call: what the call left in the rest of `rcx` is no value,
    /// and `((/*call-clobbered*/ & 0xffffffffffffff00) | 0x1)` was printed for it.
    #[test]
    fn a_byte_written_over_what_a_call_left_prints_as_the_byte() {
        let mut f = Vec::new();
        call(&mut f, G);
        f.extend([0xb1, 0x01]);
        call(&mut f, H);
        f.push(0xc3);
        // mov rax,rcx; ret
        // G: xor ecx,ecx; ret
        let text = body(&image(f, &[0x31, 0xc9, 0xc3], &[0x48, 0x89, 0xc8, 0xc3])).pseudo.join("\n");
        assert!(text.contains("sub_1200(0x1)") && !text.contains("0xffffffffffffff00"), "{text}");
    }

    /// The same where another call left it on each path, which is what `rcx` holds after
    /// `if (c) a(); else b();`; and where one path brings what the caller passed, the rest of
    /// the register is that on it, and is said.
    #[test]
    fn a_byte_written_over_what_calls_left_on_every_path_prints_as_the_byte() {
        let text = |other_path: &dyn Fn(&mut Vec<u8>)| {
            // test edx,edx; je else; call g; jmp over
            let mut f = vec![0x85, 0xd2, 0x74, 0x07];
            call(&mut f, G);
            f.extend([0xeb, 0x05]);
            // else: five bytes; over: mov cl,1; call h; ret
            other_path(&mut f);
            f.extend([0xb1, 0x01]);
            call(&mut f, H);
            f.push(0xc3);
            // g: xor ecx,ecx; ret, h: mov rax,rcx; ret
            body(&image(f, &[0x31, 0xc9, 0xc3], &[0x48, 0x89, 0xc8, 0xc3])).pseudo.join("\n")
        };
        let both = text(&|f| call(f, G));
        assert!(both.contains("sub_1200(0x1)") && !both.contains("0xffffffffffffff00"), "{both}");
        // nop dword ptr [rax+rax]
        let one = text(&|f| f.extend([0x0f, 0x1f, 0x44, 0x00, 0x00]));
        assert!(one.contains("0xffffffffffffff00"), "{one}");
    }

    /// The same question, two calls down: `f` calls `g`, which only forwards to `h`.
    #[test]
    fn the_question_goes_down_through_a_function_that_only_passes_it_on() {
        let mut f = vec![0x48, 0x83, 0xec, 0x28];
        call(&mut f, G);
        f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        // g: sub rsp,0x28; call h; add rsp,0x28; ret
        let mut g = vec![0x48, 0x83, 0xec, 0x28, 0xe8];
        g.extend_from_slice(&((H as i64 - (G as i64 + 9)) as i32).to_le_bytes());
        g.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        assert_eq!(param_count(&image(f, &g, READS_FIRST)), 1);
    }

    /// `push rcx; call g; pop rcx; ret`, and `g` reads nothing: a save and a restore.
    #[test]
    fn a_register_merely_saved_and_restored_is_not_a_parameter() {
        let mut f = vec![0x51];
        call(&mut f, G);
        f.extend([0x59, 0xc3]);
        assert_eq!(param_count(&image(f, RET, RET)), 0);
    }

    /// `mov [rsp+8],rcx; ret` stores it and nothing loads it back: what `-O0` does
    /// with a parameter nothing uses, and the bytes do read the register.
    #[test]
    fn a_store_nothing_loads_is_not_a_save() {
        assert_eq!(param_count(&image(vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0xc3], RET, RET)), 1);
    }

    /// A branch around a call merges the register nothing touched with what the call
    /// left in it. No copy happened, and the second call's argument is no read.
    #[test]
    fn a_phi_is_no_movement() {
        // test eax,eax; je over; call g; over: call g; ret
        let mut f = vec![0x85, 0xc0, 0x74, 0x05];
        call(&mut f, G);
        call(&mut f, G);
        f.push(0xc3);
        assert_eq!(param_count(&image(f, RET, RET)), 0);
    }

    /// `mov [rsp+0x10],rdx; mov [rsp+0x18],r8; mov [rsp+0x20],r9; ret`, the way a
    /// variadic function keeps what it was not told about, does not read them for a
    /// caller that passes its own registers along.
    #[test]
    fn a_register_save_area_is_no_read_for_who_calls_it() {
        let save = [0x48, 0x89, 0x54, 0x24, 0x10, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x4c, 0x89, 0x4c, 0x24, 0x20, 0xc3];
        let mut f = vec![0x48, 0x83, 0xec, 0x28];
        call(&mut f, G);
        f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        assert_eq!(param_count(&image(f, &save, RET)), 0);
    }

    /// `mov rax,[rax]; ret` reads a register that is no parameter on this ABI. It says
    /// so where it is read, and the body does not claim to have said everything.
    #[test]
    fn a_register_read_that_is_no_parameter_is_marked() {
        let snap = image(vec![0x48, 0x8b, 0x00, 0xc3], RET, RET);
        let b = body(&snap);
        assert!(b.pseudo.iter().any(|l| l.contains("/*from caller*/rax.0")), "{:?}", b.pseudo);
        assert!(b.quality < 1.0, "{}", b.quality);
    }

    fn line_with<'b>(b: &'b crate::PseudoFunction, what: &str) -> &'b str {
        b.pseudo.iter().find(|l| l.contains(what)).unwrap_or_else(|| panic!("no line with {what}: {:#?}", b.pseudo))
    }

    /// `call g; call rax; ret`: nothing here set a register for the second call, and
    /// what the first left behind is no argument of it.
    #[test]
    fn what_a_call_left_behind_is_no_argument() {
        let mut f = vec![];
        call(&mut f, G);
        f.extend([0xff, 0xd0, 0xc3]);
        let snap = image(f, RET, RET);
        let b = body(&snap);
        assert!(line_with(&b, "(*").contains(")()"), "{:#?}", b.pseudo);
    }

    /// `mov ecx,1; mov edx,2; call g; ret`, and `g` reads only its first: it is given one.
    #[test]
    fn a_call_is_cut_to_what_the_callee_in_this_image_takes() {
        let mut f = vec![0xb9, 1, 0, 0, 0, 0xba, 2, 0, 0, 0];
        call(&mut f, G);
        f.push(0xc3);
        let snap = image(f, READS_FIRST, RET);
        let b = body(&snap);
        let l = line_with(&b, "sub_1100(");
        assert!(l.contains("sub_1100(0x1)"), "{l}");
    }

    /// `mov edx,2; call rax; ret`. Nothing says how many the target takes, and the
    /// last register with a value is the second: the first stays, as what it is.
    #[test]
    fn a_hole_below_a_value_stays_and_says_what_it_is() {
        let snap = image(vec![0xba, 2, 0, 0, 0, 0xff, 0xd0, 0xc3], RET, RET);
        let b = body(&snap);
        let l = line_with(&b, "(*");
        assert!(l.contains("(/*from caller*/rcx.0, 0x2)"), "{l}");
    }

    /// A callee that forwards a register to something unknown has told nothing of
    /// that position, so what its caller put there stays.
    #[test]
    fn a_callee_that_stands_before_something_unknown_does_not_cut() {
        // g: mov rax,[rax]; jmp rax
        let g = [0x48, 0x8b, 0x00, 0xff, 0xe0];
        let mut f = vec![0xb9, 1, 0, 0, 0];
        call(&mut f, G);
        f.push(0xc3);
        let snap = image(f, &g, RET);
        let b = body(&snap);
        let l = line_with(&b, "sub_1100(");
        assert!(l.contains("sub_1100(0x1)"), "{l}");
    }

    fn asked(snap: &Snapshot) -> crate::PseudoFunction {
        let arch = X64::new();
        let ctx = Ctx::new(snap, &arch).with_noreturn_on_demand();
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap()
    }

    const SPINS: &[u8] = &[0xeb, 0xfe];

    /// `mov ecx,1; call g; mov eax,7; ret` with `g` a `jmp` to itself. Nothing after the
    /// call happens, and only `g`'s own body can say so.
    #[test]
    fn a_body_stops_at_a_call_that_does_not_come_back() {
        let then_more = || {
            let mut f = vec![0xb9, 1, 0, 0, 0];
            call(&mut f, G);
            f.extend([0xb8, 7, 0, 0, 0, 0xc3]);
            f
        };
        let snap = image(then_more(), SPINS, RET);
        let b = asked(&snap);
        assert!(!b.pseudo.iter().any(|l| l.contains("0x7")), "{:#?}", b.pseudo);
        let snap = image(then_more(), RET, RET);
        assert!(asked(&snap).pseudo.iter().any(|l| l.contains("0x7")), "a callee that returns does not stop it");
    }

    /// Through a function that only calls the one that does not come back.
    #[test]
    fn the_proof_goes_through_a_wrapper() {
        let mut f = vec![];
        call(&mut f, G);
        f.extend([0xb8, 7, 0, 0, 0, 0xc3]);
        // g: call h; nop; ret
        let mut g = vec![0xe8];
        g.extend_from_slice(&((H as i64 - (G as i64 + 5)) as i32).to_le_bytes());
        g.extend([0x90, 0xc3]);
        let snap = image(f, &g, SPINS);
        assert!(!asked(&snap).pseudo.iter().any(|l| l.contains("0x7")));
    }

    /// `h`: `test ecx,ecx; jne g; ret`, with `g` a loop with no exit. One branch leaves
    /// for `g`; the other returns. A jump out is no call on every path.
    #[test]
    fn a_conditional_jump_out_is_no_call_on_the_path() {
        let mut f = vec![];
        call(&mut f, H);
        f.extend([0xb8, 7, 0, 0, 0, 0xc3]);
        let rel = (G as i64 - (H as i64 + 8)) as i32;
        let mut h = vec![0x85, 0xc9, 0x0f, 0x85];
        h.extend_from_slice(&rel.to_le_bytes());
        h.push(0xc3);
        let snap = image(f, SPINS, &h);
        assert!(asked(&snap).pseudo.iter().any(|l| l.contains("0x7")), "{:#?}", asked(&snap).pseudo);
    }

    /// `g` calls `h` and `h` calls `g`, with a `ret` nowhere. A proof would need a step
    /// past where the depth ends, and without one it may return.
    #[test]
    fn a_cycle_is_no_proof() {
        let mut f = vec![];
        call(&mut f, G);
        f.extend([0xb8, 7, 0, 0, 0, 0xc3]);
        let mut g = vec![0xe8];
        g.extend_from_slice(&((H as i64 - (G as i64 + 5)) as i32).to_le_bytes());
        g.push(0xc3);
        let mut h = vec![0xe8];
        h.extend_from_slice(&((G as i64 - (H as i64 + 5)) as i32).to_le_bytes());
        h.push(0xc3);
        let snap = image(f, &g, &h);
        assert!(asked(&snap).pseudo.iter().any(|l| l.contains("0x7")));
    }

    /// A stub at `G` whose slot the image's relocations bind to its own `H`.
    struct ThroughPlt;
    impl n0xis_sources::SymbolProvider for ThroughPlt {
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }
        fn symbol_at(&self, va: Va) -> Option<n0xis_contracts::Symbol> {
            (va.0 == H).then(|| n0xis_contracts::Symbol { va: Va(H), module: String::new(), name: "the_export".into(), kind: n0xis_contracts::SymKind::Function })
        }
        fn thunk_to(&self, va: Va) -> Option<Va> {
            (va.0 == G).then_some(Va(H))
        }
    }

    /// `mov ecx,1; mov edx,2; call stub; ret`, the stub's slot bound to `h`, which reads
    /// its first argument: the call has `h`'s name and `h`'s count.
    #[test]
    fn a_call_through_the_plt_to_the_images_own_export_has_its_name_and_count() {
        let mut f = vec![0xb9, 1, 0, 0, 0, 0xba, 2, 0, 0, 0];
        call(&mut f, G);
        f.push(0xc3);
        // The stub: jmp *0x2000(%rip), which no name resolves here.
        let snap = image(f, &[0xff, 0x25, 0, 0, 0, 0], READS_FIRST);
        let arch = X64::new();
        let syms = ThroughPlt;
        let ctx = Ctx::new(&snap, &arch).with_symbols(&syms);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        let b = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap();
        let l = line_with(&b, "the_export(");
        assert!(l.contains("the_export(0x1)"), "{l}");
    }

    struct PrintfAt;
    impl n0xis_sources::SymbolProvider for PrintfAt {
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }
        fn symbol_at(&self, va: Va) -> Option<n0xis_contracts::Symbol> {
            (va.0 == G).then(|| n0xis_contracts::Symbol { va: Va(G), module: String::new(), name: "printf".into(), kind: n0xis_contracts::SymKind::Function })
        }
    }

    /// `f` at `F` with a format at `0x2000`, the call to `printf` at `G`.
    fn printf_body(mut f: Vec<u8>, format: &[u8]) -> crate::PseudoFunction {
        call(&mut f, G);
        f.push(0xc3);
        let mut bytes = vec![0xcc; 0x300];
        bytes[..f.len()].copy_from_slice(&f);
        bytes[0x100] = 0xc3;
        let snap = Snapshot::builder().region(Va(F), bytes).region(Va(0x2000), format.to_vec()).build();
        let arch = X64::new();
        let syms = PrintfAt;
        let ctx = Ctx::new(&snap, &arch).with_symbols(&syms);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap()
    }

    /// `lea rcx,[rip+fmt]` for the format at 0x2000, from an instruction at `F`.
    fn load_format() -> Vec<u8> {
        let rel = 0x2000i64 - (F as i64 + 7);
        let mut v = vec![0x48, 0x8d, 0x0d];
        v.extend_from_slice(&(rel as i32).to_le_bytes());
        v
    }

    /// A format of two characters is text here though it would not pass for text alone,
    /// and it asks for one value, which the next register holds.
    #[test]
    fn a_format_shows_its_text_and_takes_what_it_asks_for() {
        let mut f = load_format();
        f.extend([0xba, 7, 0, 0, 0]); // mov edx,7
        f.extend([0x41, 0xb8, 8, 0, 0, 0]); // mov r8d,8: left over, no conversion asks for it
        let b = printf_body(f, b"%d\0");
        let l = line_with(&b, "printf(");
        assert!(l.contains(r#"printf(/*format*/ "%d", 0x7)"#), "{l}");
    }

    /// `%%` takes nothing and `%*d` takes two.
    #[test]
    fn a_format_counts_its_conversions() {
        assert_eq!(conversions(b"100%% of %d %*d %.*f %s").unwrap(), vec![Conversion::Int, Conversion::Int, Conversion::Int, Conversion::Int, Conversion::Float, Conversion::Int]);
        assert_eq!(conversions(b"%1$d"), None, "positional");
        assert_eq!(conversions(b"%Lf"), None, "on the stack at a width of its own");
        assert_eq!(conversions(b"%y"), None, "unknown");
    }

    /// Past the registers, what the call stores in the outgoing area is the argument,
    /// and it stops printing as a write to a local.
    #[test]
    fn a_stack_argument_is_an_argument() {
        let mut f = vec![0x48, 0x83, 0xec, 0x38]; // sub rsp,0x38
        let rel = 0x2000i64 - (F as i64 + 4 + 7);
        f.extend([0x48, 0x8d, 0x0d]);
        f.extend_from_slice(&(rel as i32).to_le_bytes());
        f.extend([0xba, 1, 0, 0, 0]); // mov edx,1
        f.extend([0x41, 0xb8, 2, 0, 0, 0]); // mov r8d,2
        f.extend([0x41, 0xb9, 3, 0, 0, 0]); // mov r9d,3
        f.extend([0xc7, 0x44, 0x24, 0x20, 4, 0, 0, 0]); // mov dword [rsp+0x20],4
        let b = printf_body(f, b"%d %d %d %d\0");
        let l = line_with(&b, "printf(");
        assert!(l.contains(", 0x1, 0x2, 0x3, 0x4)"), "{l}");
        assert!(!b.pseudo.iter().any(|x| x.contains("local_") && x.contains("= 0x4")), "{:#?}", b.pseudo);
    }

    /// `mov [rsp+...]`-less: a double in the vector register of its position, on this ABI.
    #[test]
    fn a_double_the_format_asks_for_comes_from_its_register() {
        let f = load_format();
        let b = printf_body(f, b"%f\0");
        let l = line_with(&b, "printf(");
        assert!(l.contains("xmm1"), "{l}");
        assert!(b.signature.contains("xmm1"), "{}", b.signature);
    }

    fn says_void(snap: &Snapshot) -> String {
        body(snap).signature
    }

    /// `ret` alone: the register is what came in.
    #[test]
    fn a_function_that_touches_nothing_gives_nothing() {
        assert!(says_void(&image(vec![0xc3], RET, RET)).starts_with("void "));
    }

    /// `mov eax,1; ret`: computed here.
    #[test]
    fn a_computed_value_is_a_return() {
        assert!(!says_void(&image(vec![0xb8, 1, 0, 0, 0, 0xc3], RET, RET)).starts_with("void "));
    }

    /// `mov rax,[rcx]; add rax,1; mov [rcx],rax; ret`: stored, and left in the register.
    /// `*p += 1` and `return *p += 1` are these same bytes.
    #[test]
    fn a_value_also_read_on_its_way_cannot_be_told_from_a_leftover() {
        let snap = image(vec![0x48, 0x8b, 0x01, 0x48, 0x83, 0xc0, 0x01, 0x48, 0x89, 0x01, 0xc3], RET, RET);
        let sig = says_void(&snap);
        assert!(sig.starts_with("/*unknown*/"), "{sig}");
    }

    /// `test ecx,ecx; je over; mov eax,1; over: ret`: a number made for nothing but the
    /// `ret`, and a way back that leaves what the caller had. C allows both of one function
    /// that returns a value; of one that returns none the number is of no use.
    #[test]
    fn a_path_with_a_value_and_one_with_none_leave_it_open() {
        let said = says_void(&image(vec![0x85, 0xc9, 0x74, 0x05, 0xb8, 1, 0, 0, 0, 0xc3], RET, RET));
        assert!(said.starts_with("/*unknown*/ "), "{said}");
    }

    /// `call g; ret`: what `g` left. Void if `g` gives nothing, and it prints no
    /// result, read or returned; a value if `g` gives one.
    #[test]
    fn a_value_out_of_a_call_asks_the_callee() {
        let calls = || {
            let mut f = vec![0x48, 0x83, 0xec, 0x28];
            call(&mut f, G);
            f.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
            f
        };
        let snap = image(calls(), RET, RET);
        let b = body(&snap);
        assert!(b.signature.starts_with("void "), "{}", b.signature);
        assert!(b.pseudo.iter().any(|l| l.trim() == "sub_1100();"), "{:#?}", b.pseudo);
        assert!(!b.pseudo.iter().any(|l| l.contains("return rax")), "{:#?}", b.pseudo);
        let b = body(&image(calls(), &[0xb8, 1, 0, 0, 0, 0xc3], RET));
        assert!(!b.signature.starts_with("void "), "{}", b.signature);
    }

    /// `call rax; ret`: nothing can be asked, and that is said. A false void would
    /// tell the reader no result exists.
    #[test]
    fn a_callee_that_cannot_be_asked_leaves_the_return_unknown() {
        let snap = image(vec![0xff, 0xd0, 0xc3], RET, RET);
        let b = body(&snap);
        assert!(b.signature.starts_with("/*unknown*/"), "{}", b.signature);
        assert!(b.quality < 1.0, "{}", b.quality);
    }

    /// `call g; mov rax,rbx; ret` moves a value to the register to return it, and what
    /// `g` left there does not matter.
    #[test]
    fn a_value_moved_to_the_register_is_a_return() {
        let mut f = vec![];
        call(&mut f, G);
        f.extend([0x48, 0x89, 0xd8, 0xc3]);
        assert!(!says_void(&image(f, RET, RET)).starts_with("void "));
    }

    /// `g` calls itself on one path and otherwise returns nothing: no value and nothing
    /// unknown, whichever way the recursion goes.
    #[test]
    fn recursion_is_not_a_reason_to_stop_knowing() {
        // f: test ecx,ecx; je over; call f; over: ret
        let mut f = vec![0x85, 0xc9, 0x74, 0x05];
        call(&mut f, F);
        f.push(0xc3);
        assert!(says_void(&image(f, RET, RET)).starts_with("void "));
    }

    /// The save of a register into the frame is a read of the caller's value, kept to
    /// give back, and where it goes says so.
    #[test]
    fn the_save_of_a_register_is_not_marked() {
        // push rbx; mov eax,1; pop rbx; ret
        let snap = image(vec![0x53, 0xb8, 1, 0, 0, 0, 0x5b, 0xc3], RET, RET);
        let b = body(&snap);
        assert!(!b.pseudo.iter().any(|l| l.contains("/*from caller*/")), "{:?}", b.pseudo);
    }

    /// The type a body's signature gives its return.
    fn return_type(snap: &Snapshot) -> String {
        let sig = body(snap).signature;
        sig.split(" sub_").next().unwrap_or_else(|| panic!("no name in {sig}")).to_string()
    }

    /// `cmp rsi,rdi; setl al; ret`: a callee that defines a byte of `rax`.
    const DEFINES_A_BYTE: &[u8] = &[0x48, 0x39, 0xf7, 0x0f, 0x9c, 0xc0, 0xc3];

    /// `sub rsp,8; movsx rsi,dil; movsx edi,dil; call G; add rsp,8; ret`, as gcc -O1
    /// builds `int8_t f(int8_t p) { return g(p, p); }`. Placed at `F`, and at `G` with
    /// its call going to `H`.
    fn passes_on(at: u64, to: u64) -> Vec<u8> {
        let mut f = vec![0x48, 0x83, 0xec, 0x08, 0x48, 0x0f, 0xbe, 0xf7, 0x40, 0x0f, 0xbe, 0xff];
        let rel = to as i64 - (at as i64 + f.len() as i64 + 5);
        f.push(0xe8);
        f.extend_from_slice(&(rel as i32).to_le_bytes());
        f.extend([0x48, 0x83, 0xc4, 0x08, 0xc3]);
        f
    }

    /// A function that returns what its callee left in `rax` defines what the callee
    /// defines: a byte. It printed `uint64_t`, the width of the register, over an
    /// `int8_t` in the source; the upper 56 bits are whatever `cmp` and the caller left.
    #[test]
    fn a_result_passed_on_is_as_wide_as_the_callee_defines() {
        let snap = image(passes_on(F, G), DEFINES_A_BYTE, RET);
        assert_eq!(return_type(&snap), "uint8_t");
    }

    /// `sub rsp,8; movsx edi,dil; call G; cbw; add rsp,8; ret`, as gcc -O1 builds
    /// `uint16_t f(uint8_t p) { return (uint16_t)g((int8_t)p); }` with `g` the function
    /// above: `cbw` writes `ax` and nothing more, whatever the callee two calls down
    /// defines.
    #[test]
    fn a_write_of_ax_defines_sixteen_bits() {
        let mut f = vec![0x48, 0x83, 0xec, 0x08, 0x40, 0x0f, 0xbe, 0xff];
        call(&mut f, G);
        f.extend([0x66, 0x98, 0x48, 0x83, 0xc4, 0x08, 0xc3]);
        let snap = image(f, &passes_on(G, H), DEFINES_A_BYTE);
        assert_eq!(return_type(&snap), "uint16_t");
    }

    /// A callee nobody can read gives no width, and that is said: `call G; ret` with `G`
    /// leaving by `jmp rax` on one path, and `mov eax,5; ret` on the other, so that the
    /// function does give a value. Not the full register, which is the answer that was
    /// wrong, and not the 32 bits of the path that can be read.
    #[test]
    fn a_callee_that_cannot_say_leaves_the_width_unknown() {
        // test rdi,rdi; je +6; mov eax,5; ret; jmp G
        let mut f = vec![0x48, 0x85, 0xff, 0x74, 0x06, 0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3];
        let rel = G as i64 - (F as i64 + f.len() as i64 + 5);
        f.push(0xe9);
        f.extend_from_slice(&(rel as i32).to_le_bytes());
        let snap = image(f, &[0xff, 0xe0], RET);
        let sig = body(&snap).signature;
        assert!(!sig.starts_with("uint64_t") && !sig.starts_with("uint32_t") && !sig.starts_with("void"), "{sig}");
    }

    /// The narrowest path decides where a path leaves the rest of the register as it
    /// was: `cmp rdi,7; jg +5; jmp G` with `G` `mov eax,edi; ret`, and on the other path
    /// `cmp rsi,rdi; setl al; ret`.
    #[test]
    fn one_path_that_writes_a_byte_makes_it_a_byte() {
        let mut f = vec![0x48, 0x83, 0xff, 0x07, 0x7f, 0x05];
        let rel = G as i64 - (F as i64 + f.len() as i64 + 5);
        f.push(0xe9);
        f.extend_from_slice(&(rel as i32).to_le_bytes());
        f.extend_from_slice(DEFINES_A_BYTE);
        let snap = image(f, &[0x89, 0xf8, 0xc3], RET);
        assert_eq!(return_type(&snap), "uint8_t");
    }

    /// `cmp rdi,7; jg +4; mov rax,rsi; ret` beside `cmp rsi,rdi; setl al; ret`: a function of
    /// a byte moves 32 bits, and one of 64 leaves none unstated. One of the two paths returns
    /// what is no result, as the program never takes it, and which one no path says.
    #[test]
    fn a_byte_on_one_path_and_the_whole_register_on_another_is_not_said_to_be_a_byte() {
        let mut f = vec![0x48, 0x83, 0xff, 0x07, 0x7f, 0x04, 0x48, 0x89, 0xf0, 0xc3];
        f.extend_from_slice(DEFINES_A_BYTE);
        let sig = body(&image(f, RET, RET)).signature;
        assert!(sig.starts_with("/*unknown*/"), "{sig}");
        // `mov eax,esi` there says nothing against a byte.
        let mut f = vec![0x48, 0x83, 0xff, 0x07, 0x7f, 0x03, 0x89, 0xf0, 0xc3];
        f.extend_from_slice(DEFINES_A_BYTE);
        assert_eq!(return_type(&image(f, RET, RET)), "uint8_t");
        // Nor does `mov rax,[rsi]; cmp rax,rdx; sete al`: the 64 bits are a pointer the
        // function was done with, and a byte over it.
        let mut f = vec![0x48, 0x83, 0xff, 0x07, 0x7f, 0x0a, 0x48, 0x8b, 0x06, 0x48, 0x39, 0xd0, 0x0f, 0x94, 0xc0, 0xc3];
        f.extend_from_slice(DEFINES_A_BYTE);
        assert_eq!(return_type(&image(f, RET, RET)), "uint8_t");
    }

    /// A byte written over a register the function has just stated is no narrowing:
    /// `xor eax,eax; cmp rsi,rdi; setl al; ret` is how `int f(long a, long b) { return
    /// a < b; }` is built, and it defines 32 bits.
    #[test]
    fn a_byte_written_over_a_stated_register_keeps_its_width() {
        let snap = image(vec![0x31, 0xc0, 0x48, 0x39, 0xf7, 0x0f, 0x9c, 0xc0, 0xc3], RET, RET);
        assert_eq!(return_type(&snap), "uint32_t");
    }

    /// A byte or a word written over a value the function put in the register merges
    /// with it: `mov rax,rdi; mov al,sil; ret` and `mov rax,rdi; mov ax,si; ret` are how
    /// gcc builds `uint64_t f(uint64_t a, uint64_t b)` returning `a` with a byte or 16
    /// bits of `b` in its low end, and they printed `uint8_t` and `uint16_t`. The bytes
    /// of a `uint8_t` comparison computed after `rax` held a parameter (clang: `mov
    /// rax,rdi; ...; setl al`) have the same form, and read as 64 bits as well.
    #[test]
    fn a_part_written_over_a_value_the_function_put_there_merges_with_it() {
        let byte = image(vec![0x48, 0x89, 0xf8, 0x40, 0x88, 0xf0, 0xc3], RET, RET);
        assert_eq!(return_type(&byte), "uint64_t");
        let word = image(vec![0x48, 0x89, 0xf8, 0x66, 0x89, 0xf0, 0xc3], RET, RET);
        assert_eq!(return_type(&word), "uint64_t");
    }

    /// `xor eax,eax; ret` is `return 0` and `return NULL`, of any type: no width.
    /// It printed `uint32_t` over the `void *` of a thread's entry function. Beside
    /// a path that does say, it adds nothing: `test rdi,rdi; je +4; mov rax,[rsi]; ret;
    /// xor eax,eax; ret` is 64 bits (held above), and with `mov eax,[rsi]` it is 32.
    #[test]
    fn a_zeroed_register_alone_says_no_width() {
        let alone = image(vec![0x31, 0xc0, 0xc3], RET, RET);
        let sig = body(&alone).signature;
        assert!(!sig.starts_with("uint") && !sig.starts_with("void"), "{sig}");
        let beside = image(vec![0x48, 0x85, 0xff, 0x74, 0x03, 0x8b, 0x06, 0xc3, 0x31, 0xc0, 0xc3], RET, RET);
        assert_eq!(return_type(&beside), "uint32_t");
    }

    /// `G` is this function by the image's names, with nothing at it to read.
    struct Names(&'static str);
    impl n0xis_sources::SymbolProvider for Names {
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }
        fn symbol_at(&self, va: Va) -> Option<n0xis_contracts::Symbol> {
            (va.0 == G).then(|| n0xis_contracts::Symbol { va: Va(G), module: String::new(), name: self.0.into(), kind: n0xis_contracts::SymKind::Function })
        }
    }

    /// An argument past the registers is one the callee takes, and where its value is not
    /// read the text says so: `call ReadFile; ret` on Win64 has five, the last on the
    /// stack, and printed four as if they were all.
    #[test]
    fn an_argument_the_registers_do_not_hold_is_said() {
        let mut f = Vec::new();
        call(&mut f, G);
        f.push(0xc3);
        let snap = image(f, &[0xff, 0xe0], RET);
        let arch = X64::new();
        let syms = Names("ReadFile");
        let ctx = Ctx::new(&snap, &arch).with_symbols(&syms);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        let b = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap();
        let text = b.pseudo.join("\n");
        assert!(text.contains("/*lpNumberOfBytesRead*/ r9, /*lpOverlapped*/ /*stack argument 4*/)"), "{text}");
        assert!(b.quality < 1.0, "a body with an argument not read says so: {}", b.quality);
    }

    /// A program has functions of its own called `send` and `index`, and what they take is
    /// what their bodies read: a library's prototype is for what is imported. Here `G`
    /// reads its first argument alone, under names the library gives four and three.
    #[test]
    fn a_function_of_the_program_under_a_library_name_is_read_by_its_body() {
        for (name, declared) in [("send", 4), ("memcpy", 3)] {
            let mut f = vec![0xb9, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0x41, 0xb8, 3, 0, 0, 0, 0x41, 0xb9, 4, 0, 0, 0];
            call(&mut f, G);
            f.push(0xc3);
            let snap = image(f, READS_FIRST, RET);
            let arch = X64::new();
            let syms = Names(name);
            let ctx = Ctx::new(&snap, &arch).with_symbols(&syms);
            let imported = crate::prototypes::imported(&ctx, &format!("library!{name}")).expect("a library function");
            assert_eq!(imported.params().count(), declared, "{name}");
            let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
            let text = DecompPass
                .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
                .unwrap()
                .pseudo
                .join("\n");
            assert!(text.contains("(0x1)") && !text.contains("0x2"), "{name}: {text}");
        }
    }

    /// A callee the prototype table names gives the width it is declared with, on any
    /// return path: `test rdi,rdi; je +3; xor eax,eax; ret; jmp malloc` returns a
    /// pointer. With no width for the name the call made the whole not known.
    #[test]
    fn a_named_callee_gives_its_declared_width() {
        let mut f = vec![0x48, 0x85, 0xff, 0x74, 0x03, 0x31, 0xc0, 0xc3];
        let rel = G as i64 - (F as i64 + f.len() as i64 + 5);
        f.push(0xe9);
        f.extend_from_slice(&(rel as i32).to_le_bytes());
        let snap = image(f, &[0xff, 0xe0], RET);
        let arch = X64::new();
        let syms = Names("malloc");
        let ctx = Ctx::new(&snap, &arch).with_symbols(&syms);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(F), 0x100)).unwrap();
        let b = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap();
        assert!(b.signature.starts_with("uint64_t ") || b.signature.starts_with("void* "), "{}", b.signature);
    }

    /// Two paths that each state the whole register give the wider: `test rdi,rdi; je
    /// +3; xor eax,eax; ret; mov rax,[rsi]; ret` returns 64 bits, and the 32 of the
    /// first path would say its upper half never comes back.
    #[test]
    fn a_zeroed_register_on_one_path_does_not_narrow_a_64_bit_return() {
        let snap = image(vec![0x48, 0x85, 0xff, 0x74, 0x03, 0x31, 0xc0, 0xc3, 0x48, 0x8b, 0x06, 0xc3], RET, RET);
        assert_eq!(return_type(&snap), "uint64_t");
    }

    /// `test rdi,rdi; je +3; mov eax,esi; ret; movsxd rax,[rdx]; ret`: one path fills the upper
    /// half with zeros and one with the sign, and as `uint32_t` the second lost it.
    #[test]
    fn a_path_that_extends_by_the_sign_and_one_by_zeros_return_the_whole_register() {
        let of = |f: &[u8]| return_type(&image(f.to_vec(), RET, RET));
        assert_eq!(of(&[0x48, 0x85, 0xff, 0x74, 0x03, 0x89, 0xf0, 0xc3, 0x48, 0x63, 0x02, 0xc3]), "uint64_t");
        // `movzx rax,sil` on the first: what is no more than a byte has a sign bit of zero.
        assert_eq!(of(&[0x48, 0x85, 0xff, 0x74, 0x05, 0x48, 0x0f, 0xb6, 0xc6, 0xc3, 0x48, 0x63, 0x02, 0xc3]), "int32_t");
        // `xor eax,eax`, which is a zero of any width.
        assert_eq!(of(&[0x48, 0x85, 0xff, 0x74, 0x03, 0x31, 0xc0, 0xc3, 0x48, 0x63, 0x02, 0xc3]), "int32_t");
        // `mov eax,esi` and `mov rax,-1`: the whole register has no upper half to fill.
        assert_eq!(of(&[0x48, 0x85, 0xff, 0x74, 0x03, 0x89, 0xf0, 0xc3, 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xc3]), "uint64_t");
    }
}
