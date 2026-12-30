// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Typed-expression → pseudo-C text. Shared by every `decomp pseudo` style
//! (`goto` / `structured` / `ssa`) — they differ in *which* IR they render
//! (raw lift, SSA, or SSA+optimized) and whether a structuring pass ran, not
//! in how a [`MicroExpr`] becomes text. One renderer, one place bugs get
//! fixed (CONCEPT §3 rule 3).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use n0xis_arch::{BinOp, CallTarget, FloatRelation, MicroExpr, MicroStmt, UnOp, FLAGS_VAR};
use n0xis_contracts::Va;

use crate::demangle::demangle;
use crate::floats::{Numbers, Reading, Sign};
use crate::ir::Callsite;
use crate::interface::as_possible;
use crate::signatures::{known_signature, KnownSignature};
use crate::typeinfer::{is_stack_base, stack_local_name, TypeArtifact};

mod in_c;
mod sums;
use in_c::{Side, TypeInC};
use sums::{signature_of, InC};

/// Before a read of what a register held when the function was called, which its
/// signature names no parameter for.
pub(crate) const FROM_CALLER: &str = "from caller";

/// Before a read of a version whose only definition is one the text does not print, or
/// which has none: what it held where a block no branch the engine read leads to was
/// entered.
pub(crate) const SET_BY_NO_LINE: &str = "set by no line";

/// Resolves a call target address to a human name, when known (from the
/// function's own `CfgArtifact::callsites`, which already went through the
/// symbol seam — the renderer itself never touches `Ctx`), plus (Phase 4)
/// recovered locals/struct fields and whether the function is `void`. All
/// optional: a `RenderNames` with no [`Self::with_types`] call behaves
/// exactly as it did before Phase 4 (ad hoc `local_XX` naming, generic
/// `*(type*)(addr)` field access, `return rax;` always shown).
pub struct RenderNames {
    callee_names: HashMap<u64, String>,
    /// How each callee the CFG saw is identified when no symbol names it, as
    /// [`crate::unnamed_at`] answers it for the image: by address on a native
    /// one, by index in a WebAssembly module. Asked once per callsite where
    /// the context is at hand, because rendering has none, so the fallback
    /// name of a callee is the one rule's and not a copy of it.
    unnamed: HashMap<u64, crate::UnnamedFunction>,
    /// IAT-slot address → the import reached through it. Separate from
    /// `callee_names` because the key is a *pointer to* the callee, not the
    /// callee — conflating the two would name a function by the address of a
    /// variable holding its address.
    slot_names: HashMap<u64, String>,
    locals: HashMap<i64, String>,
    /// What each local's printed declaration says about its width. A local not in
    /// the map has none printed (the `goto` style prints none at all), and then
    /// only the access itself can say. `None`: a renderer never told about types,
    /// which has nothing to compare with.
    local_decls: Option<HashMap<i64, LocalDecl>>,
    /// [`crate::typeinfer::frame_versions`] of this function. `None`: a renderer
    /// never shown the function, which takes the register's name for it.
    frames: Option<BTreeSet<String>>,
    /// What each slot is called where two registers reach it: the declarations'
    /// own answer, [`crate::ssa::RawFlow::slots`].
    slots: crate::frame::SlotNames,
    /// Every slot named so far, by the offset it is named by.
    named_slots: std::cell::RefCell<std::collections::BTreeMap<i64, String>>,
    /// The locals that more than one slot is in ([`crate::parts`]), as their declarations
    /// say: the offset of the first byte, and of the one after the last.
    parts: std::collections::BTreeMap<i64, i64>,
    ends: crate::parts::Ends,
    /// Base SSA var name → (field offset → field name). An empty inner map means a
    /// recovered but un-named struct (renders `field_0x{off}`); a populated one
    /// comes from a user/RTTI struct definition bound to this base (renders the
    /// field's real name). Presence of the key is what marks a var as a struct
    /// pointer at all.
    structs: HashMap<String, std::collections::BTreeMap<i64, String>>,
    /// A recovered parameter's entry SSA version (`"rcx.0"`) → its parameter
    /// name (`"rcx"`). The `.0` version of a register is uniquely its incoming
    /// value — i.e. the parameter itself — so rendering it under the parameter
    /// name (dropping the redundant `.0`) connects the body to the signature
    /// without conflating anything: `rcx.1`/`rcx.2` keep their subscripts, and
    /// there is never a bare `rcx` for this to collide with.
    param_names: HashMap<String, String>,
    /// The entry SSA versions of the **recovered parameters** (`"rdi.0"`), as
    /// type recovery decided them — and only those.
    ///
    /// Kept apart from `param_names`, which [`Self::with_coalescing`] replaces
    /// with the whole coalescing map: that map also names every entry version
    /// sitting in a phi web, and a web can be live for reasons that are no
    /// evidence of anything. An instruction that may read any register (a
    /// `syscall`) keeps every register's definitions alive as a bound, so the
    /// web of an argument register the function never uses got a name, and the
    /// argument-padding test read "has a name" as "is a parameter": `clock_getres`
    /// passed its indirect callee a third argument, `rdx.0`, that the code never
    /// sets. Whether a register is a parameter is decided once, by
    /// `typeinfer::collect_definite_param_regs`, and read from here.
    params: HashSet<String>,
    /// The parameters whose type in the signature is no number's, by the name printed there.
    typed: HashMap<String, InC>,
    /// The names the text gives a value: the signature's, and those a printed line
    /// assigns. `None` where an expression is rendered on its own, with no body to look
    /// for one in. Every other name says at each read that nothing explains it
    /// ([`Self::unexplained`]).
    given: Option<HashSet<String>>,
    /// The registers a caller can hand a value in, and the one it takes a result from.
    /// What any other holds at entry is the caller's to have back, and says so by its
    /// name alone: `r12.0`.
    hands_over: HashSet<String>,
    /// See [`RenderNames::with_known_by_body`].
    known_by_body: HashSet<u64>,
    /// This ISA's stack-pointer name, when the caller knows it. Frame
    /// bookkeeping (`rsp.1 = rsp.0 - 0x90`) is not a statement the program
    /// performs — it is how the prologue is spelled, and the frame is already
    /// reported on its own line. Measured against a second decompiler over 200
    /// functions of one C++ runtime: it appeared in the text of **103** of
    /// them here and **0** there.
    stack_var: Option<String>,
    /// How the **target** spells the canonical register names, from
    /// [`Arch::display_reg_map`](n0xis_arch::Arch::display_reg_map). Empty on
    /// every target whose canonical spelling is its own; non-empty for a
    /// 32-bit x86 image, where the canonical `rax`/`rsp` name registers the
    /// machine does not have. The identity has to stay canonical everywhere
    /// else in here — `stack_var` and `entry_return_var` are *compared*
    /// against SSA names, not printed — so this applies at the single point
    /// where a var becomes text.
    display_regs: &'static [(&'static str, &'static str)],
    /// See [`Self::with_word_bits`].
    word_bits: Option<n0xis_arch::Bits>,
    /// SSA name of the **untouched entry value** of the ABI's integer return
    /// register (`rax.0` on x86-64, `x0.0` on AArch64). Threaded in rather than
    /// spelled here: a renderer that writes `"rax.0"` into a `matches!` is an
    /// x86 fact living in a target-neutral pass, and it silently stops matching
    /// on any other architecture.
    entry_return_var: Option<String>,
    void_return: bool,
    /// This function is a **constructor or destructor**, so it has no return
    /// value at source level whatever the ABI leaves in the return register.
    /// Without this the last call's result is printed as `return rax.5;` in a
    /// constructor — a value the source never produced. Found by differential
    /// review on `QFontIconEngine::QFontIconEngine`.
    ctor_or_dtor: bool,
    /// Recovered C++ vtable address → class name (ROADMAP Phase 10 item 7). A
    /// constant equal to a key is the address of that class's vtable — the
    /// value an MSVC constructor stores into `*this` — so it renders
    /// `&Class::vtable` instead of an opaque `(void*)0x…`. Empty unless
    /// [`Self::with_vtables`] was given the RTTI scan's result.
    vtables: std::sync::Arc<HashMap<u64, String>>,
    /// Address of a read-only C string → its already-escaped C literal
    /// (`"hello %s"`). A constant equal to a key is the address of that string —
    /// what a `lea`/`mov imm` into a format-string or message argument produces —
    /// so it renders as the literal instead of a bare `0x…`/`(void*)0x…`. Built
    /// by [`crate::decomp`] from the source bytes; empty otherwise. Sound because
    /// the bytes at the address are validated to be a printable NUL-terminated
    /// string before an entry is ever added.
    strings: HashMap<u64, String>,
    /// Address of a named global/static/function → its `&name` reference. A
    /// constant equal to a key is that symbol's address (`&crc_table`), rather
    /// than a bare number. Built from the symbol provider by [`crate::decomp`].
    data_refs: HashMap<u64, String>,
    /// The struct bases ([`Self::structs`]) that point at an object whose first word is
    /// its vtable pointer ([`Self::with_vtable_pointers`]).
    vtable_pointers: HashSet<String>,
    /// Whether every number in the code is a number
    /// ([`Self::with_addresses_only_where_formed`]).
    numbers_are_numbers: bool,
    /// What of the body is a floating-point number ([`Self::with_numbers`]).
    numbers: Numbers,
    /// Whether a call's list is what it passes ([`crate::interface`]) and no longer every
    /// register of the convention.
    settled: bool,
    /// User renames of decompiled variables, keyed by the variable's **current
    /// displayed** name (`local_78`, `rcx`, `v3`) → the chosen name. Consulted
    /// last, after every other naming rule has produced a display string, so it
    /// overrides whatever the synthesizer chose — the WYSIWYG contract: you rename
    /// exactly what you see. Empty unless [`Self::with_user_names`] was given the
    /// function's `annotate var` map.
    user_names: HashMap<String, String>,
    /// Every variable this renderer turned into text, as it was printed. It is
    /// recorded at the two places a variable becomes text, so the list is what
    /// was printed and is not re-read from the text. See [`PrintedVar`].
    printed: RefCell<BTreeSet<PrintedVar>>,
}

/// A memory access as the bytes state it. A write has no extension: only its
/// width reaches memory.
#[derive(Clone, Copy, Debug)]
enum Access {
    Read { bits: n0xis_arch::Bits, signed: bool },
    Write { bits: n0xis_arch::Bits },
    /// Of one floating-point number, a read or a write.
    Number { bits: n0xis_arch::Bits },
}

impl Access {
    fn c_type(self) -> &'static str {
        match self {
            Access::Read { bits, signed } => c_type(bits, signed),
            Access::Write { bits } => c_type(bits, false),
            Access::Number { bits } => c_number(bits),
        }
    }

    fn bits(self) -> n0xis_arch::Bits {
        match self {
            Access::Read { bits, .. } | Access::Write { bits } | Access::Number { bits } => bits,
        }
    }
}

/// What a local's printed declaration says about the bytes behind its name.
#[derive(Clone, Copy, Debug)]
enum LocalDecl {
    /// Declared with the type recovered from its accesses.
    Inferred { bits: n0xis_arch::Bits, signed: bool },
    /// The same, and a floating-point number is what is in it.
    Number { bits: n0xis_arch::Bits },
    /// Declared with a type the user gave (`annotate vartype`). The user's word
    /// for what the slot is; this renderer cannot read a width out of its text, only
    /// whether it is a pointer.
    ByUser(InC),
}

/// One variable as the renderer printed it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrintedVar {
    /// The name on the page, after the user's rename.
    pub shown: String,
    /// The name before the user's rename: what `annotate var --var` is keyed by.
    pub key: String,
    /// Printed at a stack slot, which is a recovered local.
    pub stack_local: bool,
}

impl RenderNames {
    /// `unnamed` says how the image identifies a function at an address that
    /// nothing names: [`crate::unnamed_at`] of the context the callsites were
    /// found in (`&|va| unnamed_at(ctx, va)`), or `&UnnamedFunction::Address`
    /// where every function is its address.
    pub fn new(callsites: &[Callsite], unnamed: &dyn Fn(Va) -> crate::UnnamedFunction) -> Self {
        let unnamed_at = unnamed;
        let unnamed = callsites.iter().filter_map(|c| c.target).map(|t| (t.get(), unnamed_at(t))).collect();
        let callee_names = callsites
            .iter()
            .filter_map(|c| Some((c.target?.get(), c.target_name.clone()?)))
            .collect();
        // A slot whose callee is known and nameless is called by the name any
        // function of that address has: `sub_4E0C0(...)` says more than the
        // read of a slot in the data.
        let slot_names = callsites
            .iter()
            .filter_map(|c| {
                let slot = c.via_slot?.get();
                let name = c.target_name.clone().or_else(|| c.target.map(|t| crate::unnamed_function_name(unnamed_at(t))))?;
                Some((slot, name))
            })
            .collect();
        RenderNames {
            callee_names,
            unnamed,
            slot_names,
            locals: HashMap::new(),
            local_decls: None,
            frames: None,
            slots: crate::frame::SlotNames::default(),
            named_slots: Default::default(),
            parts: Default::default(),
            ends: Default::default(),
            structs: HashMap::new(),
            param_names: HashMap::new(),
            params: HashSet::new(),
            typed: HashMap::new(),
            given: None,
            hands_over: HashSet::new(),
            known_by_body: HashSet::new(),
            display_regs: &[],
            word_bits: None,
            stack_var: None,
            entry_return_var: None,
            void_return: false,
            ctor_or_dtor: false,
            vtables: std::sync::Arc::new(HashMap::new()),
            strings: HashMap::new(),
            data_refs: HashMap::new(),
            vtable_pointers: HashSet::new(),
            numbers_are_numbers: false,
            numbers: Numbers::default(),
            settled: false,
            user_names: HashMap::new(),
            printed: RefCell::new(BTreeSet::new()),
        }
    }

    /// Attach the function's `annotate var` renames (displayed-name → user-name),
    /// applied last at every variable render site.
    /// Name the stack pointer so frame bookkeeping stays out of the text.
    /// Without it nothing changes — the statements render exactly as before.
    /// The ABI's integer return register, from which the entry-value name a
    /// `void` function's `ret` carries is derived (`rax` → `rax.0`).
    pub fn with_return_register(mut self, name: Option<&str>) -> Self {
        self.entry_return_var = name.map(|n| format!("{n}.0"));
        self
    }

    /// The target's own spelling for canonical register names — pass
    /// `arch.display_reg_map()`. Without it a 32-bit function decompiles to
    /// `rax.1 = f();`, naming a register the target has not got.
    pub fn with_register_spelling(mut self, map: &'static [(&'static str, &'static str)]) -> Self {
        self.display_regs = map;
        self
    }

    pub fn with_stack_pointer(mut self, name: Option<&str>) -> Self {
        self.stack_var = name.map(str::to_string);
        self
    }

    pub fn with_user_names(mut self, user_names: HashMap<String, String>) -> Self {
        self.user_names = user_names;
        self
    }

    /// Apply a user rename to a just-computed display name, if one exists.
    fn user_override(&self, display: String) -> String {
        self.user_names.get(&display).cloned().unwrap_or(display)
    }

    /// The text a variable prints as: `display` with the user's rename applied.
    /// The pair is recorded, which is what [`Self::printed_vars`] reports.
    fn shown(&self, display: String, stack_local: bool) -> String {
        let shown = self.user_override(display.clone());
        self.printed.borrow_mut().insert(PrintedVar { shown: shown.clone(), key: display, stack_local });
        shown
    }

    /// Every slot of the frame named so far, by the offset it is named by.
    pub(crate) fn named_slots(&self) -> std::collections::BTreeMap<i64, String> {
        self.named_slots.borrow().clone()
    }

    /// Every variable printed so far, in name order.
    pub fn printed_vars(&self) -> Vec<PrintedVar> {
        self.printed.borrow().iter().cloned().collect()
    }

    /// Enrich with Phase 4's recovered locals/struct-fields/signature.
    /// The names lines of the body give a value ([`Self::given`]), as they are shown.
    pub(crate) fn with_given(mut self, mut lines: HashSet<String>) -> Self {
        lines.extend(self.params.iter().map(|p| self.var_display(p)));
        self.given = Some(lines);
        self
    }

    pub(crate) fn with_hands_over(mut self, registers: HashSet<String>) -> Self {
        self.hands_over = registers;
        self
    }

    /// Is `name` what the caller left in a register it could have handed something in,
    /// with no parameter named for it?
    pub(crate) fn is_unnamed_entry(&self, name: &str) -> bool {
        crate::ssa::is_entry_version(name) && !self.params.contains(name) && self.hands_over.contains(crate::ssa::ssa_root(name))
    }

    /// What a read of `name` says before it, where nothing in the text gives it a value.
    /// Asked at the one place a variable becomes text, so that no name can print without
    /// an explanation: a variadic function saved `v8` and `v14` for its dots, names no
    /// line set, which were its fourth register and its first vector one.
    fn unexplained(&self, name: &str) -> Option<&'static str> {
        let given = self.given.as_ref()?;
        if self.is_unnamed_entry(name) {
            return Some(FROM_CALLER);
        }
        // The text shows no move of the stack pointer, so a version of it that no slot is
        // named from stands for itself, and the body's quality counts it.
        let stands_for_itself = crate::ssa::is_entry_version(name) || self.is_stack_variable(name);
        (!stands_for_itself && !given.contains(&self.var_display(name))).then_some(SET_BY_NO_LINE)
    }

    pub fn with_types(mut self, types: &TypeArtifact) -> Self {
        self.locals = types.locals.iter().map(|l| (l.offset, l.name.clone())).collect();
        self.local_decls = Some(
            types
                .locals
                .iter()
                .map(|l| {
                    let decl = match &l.type_override {
                        Some(ty) => LocalDecl::ByUser(InC::declared(ty)),
                        None if l.floating => LocalDecl::Number { bits: l.size_bits },
                        None => LocalDecl::Inferred { bits: l.size_bits, signed: l.signed },
                    };
                    (l.offset, decl)
                })
                .collect(),
        );
        self.parts = types.locals.iter().filter_map(|l| Some((l.offset, l.offset + i64::from(l.elements?)))).collect();
        self.structs = types.structs.iter().map(|s| (s.base_var.clone(), std::collections::BTreeMap::new())).collect();
        self.param_names = types.signature.entries().map(|(entry, p)| (entry, p.name.clone())).collect();
        self.params = types.signature.entries().map(|(entry, _)| entry).collect();
        let typed = types.signature.params.iter().filter_map(|p| Some((p.name.clone(), InC::declared(p.ty.name.as_deref()?))));
        self.typed = typed.filter(|(_, kind)| *kind != InC::Number).collect();
        // Only a *measured* void suppresses the return line; an unknown one
        // must not, or a value the function does return disappears.
        self.void_return = types.signature.ret.is_void();
        self
    }

    /// The versions of the frame register that point into this function's frame.
    pub fn with_frame_versions(mut self, frames: BTreeSet<String>) -> Self {
        self.frames = Some(frames);
        self
    }

    /// Is what this `ret` reads no value the function returns ([`render_stmt`] says when)?
    pub(crate) fn returns_nothing(&self, e: &MicroExpr) -> bool {
        let MicroExpr::Var(v) = e else { return false };
        self.ctor_or_dtor || self.void_return && self.entry_return_var.as_deref() == Some(v)
    }

    /// Is this a version of the stack pointer, whose moves the text does not show?
    pub(crate) fn is_stack_variable(&self, name: &str) -> bool {
        self.stack_var.as_deref().is_some_and(|sp| name.split('.').next() == Some(sp))
    }

    pub(crate) fn with_slot_names(mut self, slots: crate::frame::SlotNames) -> Self {
        self.slots = slots;
        self
    }

    /// Is this version of the stack pointer an address the text has a name for?
    pub(crate) fn is_named_address(&self, sp_version: &str) -> bool {
        self.slots.offset(sp_version, 0).is_some()
    }

    /// A version of the stack pointer, or a constant away from one, as the address it
    /// is: the text shows no move of the stack pointer by a constant, so `f(rsp.3)`
    /// handed `f` a name nothing on the page says anything of, where `f(&local_20)` is
    /// the object the next lines read.
    fn unsaid_frame_address(&self, e: &MicroExpr) -> Option<String> {
        let (base, offset) = self.slots.split(e)?;
        let unsaid = self.is_stack_variable(base) && self.is_stack_address_base(base) || self.is_kept_frame(base);
        unsaid.then(|| Place::local(base, offset, self))?.map(|place| format!("&{}", place.bare()))
    }

    /// Is this a frame pointer at a known place of the frame, `lea rbp, [rsp-0x170]`? Each
    /// slot found through it is called by its own name, so the text has no use for the
    /// register: what it is set to is no statement, and it is the address of a slot.
    fn is_kept_frame(&self, name: &str) -> bool {
        !self.is_stack_variable(name) && self.frames.as_ref().is_some_and(|frames| frames.contains(name)) && self.slots.offset(name, 0).is_some()
    }

    /// Does this address name a slot of this function's frame?
    pub(crate) fn is_frame_address(&self, addr: &MicroExpr) -> bool {
        as_base_offset(addr).is_some_and(|(base, _)| self.is_stack_address_base(base))
    }

    /// Does `base + offset` name a slot of this function's frame?
    fn is_stack_address_base(&self, base: &str) -> bool {
        match &self.frames {
            Some(frames) => is_stack_base(base, frames),
            None => matches!(base.split('.').next(), Some("rsp" | "rbp")),
        }
    }

    /// The slot an address is of, by the offset it is named by, if it is one's.
    pub(crate) fn slot_at(&self, addr: &MicroExpr) -> Option<i64> {
        let (base, offset) = self.slots.split(addr)?;
        if !self.is_stack_address_base(base) {
            return None;
        }
        self.slots.offset(base, i64::try_from(offset).ok()?)
    }

    /// Is this a version of the frame pointer or the stack pointer, by which the text names
    /// slots?
    pub(crate) fn is_frame_register(&self, name: &str) -> bool {
        self.is_stack_variable(name) || self.is_stack_address_base(name)
    }

    pub(crate) fn is_word_or_wider(&self, bits: n0xis_arch::Bits) -> bool {
        self.word_bits.is_some_and(|word| bits >= word)
    }

    /// The part `slot` lies in, by the offset of its first byte.
    fn part_with(&self, slot: i64) -> Option<i64> {
        self.parts.range(..=slot).next_back().filter(|(_, end)| slot < **end).map(|(start, _)| *start)
    }

    /// Where the pointers of the text that go over a part end.
    pub(crate) fn with_ends(mut self, ends: crate::parts::Ends) -> Self {
        self.ends = ends;
        self
    }

    /// `e`, an address of the part that holds the slot `inside`, or one beside it that a
    /// pointer starts or ends at, said from the part's start: what lies beside it is another
    /// variable, which C may put anywhere.
    fn said_from(&self, inside: i64, e: &MicroExpr) -> Option<String> {
        let first = self.part_with(inside)?;
        let name = || Place::local_at(first, self).bare();
        let of = |slot: i64| match slot - first {
            by if by < 0 => format!("&{}[-0x{:x}]", name(), by.unsigned_abs()),
            by => format!("&{}[0x{by:x}]", name()),
        };
        if let Some(slot) = self.slot_at(e) {
            return Some(if slot == first { format!("&{}", name()) } else { of(slot) });
        }
        if let MicroExpr::Select { cond, a, b } = e {
            let side = |e| self.said_from(inside, e).unwrap_or_else(|| render_expr(e, self));
            return Some(format!("({} ? {} : {})", render_expr(cond, self), side(a), side(b)));
        }
        let (slot, by) = crate::parts::stepped_from(e, self)?;
        Some(format!("({} + {})", of(slot), added(&by, self)))
    }

    /// How wide this target's registers are, which is the width the IR computes at
    /// unless a cast says less. Without it (a renderer given no architecture) the
    /// operators print as they are.
    pub fn with_word_bits(mut self, bits: Option<n0xis_arch::Bits>) -> Self {
        self.word_bits = bits;
        self
    }

    /// This style prints no declarations, so a local's name says nothing about its
    /// width and every access has to.
    pub fn without_local_declarations(mut self) -> Self {
        self.local_decls = Some(HashMap::new());
        self
    }

    /// Does the local at `offset`, as declared, say what this access does? A local's declaration takes the widest access to the slot
    /// and calls it signed if any is, so a narrower access differs from it. Below
    /// 32 bits so does one of the other sign, because C extends the declared type
    /// when the value meets a wider one. At 32 and 64 the sign comes from how the
    /// value is used (a `jl`), and [`Self::read_as_declared`] has made the read the
    /// declaration's.
    fn declares_access(&self, offset: i128, access: Access) -> bool {
        let Some(decls) = &self.local_decls else { return true };
        match decls.get(&(offset as i64)) {
            Some(LocalDecl::ByUser(_)) => true,
            Some(LocalDecl::Inferred { bits, signed }) => match access {
                Access::Read { bits: read, signed: extended } => *bits == read && (*signed == extended || read >= 32),
                Access::Write { bits: written } => *bits == written,
                Access::Number { .. } => false,
            },
            Some(LocalDecl::Number { bits }) => matches!(access, Access::Number { bits: read } if read == *bits),
            None => false,
        }
    }

    /// Reads of a local declared with a sign, said as C reads it: 64 bits read without a sign are
    /// the same bits, and what is divided, shifted or compared next is cast by the type it has in
    /// C. 32 of them widen by the sign there and by zeros in the machine, and are cast at once.
    pub(crate) fn read_as_declared(&self, blocks: &mut [crate::ssa::SsaBlock]) {
        let Some(decls) = &self.local_decls else { return };
        let Some(word) = self.word_bits.filter(|_| decls.values().any(|d| matches!(d, LocalDecl::Inferred { bits: 32.., signed: true }))) else { return };
        crate::optimize::for_each_block_expr_mut(blocks, |e| {
            let MicroExpr::Load { addr, bits, signed: false } = e else { return None };
            let as_wide = matches!(decls.get(&self.slot_at(addr)?)?, LocalDecl::Inferred { bits: declared @ 32.., signed: true } if declared == bits);
            let read = MicroExpr::Load { addr: addr.clone(), bits: *bits, signed: true };
            as_wide.then(|| if *bits < word { MicroExpr::Cast { signed: false, bits: *bits, expr: Box::new(read) } } else { read })
        });
    }

    /// Names made while leaving SSA, each with the version it holds the value of.
    pub(crate) fn with_kept(mut self, kept: &[(String, String)]) -> Self {
        kept.iter().for_each(|(name, of)| self.numbers.kept(name, of));
        self
    }

    /// Bind field-name maps to specific base vars (from a user/RTTI struct
    /// definition applied to a typed pointer), overriding the anonymous entries
    /// [`Self::with_types`] set — so those bases render `p->count` instead of
    /// `p->field_0x68`. A base not in `fields` keeps whatever it had.
    pub fn with_struct_fields(mut self, fields: HashMap<String, std::collections::BTreeMap<i64, String>>) -> Self {
        for (base, map) in fields {
            self.structs.insert(base, map);
        }
        self
    }

    /// Replace the variable-display map with the full SSA-coalescing result
    /// (Rung 3b): it maps each coalesced version and each parameter entry
    /// version to its single display name, and *subsumes* the parameter naming
    /// [`Self::with_types`] set. Applied only for the optimized (`ssa`) style,
    /// which is the one whose IR the coalescing was computed against.
    pub fn with_coalescing(mut self, var_names: HashMap<String, String>) -> Self {
        self.numbers.printed_as(&var_names);
        self.param_names = var_names;
        self
    }

    /// Attach the recovered vtable-address → class-name map so a vtable constant
    /// renders as `&Class::vtable` (ROADMAP Phase 10 item 7 — RTTI in the
    /// decompiler). See the [`RenderNames::vtables`] field.
    /// Mark this function a constructor or destructor — see
    /// [`RenderNames::ctor_or_dtor`].
    pub fn as_ctor_or_dtor(mut self, yes: bool) -> Self {
        self.ctor_or_dtor = yes;
        self
    }

    pub fn with_vtables(mut self, vtables: std::sync::Arc<HashMap<u64, String>>) -> Self {
        self.vtables = vtables;
        self
    }

    /// If `value` is the address of a recovered vtable, the readable
    /// `&Class::vtable` reference for it. A verbatim (undecoded, template) class
    /// name is used as-is — sound over pretty, exactly as callee names are.
    fn vtable_ref(&self, value: i128) -> Option<String> {
        let va = u64::try_from(value).ok()?;
        self.vtables.get(&va).map(|class| format!("&{class}::vtable"))
    }

    /// Attach the recovered string-address → C-literal map (see
    /// [`RenderNames::strings`]).
    pub fn with_strings(mut self, strings: HashMap<u64, String>) -> Self {
        self.strings = strings;
        self
    }

    /// If `value` is the address of a recovered read-only string, its C literal
    /// (`"hello %s"`) — already escaped and quoted.
    fn string_ref(&self, value: i128) -> Option<String> {
        let va = u64::try_from(value).ok()?;
        self.strings.get(&va).cloned()
    }

    /// Attach the recovered address → `&name` map (see [`RenderNames::data_refs`]).
    pub fn with_data_refs(mut self, data_refs: HashMap<u64, String>) -> Self {
        self.data_refs = data_refs;
        self
    }

    /// If `value` is the address of a named global/function, its `&name` form.
    fn data_ref(&self, value: i128) -> Option<String> {
        let va = u64::try_from(value).ok()?;
        self.data_refs.get(&va).cloned()
    }

    /// For an image that may load anywhere: an address is what the code forms from where
    /// it runs (a `lea`, a whole operand), and a number is a number, whatever is mapped
    /// at it. Such an image is based at 0, so every offset of a field and every size is
    /// also a mapped address: `*(rax + 0xbe8)` printed as `rax + "libEGL.so.1..."`, the
    /// text of a note that happened to lie at 0xbe8.
    pub fn with_addresses_only_where_formed(mut self, yes: bool) -> Self {
        self.numbers_are_numbers = yes;
        self
    }

    /// The bases that point at an object whose first word is its vtable pointer: read or
    /// written whole, it prints `this->vftable`.
    pub fn with_vtable_pointers(mut self, bases: HashSet<String>) -> Self {
        self.vtable_pointers = bases;
        self
    }

    /// What of the body is a floating-point number: an access to one says so, and a
    /// constant that is one prints its value and not its address.
    pub(crate) fn with_numbers(mut self, numbers: Numbers) -> Self {
        self.numbers = numbers;
        self
    }

    /// The lists of the calls are what they pass: every one of a list prints.
    pub(crate) fn with_settled_arguments(mut self, settled: bool) -> Self {
        self.settled = settled;
        self
    }

    /// The name of what is at `value`, an address.
    fn address_name(&self, value: i128) -> Option<String> {
        self.vtable_ref(value).or_else(|| self.string_ref(value)).or_else(|| self.data_ref(value))
    }

    /// The name of what is at `value`, a number some operand holds and that nothing says
    /// is an address.
    fn number_name(&self, value: i128) -> Option<String> {
        if self.numbers_are_numbers { None } else { self.address_name(value) }
    }

    /// The callees whose name is in the table and whose body says what they take
    /// ([`crate::callee::listed_prototype`]): the row under that name is not theirs.
    pub(crate) fn with_known_by_body(mut self, callees: HashSet<u64>) -> Self {
        self.known_by_body = callees;
        self
    }

    /// Add names for callees the CFG never saw as direct targets — today, the
    /// methods [`crate::devirtualize`] resolved out of a vtable. Existing names
    /// win: a name the CFG established came from a real branch operand.
    pub fn with_extra_callees(mut self, extra: HashMap<u64, String>) -> Self {
        for (va, name) in extra {
            self.callee_names.entry(va).or_insert(name);
        }
        self
    }

    fn callee(&self, va: Va) -> String {
        match self.callee_names.get(&va.get()) {
            Some(name) => render_callee_name(name),
            // A callee no callsite holds — a devirtualized method comes named
            // (`with_extra_callees`), so this is a direct call the CFG did not
            // list, and one is named by its address: a WebAssembly call is an
            // instruction of the function, which the CFG lists as a callsite.
            None => crate::unnamed_function_name(self.unnamed.get(&va.get()).copied().unwrap_or(crate::UnnamedFunction::Address(va))),
        }
    }

    /// A variable's display name: a recovered parameter's entry version
    /// (`"rcx.0"`) renders as the parameter name (`"rcx"`), everything else
    /// unchanged. Single source of truth so every render site — bare `Var`,
    /// struct-field base, store target — agrees.
    fn display_var(&self, name: &str) -> String {
        let shown = self.shown(self.var_display(name), false);
        match self.unexplained(name) {
            Some(why) => format!("/*{why}*/{shown}"),
            None => shown,
        }
    }

    /// [`Self::display_var`] without recording the variable as printed — for a
    /// caller that has to see the text before deciding whether to print it.
    pub(crate) fn var_display(&self, name: &str) -> String {
        self.param_names.get(name).cloned().unwrap_or_else(|| self.spell_register(name))
    }

    /// A canonical SSA name spelled as the target spells its registers:
    /// `rax.1` → `eax.1` on i386. Identity when the target renames nothing,
    /// and identity for anything that is not a register (a local, a temp, a
    /// coalesced name) — only the stem before the version is consulted, and
    /// only against the table.
    fn spell_register(&self, name: &str) -> String {
        if self.display_regs.is_empty() {
            return name.to_string();
        }
        let (stem, version) = match name.split_once('.') {
            Some((stem, v)) => (stem, Some(v)),
            None => (name, None),
        };
        match self.display_regs.iter().find(|(c, _)| *c == stem) {
            Some((_, target)) => match version {
                Some(v) => format!("{target}.{v}"),
                None => (*target).to_string(),
            },
            None => name.to_string(),
        }
    }

    /// The known-API signature for a direct call target, if its resolved
    /// name (bare, `module!` prefix stripped) is in the signature library.
    fn known_sig_for(&self, va: Va) -> Option<&'static KnownSignature> {
        if self.known_by_body.contains(&va.get()) {
            return None;
        }
        let name = self.callee_names.get(&va.get())?;
        let bare = name.rsplit('!').next().unwrap_or(name);
        known_signature(bare)
    }
}

/// `kernel32!CreateFileW` -> `kernel32__CreateFileW` (a valid C identifier).
/// The module half is a real file name, so it can carry characters C can't
/// (`KERNEL32.dll`, and every API-set forwarder — `api-ms-win-core-*.dll`);
/// anything outside `[A-Za-z0-9_]` becomes `_` so the rendered text stays
/// pseudo-**C**, not pseudo-C-with-arithmetic-in-the-callee.
fn mangle_call_name(name: &str) -> String {
    c_identifier(&name.replace('!', "__"))
}

/// Anything outside `[A-Za-z0-9_]` becomes `_`.
pub(crate) fn c_identifier(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// A resolved callee name as it should appear in pseudo-C. A demangled
/// C++/Rust name (`Foo::bar<T>`) is shown as-is — real decompilers don't
/// C-identifier-sanitize these, and doing so would throw away the readability
/// win. Only a plain `module!function` import name gets the identifier-safe
/// `!` -> `__` treatment.
pub(crate) fn render_callee_name(name: &str) -> String {
    // Split off a `module!` prefix so a C++-mangled *import*
    // (`MSVCP140.dll!?sputc@…`) reaches the demangler — whose MSVC/Itanium paths
    // require the bare `?`/`_Z` symbol, which the module prefix otherwise hides.
    // A successful demangle drops the module
    // (`std::basic_streambuf<…>::sputc`, not `MSVCP140_dll__…`); a plain C import
    // (`kernel32!CreateFileW`) doesn't demangle and keeps its `module__name` form.
    let bare = name.rsplit('!').next().unwrap_or(name);
    // An MSVC C++ symbol renders as its qualified name only (a call site wants
    // `std::…::sputc`, not the full return-type/params/access prototype).
    if let Some(n) = crate::demangle::demangle_msvc_name_only(bare) {
        return n;
    }
    let demangled = demangle(bare);
    if demangled != *bare {
        return demangled;
    }
    // A name that comes qualified — a PDB procedure's, a recovered class's method —
    // is what demangling the other names gives. Made an identifier, one output named
    // `core::str::len` and `core__str__iter__impl_0__advance_by` side by side.
    if !name.contains('!') && name.contains("::") {
        return name.to_string();
    }
    mangle_call_name(name)
}

/// The slot address of a call made *through memory* — the `CallTarget` shape
/// the lifter produces for `call`/`jmp qword ptr [rip+disp]`: a load from a
/// constant address. Mirrors `x64_lift::call_target`'s RIP-relative arm; any
/// other indirect shape (a register, a computed address) has no static slot.
fn as_slot_call(target: &CallTarget) -> Option<u64> {
    let CallTarget::Indirect(expr) = target else { return None };
    match expr.as_ref() {
        MicroExpr::Load { addr, .. } => match addr.as_ref() {
            MicroExpr::Const { value, .. } => u64::try_from(*value).ok(),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn c_type(bits: n0xis_arch::Bits, signed: bool) -> &'static str {
    match (bits, signed) {
        (1 | 8, false) => "uint8_t",
        (1 | 8, true) => "int8_t",
        (16, false) => "uint16_t",
        (16, true) => "int16_t",
        (32, false) => "uint32_t",
        (32, true) => "int32_t",
        (64, true) => "int64_t",
        // SSE/AVX vector widths — the neutral intrinsic types a 128/256/512-bit
        // data move (`movdqu`/`movups`) lands in. Naming the real width keeps a
        // vector store from masquerading as a 64-bit one (which would falsely
        // imply the upper bytes are untouched).
        (128, _) => "__m128",
        (256, _) => "__m256",
        (512, _) => "__m512",
        _ => "uint64_t",
    }
}

/// [`c_type`]'s twin for a floating-point number.
pub(crate) fn c_number(bits: n0xis_arch::Bits) -> &'static str {
    if bits == 32 { "float" } else { "double" }
}

/// A pre-SSA or post-SSA variable name is "the flags bookkeeping var" if it's
/// `"flags"` with an optional `.N` version suffix stripped.
pub(crate) fn is_flags_var(name: &str) -> bool {
    name.split('.').next() == Some(FLAGS_VAR)
}

impl RenderNames {
    /// A move of the stack pointer ([`crate::frame::SlotNames::is_move`]), the frame's own
    /// arithmetic. A *dynamic* one (`sp = sp - rax`, an `alloca`) is a real statement and
    /// is not matched, and neither is one to a version the text gives as a variable. What
    /// only such moves read is theirs.
    fn is_frame_bookkeeping(&self, dst: &str, value: &MicroExpr) -> bool {
        let Some(sp) = self.stack_var.as_deref() else { return false };
        let started = self.slots.is_joined(dst) && self.param_names.contains_key(dst);
        !self.slots.is_said(dst) && !started && self.slots.is_move(dst, value, sp)
            || self.slots.is_spent(dst) && !has_call(value)
            || !started && self.is_kept_frame(dst) && self.slots.split(value).is_some()
    }
}

fn has_call(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Call { .. }) || crate::typeinfer::expr_children(e).any(has_call)
}

/// Recognize `base + k` (or bare `base`), the one address shape stack locals
/// and struct fields both key off (see `typeinfer.rs::as_base_offset`, the
/// same pattern by construction — single source of truth for what counts as
/// "nameable").
fn as_base_offset(addr: &MicroExpr) -> Option<(&str, i128)> {
    match addr {
        MicroExpr::Var(name) => Some((name.as_str(), 0)),
        MicroExpr::Binary(BinOp::Add, l, r) => match (l.as_ref(), r.as_ref()) {
            (MicroExpr::Var(name), MicroExpr::Const { value, .. }) => Some((name.as_str(), *value)),
            (MicroExpr::Const { value, .. }, MicroExpr::Var(name)) => Some((name.as_str(), *value)),
            _ => None,
        },
        _ => None,
    }
}

/// A `Load`/`Store` address that resolves to a named place: a local (`local_18`,
/// `local_neg_8`) or a field of a recovered struct. `None` if the address does
/// not have that shape, and the caller prints a plain `*(type*)(addr)`.
/// Stack-local naming works even without [`RenderNames::with_types`]: the name is
/// `typeinfer::stack_local_name`'s, the same function the declarations take
/// theirs from, so the two cannot disagree. Struct-field naming only fires once
/// [`TypeArtifact`] recovered that base pointer.
enum Place {
    Local { offset: i128, name: String },
    /// `at` bytes into a local that is declared as bytes ([`crate::parts`]): what is read or
    /// written there is no local's own type, so every access says it.
    Part { name: String, at: i64 },
    /// A field a user or RTTI definition names: `this->count`.
    NamedField(String),
    /// An anonymous field at a non-zero offset: `base->field_0x68`, or
    /// `base->field_neg_0x8` before the base (a header or cookie, or a mid-object
    /// pointer), not the two's-complement giant hex `{:x}` gives a negative `i128`.
    Field(String),
    /// What the recovered base points at, with no name for it.
    Pointee { base: String },
    /// The vtable pointer of the object the base points at. A pointer, so an access of
    /// another width is not to it but to what lies there: a byte stored through a
    /// register that had held `this` printed `v11->vftable = (uint8_t)rax`.
    VtablePointer { base: String },
}

impl Place {
    fn of(addr: &MicroExpr, names: &RenderNames) -> Option<Place> {
        let (base, offset) = as_base_offset(addr)?;
        if names.is_stack_address_base(base) {
            return Place::local(base, offset, names);
        }
        let fieldmap = names.structs.get(base)?;
        let based = names.display_var(base);
        if let Some(fname) = fieldmap.get(&(offset as i64)) {
            return Some(Place::NamedField(format!("{based}->{fname}")));
        }
        Some(match offset {
            0 if names.vtable_pointers.contains(base) => Place::VtablePointer { base: based },
            0 => Place::Pointee { base: based },
            o if o < 0 => Place::Field(format!("{based}->field_neg_0x{:x}", o.unsigned_abs())),
            o => Place::Field(format!("{based}->field_0x{o:x}")),
        })
    }

    /// The slot `offset` bytes from a register that points into the frame, if it is
    /// one that has a name ([`crate::frame::SlotNames::offset`]).
    fn local(base: &str, offset: i128, names: &RenderNames) -> Option<Place> {
        names.slots.offset(base, offset as i64).map(|slot| Place::local_at(slot, names))
    }

    fn local_at(slot: i64, names: &RenderNames) -> Place {
        let part = names.part_with(slot);
        let first = part.unwrap_or(slot);
        let name = names.locals.get(&first).cloned().unwrap_or_else(|| stack_local_name(first));
        let name = names.shown(name, true);
        names.named_slots.borrow_mut().insert(first, name.clone());
        match part {
            Some(first) => Place::Part { name, at: slot - first },
            None => Place::Local { offset: i128::from(slot), name },
        }
    }

    /// The place by itself, as `&` takes it: that reads no width, so it states none.
    fn bare(self) -> String {
        match self {
            Place::Local { name, .. } => name,
            Place::Part { name, at: 0 } => name,
            Place::Part { name, at } => format!("{name}[0x{at:x}]"),
            Place::NamedField(text) | Place::Field(text) => text,
            Place::Pointee { base } => format!("*{base}"),
            Place::VtablePointer { base } => format!("{base}->vftable"),
        }
    }

    /// The place as a call goes through it. A callee is as wide as a pointer whatever is
    /// called through it, so the slot it is read from needs no width; bytes of a part have
    /// no other way to say they are one value.
    fn called(self, bits: n0xis_arch::Bits) -> String {
        match self {
            Place::Part { .. } => format!("*({}*)&{}", c_type(bits, false), self.bare()),
            _ => self.bare(),
        }
    }

    /// The place as a memory access, width and extension stated. The IR has both
    /// on every `Load` and `Store`; a printed `*rdi` or `rdi->field_0x10` dropped
    /// them, so `movzbl (%rdi),%edx` read as `v2 = (uint32_t)*rdi;`, a 32-bit load.
    /// No struct definition is printed, so a recovered field's name says nothing
    /// about its width. A user's field is declared by the user. A local says it
    /// by its declaration where that is what this access does.
    fn accessed(self, access: Access, names: &RenderNames) -> String {
        let ty = access.c_type();
        match self {
            Place::Local { offset, name } if names.declares_access(offset, access) => name,
            Place::Local { name, .. } => format!("*({ty}*)&{name}"),
            Place::Part { .. } => format!("*({ty}*)&{}", self.bare()),
            Place::NamedField(text) => text,
            Place::Field(text) => format!("*({ty}*)&{text}"),
            Place::VtablePointer { base } if names.word_bits.is_none_or(|word| word == access.bits()) => format!("{base}->vftable"),
            Place::Pointee { base } | Place::VtablePointer { base } => format!("*({ty}*){base}"),
        }
    }
}

/// A memory access as text: one rule for a read and for a write.
fn access_text(addr: &MicroExpr, access: Access, names: &RenderNames) -> String {
    if let Some(place) = Place::of(addr, names) {
        return place.accessed(access, names);
    }
    let ty = access.c_type();
    if let Some(text) = stepped_into(addr, access, names) {
        return text;
    }
    if let Some((base, idx)) = as_array_index(addr, access.bits()) {
        return format!("(({ty}*){})[{}]", render_array_base(base, names), render_expr(idx, names));
    }
    format!("*({ty}*)({})", render_address(addr, names))
}

/// An access some computed number of bytes up from a slot, said from that slot.
/// `[rsp+rax*4+0x20]` is `(rsp + rax*4) + 0x20` to the IR, and printed so it steps from the
/// slot the stack pointer is at, which is another variable than the one it reads.
fn stepped_into(addr: &MicroExpr, access: Access, names: &RenderNames) -> Option<String> {
    let (slot, by) = crate::parts::stepped_from(addr, names)?;
    let ty = access.c_type();
    if let [one] = by.as_slice()
        && let (index, stride) = crate::parts::scaled(one)
        && stride > 1
        && stride == i128::from(access.bits() / 8)
    {
        return Some(format!("(({ty}*)&{})[{}]", Place::local_at(slot, names).bare(), render_expr(index, names)));
    }
    Some(format!("*({ty}*)({})", stepped(slot, &by, names)))
}

/// The address of `slot`, as one that steps by bytes, and what is added to it. The address
/// of a whole part would step by the whole of it.
fn stepped(slot: i64, by: &[&MicroExpr], names: &RenderNames) -> String {
    let place = Place::local_at(slot, names).bare();
    let from = match names.part_with(slot) {
        Some(first) if first == slot => format!("&{place}[0x0]"),
        None if !names.steps_by_bytes(slot) => format!("(uint8_t*)&{place}"),
        _ => format!("&{place}"),
    };
    format!("{from} + {}", added(by, names))
}

/// What is added to an address, in bytes.
fn added(by: &[&MicroExpr], names: &RenderNames) -> String {
    by.iter().map(|e| names.number(e, render_expr(e, names))).collect::<Vec<_>>().join(" + ")
}

/// The same for an address that is a value here: `lea rax,[rbp+rcx*4-0x30]` is of the
/// variable at -0x30, wherever in the sum the constant stands.
fn stepped_address(e: &MicroExpr, names: &RenderNames) -> Option<String> {
    if !matches!(e, MicroExpr::Binary(BinOp::Add | BinOp::Sub, ..)) {
        return None;
    }
    let (slot, by) = crate::parts::stepped_from(e, names)?;
    Some(format!("({})", stepped(slot, &by, names)))
}

/// The operands of a sum, a difference, a product or an operator on bits, each as C computes
/// with it what the machine does ([`InC`]).
fn operation(op: BinOp, (l, left): (&MicroExpr, String), (r, right): (&MicroExpr, String), names: &RenderNames) -> String {
    let pointers = (names.in_c(l).is_pointer(), names.in_c(r).is_pointer());
    // One pointer steps by what is added to it or taken from it. Of two, and before any
    // other operator, there are numbers.
    let steps = match op {
        BinOp::Add => (pointers.0, pointers.1 && !pointers.0),
        BinOp::Sub => (pointers.0 && !pointers.1, false),
        _ => (false, false),
    };
    let one = |e, text, steps| if steps { stepping(e, text, names) } else { names.number(e, text) };
    format!("({} {} {})", one(l, left, steps.0), bin_op_text(op), one(r, right, steps.1))
}

/// A pointer that something is added to, stepping by bytes. The address of a whole part is
/// one of all its bytes to C, and a step from it is as long as they are: `&local_0 + rax`
/// over `uint8_t local_0[0x10]` is sixteen times too far. The address of its first byte
/// steps by bytes.
fn stepping(e: &MicroExpr, text: String, names: &RenderNames) -> String {
    let whole = !names.parts.is_empty() && text.starts_with('&') && names.slot_at(e).is_some_and(|slot| names.parts.contains_key(&slot));
    match names.in_c(e) {
        _ if whole => format!("{text}[0x0]"),
        InC::ToMore => format!("(uint8_t*){text}"),
        _ => text,
    }
}

/// The whole address of an access. A number standing alone there is an address by what
/// is done with it.
fn render_address(addr: &MicroExpr, names: &RenderNames) -> String {
    match addr {
        MicroExpr::Const { value, bits } => names.address_name(*value).unwrap_or_else(|| render_const(*value, *bits)),
        _ => render_expr(addr, names),
    }
}

const LEAST_INT: i128 = -0x8000_0000;

/// `0x80000000` fits no `int`, and C makes it an `unsigned int`: `-0x80000000` is 2147483648 to
/// it, not the least `int`. A register that holds the least one holds a negative number.
fn render_const(value: i128, bits: n0xis_arch::Bits) -> String {
    if value < 0 {
        let unsigned_to_c = bits > 32 && (0x8000_0000..=0xffff_ffff).contains(&value.unsigned_abs());
        format!("-0x{:x}{}", value.unsigned_abs(), if unsigned_to_c { "LL" } else { "" })
    } else {
        let mask = if bits == 0 || bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
        format!("0x{:x}", (value as u128) & mask)
    }
}

fn cmp_op_text(op: BinOp) -> &'static str {
    match op {
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Ult => "< /*u*/",
        BinOp::Ule => "<= /*u*/",
        BinOp::Ugt => "> /*u*/",
        BinOp::Uge => ">= /*u*/",
        BinOp::Slt => "<",
        BinOp::Sle => "<=",
        BinOp::Sgt => ">",
        BinOp::Sge => ">=",
        _ => "?",
    }
}

fn bin_op_text(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::UDiv | BinOp::SDiv => "/",
        BinOp::UMod | BinOp::SMod => "%",
        BinOp::And => "&",
        BinOp::Or => "|",
        BinOp::Xor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr | BinOp::Sar => ">>",
        _ => cmp_op_text(op),
    }
}

/// Recognize the stack-canary XOR: `x ^ <stack-pointer>` (either operand
/// order). The compiler's stack protector is the *only* thing that XORs a
/// value with the raw stack pointer — a load of `__security_cookie` XORed with
/// `rsp` on function entry (`mov rax, cookie; xor rax, rsp`) and the frame
/// copy XORed with `rsp` again before the epilogue check. No legitimate
/// arithmetic ever does this, so matching on a stack-pointer XOR operand is a
/// sound recognizer (it cannot misfire on real code). Returns the *other*
/// operand — the value being guarded — so the caller can render the idiom by
/// name instead of as opaque arithmetic on a mystery global.
fn stack_guard_operand<'a>(l: &'a MicroExpr, r: &'a MicroExpr, names: &RenderNames) -> Option<&'a MicroExpr> {
    let is_stack_ptr = |e: &MicroExpr| matches!(e, MicroExpr::Var(name) if names.is_stack_address_base(name));
    if is_stack_ptr(r) {
        Some(l)
    } else if is_stack_ptr(l) {
        Some(r)
    } else {
        None
    }
}

/// Recognize the `min`/`max` idiom a `cmovcc`-after-`cmp` lowers to: a select
/// `(l <cmp> r) ? x : y` where the two branch values are exactly the two
/// compared operands. Which of min/max — and signed vs unsigned — is fixed by
/// the comparison operator and by whether the "true" branch keeps the left or
/// the right operand. Sound: it fires only on that exact shape (the branches
/// must be structurally the compared values), so it can never relabel an
/// unrelated ternary. Returns the intrinsic name and the two operands.
fn min_max_idiom<'a>(cond: &'a MicroExpr, a: &'a MicroExpr, b: &'a MicroExpr) -> Option<(&'static str, &'a MicroExpr, &'a MicroExpr)> {
    let MicroExpr::Binary(op, l, r) = cond else { return None };
    if !is_comparison(*op) {
        return None;
    }
    let (l, r) = (l.as_ref(), r.as_ref());
    let straight = a == l && b == r; // (l <cmp> r) ? l : r
    let swapped = a == r && b == l; //  (l <cmp> r) ? r : l
    if !straight && !swapped {
        return None;
    }
    use BinOp::*;
    let picks_smaller_when_true = matches!(op, Ult | Ule | Slt | Sle);
    // "true" keeps the smaller operand AND the true-branch is the left operand
    // ⇒ min; the two flips (a greater-than compare, or swapped branches) each
    // invert it.
    let is_min = picks_smaller_when_true == straight;
    let signed = matches!(op, Slt | Sle | Sgt | Sge);
    let name = match (is_min, signed) {
        (true, true) => "__min",
        (true, false) => "__umin",
        (false, true) => "__max",
        (false, false) => "__umax",
    };
    Some((name, l, r))
}

/// Recognize an array subscript inside a load/store address: `base + i*stride`
/// where `stride` equals the element size (`bits/8`). Returns `(base, index)` so
/// the access renders `base[i]` instead of `*(T*)(base + i*4)` — identical C
/// semantics, far more readable. Requires an explicit `* stride` with `stride ≥
/// 2`: a byte array (`base + i`) is left as a pointer add, since a bare sum is
/// too ambiguous to reshape soundly.
pub(crate) fn as_array_index(addr: &MicroExpr, bits: n0xis_arch::Bits) -> Option<(&MicroExpr, &MicroExpr)> {
    let stride = i128::from(bits / 8);
    if stride < 2 {
        return None;
    }
    let MicroExpr::Binary(BinOp::Add, a, b) = addr else { return None };
    // The index term is `i * stride` (either operand order); the other Add
    // operand is the base. Try both arrangements.
    for (base, offset) in [(a.as_ref(), b.as_ref()), (b.as_ref(), a.as_ref())] {
        if let MicroExpr::Binary(BinOp::Mul, m1, m2) = offset {
            let idx = match (m1.as_ref(), m2.as_ref()) {
                (idx, MicroExpr::Const { value, .. }) if *value == stride => Some(idx),
                (MicroExpr::Const { value, .. }, idx) if *value == stride => Some(idx),
                _ => None,
            };
            if let Some(idx) = idx {
                return Some((base, idx));
            }
        }
    }
    None
}

/// Render the base of an array subscript `base[idx]`. The base names the array
/// *object*, so its bare name is wanted — `CSWTCH_1[i]` denotes the LOAD (the
/// element's value), which is the whole point of the subscript. A data symbol's
/// recovered name is stored `&`-prefixed (see `decomp::recover_data_refs`,
/// which bakes in the `&` for the pointer-*value* use `&g_thing`); left as-is
/// here it would produce `&CSWTCH_1[i]`, which C parses as `&(CSWTCH_1[i])` —
/// the element ADDRESS, a confident wrong claim about the value's kind, exactly
/// where a reader looks for the returned value. Strip the single leading `&`:
/// `&NAME + i` is a pointer, `*(NAME + i)` is `NAME[i]`, so dropping the `&`
/// and subscripting recovers the load. A base with no symbol (the clang
/// anonymous-table path, and a plain register base) renders without a leading
/// `&` and is therefore unaffected.
///
/// A slot of this function's frame is the exception: it is declared as a scalar,
/// so its address is what the subscript steps from, `&local_0`. Printed as the
/// stack register's version instead, `((uint32_t*)rsp.1)[k]` gave the slot
/// `local_0` already names a second name, and a name nothing in the text defines.
fn render_array_base(base: &MicroExpr, names: &RenderNames) -> String {
    if names.is_frame_address(base)
        && let Some(place) = Place::of(base, names)
    {
        return format!("&{}", place.bare());
    }
    let text = render_expr(base, names);
    match text.strip_prefix('&') {
        Some(bare) => bare.to_string(),
        None => text,
    }
}

/// The integer comparison that holds exactly where `op` does not; `None` for an operator
/// that is no comparison.
fn opposite_comparison(op: BinOp) -> Option<BinOp> {
    Some(match op {
        BinOp::Eq => BinOp::Ne,
        BinOp::Ne => BinOp::Eq,
        BinOp::Ult => BinOp::Uge,
        BinOp::Uge => BinOp::Ult,
        BinOp::Ule => BinOp::Ugt,
        BinOp::Ugt => BinOp::Ule,
        BinOp::Slt => BinOp::Sge,
        BinOp::Sge => BinOp::Slt,
        BinOp::Sle => BinOp::Sgt,
        BinOp::Sgt => BinOp::Sle,
        _ => return None,
    })
}

fn is_comparison(op: BinOp) -> bool {
    opposite_comparison(op).is_some()
}

/// `e`, cast to `to` where that is asked.
fn cast_to(to: Option<TypeInC>, e: &MicroExpr, names: &RenderNames) -> String {
    match to {
        Some(TypeInC { bits, signed }) => format!("({}){}", c_type(bits, signed), render_expr(e, names)),
        None => render_expr(e, names),
    }
}

/// What to cast each of two values to, where one is extended by its sign and one by zeros, and
/// C gives both of them one type.
fn one_kind(l: &MicroExpr, r: &MicroExpr, word: Option<n0xis_arch::Bits>) -> (Option<TypeInC>, Option<TypeInC>) {
    let Some(w) = word else { return (None, None) };
    let (of_l, of_r) = (Side::of(l, w), Side::of(r, w));
    let two = in_c::of_two_kinds(&of_l, &of_r, w);
    let cast = |s: Side| (two && s.c.signed).then(|| s.widened(w));
    (cast(of_l), cast(of_r))
}

/// One side of a signed comparison at the word, as C must read it to compare signed.
fn signed_side(e: &MicroExpr, word: n0xis_arch::Bits, names: &RenderNames) -> String {
    // The least `int` is greater than every other as [`render_const`] writes it in 32 bits.
    if matches!(e, MicroExpr::Const { value: LEAST_INT, .. }) {
        return render_const(LEAST_INT, 64);
    }
    cast_to((!in_c::ordered_as_it_is(e)).then_some(TypeInC { bits: word, signed: true }), e, names)
}

/// [`signed_side`]'s twin: an operand C reads as unsigned for an unsigned operator.
fn unsigned_side(e: &MicroExpr, word: n0xis_arch::Bits, names: &RenderNames) -> String {
    if in_c::divided_as_it_is(e) {
        return names.number(e, render_expr(e, names));
    }
    cast_to(Some(TypeInC { bits: word, signed: false }), e, names)
}

/// What a cast to `bits` is printed over, without the casts right under it that change
/// nothing: the same cast again, and a cast of an integer that keeps every bit this one
/// keeps. `mov eax,edi; mov ecx,eax` is two of them, and `(uint32_t)(uint32_t)rdi` tells
/// the reader nothing the first did not. The width is the one the text under it is
/// computed at, which is the innermost cast's.
///
/// A variable may be a `double` to C, and then its cast to a wider integer is not lost on
/// the narrower one, so over a variable only the same cast goes.
fn under_a_cast(signed: bool, bits: n0xis_arch::Bits, e: &MicroExpr) -> (n0xis_arch::Bits, &MicroExpr) {
    let (mut width, mut e) = (bits, e);
    while let MicroExpr::Cast { signed: s, bits: b, expr } = e {
        let same = *s == signed && *b == bits;
        let integer = matches!(
            expr.as_ref(),
            MicroExpr::Const { .. } | MicroExpr::Load { .. } | MicroExpr::Unary(..) | MicroExpr::Binary(..) | MicroExpr::Cast { .. }
        );
        if !same && !(*b >= bits && integer) {
            break;
        }
        (width, e) = (*b, expr);
    }
    (width, e)
}

pub fn render_expr(e: &MicroExpr, names: &RenderNames) -> String {
    render_computed(e, names, false)
}

/// A cast to less than a register keeps only the low bits, and the low bits of a sum,
/// a product or a left shift do not depend on the high bits of what goes in. Under
/// such a cast C may compute in the narrower width and be right, and the operands
/// print as they are.
fn render_computed(e: &MicroExpr, names: &RenderNames, under_narrow_cast: bool) -> String {
    let word = if under_narrow_cast { None } else { names.word_bits };
    if let Some(slot) = names.unsaid_frame_address(e) {
        return slot;
    }
    if let Some(address) = stepped_address(e, names) {
        return address;
    }
    match e {
        MicroExpr::Const { value, bits } => names.number_name(*value).unwrap_or_else(|| render_const(*value, *bits)),
        MicroExpr::Var(name) => names.display_var(name),
        MicroExpr::Load { addr, bits, signed } => access_text(addr, Access::Read { bits: *bits, signed: *signed }, names),
        MicroExpr::Unary(op, v) => {
            let text = match word {
                Some(w) => {
                    let side = Side::of(v, w);
                    cast_to(in_c::turned_at_word(&side, w).then(|| side.widened(w)), v, names)
                }
                None => render_computed(v, names, under_narrow_cast),
            };
            format!("{}{}", if matches!(op, UnOp::Neg) { "-" } else { "~" }, names.number(v, text))
        }
        MicroExpr::Binary(BinOp::Xor, l, r) if stack_guard_operand(l, r, names).is_some() => {
            let guarded = stack_guard_operand(l, r, names).expect("just checked is_some");
            format!("__stack_guard({})", render_expr(guarded, names))
        }
        // `>>` is arithmetic or logical by the type of what it shifts, and the two
        // printed the same line: `emu_sar` and `emu_shr` were one text. A cast says
        // which, unless what it shifts already reads as that kind.
        MicroExpr::Binary(op @ (BinOp::Sar | BinOp::Shr), l, r) => {
            let cast = match names.word_bits {
                Some(w) if in_c::shift_says_its_type(*op, &Side::of(l, w), r, w) => format!("({})", c_type(w, *op == BinOp::Sar)),
                _ => String::new(),
            };
            let shifted = match l.as_ref() {
                MicroExpr::Const { value, .. } if !cast.is_empty() => render_const(*value, names.word_bits.unwrap_or(0)),
                _ => render_expr(l, names),
            };
            let shifted = if cast.is_empty() { names.number(l, shifted) } else { shifted };
            format!("({cast}{shifted} >> {})", render_expr(r, names))
        }
        // A constant is an `int` to C, and `<<` computes in the type of what it shifts:
        // `mov eax,1; shl rax,cl` printed as `0x1 << n`, which C shifts in 32 bits, where
        // the bytes shift 64. Under a narrow cast the high bits do not count, but a shift by
        // 32 or more leaves none of the low ones either, which 32 bits cannot say.
        MicroExpr::Binary(BinOp::Shl, l, r) if names.word_bits.is_some_and(|w| !under_narrow_cast || w > 32 && !in_c::is_less_than_32(r)) => {
            let w = names.word_bits.expect("just checked");
            let of_l = Side::of(l, w);
            let shifted = match l.as_ref() {
                MicroExpr::Const { value, .. } if w > 32 => format!("({}){}", c_type(w, false), render_const(*value, w)),
                _ if in_c::shifted_at_word(&of_l, r, w) => cast_to(Some(of_l.widened(w)), l, names),
                _ => names.number(l, render_expr(l, names)),
            };
            format!("({shifted} << {})", render_expr(r, names))
        }
        // A signed order is signed by its operator, and C's by the types of what it
        // compares: `test %rsi,%rsi; jle` printed `rsi <= 0x0` of a `uint64_t`, which C
        // reads as `rsi == 0`. At the word, each side that is not already signed says so.
        // C divides in the type of its operands as well: a `uint64_t` divided signed printed
        // `rdi / 0xa`. The high bits count in both, under a narrow cast too.
        MicroExpr::Binary(op @ (BinOp::Slt | BinOp::Sle | BinOp::Sgt | BinOp::Sge | BinOp::SDiv | BinOp::SMod), l, r) if names.word_bits.is_some() => {
            let w = names.word_bits.expect("just checked");
            format!("({} {} {})", signed_side(l, w, names), bin_op_text(*op), signed_side(r, w, names))
        }
        MicroExpr::Binary(op @ (BinOp::UDiv | BinOp::UMod), l, r) if names.word_bits.is_some() => {
            let w = names.word_bits.expect("just checked");
            format!("({} {} {})", unsigned_side(l, w, names), bin_op_text(*op), unsigned_side(r, w, names))
        }
        MicroExpr::Binary(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul), l, r) if word.is_some() => {
            let w = word.expect("just checked");
            let (of_l, of_r) = (Side::of(l, w), Side::of(r, w));
            let (wide_l, wide_r) = in_c::summed_at_word(*op, &of_l, &of_r, w);
            let side = |s: Side, wide: bool| cast_to(wide.then(|| s.widened(w)), s.e, names);
            operation(*op, (l, side(of_l, wide_l)), (r, side(of_r, wide_r)), names)
        }
        MicroExpr::Binary(op @ (BinOp::Or | BinOp::Xor), l, r) if word.is_some() => {
            let (cast_l, cast_r) = one_kind(l, r, word);
            operation(*op, (l, cast_to(cast_l, l, names)), (r, cast_to(cast_r, r, names)), names)
        }
        MicroExpr::Binary(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::And | BinOp::Or | BinOp::Xor), l, r) => {
            let side = |e| render_computed(e, names, under_narrow_cast);
            operation(*op, (l, side(l)), (r, side(r)), names)
        }
        // Zero is what a false condition is, so this is the condition negated, and `!`
        // is how C says that of a truth value.
        MicroExpr::Binary(BinOp::Eq, l, r) if is_zero(r) && is_condition(l) => format!("!{}", render_expr(l, names)),
        MicroExpr::Binary(op, l, r) => {
            let whole = names.word_bits.map(|bits| TypeInC { bits, signed: false });
            let (wide_l, wide_r) = names.word_bits.map_or((false, false), |w| in_c::compared_at_word(*op, &Side::of(l, w), &Side::of(r, w), w));
            let side = |e: &MicroExpr, wide: bool, other: &MicroExpr| {
                let end = names.ends.beside(other).and_then(|inside| names.said_from(inside, e));
                end.unwrap_or_else(|| cast_to(whole.filter(|_| wide), e, names))
            };
            format!("({} {} {})", side(l, wide_l, r), bin_op_text(*op), side(r, wide_r, l))
        }
        MicroExpr::Cast { signed, bits, expr } => {
            let (width, expr) = under_a_cast(*signed, *bits, expr);
            let narrow = names.word_bits.is_some_and(|w| width < w);
            format!("({}){}", c_type(*bits, *signed), render_computed(expr, names, narrow))
        }
        MicroExpr::AddrOf(inner) => match inner.as_ref() {
            // `lea rax, [rip+vtable]` — the address of a recovered vtable reads
            // as `&Class::vtable`, otherwise as the raw pointer constant.
            MicroExpr::Const { value, .. } => names.address_name(*value).unwrap_or_else(|| format!("(void*)0x{:x}", *value as u64)),
            // `lea rax, [rsp+0x10]` and `lea rax, [rbx+0x8]` name a slot, and
            // the address of a slot is what `&` means.
            other if Place::of(other, names).is_some() => {
                format!("&{}", Place::of(other, names).expect("just matched").bare())
            }
            // Everything else `lea` computes is **arithmetic**, not an address:
            // a compiler reaches for it to multiply and add without touching the
            // flags, so `lea rax,[rdx+rdx*2]` is `rdx * 3`. Rendering that as
            // `&(rdx + rdx * 2)` is not C, and it reads as a pointer to a sum —
            // which is a claim about the value's *kind*, made confidently and
            // wrongly, in the one place a reader looks.
            MicroExpr::Binary(..) | MicroExpr::Unary(..) | MicroExpr::Cast { .. } => {
                render_computed(inner, names, under_narrow_cast)
            }
            other => format!("&{}", render_expr(other, names)),
        },
        MicroExpr::Compare { kind, lhs, rhs } => {
            // Only reachable if a Compare survives un-consumed by
            // `Arch::branch_condition` (e.g. a dead flags def) — a sound
            // fallback, not the normal rendering path for a condition.
            format!("/*{:?}({}, {})*/", kind, render_expr(lhs, names), render_expr(rhs, names))
        }
        MicroExpr::Select { cond, a, b } => {
            if let Some((name, l, r)) = min_max_idiom(cond, a, b) {
                format!("{name}({}, {})", render_expr(l, names), render_expr(r, names))
            } else {
                // C gives the choice one type, that of a sum of the two.
                let (cast_a, cast_b) = one_kind(a, b, word);
                format!("({} ? {} : {})", render_expr(cond, names), cast_to(cast_a, a, names), cast_to(cast_b, b, names))
            }
        }
        MicroExpr::OpaqueFlags { mnemonic } => format!("/*flags after {mnemonic}*/"),
        MicroExpr::Call { target, args } => FloatRelation::of(e)
            .and_then(|(relation, _, [l, r])| {
                let CallTarget::Intrinsic(name) = target else { return None };
                // An operator is of floats only where one of its sides is: between two
                // general registers it would order their bits as integers, and there the
                // relation keeps its name.
                let reading = Reading::by(name)?;
                if !names.numbers.shows(l, reading, names) && !names.numbers.shows(r, reading, names) {
                    return None;
                }
                render_float_relation(relation, &render_number(l, reading, names), &render_number(r, reading, names))
            })
            .unwrap_or_else(|| render_call(target, args, names)),
        MicroExpr::Unknown(s) if s == crate::interface::NOT_READ => format!("0 /*{s}*/"),
        MicroExpr::Unknown(s) => format!("/*{s}*/"),
    }
}

/// An operand of the intrinsic `name`, as the number that operation reads.
fn render_operand(name: &str, e: &MicroExpr, names: &RenderNames) -> String {
    render_read(e, Reading::by(name), names)
}

/// `e`, as what reads it takes it: a floating-point number, or `None` for the bits it is.
fn render_read(e: &MicroExpr, reading: Option<Reading>, names: &RenderNames) -> String {
    let Some(reading) = reading else { return render_expr(e, names) };
    if let Some(number) = names.numbers.constant(e, reading.bits) {
        return number;
    }
    if let Some(number) = names.numbers.under_a_cast(e, reading, names) {
        return render_read(number, Some(reading), names);
    }
    if let Some((sign, bits, of)) = names.numbers.signed(e, names).filter(|(_, bits, _)| reading.said && *bits == reading.bits) {
        let of = render_read(of, Some(reading), names);
        return match (sign, bits) {
            (Sign::Cleared, 32) => format!("fabsf({of})"),
            (Sign::Cleared, _) => format!("fabs({of})"),
            (Sign::Turned, _) if of.starts_with('-') => format!("-({of})"),
            (Sign::Turned, _) => format!("-{of}"),
        };
    }
    match e {
        MicroExpr::Select { cond, a, b } => {
            format!("({} ? {} : {})", render_expr(cond, names), render_read(a, Some(reading), names), render_read(b, Some(reading), names))
        }
        MicroExpr::Load { addr, bits, .. } if reading.said && *bits == reading.bits => access_text(addr, Access::Number { bits: *bits }, names),
        _ => render_expr(e, names),
    }
}

/// `e` beside a number, as one. What C has for an integer there it would convert, `xmm0 > rdi`
/// with the bits of a `double` in `rdi`, so that says that its bits are the number. A whole
/// vector, loaded or made by an operation, C converts to nothing, and more than the number is in it.
fn render_number(e: &MicroExpr, reading: Reading, names: &RenderNames) -> String {
    let text = render_read(e, Some(reading), names);
    match reading.bits {
        _ if matches!(e, MicroExpr::Unknown(_) | MicroExpr::Call { target: CallTarget::Intrinsic(_), .. } | MicroExpr::Load { bits: 128.., .. }) || names.numbers.is_one(e, reading, names) => text,
        32 => format!("__float_bits({text})"),
        _ => format!("__double_bits({text})"),
    }
}

/// `e` given to what is read so: a variable, a slot, the caller. What nobody says is a number
/// is as it stands.
fn render_given(e: &MicroExpr, reading: Option<Reading>, names: &RenderNames) -> String {
    match reading {
        Some(reading) if reading.said => render_number(e, reading, names),
        _ => render_read(e, reading, names),
    }
}

/// Renders a call (direct or indirect), consulting the known-signature
/// library (Phase 4) to trim the generic 4-register arg list down to the
/// real arity and name each argument inline, and to cast the result to a
/// known return type (`(HANDLE)CreateFileW(...)`) when known. Falls back to
/// the plain 4-arg rendering when the callee isn't in the library — sound,
/// just less pretty.
/// A call argument that is lift padding: the bare entry value (`rN.0`) of a
/// register that is not a recovered parameter of the current function. Such a
/// value is the uninitialized incoming register, injected only because the
/// Win64 lift passes four argument registers at every call — never a real
/// argument. A recovered parameter's entry version is in `params`, so it is
/// *not* padding; being named by the coalescing map is not the same thing (see
/// there).
fn is_padding_arg(a: &MicroExpr, names: &RenderNames) -> bool {
    matches!(a, MicroExpr::Var(n) if n.ends_with(".0") && !names.params.contains(n))
}

/// A floating-point relation as C, where C says it exactly.
///
/// C's `<`, `<=`, `>`, `>=` and `==` are false for a NaN and its `!=` is true for one,
/// so those six print as they are, and a relation that also holds for a NaN is the
/// negation of the one that does not: `ucomisd a,b; jbe` tests `!(a > b)`, never
/// `a <= b`. "Less or greater" and "equal or unordered" (`jne` and `je` alone after a
/// float compare), and the test for a NaN itself, are no operator's, and keep the name
/// of what they test: `jne` printed as `a != b` was true for the NaN it is false for.
fn render_float_relation(relation: FloatRelation, lhs: &str, rhs: &str) -> Option<String> {
    use FloatRelation as R;
    let operator = |r: R| match r {
        _ if r == R::LESS => Some("<"),
        _ if r == R::LESS.or(R::EQUAL) => Some("<="),
        _ if r == R::GREATER => Some(">"),
        _ if r == R::GREATER.or(R::EQUAL) => Some(">="),
        _ if r == R::EQUAL => Some("=="),
        _ if r == R::EQUAL.opposite() => Some("!="),
        _ => None,
    };
    operator(relation)
        .map(|op| format!("({lhs} {op} {rhs})"))
        .or_else(|| operator(relation.opposite()).map(|op| format!("!({lhs} {op} {rhs})")))
}

fn render_call(target: &CallTarget, args: &[MicroExpr], names: &RenderNames) -> String {
    // An intrinsic prints its own name over its exact operands — no symbol
    // resolution, no known-signature lookup, and no padding trim (its arguments
    // are precise, not the Win64 four-register spray a real call carries).
    if let CallTarget::Intrinsic(name) = target {
        // What the callee takes it as is no operation: only its operand is printed.
        if let ([a], true) = (args, crate::floats::passed(target)) {
            let operand = render_operand(name, a, names);
            // `(*rdi)(5, rax.1)`, the bits of a `double` made in `rax`: the second integer
            // argument to a reader, and the callee takes it as its first floating one.
            let shows = || Reading::by(name).is_some_and(|reading| names.numbers.shows(a, reading, names));
            return match crate::floats::passed_where(name) {
                Some(reg) if !shows() => format!("{operand} /* in {reg} */"),
                _ => operand,
            };
        }
        let inner = args.iter().map(|a| render_operand(name, a, names)).collect::<Vec<_>>().join(", ");
        return format!("{name}({inner})");
    }
    // An indirect call through a *known* slot (`call qword ptr [rip+disp]` to
    // an import) is only syntactically indirect: the callee has a name, and
    // printing `(*(uint64_t*)(0x14002a3e8))(...)` instead of
    // `kernel32__CloseHandle(...)` throws away information the CFG already
    // resolved — and blocks the known-API signature lookup that gives the
    // call typed parameter names.
    let slot = as_slot_call(target).and_then(|slot| names.slot_names.get(&slot));
    let callee = match (slot, target) {
        (Some(name), _) => render_callee_name(name),
        (None, CallTarget::Direct { va }) => names.callee(*va),
        (None, CallTarget::Indirect(t)) => match t.as_ref() {
            MicroExpr::Load { addr, bits, .. } if Place::of(addr, names).is_some() => {
                format!("(*{})", Place::of(addr, names).expect("just matched").called(*bits))
            }
            _ => format!("(*{})", render_address(t, names)),
        },
        // Unreachable: intrinsics return above. Kept total and non-panicking.
        (None, CallTarget::Intrinsic(name)) => name.clone(),
    };
    let known = signature_of(target, names);
    let certain = args.iter().position(|a| as_possible(a).is_some()).unwrap_or(args.len());
    let (args, possible) = args.split_at(certain);
    let mut shown: Vec<String> = match known {
        Some(sig) => {
            let n = sig.params.len().min(args.len());
            // What a variadic function was given past its named parameters is printed as
            // it stands: what is here has been settled by then.
            let named = args[..n].iter().zip(sig.params.iter()).map(|(a, p)| format!("/*{}*/ {}", p.name, render_expr(a, names)));
            let rest = args[n..].iter().filter(|_| sig.variadic).map(|a| render_expr(a, names));
            named.chain(rest).collect()
        }
        None => {
            // Only trailing padding is dropped, and only bare non-parameter entry values, so a
            // genuine forwarded value or any computed argument is always kept.
            let keep = if possible.is_empty() && !names.settled { args.iter().rposition(|a| !is_padding_arg(a, names)).map_or(0, |i| i + 1) } else { args.len() };
            args[..keep].iter().map(|a| render_expr(a, names)).collect()
        }
    };
    // What may be an argument is in the list and is none of it: a comment, with the
    // register where the value goes by another name.
    if !possible.is_empty() {
        let each = possible.iter().filter_map(as_possible).map(|(reg, value)| {
            let text = render_expr(value, names).replace("/*", "").replace("*/", " ");
            let own_name = text.split('.').next() == Some(reg);
            if own_name { text } else { format!("{text} in {reg}") }
        });
        let comment = format!("/* maybe{}: {} */", if shown.is_empty() { "" } else { " also" }, each.collect::<Vec<_>>().join(", "));
        match shown.last_mut() {
            Some(last) => *last = format!("{last} {comment}"),
            None => shown.push(comment),
        }
    }
    let args_text = shown.join(", ");
    let call = format!("{callee}({args_text})");
    match known.and_then(|s| s.ret) {
        Some(type_name) => format!("({type_name}){call}"),
        None => call,
    }
}

/// The exact condition text for a `cjmp` block's terminator. `is_comparison`
/// determines whether extra parens are needed; kept simple since
/// `render_expr` already wraps every `Binary`.
pub fn render_condition(e: &MicroExpr, names: &RenderNames) -> String {
    render_expr(e, names)
}

/// A statement that's pure bookkeeping for soundness (flags dataflow,
/// call-clobber invalidation) and not something a human wrote — dropped from
/// the *text* rendering only; the underlying artifact still carries it for
/// anyone inspecting the JSON.
pub(crate) fn is_noise(stmt: &MicroStmt, names: &RenderNames) -> bool {
    match stmt {
        MicroStmt::Assign { dst, value } => {
            is_flags_var(dst)
                // The address an indirect jump computes. The terminator already
                // shows where control goes; printing the computation as an
                // assignment to a variable nothing reads is noise of the same
                // kind as a flags write.
                || dst.split('.').next() == Some(n0xis_arch::JUMP_TARGET_VAR)
                || matches!(value, MicroExpr::Unknown(s) if s == n0xis_arch::CALL_CLOBBER)
                || names.is_frame_bookkeeping(dst, value)
        }
        MicroStmt::Nop => true,
        _ => false,
    }
}

/// Render one statement to a pseudo-C line, or `None` if it's noise / a nop.
pub fn render_stmt(stmt: &MicroStmt, names: &RenderNames) -> Option<String> {
    if is_noise(stmt, names) {
        return None;
    }
    Some(match stmt {
        MicroStmt::Assign { dst, value } => {
            let said = names.ends.said_from(dst).and_then(|inside| names.said_from(inside, value));
            let value = said.unwrap_or_else(|| render_given(value, names.numbers.given_to(dst), names));
            format!("{} = {value};", names.display_var(dst))
        }
        MicroStmt::Store { addr, value, bits } => {
            let reading = names.numbers.stored(addr, value, *bits, names);
            let access = if reading.is_some() { Access::Number { bits: *bits } } else { Access::Write { bits: *bits } };
            format!("{} = {};", access_text(addr, access, names), render_given(value, reading, names))
        }
        MicroStmt::Call { target, args, ret } => {
            let call = render_call(target, args, names);
            match ret {
                Some(r) => format!("{} = {call};", names.display_var(r)),
                None => format!("{call};"),
            }
        }
        MicroStmt::Return(Some(e)) => {
            // A `void` function's `ret` still reads `rax` (our lift always
            // models it that way — see x64_lift.rs), but if `rax` was never
            // otherwise defined, that's the *untouched entry value*, not a
            // real return value: `TypeInferPass` marks the signature `void`
            // in exactly that case, so drop the meaningless `return rax.0;`.
            // A constructor or destructor returns nothing at source level; the
            // ABI's leftover in the return register is not a value the program
            // produced. Only a **plain variable** is dropped — a folded call
            // still has to execute, so it is kept rather than silently deleted.
            if names.returns_nothing(e) {
                "return;".to_string()
            } else {
                format!("return {};", render_given(e, names.numbers.returned(), names))
            }
        }
        MicroStmt::Return(None) => "return;".to_string(),
        MicroStmt::Nop => return None,
        MicroStmt::Unlifted { text, reads, .. } => {
            // Which value each register the instruction names holds, where the
            // text alone does not say: `strb r8, [r1]` after `r8.1 = r3;` reads
            // `r8.1`, and nothing else on the line connects the two. A register
            // shown under its own name (a parameter named for it) needs no
            // note. Reads that are only a bound say nothing about any one
            // register, so they get none.
            let notes: Vec<String> = reads
                .exact()
                .unwrap_or_default()
                .iter()
                .filter_map(|n| {
                    let reg = names.spell_register(n.split('.').next().unwrap_or(n));
                    (names.user_override(names.var_display(n)) != reg).then(|| format!("{reg} = {}", names.display_var(n)))
                })
                .collect();
            if notes.is_empty() {
                format!("// asm: {text}")
            } else {
                format!("// asm: {text}  ({})", notes.join(", "))
            }
        }
    })
}

/// `e` as a condition's operand that is itself true or false: nothing but 0 or 1, or a
/// condition the engine could not read, whose place its mark holds.
fn is_condition(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Binary(BinOp::And | BinOp::Or, l, r) => is_condition(l) && is_condition(r),
        MicroExpr::Binary(op, ..) => is_comparison(*op),
        MicroExpr::Unknown(_) => true,
        _ => FloatRelation::of(e).is_some(),
    }
}

fn is_zero(e: &MicroExpr) -> bool {
    matches!(e, MicroExpr::Const { value: 0, .. })
}

/// The condition that holds exactly where `e` does not. Negating the typed expression,
/// and not its text, means the result prints through the same path as any other.
///
/// Every answer is a condition: a comparison becomes the opposite one, a floating one
/// the relation of the outcomes left over ([`FloatRelation::opposite`]), and whatever
/// else a branch tests is compared with zero, which is what "not taken" means. The
/// last was `~e`, the complement of an *integer*: `~1` is -2, so
/// `if ((a != b) || (~ordered(a, b)))` was true for every `a` and `b`.
pub fn negate_condition(e: &MicroExpr) -> MicroExpr {
    if let MicroExpr::Binary(op, l, r) = e
        && let Some(opposite) = opposite_comparison(*op)
    {
        return MicroExpr::Binary(opposite, l.clone(), r.clone());
    }
    if let MicroExpr::Const { value, bits } = e {
        return MicroExpr::constant(i128::from(*value == 0), *bits);
    }
    FloatRelation::of(e)
        .and_then(|(relation, width, args)| relation.opposite().over(width, args.to_vec()))
        .unwrap_or_else(|| MicroExpr::binary(BinOp::Eq, e.clone(), MicroExpr::constant(0, 64)))
}

/// Two conditions joined into one relation, where both compare the same two floats:
/// `ucomisd a,b; jne x; jp x` goes to `x` when `a` and `b` are ordered and unequal, or
/// unordered, and that is C's `a != b`. `None` where they are not such a pair.
pub(crate) fn join_float_relations(op: BinOp, a: &MicroExpr, b: &MicroExpr) -> Option<MicroExpr> {
    let ((ra, wa, args_a), (rb, wb, args_b)) = (FloatRelation::of(a)?, FloatRelation::of(b)?);
    if wa != wb || args_a != args_b {
        return None;
    }
    let joined = match op {
        BinOp::And => ra.and(rb),
        BinOp::Or => ra.or(rb),
        _ => return None,
    };
    joined.over(wa, args_a.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a cast that changes nothing goes. What a wider or an equal one adds is lost
    /// again under a narrower one; a narrower one under a wider is what the bytes did.
    #[test]
    fn a_cast_that_changes_nothing_under_another_is_not_printed() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let cast = |signed, bits, e| MicroExpr::Cast { signed, bits, expr: Box::new(e) };
        let var = || MicroExpr::var("rdi");
        let sum = || MicroExpr::binary(BinOp::Add, var(), MicroExpr::var("rsi"));
        let text = |e: MicroExpr| render_expr(&e, &names);
        assert_eq!(text(cast(false, 32, cast(false, 32, cast(false, 32, var())))), "(uint32_t)rdi");
        assert_eq!(text(cast(false, 8, cast(false, 32, sum()))), "(uint8_t)(rdi + rsi)");
        assert_eq!(text(cast(true, 32, cast(false, 32, sum()))), "(int32_t)(rdi + rsi)");
        assert_eq!(text(cast(false, 32, cast(true, 64, cast(true, 8, var())))), "(uint32_t)(int8_t)rdi");
        // These say something.
        assert_eq!(text(cast(false, 64, cast(false, 32, sum()))), "(uint64_t)(uint32_t)(rdi + rsi)");
        assert_eq!(text(cast(true, 64, cast(true, 32, var()))), "(int64_t)(int32_t)rdi");
        // A variable may be a `double`, which the two casts and the one read apart.
        assert_eq!(text(cast(false, 32, cast(true, 64, var()))), "(uint32_t)(int64_t)rdi");
        // A division stays in the width it was in: its operands keep their casts.
        let quotient = MicroExpr::binary(BinOp::SDiv, var(), MicroExpr::var("rsi"));
        assert_eq!(text(cast(false, 32, cast(false, 64, quotient))), "(uint32_t)((int64_t)rdi / (int64_t)rsi)");
    }

    /// `test %rsi,%rsi; jle` compares signed, and `rsi` prints as a `uint64_t`: with no
    /// cast C compares unsigned, and `rsi <= 0x0` is `rsi == 0`.
    #[test]
    fn a_signed_order_at_the_word_says_it_is_signed() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let e = MicroExpr::binary(BinOp::Sle, MicroExpr::var("rsi"), MicroExpr::constant(0, 64));
        assert_eq!(render_expr(&e, &names), "((int64_t)rsi <= 0x0)");
        // Already signed: as it is.
        let narrow = MicroExpr::Cast { signed: true, bits: 32, expr: Box::new(MicroExpr::var("rdi")) };
        let e = MicroExpr::binary(BinOp::Sgt, narrow, MicroExpr::constant(5, 32));
        assert_eq!(render_expr(&e, &names), "((int32_t)rdi > 0x5)");
        // `-0x80000000` alone is 2147483648 to C, and no `int` is greater.
        let least = MicroExpr::binary(BinOp::Slt, MicroExpr::constant(-0x8000_0000, 32), MicroExpr::Cast { signed: true, bits: 32, expr: Box::new(MicroExpr::var("rdx")) });
        assert_eq!(render_expr(&least, &names), "(-0x80000000LL < (int32_t)rdx)");
        // A constant past `int` is cast too, or C compares it unsigned.
        let e = MicroExpr::binary(BinOp::Slt, MicroExpr::var("rax"), MicroExpr::constant(0xffff_ffff_ffff_ffff, 64));
        assert!(render_expr(&e, &names).ends_with("< (int64_t)0xffffffffffffffff)"), "{}", render_expr(&e, &names));
    }

    /// `sp = sp - 0x90` is how a prologue is spelled, not something the program
    /// does, and the frame is reported on its own line already. Measured
    /// against a second decompiler over 200 functions of one C++ runtime: it
    /// stood in the text of 103 of them here and none of them there.
    ///
    /// A *dynamic* adjustment is a different thing — `alloca` is a statement —
    /// so only a constant displacement is dropped.
    /// `mov eax,1; shl rax,cl` is `1 << n` in 64 bits. Printed `0x1 << n`, C shifts an
    /// `int`, and for `n` from 32 the answer is not the processor's.
    #[test]
    fn a_shifted_64_bit_constant_says_its_width() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let e = MicroExpr::binary(BinOp::Shl, MicroExpr::constant(1, 64), MicroExpr::var("rcx.1"));
        assert_eq!(render_expr(&e, &names), "((uint64_t)0x1 << rcx.1)");
        // `mov eax,1` gives the constant 32 bits; the shift is still the word's.
        let e = MicroExpr::binary(BinOp::Shl, MicroExpr::constant(1, 32), MicroExpr::var("rcx.1"));
        assert_eq!(render_expr(&e, &names), "((uint64_t)0x1 << rcx.1)");
        // A 32-bit shift is under its cast and by less than 32, and C's `int` is its width:
        // nothing to say.
        let by = MicroExpr::binary(BinOp::And, MicroExpr::var("rcx.1"), MicroExpr::constant(0x1f, 32));
        let e = MicroExpr::binary(BinOp::Shl, MicroExpr::constant(1, 32), by);
        let e = MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(e) };
        assert_eq!(render_expr(&e, &names), "(uint32_t)(0x1 << (rcx.1 & 0x1f))");
    }

    /// The machine computes these in 64 bits. C computes in the wider of its operands' types and
    /// in no less than an `int`, so the text has to say 64 wherever that is not it.
    #[test]
    fn what_c_would_compute_in_fewer_bits_says_its_width() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let bin = |op, l: &MicroExpr, r: &MicroExpr| MicroExpr::binary(op, l.clone(), r.clone());
        let number = |v| MicroExpr::constant(v, 64);
        let half = |r, signed| MicroExpr::Cast { signed, bits: 32, expr: Box::new(MicroExpr::var(r)) };
        let (n, a, b, s) = (MicroExpr::var("rcx"), half("rdi", false), half("rsi", false), half("rdx", true));
        let less = bin(BinOp::Ult, &MicroExpr::var("rdi"), &MicroExpr::var("rsi"));
        let byte = MicroExpr::Cast { signed: false, bits: 8, expr: Box::new(MicroExpr::var("rdi")) };
        let both = bin(BinOp::And, &a, &b);
        for (e, says) in [
            // `mov eax,4; shr rax,cl` is 0 for 40, and `4 >> 40` of an `int` is what the compiler makes of it.
            (bin(BinOp::Shr, &number(4), &n), "((uint64_t)0x4 >> rcx)"),
            (bin(BinOp::Shr, &a, &n), "((uint64_t)(uint32_t)rdi >> rcx)"),
            (bin(BinOp::Sar, &s, &n), "((int64_t)(int32_t)rdx >> rcx)"),
            (bin(BinOp::Shr, &a, &number(4)), "((uint32_t)rdi >> 0x4)"),
            (bin(BinOp::Shr, &a, &bin(BinOp::And, &n, &number(31))), "((uint32_t)rdi >> (rcx & 0x1f))"),
            // `-1` is signed to C, and `shr` brings zeros in.
            (bin(BinOp::Shr, &number(-1), &number(4)), "((uint64_t)-0x1 >> 0x4)"),
            // So is what `sar` left, and two of `sar` in a row say it once.
            (bin(BinOp::Shr, &bin(BinOp::Sar, &n, &number(63)), &number(61)), "((uint64_t)((int64_t)rcx >> 0x3f) >> 0x3d)"),
            (bin(BinOp::Sar, &bin(BinOp::Sar, &n, &number(3)), &number(2)), "(((int64_t)rcx >> 0x3) >> 0x2)"),
            (bin(BinOp::Shr, &bin(BinOp::Add, &s, &number(1)), &number(1)), "((uint64_t)((int64_t)(int32_t)rdx + 0x1) >> 0x1)"),
            // The sum of two bytes is no negative number.
            (bin(BinOp::Shr, &bin(BinOp::Add, &byte, &byte), &number(1)), "(((uint64_t)(uint8_t)rdi + (uint8_t)rdi) >> 0x1)"),
            (bin(BinOp::Shl, &less, &number(40)), "((uint64_t)(rdi < /*u*/ rsi) << 0x28)"),
            (bin(BinOp::Shl, &less, &number(3)), "((rdi < /*u*/ rsi) << 0x3)"),
            (bin(BinOp::Shl, &both, &number(8)), "((uint64_t)((uint32_t)rdi & (uint32_t)rsi) << 0x8)"),
            (bin(BinOp::Add, &both, &a), "((uint64_t)((uint32_t)rdi & (uint32_t)rsi) + (uint32_t)rdi)"),
            // One extended by its sign and one by zeros: C would extend neither.
            (bin(BinOp::Or, &s, &a), "((int64_t)(int32_t)rdx | (uint32_t)rdi)"),
            (bin(BinOp::And, &both, &number(255)), "(((uint32_t)rdi & (uint32_t)rsi) & 0xff)"),
        ] {
            assert_eq!(render_expr(&e, &names), says);
        }
        // `0x80000000` is an `unsigned int`, and minus it is the same number: 2147483648.
        for (bits, says) in [(64, "(rax + -0x80000000LL)"), (32, "(rax + -0x80000000)")] {
            assert_eq!(render_expr(&bin(BinOp::Add, &MicroExpr::var("rax"), &MicroExpr::constant(-0x8000_0000, bits)), &names), says);
        }
        assert_eq!(render_expr(&bin(BinOp::Add, &MicroExpr::var("rax"), &number(-0x7fff_ffff)), &names), "(rax + -0x7fffffff)");
    }

    /// A register is compared as a whole, and C compares in the type of the two sides: by the
    /// sign of none where one is an `uint32_t`, and by the sign of both where each fits an `int`.
    #[test]
    fn what_is_compared_says_its_width_where_c_would_take_another() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let bin = |op, l: &MicroExpr, r: &MicroExpr| MicroExpr::binary(op, l.clone(), r.clone());
        let number = |v| MicroExpr::constant(v, 64);
        let low = |r, bits, signed| MicroExpr::Cast { signed, bits, expr: Box::new(MicroExpr::var(r)) };
        let (by_zeros, by_sign, whole) = (low("rdi", 32, false), low("rsi", 32, true), MicroExpr::var("rdx"));
        for (e, says) in [
            // `mov edi,edi; cmp rdi,rdx; jl`: 0xffffffff is no -1 there.
            (bin(BinOp::Slt, &by_zeros, &whole), "((int64_t)(uint32_t)rdi < (int64_t)rdx)"),
            (bin(BinOp::Slt, &by_zeros, &by_sign), "((int64_t)(uint32_t)rdi < (int32_t)rsi)"),
            (bin(BinOp::Slt, &by_sign, &number(-5)), "((int32_t)rsi < -0x5)"),
            (bin(BinOp::Slt, &low("rdi", 16, false), &by_sign), "((uint16_t)rdi < (int32_t)rsi)"),
            (bin(BinOp::Eq, &by_sign, &by_zeros), "((uint64_t)(int32_t)rsi == (uint32_t)rdi)"),
            (bin(BinOp::Ne, &by_zeros, &low("rcx", 8, true)), "((uint32_t)rdi != (uint64_t)(int8_t)rcx)"),
            (bin(BinOp::Eq, &by_sign, &number(-1)), "((int32_t)rsi == -0x1)"),
            // The literal of a compare of 32 bits, and one of 64.
            (bin(BinOp::Eq, &by_zeros, &MicroExpr::constant(-1, 32)), "((uint32_t)rdi == -0x1)"),
            (bin(BinOp::Eq, &by_zeros, &number(-1)), "((uint32_t)rdi == (uint64_t)-0x1)"),
            (bin(BinOp::Eq, &by_sign, &whole), "((int32_t)rsi == rdx)"),
            (bin(BinOp::Ult, &by_sign, &by_zeros), "((uint64_t)(int32_t)rsi < /*u*/ (uint32_t)rdi)"),
            (bin(BinOp::Ugt, &by_sign, &number(5)), "((uint64_t)(int32_t)rsi > /*u*/ 0x5)"),
            (bin(BinOp::Ule, &number(5), &by_sign), "(0x5 <= /*u*/ (uint64_t)(int32_t)rsi)"),
            (bin(BinOp::Ult, &low("rdi", 8, false), &low("rsi", 8, false)), "((uint8_t)rdi < /*u*/ (uint8_t)rsi)"),
            (bin(BinOp::Ult, &by_zeros, &number(5)), "((uint32_t)rdi < /*u*/ 0x5)"),
        ] {
            assert_eq!(render_expr(&e, &names), says);
        }
        // What is kept of the answer is one bit, and what was compared is the whole register.
        let kept = MicroExpr::Cast { signed: false, bits: 8, expr: Box::new(bin(BinOp::Sle, &whole, &number(0))) };
        assert_eq!(render_expr(&kept, &names), "(uint8_t)((int64_t)rdx <= 0x0)");
    }

    /// The low 32 bits of `x << n` are zeros from 32 on, and C's `uint32_t << n` says nothing there.
    #[test]
    fn a_shift_by_32_or_more_is_at_the_word_under_a_narrow_cast_too() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let low = |bits, e| MicroExpr::Cast { signed: false, bits, expr: Box::new(e) };
        let by = |mask| MicroExpr::binary(BinOp::And, MicroExpr::var("rcx"), MicroExpr::constant(mask, 64));
        let shl = |e, by| low(32, MicroExpr::Binary(BinOp::Shl, Box::new(e), Box::new(by)));
        let edi = || low(32, MicroExpr::var("rdi"));
        for (e, says) in [
            (shl(edi(), by(0x3f)), "(uint32_t)((uint64_t)(uint32_t)rdi << (rcx & 0x3f))"),
            (shl(edi(), by(0x1f)), "(uint32_t)((uint32_t)rdi << (rcx & 0x1f))"),
            (shl(edi(), MicroExpr::constant(3, 8)), "(uint32_t)((uint32_t)rdi << 0x3)"),
        ] {
            assert_eq!(render_expr(&e, &names), says);
        }
    }

    /// `shr rax,33; neg rax` turns 64 bits, and C's `-` of an `uint32_t` gives 32.
    #[test]
    fn minus_and_not_turn_the_whole_register() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let bin = |op, l, r| MicroExpr::Binary(op, Box::new(l), Box::new(r));
        let low = |bits, signed, e| MicroExpr::Cast { signed, bits, expr: Box::new(e) };
        let esi = |signed| low(32, signed, MicroExpr::var("rsi"));
        let third = |signed| bin(if signed { BinOp::SDiv } else { BinOp::UDiv }, esi(signed), MicroExpr::constant(3, 64));
        let turned = |op, e| MicroExpr::Unary(op, Box::new(e));
        for (e, says) in [
            (turned(UnOp::Neg, third(false)), "-(uint64_t)((uint32_t)rsi / 0x3)"),
            (turned(UnOp::Not, third(false)), "~(uint64_t)((uint32_t)rsi / 0x3)"),
            (turned(UnOp::Neg, third(true)), "-(int64_t)((int32_t)rsi / 0x3)"),
            (turned(UnOp::Neg, esi(false)), "-(uint64_t)(uint32_t)rsi"),
            // Wide already, or an `int` that keeps its sign.
            (turned(UnOp::Neg, MicroExpr::var("rsi")), "-rsi"),
            (turned(UnOp::Neg, bin(BinOp::Ult, MicroExpr::var("rdi"), MicroExpr::var("rsi"))), "-(rdi < /*u*/ rsi)"),
            // Only the low half is kept, and 32 bits have it.
            (low(32, false, turned(UnOp::Neg, third(false))), "(uint32_t)-((uint32_t)rsi / 0x3)"),
            // What is around it is as wide as it is.
            (bin(BinOp::Add, turned(UnOp::Neg, third(false)), MicroExpr::constant(1, 64)), "(-(uint64_t)((uint32_t)rsi / 0x3) + 0x1)"),
        ] {
            assert_eq!(render_expr(&e, &names), says);
        }
    }

    /// A cast the text has already is not put there once more.
    #[test]
    fn what_was_cast_to_the_word_makes_what_is_around_it_as_wide() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let edi = || MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(MicroExpr::var("rdi")) };
        let number = |v| MicroExpr::constant(v, 64);
        let bin = |op, l, r| MicroExpr::Binary(op, Box::new(l), Box::new(r));
        let four = || bin(BinOp::Mul, edi(), number(4));
        for (e, says) in [
            (bin(BinOp::Add, four(), number(2)), "(((uint64_t)(uint32_t)rdi * 0x4) + 0x2)"),
            (bin(BinOp::Sub, bin(BinOp::Shl, number(1), MicroExpr::var("rcx")), number(1)), "(((uint64_t)0x1 << rcx) - 0x1)"),
            // `lea eax,[rdi*4+2]`: only the low half is kept, and 32 bits have it.
            (
                MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(MicroExpr::AddrOf(Box::new(bin(BinOp::Add, four(), number(2))))) },
                "(uint32_t)(((uint32_t)rdi * 0x4) + 0x2)",
            ),
        ] {
            assert_eq!(render_expr(&e, &names), says);
        }
    }

    #[test]
    fn frame_bookkeeping_is_not_a_statement_but_alloca_is() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_stack_pointer(Some("rsp"));
        let constant = MicroStmt::Assign {
            dst: "rsp.1".into(),
            value: MicroExpr::Binary(
                BinOp::Sub,
                Box::new(MicroExpr::var("rsp.0")),
                Box::new(MicroExpr::constant(0x90, 64)),
            ),
        };
        assert_eq!(render_stmt(&constant, &names), None, "the prologue's own arithmetic");

        let dynamic = MicroStmt::Assign {
            dst: "rsp.1".into(),
            value: MicroExpr::Binary(
                BinOp::Sub,
                Box::new(MicroExpr::var("rsp.0")),
                Box::new(MicroExpr::var("rax.5")),
            ),
        };
        assert!(render_stmt(&dynamic, &names).is_some(), "an alloca is a real statement");

        // And with no stack pointer named, nothing is dropped that was not
        // dropped before.
        let unnamed = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        assert!(render_stmt(&constant, &unnamed).is_some(), "unchanged when the ISA names no stack pointer");
    }

    /// The four ways two floats compare, as the processor's `ucomis` tells them apart,
    /// against what C makes of the printed condition. `!(a > b)` and `a <= b` part at the
    /// NaN, and so do `a != b` and "ordered and not equal".
    #[test]
    fn a_negated_float_condition_holds_exactly_where_the_condition_does_not() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let text = |e: &MicroExpr| render_expr(e, &names);
        let fcmp = |pred: &str| MicroExpr::intrinsic(format!("__fcmp_{pred}_sd"), vec![MicroExpr::var("xmm0"), MicroExpr::var("xmm1")]);
        for (pred, printed, negated) in [
            ("ogt", "(xmm0 > xmm1)", "!(xmm0 > xmm1)"),
            ("oge", "(xmm0 >= xmm1)", "!(xmm0 >= xmm1)"),
            ("ult", "!(xmm0 >= xmm1)", "(xmm0 >= xmm1)"),
            ("ule", "!(xmm0 > xmm1)", "(xmm0 > xmm1)"),
            ("ueq", "__fcmp_ueq_sd(xmm0, xmm1)", "__fcmp_one_sd(xmm0, xmm1)"),
            ("one", "__fcmp_one_sd(xmm0, xmm1)", "__fcmp_ueq_sd(xmm0, xmm1)"),
            ("uno", "__fcmp_uno_sd(xmm0, xmm1)", "__fcmp_ord_sd(xmm0, xmm1)"),
            ("oeq", "(xmm0 == xmm1)", "(xmm0 != xmm1)"),
        ] {
            assert_eq!(text(&fcmp(pred)), printed, "{pred}");
            assert_eq!(text(&negate_condition(&fcmp(pred))), negated, "not {pred}");
            assert_eq!(negate_condition(&negate_condition(&fcmp(pred))), fcmp(pred), "{pred} twice");
        }
        // `jne; jp` to one place is C's `!=`, and its negation `==`.
        let either = join_float_relations(BinOp::Or, &fcmp("one"), &fcmp("uno")).expect("the same two floats");
        assert_eq!(text(&either), "(xmm0 != xmm1)");
        assert_eq!(text(&negate_condition(&either)), "(xmm0 == xmm1)");
        // Between general registers an operator is of integers, and orders two negative
        // numbers the other way round; one floating side makes it of floats, and the other then
        // says that it is the bits of one, which C would convert.
        let over = |l: MicroExpr| MicroExpr::intrinsic("__fcmp_ult_sd", vec![l, MicroExpr::var("rsi")]);
        assert_eq!(text(&over(MicroExpr::var("rdi"))), "__fcmp_ult_sd(rdi, rsi)", "bits in general registers");
        assert_eq!(text(&negate_condition(&over(MicroExpr::var("rdi")))), "__fcmp_oge_sd(rdi, rsi)", "bits in general registers");
        assert_eq!(text(&over(MicroExpr::var("xmm3"))), "!(xmm3 >= __double_bits(rsi))");
        let sum = MicroExpr::intrinsic("__addsd", vec![MicroExpr::var("rdi"), MicroExpr::var("rdx")]);
        assert_eq!(text(&over(sum)), "!(__addsd(rdi, rdx) >= __double_bits(rsi))");
        // Sixteen bytes in one register are not the bits of the one number read of them.
        let load = |bits| MicroExpr::Load { addr: Box::new(MicroExpr::var("rdi")), bits, signed: false };
        assert_eq!(render_number(&load(128), Reading::said(64), &names), "*(__m128*)(rdi)");
        assert_eq!(render_number(&load(32), Reading::said(64), &names), "__double_bits(*(uint32_t*)(rdi))");
        // Together they hold for everything, which no relation of the two says.
        assert_eq!(join_float_relations(BinOp::Or, &fcmp("ogt"), &fcmp("ule")), None);
    }

    /// Whatever a branch tests, "not taken" is that it is zero, and C's `~` is not that:
    /// `~1` is -2, and true.
    #[test]
    fn a_condition_that_is_no_comparison_negates_to_zero_or_not() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64));
        let text = |e: &MicroExpr| render_expr(&negate_condition(e), &names);
        assert_eq!(text(&MicroExpr::constant(1, 8)), "0x0", "a branch always taken");
        assert_eq!(text(&MicroExpr::constant(0, 8)), "0x1", "a branch never taken");
        assert_eq!(text(&MicroExpr::Unknown("cond(jg)".into())), "!/*cond(jg)*/");
        assert_eq!(text(&MicroExpr::var("rax")), "(rax == 0x0)");
        let below = MicroExpr::binary(BinOp::Ult, MicroExpr::var("rax"), MicroExpr::var("rcx"));
        let equal = MicroExpr::binary(BinOp::Eq, MicroExpr::var("rax"), MicroExpr::constant(0, 64));
        assert_eq!(text(&MicroExpr::binary(BinOp::Or, below, equal)), "!((rax < /*u*/ rcx) | (rax == 0x0))");
    }

    #[test]
    fn renders_a_field_load_through_a_call_result() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let expr = MicroExpr::load(
            MicroExpr::binary(
                BinOp::Add,
                MicroExpr::Call { target: CallTarget::Direct { va: Va(0x1000) }, args: vec![] },
                MicroExpr::constant(0x68, 64),
            ),
            32,
            false,
        );
        assert_eq!(render_expr(&expr, &names), "*(uint32_t*)((sub_1000() + 0x68))");
    }

    #[test]
    fn stack_relative_load_renders_as_a_local() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let expr = MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x20, 64)), 64, false);
        assert_eq!(render_expr(&expr, &names), "local_20");
    }

    fn load_of_local(offset: i128, bits: n0xis_arch::Bits, signed: bool) -> MicroExpr {
        MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(offset, 64)), bits, signed)
    }

    fn declared_local(offset: i64, size_bits: n0xis_arch::Bits, signed: bool, type_override: Option<&str>) -> crate::typeinfer::LocalVar {
        crate::typeinfer::LocalVar {
            offset,
            name: stack_local_name(offset),
            size_bits,
            signed,
            floating: false,
            access_count: 1,
            elements: None,
            unbounded: false,
            type_override: type_override.map(str::to_string),
        }
    }

    fn with_locals(locals: Vec<crate::typeinfer::LocalVar>) -> RenderNames {
        RenderNames::new(&[], &crate::UnnamedFunction::Address).with_types(&TypeArtifact {
            locals,
            structs: vec![],
            signature: crate::RecoveredSignature { params: vec![], ret: crate::typeinfer::ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 },
        })
    }

    /// A local is declared at the widest access to its slot, so a narrower one
    /// has to say what it reads: `movzbl 0x20(%rsp),%eax` beside a `uint64_t
    /// local_20` printed as `local_20` read all eight bytes.
    #[test]
    fn a_local_read_or_written_at_another_width_states_it() {
        let names = with_locals(vec![declared_local(0x20, 64, false, None), declared_local(0x28, 8, true, None), declared_local(0x30, 32, true, None)]);
        assert_eq!(render_expr(&load_of_local(0x20, 64, false), &names), "local_20");
        assert_eq!(render_expr(&load_of_local(0x20, 8, false), &names), "*(uint8_t*)&local_20");
        assert_eq!(render_expr(&load_of_local(0x20, 16, true), &names), "*(int16_t*)&local_20");
        let write = MicroStmt::Store {
            addr: MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x20, 64)),
            value: MicroExpr::constant(1, 8),
            bits: 8,
        };
        assert_eq!(render_stmt(&write, &names).as_deref(), Some("*(uint8_t*)&local_20 = 0x1;"));
        // Declared signed by another access, read zero-extended: C would extend
        // the declared type, so the name alone says the wrong extension.
        assert_eq!(render_expr(&load_of_local(0x28, 8, false), &names), "*(uint8_t*)&local_28");
        assert_eq!(render_expr(&load_of_local(0x28, 8, true), &names), "local_28");
        // A write has no extension to get wrong.
        let write = MicroStmt::Store {
            addr: MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x28, 64)),
            value: MicroExpr::constant(1, 8),
            bits: 8,
        };
        assert_eq!(render_stmt(&write, &names).as_deref(), Some("local_28 = 0x1;"));
        // At 32 bits the sign came from a use, and the lift casts where it extends.
        assert_eq!(render_expr(&load_of_local(0x30, 32, false), &names), "local_30");
    }

    /// `x % 13` of a register kept in a slot that a `jl` made an `int64_t` printed `local_8 % 0xd`,
    /// which C divides signed. The slot is what its declaration says, and an operation without a
    /// sign casts it.
    #[test]
    fn a_local_declared_with_a_sign_is_read_with_it() {
        let names = with_locals(vec![declared_local(8, 64, true, None), declared_local(0x10, 32, true, None), declared_local(0x18, 64, false, None)]).with_word_bits(Some(64));
        let bin = |op, l, r| MicroExpr::Binary(op, Box::new(l), Box::new(r));
        let (wide, half, plain) = (|| load_of_local(8, 64, false), || load_of_local(0x10, 32, false), || load_of_local(0x18, 64, false));
        let number = |v| MicroExpr::constant(v, 64);
        for (e, says) in [
            (bin(BinOp::UMod, wide(), number(0xd)), "((uint64_t)local_8 % 0xd)"),
            (bin(BinOp::Shr, bin(BinOp::Add, wide(), number(1)), number(3)), "((uint64_t)(local_8 + 0x1) >> 0x3)"),
            (bin(BinOp::Ult, wide(), number(5)), "((uint64_t)local_8 < /*u*/ 0x5)"),
            (bin(BinOp::Slt, wide(), number(5)), "(local_8 < 0x5)"),
            (bin(BinOp::Sar, wide(), number(5)), "(local_8 >> 0x5)"),
            // The machine widens these 32 bits by zeros, and C an `int32_t` by its sign.
            (bin(BinOp::Add, MicroExpr::var("rax"), half()), "(rax + (uint32_t)local_10)"),
            (bin(BinOp::UMod, plain(), number(0xd)), "(local_18 % 0xd)"),
            (bin(BinOp::Slt, plain(), number(5)), "((int64_t)local_18 < 0x5)"),
        ] {
            let stmts = vec![crate::ssa::SsaStmt { va: Va(0), stmt: MicroStmt::Return(Some(e)) }];
            let mut blocks = [crate::ssa::SsaBlock { id: 0, start: Va(0), end: Va(1), terminator: "ret".into(), successors: vec![], phis: vec![], stmts, condition: None }];
            names.read_as_declared(&mut blocks);
            assert_eq!(render_stmt(&blocks[0].stmts[0].stmt, &names).as_deref(), Some(format!("return {says};").as_str()));
        }
    }

    /// `movzbl (%rdi),%edx` printed as `(uint32_t)*rdi`: a recovered base hid the
    /// width the IR has. The same for a field, whose name states nothing since no
    /// struct definition is printed, and for a write.
    #[test]
    fn an_access_through_a_recovered_base_states_its_width_and_extension() {
        let mut names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        names.structs.insert("rdi.0".to_string(), std::collections::BTreeMap::new());
        let at = |off: i128| match off {
            0 => MicroExpr::var("rdi.0"),
            o => MicroExpr::binary(BinOp::Add, MicroExpr::var("rdi.0"), MicroExpr::constant(o, 64)),
        };
        assert_eq!(render_expr(&MicroExpr::load(at(0), 8, false), &names), "*(uint8_t*)rdi.0");
        assert_eq!(render_expr(&MicroExpr::load(at(0), 8, true), &names), "*(int8_t*)rdi.0");
        assert_eq!(render_expr(&MicroExpr::load(at(0x10), 32, true), &names), "*(int32_t*)&rdi.0->field_0x10");
        assert_eq!(render_expr(&MicroExpr::load(at(-8), 64, false), &names), "*(uint64_t*)&rdi.0->field_neg_0x8");
        let write = MicroStmt::Store { addr: at(0x10), value: MicroExpr::constant(1, 16), bits: 16 };
        assert_eq!(render_stmt(&write, &names).as_deref(), Some("*(uint16_t*)&rdi.0->field_0x10 = 0x1;"));
        // A call through a field reads a pointer, whatever the machine calls it.
        let call = MicroExpr::Call { target: CallTarget::Indirect(Box::new(MicroExpr::load(at(0x18), 64, false))), args: vec![] };
        assert_eq!(render_expr(&call, &names), "(*rdi.0->field_0x18)()");
        // A user's field is declared by the user, and `&` reads no memory.
        names.structs.get_mut("rdi.0").expect("inserted above").insert(0x20, "count".to_string());
        assert_eq!(render_expr(&MicroExpr::load(at(0x20), 32, false), &names), "rdi.0->count");
        assert_eq!(render_expr(&MicroExpr::AddrOf(Box::new(at(0x10))), &names), "&rdi.0->field_0x10");
    }

    /// A slot and its mirror across the base register are two locals, and the
    /// body names each the way its declaration does. `local_{:x}` of the
    /// magnitude named `rsp + 8` and `rsp - 8` alike, so a function could
    /// declare `local_8` twice and use both under one name.
    #[test]
    fn a_slot_and_its_mirror_render_as_two_names_the_declarations_share() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let at = |off: i128| {
            render_expr(&MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp.1"), MicroExpr::constant(off, 64)), 64, false), &names)
        };
        assert_ne!(at(8), at(-8));
        assert_eq!((at(8), at(-8)), (stack_local_name(8), stack_local_name(-8)));
    }

    #[test]
    fn a_known_win32_call_gets_named_trimmed_args_and_a_typed_cast() {
        let callsites = vec![Callsite {
            from: Va(0x2000),
            kind: "named".to_string(),
            target: Some(Va(0x3000)),
            target_name: Some("kernel32!CloseHandle".to_string()),
            via_slot: None,
        }];
        let names = RenderNames::new(&callsites, &crate::UnnamedFunction::Address);
        // The lift always passes all 4 register slots positionally;
        // `CloseHandle` only takes one — the extra 3 must be trimmed, not
        // shown as noise, and the known `HANDLE` param should be named.
        let call = MicroExpr::Call {
            target: CallTarget::Direct { va: Va(0x3000) },
            args: vec![MicroExpr::var("rcx.0"), MicroExpr::var("rdx.0"), MicroExpr::var("r8.0"), MicroExpr::var("r9.0")],
        };
        let text = render_expr(&call, &names);
        assert_eq!(text, "(BOOL)kernel32__CloseHandle(/*hObject*/ rcx.0)");
    }

    /// The same import called the way real code calls it — through its IAT
    /// slot — must read identically. Before the slot was carried on the
    /// callsite this rendered `(*(uint64_t*)(0x3000))(rcx.0, rdx.0, …)`:
    /// syntactically honest, but it hid a name the CFG had already resolved
    /// and skipped the known-signature arg trimming.
    #[test]
    fn an_import_called_through_its_iat_slot_is_named_like_a_direct_call() {
        let callsites = vec![Callsite {
            from: Va(0x2000),
            kind: "named".to_string(),
            target: None,
            target_name: Some("kernel32!CloseHandle".to_string()),
            via_slot: Some(Va(0x3000)),
        }];
        let names = RenderNames::new(&callsites, &crate::UnnamedFunction::Address);
        let call = MicroExpr::Call {
            target: CallTarget::Indirect(Box::new(MicroExpr::load(MicroExpr::constant(0x3000, 64), 64, false))),
            args: vec![MicroExpr::var("rcx.0"), MicroExpr::var("rdx.0"), MicroExpr::var("r8.0"), MicroExpr::var("r9.0")],
        };
        assert_eq!(render_expr(&call, &names), "(BOOL)kernel32__CloseHandle(/*hObject*/ rcx.0)");
    }

    #[test]
    fn a_module_prefixed_cpp_import_demangles_to_its_qualified_name() {
        // A C++-mangled import (`MSVCP140.dll!?sputc@…`) must reach the demangler
        // despite the module prefix, and render as the qualified name only —
        // `std::basic_streambuf<…>::sputc` — not the full prototype and not the
        // sanitized `MSVCP140_dll___sputc___…` the pre-split path produced.
        let n = render_callee_name("MSVCP140.dll!?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z");
        assert!(n.contains("basic_streambuf") && n.ends_with("sputc"), "{n}");
        assert!(!n.contains("MSVCP140") && !n.contains("QEAAHD"), "no module prefix, no prototype: {n}");
        // A plain C import keeps the identifier-safe module-qualified form.
        assert_eq!(render_callee_name("kernel32!CloseHandle"), "kernel32__CloseHandle");
    }

    #[test]
    fn a_qualified_name_prints_as_a_demangled_one_does() {
        assert_eq!(render_callee_name("core::str::iter::impl$0::advance_by"), "core::str::iter::impl$0::advance_by", "as the PDB writes it");
        assert_eq!(render_callee_name("_ZN4core3str4iter10advance_by17h0123456789abcdefE"), "core::str::iter::advance_by");
        assert_eq!(render_callee_name("KERNEL32.dll!CloseHandle"), "KERNEL32_dll__CloseHandle");
        assert_eq!(render_callee_name("foo.cold"), "foo_cold");
    }

    #[test]
    fn a_real_module_name_is_sanitized_into_a_valid_c_identifier() {
        // Real symbol tables give `KERNEL32.dll!X` and API-set forwarders
        // `api-ms-win-core-libraryloader-l1-2-0.dll!X` — neither is a C
        // identifier until the dots and dashes go.
        assert_eq!(mangle_call_name("KERNEL32.dll!CloseHandle"), "KERNEL32_dll__CloseHandle");
        assert_eq!(
            mangle_call_name("api-ms-win-core-version-l1-1-1.dll!GetFileVersionInfoSizeW"),
            "api_ms_win_core_version_l1_1_1_dll__GetFileVersionInfoSizeW"
        );
    }

    /// …but an indirect call through an *unknown* slot must stay honest.
    #[test]
    fn an_unknown_indirect_call_still_renders_as_a_dereference() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let call = MicroExpr::Call {
            target: CallTarget::Indirect(Box::new(MicroExpr::load(MicroExpr::constant(0x3000, 64), 64, false))),
            args: vec![MicroExpr::var("rcx.0")],
        };
        assert!(render_expr(&call, &names).starts_with("(*"), "{}", render_expr(&call, &names));
    }

    #[test]
    fn trailing_lift_padding_arguments_are_dropped_from_an_unknown_call() {
        use crate::typeinfer::{CType, ParamInfo, RecoveredSignature, TypeArtifact};
        let types = TypeArtifact {
            locals: vec![],
            structs: vec![],
            signature: RecoveredSignature {
                params: vec![ParamInfo { reg: "rcx", name: "rcx".into(), ty: CType { bits: 64, signed: false, name: None } }],
                ret: crate::typeinfer::ReturnType::Void,
                ret_registers: vec![],
                params_known: true, variadic: false, stack_from: 0,
            },
        };
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_types(&types);
        // Unknown callee, args = (rcx.0 [parameter], rdx.1 [computed], r8.0, r9.0 [padding]).
        let call = MicroExpr::Call {
            target: CallTarget::Direct { va: Va(0x5000) },
            args: vec![MicroExpr::var("rcx.0"), MicroExpr::var("rdx.1"), MicroExpr::var("r8.0"), MicroExpr::var("r9.0")],
        };
        // Trailing non-parameter entry values r8.0/r9.0 are dropped; the
        // parameter rcx.0 renders as its name, the computed rdx.1 is kept.
        assert_eq!(render_expr(&call, &names), "sub_5000(rcx, rdx.1)");
    }

    /// A name no line gives a value says so wherever it is read, and one a line does is bare.
    #[test]
    fn a_name_nothing_explains_does_not_print_bare() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let of = |n: &RenderNames, v: &str| render_expr(&MicroExpr::var(v), n);
        assert_eq!(of(&names, "rcx.4"), "rcx.4", "with no body there is nothing to ask");
        let names = names.with_hands_over(["rcx".to_string()].into()).with_given(["rcx.4".to_string()].into());
        assert_eq!(of(&names, "rcx.4"), "rcx.4");
        assert_eq!(of(&names, "rcx.7"), "/*set by no line*/rcx.7", "a name no line sets");
        assert_eq!(of(&names, "rcx.0"), "/*from caller*/rcx.0", "what the caller left there");
        assert_eq!(of(&names, "r12.0"), "r12.0", "the caller's to have back");
    }

    #[test]
    fn a_parameter_entry_value_in_a_trailing_argument_is_kept() {
        use crate::typeinfer::{CType, ParamInfo, RecoveredSignature, TypeArtifact};
        let types = TypeArtifact {
            locals: vec![],
            structs: vec![],
            signature: RecoveredSignature {
                params: vec![
                    ParamInfo { reg: "rcx", name: "rcx".into(), ty: CType { bits: 64, signed: false, name: None } },
                    ParamInfo { reg: "rdx", name: "rdx".into(), ty: CType { bits: 64, signed: false, name: None } },
                ],
                ret: crate::typeinfer::ReturnType::Void,
                ret_registers: vec![],
                params_known: true, variadic: false, stack_from: 0,
            },
        };
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_types(&types);
        // rdx.0 is a real parameter forwarded straight through — it must NOT be
        // trimmed even though it is a trailing bare entry value.
        let call = MicroExpr::Call {
            target: CallTarget::Direct { va: Va(0x5000) },
            args: vec![MicroExpr::var("rcx.1"), MicroExpr::var("rdx.0"), MicroExpr::var("r8.0")],
        };
        assert_eq!(render_expr(&call, &names), "sub_5000(rcx.1, rdx)");
    }

    #[test]
    fn a_recovered_parameter_entry_version_renders_as_its_name() {
        use crate::typeinfer::{CType, ParamInfo, RecoveredSignature, TypeArtifact};
        let types = TypeArtifact {
            locals: vec![],
            structs: vec![],
            signature: RecoveredSignature {
                params: vec![ParamInfo { reg: "rcx", name: "rcx".into(), ty: CType { bits: 64, signed: false, name: Some("void *".into()) } }],
                ret: crate::typeinfer::ReturnType::Void,
                ret_registers: vec![],
                params_known: true, variadic: false, stack_from: 0,
            },
        };
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_types(&types);
        // The entry version `rcx.0` *is* the parameter -> rendered as its name.
        assert_eq!(render_expr(&MicroExpr::var("rcx.0"), &names), "rcx");
        // A later definition `rcx.1` is a different value -> keeps its subscript
        // (no conflation with the parameter).
        assert_eq!(render_expr(&MicroExpr::var("rcx.1"), &names), "rcx.1");
        // A register that isn't a recovered parameter is untouched.
        assert_eq!(render_expr(&MicroExpr::var("rbx.0"), &names), "rbx.0");
    }

    #[test]
    fn negate_flips_the_comparison_operator() {
        let cond = MicroExpr::binary(BinOp::Eq, MicroExpr::var("rcx"), MicroExpr::constant(0, 64));
        let negated = negate_condition(&cond);
        assert_eq!(negated, MicroExpr::binary(BinOp::Ne, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)));
    }

    #[test]
    fn a_stack_pointer_xor_renders_as_the_named_stack_guard_idiom() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        // `mov rax, __security_cookie; xor rax, rsp` — the canary setup.
        let cookie = MicroExpr::load(MicroExpr::constant(0x1421173c8, 64), 64, false);
        let setup = MicroExpr::binary(BinOp::Xor, cookie, MicroExpr::var("rsp.1"));
        assert_eq!(render_expr(&setup, &names), "__stack_guard(*(uint64_t*)(0x1421173c8))");

        // The epilogue check XORs the frame copy with rsp; operand order reversed.
        let check = MicroExpr::binary(
            BinOp::Xor,
            MicroExpr::var("rsp.1"),
            MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x8, 64)), 64, false),
        );
        assert_eq!(render_expr(&check, &names), "__stack_guard(local_8)");
    }

    #[test]
    fn a_compare_select_over_its_own_operands_renders_as_min_or_max() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let sel = |op, a: &str, b: &str| {
            MicroExpr::select(
                MicroExpr::binary(op, MicroExpr::var("rax.1"), MicroExpr::var("rbx.1")),
                MicroExpr::var(a),
                MicroExpr::var(b),
            )
        };
        // (a <u b) ? a : b  = unsigned min ; branches swapped = unsigned max
        assert_eq!(render_expr(&sel(BinOp::Ult, "rax.1", "rbx.1"), &names), "__umin(rax.1, rbx.1)");
        assert_eq!(render_expr(&sel(BinOp::Ult, "rbx.1", "rax.1"), &names), "__umax(rax.1, rbx.1)");
        // signed greater-than keeping the left operand = signed max
        assert_eq!(render_expr(&sel(BinOp::Sgt, "rax.1", "rbx.1"), &names), "__max(rax.1, rbx.1)");
    }

    #[test]
    fn a_select_whose_branches_are_not_the_compared_values_stays_a_ternary() {
        // Soundness: the min/max fold requires the branches to *be* the compared
        // operands; an unrelated select must render as a plain `?:`.
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let sel = MicroExpr::select(
            MicroExpr::binary(BinOp::Ult, MicroExpr::var("rax.1"), MicroExpr::var("rbx.1")),
            MicroExpr::var("rcx.1"),
            MicroExpr::var("rdx.1"),
        );
        assert_eq!(render_expr(&sel, &names), "((rax.1 < /*u*/ rbx.1) ? rcx.1 : rdx.1)");
    }

    #[test]
    fn a_scaled_pointer_load_renders_as_an_array_subscript() {
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        // *(uint32_t*)(v9 + (idx * 4))  →  ((uint32_t*)v9)[idx]  (stride 4 == sizeof u32).
        // The element's width is in the cast: nothing else on the page declares it.
        let load = MicroExpr::Load {
            addr: Box::new(MicroExpr::binary(
                BinOp::Add,
                MicroExpr::var("v9"),
                MicroExpr::binary(BinOp::Mul, MicroExpr::var("idx"), MicroExpr::constant(4, 64)),
            )),
            bits: 32,
            signed: false,
        };
        assert_eq!(render_expr(&load, &names), "((uint32_t*)v9)[idx]");

        // Soundness: a stride that is NOT the element size is left as a pointer
        // deref — reshaping it to `base[i]` would silently change the semantics.
        let mismatch = MicroExpr::Load {
            addr: Box::new(MicroExpr::binary(
                BinOp::Add,
                MicroExpr::var("v9"),
                MicroExpr::binary(BinOp::Mul, MicroExpr::var("idx"), MicroExpr::constant(4, 64)),
            )),
            bits: 64, // sizeof u64 == 8, but the stride is 4 → not an array access
            signed: false,
        };
        assert_eq!(render_expr(&mismatch, &names), "*(uint64_t*)((v9 + (idx * 0x4)))");
    }

    #[test]
    fn a_negative_struct_field_offset_renders_signed_not_as_giant_hex() {
        use crate::typeinfer::TypeArtifact;
        // A recovered struct base accessed at a negative offset (`*(rcx.1 - 8)`).
        let types = TypeArtifact {
            locals: vec![],
            structs: vec![crate::typeinfer::RecoveredType { base_var: "rcx.1".into(), type_name: "struct_rcx_1".into(), fields: vec![] }],
            signature: crate::RecoveredSignature { params: vec![], ret: crate::typeinfer::ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 },
        };
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_types(&types);
        let addr = MicroExpr::binary(BinOp::Add, MicroExpr::var("rcx.1"), MicroExpr::constant(-8, 64));
        let load = MicroExpr::load(addr, 64, false);
        // Not `field_0xfffffffffffffffffffffffffffffff8`.
        assert_eq!(render_expr(&load, &names), "*(uint64_t*)&rcx.1->field_neg_0x8");
        // A positive offset is unchanged.
        let pos = MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rcx.1"), MicroExpr::constant(0x10, 64)), 64, false);
        assert_eq!(render_expr(&pos, &names), "*(uint64_t*)&rcx.1->field_0x10");
    }

    #[test]
    fn a_vtable_constant_renders_as_a_named_class_vtable_reference() {
        // ROADMAP Phase 10 item 7 — RTTI in the decompiler. The MSVC constructor
        // idiom `mov rax, offset vtable; mov [rcx], rax` stores the vtable
        // address into `*this`; with the RTTI map attached that address names
        // its class instead of reading as an opaque pointer.
        let mut vtables = HashMap::new();
        vtables.insert(0x180021548u64, "std::exception".to_string());
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_vtables(std::sync::Arc::new(vtables));
        // Both the `lea`-shaped AddrOf(Const) and a bare Const of the same
        // address resolve to the class.
        assert_eq!(render_expr(&MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x180021548, 64))), &names), "&std::exception::vtable");
        assert_eq!(render_expr(&MicroExpr::constant(0x180021548, 64), &names), "&std::exception::vtable");
        // A different constant is untouched — sound, no misfire.
        assert_eq!(render_expr(&MicroExpr::constant(0x180021549, 64), &names), "0x180021549");
    }

    #[test]
    fn without_the_rtti_map_a_pointer_constant_reads_exactly_as_before() {
        // Soundness/regression: with no vtable map attached, the address renders
        // as the raw pointer constant it always did.
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        assert_eq!(render_expr(&MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x180021548, 64))), &names), "(void*)0x180021548");
    }

    #[test]
    fn an_in_range_switch_value_table_load_renders_the_value_not_the_element_address() {
        // Defect A: gcc's `CSWTCH` value table — `lea CSWTCH(%rip),%rax;
        // mov (%rax,%rdi,4),%eax` — is a LOAD off the table base, so it must
        // render as `CSWTCH_1[i]` (the loaded value), never `&CSWTCH_1[i]`
        // (which C parses as the element ADDRESS). The data symbol's name is
        // stored `&`-prefixed, the form its pointer-*value* use wants.
        let mut data_refs = HashMap::new();
        data_refs.insert(0x2010u64, "&CSWTCH_1".to_string());
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address).with_data_refs(data_refs);
        // `*(uint32_t*)(&CSWTCH_1 + rdi*4)` — the shape `as_array_index` matches
        // (base is the `lea`-shaped AddrOf(Const), index term is `rdi * 4`).
        let base = MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x2010, 64)));
        let index = MicroExpr::binary(BinOp::Mul, MicroExpr::var("rdi.1"), MicroExpr::constant(4, 64));
        let load = MicroExpr::load(MicroExpr::binary(BinOp::Add, base, index), 32, false);
        // The loaded value: bare-name subscript, no leading `&` (no address-of).
        // `as_array_index` peels the `* 4` stride, leaving the bare index term.
        assert_eq!(render_expr(&load, &names), "((uint32_t*)CSWTCH_1)[rdi.1]");
        // Regression: the same symbol used as a pointer VALUE (its address taken,
        // not subscripted) still renders `&CSWTCH_1` — the `&` is correct there.
        assert_eq!(render_expr(&MicroExpr::AddrOf(Box::new(MicroExpr::constant(0x2010, 64))), &names), "&CSWTCH_1");
    }

    #[test]
    fn a_plain_xor_of_two_data_registers_is_never_mistaken_for_a_stack_guard() {
        // Soundness: the recognizer keys strictly on a stack-pointer operand, so
        // ordinary `xor rax, rbx` arithmetic renders as itself, not as a guard.
        let names = RenderNames::new(&[], &crate::UnnamedFunction::Address);
        let plain = MicroExpr::binary(BinOp::Xor, MicroExpr::var("rax.2"), MicroExpr::var("rbx.1"));
        assert_eq!(render_expr(&plain, &names), "(rax.2 ^ rbx.1)");
    }
}
