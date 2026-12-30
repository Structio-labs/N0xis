// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`DecompPass`] — the top of the pipeline: wires lift → SSA → (optimize) →
//! (structure) → render into the three `decomp pseudo` styles
//! (`docs/CLI_COMMANDS.md`): `goto` (flat, labeled), `structured`
//! (`if`/`while`/…, unoptimized), `ssa` (structured *and* optimized — the
//! ROADMAP Phase 3's target style). All three already get **exact** branch
//! conditions from [`crate::SsaPass`] — that correctness fix isn't gated
//! behind `--style ssa`, only the expression-collapsing prettification is.
//!
//! Reuses the v0 wire schema (`n0x.decomp.pseudo.v1`, `docs/CLI_COMMANDS.md`)
//! rather than minting a new one: `--style ssa` is documented as an additive
//! style on the *same* command, not a new capability.

use std::collections::{HashMap, HashSet};

use n0xis_contracts::Va;
use serde::Serialize;

use crate::ir::CfgArtifact;
use crate::optimize::{OptDeltaEntry, OptimizePass};
use crate::render::{c_number, c_type, render_condition, render_stmt, RenderNames};

/// Process memo for "which class names did RTTI recover a vtable for" — the set
/// consulted to synthesize a `vftable` field at offset 0.
///
/// Building it per decompile hashed **every** class name (57k on a Qt/MSVC
/// target) to answer the 0–2 membership questions one function actually asks.
/// Keyed by the source's identity plus the symbol fingerprint, so a re-`analyze`
/// that changes the recovered classes invalidates it — the same discipline as
/// the vtable map and callee-type memos. A source with no identity is not kept.
type VtableClassMemo = Option<(String, std::sync::Arc<std::collections::HashSet<String>>)>;
static VTABLE_CLASSES: std::sync::Mutex<VtableClassMemo> = std::sync::Mutex::new(None);

fn vtable_class_set(ctx: &Ctx) -> std::sync::Arc<std::collections::HashSet<String>> {
    let id = ctx.source.identity().map(|source| {
        format!(
            "{source}|{}|{}",
            ctx.symbols.map(|s| s.symbol_fingerprint()).unwrap_or_default(),
            ctx.vtables.map_or(0, |v| v.classes.len()),
        )
    });
    if let Some(id) = &id
        && let Ok(memo) = VTABLE_CLASSES.lock()
        && let Some((cached, set)) = memo.as_ref()
        && cached == id
    {
        return std::sync::Arc::clone(set);
    }
    let set: std::collections::HashSet<String> = ctx.vtables.map(|v| v.classes.values().cloned().collect()).unwrap_or_default();
    let arc = std::sync::Arc::new(set);
    if let Some(id) = id
        && let Ok(mut memo) = VTABLE_CLASSES.lock()
    {
        *memo = Some((id, std::sync::Arc::clone(&arc)));
    }
    arc
}
use crate::ssa::{SsaBlock, SsaPass};
use crate::structure::structure;
use crate::typeinfer::{RecoveredSignature, TypeArtifact, TypeInferInput, TypeInferPass, ReturnType};
use crate::{Ctx, CoreError, Pass};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecompStyle {
    /// Flat, labeled blocks + `goto` — no control-flow reconstruction.
    Goto,
    /// `if`/`else`/`while`/… reconstruction over un-optimized SSA.
    Structured,
    /// Structured **and** optimized (copy/const/expr-prop + DCE) — the
    /// default style.
    Ssa,
}

impl DecompStyle {
    fn as_str(self) -> &'static str {
        match self {
            DecompStyle::Goto => "goto",
            DecompStyle::Structured => "structured",
            DecompStyle::Ssa => "ssa",
        }
    }
}

pub struct DecompInput {
    pub cfg: CfgArtifact,
    pub style: DecompStyle,
    /// Carry the per-round optimization delta in the result
    /// ([`PseudoFunction::delta`]).
    ///
    /// Off by default because it is **larger than the pseudocode it explains**
    /// — measured on a real function: 59 518 bytes of delta against 42 306
    /// bytes of pseudo-C, 59% of the whole payload. A caller asking "what does
    /// this function do" should not pay for the answer to "why did the
    /// optimizer render it that way"; that question has its own command
    /// (`ir explain`).
    pub explain: bool,
    /// Drop the `// block_N: <addr>` anchor comment from every block that no
    /// `goto` targets — a label is only meaningful at a jump target, and these
    /// anchors are otherwise ~a third of the lines and pure noise to a
    /// reader. Left **off** for a consumer that needs the anchor to map a line
    /// back to an address — [`crate::ProvenancePass`] extracts a block's pseudo-C
    /// by that very comment — and **on** for output that is read.
    pub strip_block_labels: bool,
    /// User renames of this function's variables, keyed by the variable's current
    /// **displayed** name (`local_78`, `rcx`, `v3`) → the chosen name. Empty for
    /// every internal caller; the frontend fills it from `.n0x/annotations.json`
    /// so a rename reaches the signature, the local declarations, and the body
    /// alike. Pure-core stays pure: the map is passed in, never read from disk here.
    pub var_names: std::collections::HashMap<String, String>,
    /// User C-type overrides for this function, keyed by the variable's
    /// **synthesized** name (`local_78`, `rcx`, `v3`) → a C-type string, plus the
    /// reserved key `"@return"` for the return type (`"void"`/empty → `void`).
    /// Applied before the rename pass and rendered verbatim in the signature and
    /// the local declarations. Same pure-core discipline as `var_names`.
    pub var_types: std::collections::HashMap<String, String>,
    /// The project's struct catalog: `struct name → (field offset → field name)`.
    /// When a parameter is typed (by the user via `var_types`, or by RTTI
    /// inference) as a pointer to one of these, its field accesses render the real
    /// field name (`this->count`) instead of `this->field_0x68`. Empty for callers
    /// with no defined types.
    pub struct_defs: std::collections::HashMap<String, std::collections::BTreeMap<i64, String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PseudoFunction {
    pub address: Va,
    pub end_address: Va,
    pub signature: String,
    pub style: &'static str,
    pub pseudo: Vec<String>,
    /// What this body leaves unsaid, as a fraction of its instructions: `1.0` less
    /// one `instruction_count`th for each instruction left as a verbatim `// asm:`
    /// line, each condition or value left as a comment, and each name read that no
    /// line gives a value, down to `0.0`. So `1.0` says the body has none of them.
    /// It does not say the body is right: that is `oracle/decomp-behaviour`.
    pub quality: f32,
    pub flags: Vec<&'static str>,
    pub instruction_count: usize,
    /// What each optimization round changed (`n0xis.opt.delta.v1`'s content).
    /// Populated only for `--style ssa` **and** only when the caller asked via
    /// [`DecompInput::explain`] — see that field for why it is not free.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub delta: Vec<OptDeltaEntry>,
    /// Virtual calls resolved to a concrete method by
    /// [`crate::devirtualize`] — reported rather than only rendered, because
    /// "this `call [rax+0x40]` is `Widget::paint`" is a *finding* an agent may
    /// want to act on, not just prettier text.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devirtualized: Vec<crate::Devirtualized>,
    /// Every variable `pseudo` shows, with the key a rename or a type is stored
    /// under. A front end renames what the user points at by looking it up here,
    /// instead of guessing from the text which words are variables.
    pub variables: Vec<DecompVar>,
    /// Where and why the body stops before its function does: the graph was cut
    /// where reading it stopped ([`crate::CfgArtifact::cut`]). Present only then,
    /// and said in the body's first line as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut: Option<crate::ir::Cut>,
}

/// One variable of a decompiled function.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DecompVar {
    /// The name as `pseudo` prints it, after any rename.
    pub name: String,
    /// What `annotate var --var` and `annotate vartype --var` take for this
    /// variable: its name before the user renamed it.
    pub key: String,
    pub kind: VarKind,
}

/// What a variable is, which decides what can be said about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VarKind {
    /// A parameter of the recovered signature. Takes a name and a type.
    Param,
    /// A recovered stack local. Takes a name and a type.
    Local,
    /// Any other variable: a register value or a merged SSA value. Takes a name
    /// only. A type stored for it changes nothing, because types apply to
    /// parameters and locals.
    Value,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DecompPass;

/// `offered` with every call given what it passes ([`crate::interface`]), a printf-family
/// one by its format. On a convention that passes on the stack the calls are settled after
/// propagation ([`crate::callee::settle_call_args`]).
fn with_arguments(ctx: &Ctx, cfg: &CfgArtifact, offered: &crate::ssa::SsaArtifact, formats: &mut HashMap<u64, String>) -> crate::ssa::SsaArtifact {
    let mut ssa = offered.clone();
    if let Some(own) = offered.raw_flow.own {
        let by_format = crate::callee::settle_format_calls(ctx, cfg, &mut ssa.blocks, &offered.blocks, formats);
        crate::interface::give_calls_their_arguments(ctx, cfg, &mut ssa.blocks, &offered.raw_flow, &own, &by_format);
        // The store and the format's register that became arguments are gone, and a value is
        // only written where it is used when that is the next statement.
        for block in &mut ssa.blocks {
            block.stmts.retain(|s| !matches!(s.stmt, n0xis_arch::MicroStmt::Nop));
        }
        crate::stack_args::keep_words(ctx, cfg, &mut ssa.blocks, &offered.raw_flow, own.words);
    }
    ssa
}

impl Pass for DecompPass {
    type In = DecompInput;
    type Out = PseudoFunction;

    fn name(&self) -> &'static str {
        "decomp.pseudo"
    }

    fn run(&self, ctx: &Ctx, mut input: DecompInput) -> Result<PseudoFunction, CoreError> {
        let cfg = crate::pointer_tail::with_tail_calls_through_pointers(ctx, input.cfg)?;
        let cfg = crate::pointer_tail::with_conditional_tail_calls(ctx, cfg)?;
        let cfg = crate::landing_pad::with_an_entry_of_their_own(ctx, cfg);
        let cfg = crate::coalesce::with_an_entry_of_its_own(cfg);

        // Every call as the lift has it, with all the convention's argument registers: what
        // the function takes is read off this form, by the same reading as its callers do.
        let mut offered = SsaPass.run(ctx, cfg.clone())?;
        let cfg = crate::alloca::with_edges_of(cfg, &offered.blocks);
        let unlifted = count_unlifted(&offered.blocks);
        let mut format_strings = HashMap::new();
        crate::stack_args::name_words(ctx, &mut offered.blocks, &offered.raw_flow);
        if !crate::typeinfer::abi_arg_regs(ctx).is_empty() {
            let read = OptimizePass.run(ctx, offered.clone())?;
            offered.raw_flow.own = Some(crate::callee::own_uses(ctx, &cfg, &read.blocks, &read.raw_flow));
        }
        let settled = offered.raw_flow.own.is_some();
        let mut ssa = with_arguments(ctx, &cfg, &offered, &mut format_strings);
        // Recovered locals/struct-fields/signature (ROADMAP Phase 4) are
        // always computed from the *optimized* form for analysis quality —
        // propagation/DCE resolve pointer origins that raw SSA leaves as
        // opaque — then applied to whichever style's own IR is rendered.
        let mut opt = OptimizePass.run(ctx, ssa.clone())?;
        let mut types = TypeInferPass.run(ctx, TypeInferInput { cfg: cfg.clone(), blocks: opt.blocks.clone(), float_return: opt.float_return, float_return_pair: opt.float_return_pair, raw_flow: opt.raw_flow.clone() })?;
        // What the image declares for this function (`crate::declared`): its
        // return type is already in `types`; an instance method's first
        // argument is `this`, a name given beneath the user's own, so a rename
        // of that register still wins.
        let declared = crate::declared::declared_at(ctx, cfg.start);
        if let Some(this) = crate::declared::this_register(ctx, cfg.start) {
            input.var_names.entry(this.to_string()).or_insert_with(|| "this".to_string());
        }
        // Apply user C-type overrides FIRST (while names are still the synthesized
        // keys the overrides are stored under): a local gets a `type_override`, a
        // parameter's `ty` is replaced, and `"@return"` sets the signature return.
        // Rendered verbatim in the decl block and the signature.
        if !input.var_types.is_empty() {
            for l in types.locals.iter_mut() {
                if let Some(t) = input.var_types.get(&l.name).filter(|t| !t.trim().is_empty()) {
                    l.type_override = Some(t.clone());
                }
            }
            for p in types.signature.params.iter_mut() {
                if let Some(t) = input.var_types.get(&p.name).filter(|t| !t.trim().is_empty()) {
                    p.ty = crate::typeinfer::CType::named(t.clone());
                }
            }
            if let Some(rt) = input.var_types.get("@return") {
                types.signature.ret = match rt.trim() {
                    // The user asserting `void` is a *measurement* — theirs.
                    "" | "void" => crate::typeinfer::ReturnType::Void,
                    other => crate::typeinfer::ReturnType::Known(crate::typeinfer::CType::named(other.to_string())),
                };
            }
        }
        // Apply user variable renames onto the recovered types up front, so the
        // signature line and the typed-local declarations pick them up too (not
        // just the body). Keyed by the default displayed name (`local_78`, the
        // register for a parameter); the render-site overlay below then covers the
        // coalesced `vN` / raw SSA names that never pass through `types`. The
        // locals' wait until it is known which slots are one local.
        // The names before this rename are the keys renames are stored under;
        // `renamed_*` maps a shown name back to its key for the variable list.
        let param_keys: Vec<String> = types.signature.params.iter().map(|p| p.name.clone()).collect();
        let mut renamed_params: HashMap<String, String> = HashMap::new();
        if !input.var_names.is_empty() {
            for p in types.signature.params.iter_mut() {
                if let Some(u) = input.var_names.get(&p.name) {
                    renamed_params.insert(u.clone(), p.name.clone());
                    p.name = u.clone();
                }
            }
        }
        // Devirtualization (ROADMAP Phase 10 — the ❌ "indirect / virtual call
        // resolution"). Runs *after* type inference because it needs the `this`
        // type, and *before* the renderer because it rewrites the call target.
        // Both the raw and the optimized IR are rewritten so every style shows
        // the same resolved callee.
        // It runs on the **raw** SSA, not the optimized form, and that ordering
        // is the difference between working and not: expression propagation
        // rewrites the vptr's defining assignment, so in `opt.blocks` the
        // dispatch is no longer the recognizable `*( *this + off )` — measured,
        // the `goto` style resolved three calls in this very function while the
        // `ssa` style still rendered `(*rax.1->field_0x8)(…)`. Re-optimizing
        // afterwards carries the now-`Direct` targets through every style, and
        // only costs a second optimizer run when something was actually
        // resolved.
        let mut devirtualized = crate::devirt::devirtualize(ctx, &mut ssa.blocks, &types);
        if !devirtualized.is_empty() {
            // A callee that is known now says what it takes.
            crate::devirt::devirtualize(ctx, &mut offered.blocks, &types);
            ssa = with_arguments(ctx, &cfg, &offered, &mut format_strings);
            // The same dispatch appears at several sites; report each once.
            devirtualized.sort_by(|a, b| (a.method.0, a.slot).cmp(&(b.method.0, b.slot)).then_with(|| a.class.cmp(&b.class)));
            devirtualized.dedup_by(|a, b| a.method == b.method && a.slot == b.slot && a.class == b.class);
            opt = OptimizePass.run(ctx, ssa.clone())?;
        }

        let raw = ssa.blocks.clone();
        crate::callee::settle_call_args(ctx, &cfg, &mut ssa.blocks, &raw, &mut format_strings);
        crate::callee::settle_call_args(ctx, &cfg, &mut opt.blocks, &raw, &mut format_strings);
        let returned = opt.raw_flow.returns.defines.filter(|d| !d.whole).map_or(n0xis_arch::Bits::MAX, |d| d.bits);
        crate::optimize::drop_unseen_bits(&mut opt.blocks, ctx.arch.stack_pointer(), crate::demand::Returned::of(opt.float_return, returned));
        let stack_params = types.signature.params.iter().filter(|p| p.reg.is_empty()).count();
        for blocks in [&mut ssa.blocks, &mut opt.blocks] {
            crate::stack_args::name_params(ctx, blocks, stack_params);
            if types.signature.ret.is_void() {
                crate::callee::settle_void_returns(blocks);
            }
            crate::callee::drop_unread_results(blocks);
            crate::landing_pad::drop_unread(blocks);
        }

        let names = RenderNames::new(&cfg.callsites, &|va| crate::unnamed_at(ctx, va))
            .with_stack_pointer(ctx.arch.stack_pointer())
            .with_return_register(crate::ir::abi_return_register(ctx).as_deref())
            .with_register_spelling(ctx.arch.display_reg_map())
            .with_word_bits(ctx.arch.pointer_size().map(|bytes| u32::from(bytes) * 8))
            .with_frame_versions(crate::typeinfer::frame_versions(&ssa.blocks))
            .with_slot_names(match ctx.arch.stack_pointer() {
                // On the ARM targets a frame prints as plain memory, and no slot has a name.
                Some(sp @ "rsp") => ssa.raw_flow.slots.clone().said_in(if matches!(input.style, DecompStyle::Ssa) { &opt.blocks } else { &ssa.blocks }, sp),
                _ => ssa.raw_flow.slots.clone(),
            });
        // Slots that are one variable are declared as one, whatever is said of each later:
        // the declarations, every use in the body and the list of variables read it from
        // `types.locals`. It is asked of the blocks that are printed, which are not the ones
        // the types were read from.
        let printed = if matches!(input.style, DecompStyle::Ssa) { &opt.blocks } else { &ssa.blocks };
        let foreign = || offered.raw_flow.slots.not_the_functions_own(&offered.blocks, &crate::frame::FrameTarget::of(ctx));
        let parts = crate::parts::Parts::of(printed, &names, &types.locals, foreign);
        parts.declare(&mut types.locals);
        // What of the body is a floating-point number is the declarations' to say too.
        let given_by = |target: &n0xis_arch::CallTarget| crate::callee::float_result(ctx, &cfg, target);
        let around = crate::floats::Around { types: &types, names: &names, given_by: &given_by, image: ctx.image };
        let numbers = crate::floats::Numbers::of(&[&ssa.blocks, &opt.blocks], &around);
        numbers.declare(&mut types.locals);
        // Then the user's names, as the parameters got theirs above.
        let local_keys: Vec<String> = types.locals.iter().map(|l| l.name.clone()).collect();
        let mut renamed_locals: HashMap<String, String> = HashMap::new();
        for l in types.locals.iter_mut() {
            if let Some(u) = input.var_names.get(&l.name) {
                renamed_locals.insert(u.clone(), l.name.clone());
                l.name = u.clone();
            }
        }
        let mut names = names.with_types(&types).with_ends(parts.ends).with_numbers(numbers);
        let mut by_body = std::collections::HashSet::new();
        for c in &cfg.callsites {
            if let (Some(va), Some(name)) = (c.target, c.target_name.as_deref())
                && crate::callee::listed_prototype(ctx, name, Some(va)).is_none()
            {
                by_body.insert(va.0);
            }
        }
        names = names.with_known_by_body(by_body);
        // A devirtualized callee is not in `cfg.callsites` (the CFG saw an
        // indirect branch), so its name has to be injected here or the call
        // would render `sub_XXXX` despite having just been resolved.
        if !devirtualized.is_empty() {
            names = names.with_extra_callees(devirtualized.iter().map(|d| (d.method.get(), d.name.clone())).collect());
        }
        // Bind struct field names: for each recovered struct base var that holds a
        // parameter typed (by user or RTTI) as a pointer to a struct, attach that
        // struct's field-name map — so `this->field_0x68` renders `this->count`.
        // Field names come from the user's type catalog (`struct_defs`);
        // additionally, a class that RTTI recovered a vtable for keeps its vtable
        // pointer at offset 0, as every C++ object with one does. Keyed by `p.reg`,
        // stable across renames.
        if !types.structs.is_empty() {
            let param_ty: std::collections::HashMap<&str, &str> = types
                .signature
                .params
                .iter()
                .filter_map(|p| p.ty.name.as_deref().map(|n| (p.reg, n)))
                .collect();
            // Class names RTTI recovered a vtable for (for `vftable@0` synthesis).
            let vtable_classes = vtable_class_set(ctx);
            let mut binds: std::collections::HashMap<String, std::collections::BTreeMap<i64, String>> = std::collections::HashMap::new();
            let mut with_vtable: HashSet<String> = HashSet::new();
            let holders = param_holders(&[&ssa.blocks, &opt.blocks], param_ty.keys().copied());
            for rt in &types.structs {
                let root = rt.base_var.split('.').next().unwrap_or(&rt.base_var);
                // The base's type: that of the parameter it holds (inferred or user),
                // OR a direct user `var_types` on the register/name — so a struct
                // pointer that never became a formal parameter still binds. A
                // parameter's register is a register: what is written to it later is
                // some other value, and has no field of the parameter's.
                let tystr = match holders.get(&rt.base_var) {
                    Some(param) => param_ty.get(param).map(|s| s.to_string()),
                    None if param_ty.contains_key(root) => None,
                    None => input.var_types.get(root).cloned(),
                };
                if let Some(tystr) = tystr {
                    let sname = struct_name_of(&tystr);
                    if let Some(fields) = input.struct_defs.get(&sname).filter(|f| !f.is_empty()) {
                        binds.insert(rt.base_var.clone(), fields.clone());
                    }
                    if vtable_classes.contains(sname.as_str()) {
                        with_vtable.insert(rt.base_var.clone());
                    }
                }
            }
            if !binds.is_empty() {
                names = names.with_struct_fields(binds);
            }
            names = names.with_vtable_pointers(with_vtable);
        }
        if !input.var_names.is_empty() {
            names = names.with_user_names(input.var_names.clone());
        }
        // RTTI (ROADMAP Phase 10 item 7): if the frontend attached the recovered
        // vtable map, a vtable constant renders as `&Class::vtable`. Shared by
        // `Arc` — a deep clone here cost 57k string allocations *per decompile*
        // on a Qt/MSVC target (the map is one entry per class, not "a handful"),
        // and freeing them showed up as the top destructor in a profile.
        if let Some(vtables) = ctx.vtables {
            names = names.with_vtables(std::sync::Arc::clone(vtables.classes));
        }
        // String-literal recovery: a constant that is the address of a printable
        // NUL-terminated string in the source renders as that C literal
        // (`"hello %s"`, `L"hello"`, or a runtime string object's text) instead
        // of a bare `0x…` ([`literal_at`]). Read straight from the image
        // bytes and validated to be a real string before it is trusted — sound
        // over pretty, the same rule the vtable naming follows. Scans both the raw
        // and optimized IR so a string used only in dead code still resolves.
        let numbers_are_numbers = ctx.image.is_some_and(|i| !i.runs_where_stated());
        names = names.with_addresses_only_where_formed(numbers_are_numbers).with_settled_arguments(settled);
        let addresses = code_addresses(&[&ssa.blocks, &opt.blocks], !numbers_are_numbers);
        let mut strings = recover_strings(&addresses, &LiteralReader { ctx });
        strings.extend(format_strings);
        if !strings.is_empty() {
            names = names.with_strings(strings);
        }
        // Data-symbol naming: a constant that is the address of a named global /
        // static (`crc_table`, a vtable, an exported object) renders as `&name`
        // instead of `0x…`. Only an *exact* symbol hit at that address counts, so
        // an interior address is never mis-attributed to the symbol before it.
        if let Some(syms) = ctx.symbols {
            let data_refs = recover_data_refs(&addresses, syms);
            if !data_refs.is_empty() {
                names = names.with_data_refs(data_refs);
            }
        }
        // The function's own name, when a symbol source has one. **Only an
        // exact hit counts**: a provider that attributes a whole function span
        // answers for any address inside it, so accepting a near miss would
        // name this function after whichever one precedes it — the same
        // sound-over-complete rule the callee naming already follows.
        // One answer to "what is the function at this entry called" — see
        // `ir::symbol_on_entry`, which also knows an import stub is the import.
        let own_symbol = crate::ir::symbol_on_entry(ctx, cfg.start);
        let own_name = own_symbol.as_ref().map(|sym| crate::render::render_callee_name(&sym.name));
        // A constructor or destructor has no source-level return value, however
        // the ABI uses the return register. Read off the function's own name,
        // the same evidence the class-layout pass uses.
        names = names.as_ctor_or_dtor(own_symbol.as_ref().is_some_and(|sym| crate::classlayout::ctor_class_in(&sym.name).is_some()));
        // A declared return type the line cannot show is named beside the
        // code's, unless the user stated the return.
        let ret_note = declared.as_ref().filter(|_| !input.var_types.contains_key("@return")).and_then(|d| crate::declared::unshown_return(&d.ret));
        let signature = format_signature(crate::unnamed_at(ctx, cfg.start), &types.signature, own_name.as_deref(), ret_note);
        // The registers a reader would take for a parameter or a result; what a callee
        // preserves is the caller's by definition, and a save says so where it goes.
        let could_be_param: std::collections::HashSet<String> = crate::typeinfer::abi_arg_regs(ctx)
            .into_iter()
            .chain(crate::ir::float_arg_registers(ctx).iter().copied())
            .map(str::to_string)
            .chain(crate::ir::abi_return_register(ctx))
            .collect();
        names = names.with_hands_over(could_be_param);
        // The default style leaves SSA before anything reads what it prints: a read
        // the leaving turns into the entry value it always was is marked as one.
        let shown = match input.style {
            DecompStyle::Goto => Shown::Goto,
            DecompStyle::Structured => Shown::Structured,
            DecompStyle::Ssa => {
                // Coalesce SSA-version phi-webs into named variables (Rung 3b/3c),
                // then destruct the phis coalescing didn't merge by inserting
                // edge copies (Rung 3d) so no phi destination renders undefined.
                // Both run against the exact blocks this style renders — the
                // raw/structured styles show the un-coalesced SSA on purpose.
                let var_names = crate::coalesce::coalesce_vars(&crate::structure::with_switches_read(&cfg, &opt.blocks), &types.signature, &throwing_calls(&cfg));
                let (float_ret, float_ret_second) = crate::ir::float_return_registers(ctx);
                let results_in: Vec<&str> = float_ret.into_iter().chain(float_ret_second).collect();
                // What the dots of a variadic function bring is in the registers no parameter is
                // named for, and it is the caller's to pass and not what it left there.
                let unlisted = |v: &str| !types.signature.variadic && names.is_unnamed_entry(v);
                let arrivals = crate::coalesce::Arrivals { unlisted_entry: &unlisted, results_in: &results_in };
                let (cfg, mut blocks, kept) = crate::coalesce::destruct_ssa(&cfg, &opt.blocks, &var_names, &arrivals);
                names.read_as_declared(&mut blocks);
                Shown::Left { var_names, cfg: Box::new(cfg), blocks, kept }
            }
        };
        // What a line gives a value is asked of the blocks that are printed, under the names
        // they are printed by.
        let explained = |names: RenderNames, blocks: &[SsaBlock], phis| {
            let given = names_given(blocks, &names, phis);
            names.with_given(given)
        };
        let (pseudo, has_loop, fallback_count, delta, (printed, named_slots), unsaid) = match shown {
            // (the arms below produce `pseudo`; block-label stripping is applied
            // to it after the match, gated on `input.strip_block_labels`)
            Shown::Goto => {
                let names = explained(names.without_local_declarations(), &ssa.blocks, PhiGivesValue::Yes);
                let lines = render_goto(&cfg, &ssa.blocks, &names);
                let unsaid = unsaid_in_body(&ssa.blocks, &names, PhiGivesValue::Yes);
                (lines, false, 0, Vec::new(), (names.printed_vars(), names.named_slots()), unsaid)
            }
            Shown::Structured => {
                let mut blocks = ssa.blocks.clone();
                names.read_as_declared(&mut blocks);
                let names = explained(names, &blocks, PhiGivesValue::Yes);
                let out = structure(&cfg, &blocks, &names);
                let unsaid = unsaid_in_body(&blocks, &names, PhiGivesValue::Yes);
                (out.lines, out.has_loop, out.fallback_count, Vec::new(), (names.printed_vars(), names.named_slots()), unsaid)
            }
            Shown::Left { var_names, cfg: dcfg, blocks: dblocks, kept } => {
                let names = explained(names.with_kept(&kept).with_coalescing(var_names), &dblocks, PhiGivesValue::No);
                let out = structure(&dcfg, &dblocks, &names);
                let delta = if input.explain { opt.delta } else { Vec::new() };
                // A phi the coalescing merged prints as nothing, and of a web whose
                // other members are clobbers no line says a thing.
                let unsaid = unsaid_in_body(&dblocks, &names, PhiGivesValue::No);
                (out.lines, out.has_loop, out.fallback_count, delta, (names.printed_vars(), names.named_slots()), unsaid)
            }
        };

        let pseudo = if input.strip_block_labels { strip_unreferenced_block_labels(pseudo) } else { pseudo };

        let lifted_fraction = if cfg.insn_count == 0 { 0.0 } else { 1.0 - (unlifted as f32 / cfg.insn_count as f32) };
        // Any mark in the text is a body that does not say 1.0, however many
        // instructions dilute it. The switch's marks and an unread jump's are the ones the
        // structuring adds.
        let unknown_return = usize::from(matches!(types.signature.ret, crate::typeinfer::ReturnType::Unknown));
        let marks = unsaid + unknown_return + pseudo.iter().filter(|l| ["/*index in ", "/*table not read*/", "/* dispatcher */", crate::structure::UNRECOVERED_JUMP, crate::switch::UNGUARDED_TABLE].iter().any(|m| l.contains(m))).count();
        let quality = if cfg.insn_count == 0 {
            0.0
        } else {
            let left = 1.0 - ((unlifted + marks) as f32 / cfg.insn_count as f32);
            if marks + unlifted > 0 { left.clamp(0.0, 1.0 - f32::EPSILON) } else { left }
        };
        // A body cut where reading stopped says at most what was read of it. The
        // words come first (`cut`, and the body's first line); this is second.
        let cut = cfg.cut();
        let quality = cfg.end_by.quality_cap().map_or(quality, |cap| quality.min(cap));
        let mut flags: Vec<&'static str> = vec![input.style.as_str()];
        if !cfg.switches.is_empty() {
            flags.push("has-switch");
        }
        if cfg.stats.indirect_branches > 0 {
            flags.push("has-indirect");
        }
        if cfg.stats.tail_calls > 0 {
            flags.push("has-tail");
        }
        if has_loop {
            flags.push("has-loop");
        }
        if fallback_count > 0 {
            flags.push("structured-partial");
        }
        if cut.is_some() {
            flags.push("cut");
        }
        // How much was lifted, which is what the name says and what a filter on
        // it asked: a body short of `quality` for its names is not short of coverage.
        if lifted_fraction < 0.8 {
            flags.push("low-coverage");
        }

        // Typed-locals declaration block (Rung 3): the recovered
        // stack locals, declared with their inferred C type at the top of the
        // function before the body — only for the C-like styles, and only those
        // that actually appear in the rendered body (so a local dead-eliminated
        // by the optimizer is not declared as if it were used). `goto` stays a
        // flat instruction listing with no preamble.
        let decls = match input.style {
            DecompStyle::Structured | DecompStyle::Ssa => local_decls(&types, &named_slots, &pseudo),
            DecompStyle::Goto => Vec::new(),
        };
        let preamble = if decls.is_empty() {
            Vec::new()
        } else {
            decls.into_iter().chain(std::iter::once(String::new())).collect::<Vec<_>>()
        };

        let body_lines: Vec<String> = std::iter::once(format!("{signature} {{"))
            .chain(cut.as_ref().map(|c| format!("    /* {} */", c.words)))
            .chain(preamble)
            .chain(pseudo)
            .chain(std::iter::once("}".to_string()))
            .collect();

        let variables = printed_variables(
            &printed,
            &types.signature.params.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
            &VarKeys { params: &param_keys, locals: &local_keys, renamed_params: &renamed_params, renamed_locals: &renamed_locals },
            &body_lines,
        );

        Ok(PseudoFunction {
            address: cfg.start,
            end_address: cfg.end,
            signature,
            style: input.style.as_str(),
            pseudo: body_lines,
            variables,
            quality,
            flags,
            instruction_count: cfg.insn_count,
            delta,
            devirtualized,
            cut,
        })
    }
}

/// The real (recovered) signature line, replacing the old fixed
/// `void sub_X(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9)`
/// placeholder — real arity (only the register args actually read) and a
/// real return type (`void` unless something other than the untouched entry
/// `rax` gets returned).
/// `name` is the function's own recovered name when a symbol source knows it —
/// an export table, or an imported IL2CPP index (Phase 12). Absent, the address
/// stands in as it always did, so a target with no symbols renders unchanged.
fn format_signature(unnamed: crate::UnnamedFunction, sig: &RecoveredSignature, name: Option<&str>, ret_note: Option<&str>) -> String {
    // A *demangled* name is already a complete C++ prototype — return type,
    // qualified name, and its own (real, source-level) parameter list, e.g.
    // `unsigned short __cdecl SomeLib::SomeMethod(struct … *, unsigned int,
    // unsigned int)`. It is authoritative: prepending our
    // recovered `ret` and appending our register-name `(params)` produced the
    // garbled `uint32_t <full-prototype>(uint64_t rcx, …)` seen on real MSVC
    // exports. When the name carries its own arg list, use it verbatim — and
    // only then: a `(` elsewhere in it is a part of the name.
    if let Some(n) = name
        && crate::demangle::parameter_list(n).is_some()
    {
        return n.to_string();
    }
    let ret = match &sig.ret {
        ReturnType::Known(ty) => ty.name.clone().unwrap_or_else(|| c_type(ty.bits, ty.signed).to_string()),
        ReturnType::Void => "void".to_string(),
        // C has no notation for "I did not find out", and `void` is the wrong
        // one — it claims the function produces nothing. The house placeholder
        // says the true thing instead.
        ReturnType::Unknown => "/*unknown*/".to_string(),
    };
    let params = if sig.params.is_empty() {
        // `(void)` is C for "takes nothing"; `()` is C for "unspecified". The
        // tool printed the first when it meant the second — on a stack-argument
        // ABI nothing is measured, and seven of ten functions on a purpose-built
        // 32-bit target were told they take no arguments while taking one to
        // three. The notation for "I did not find out" already exists; use it.
        // One that only takes unnamed arguments is C23's `(...)`.
        if sig.variadic { "...".to_string() } else if sig.params_known { "void".to_string() } else { String::new() }
    } else {
        sig.params
            .iter()
            .map(|p| {
                let tyname = p.ty.name.clone().unwrap_or_else(|| c_type(p.ty.bits, p.ty.signed).to_string());
                // `void *rcx`, not `void * rcx` — a pointer type already ends
                // with `*`, so it butts against the name the way C is written.
                let sep = if tyname.ends_with('*') { "" } else { " " };
                format!("{tyname}{sep}{}", p.name)
            })
            .chain(sig.variadic.then(|| "...".to_string()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // `*/` inside the note would end the comment early.
    let ret = match ret_note {
        Some(note) => format!("{ret} /* declared {} */", note.replace("*/", "* /")),
        None => ret,
    };
    match name {
        Some(n) => format!("{ret} {n}({params})"),
        None => format!("{ret} {}({params})", crate::unnamed_function_name(unnamed)),
    }
}

/// The keys a function's renames are stored under, and the user's upfront
/// renames of parameters and locals mapped back to them.
struct VarKeys<'a> {
    params: &'a [String],
    locals: &'a [String],
    renamed_params: &'a HashMap<String, String>,
    renamed_locals: &'a HashMap<String, String>,
}

/// The variables a decompiled function shows. `printed` is what the renderer
/// printed; `shown_params` are the signature's parameter names as printed,
/// which appear on the signature line even when the body never reads them.
/// Only names that are on the page are kept: a render that was discarded must
/// not leave a variable nobody can see.
fn printed_variables(printed: &[crate::render::PrintedVar], shown_params: &[String], keys: &VarKeys<'_>, body: &[String]) -> Vec<DecompVar> {
    let text = body.join("\n");
    let kind_of = |key: &str, stack_local: bool| {
        if keys.params.iter().any(|k| k == key) {
            VarKind::Param
        } else if stack_local || keys.locals.iter().any(|k| k == key) {
            VarKind::Local
        } else {
            VarKind::Value
        }
    };
    let mut out = std::collections::BTreeSet::new();
    for v in printed {
        let renamed = if v.stack_local { keys.renamed_locals } else { keys.renamed_params };
        let key = renamed.get(&v.key).cloned().unwrap_or_else(|| v.key.clone());
        let kind = kind_of(&key, v.stack_local);
        out.insert(DecompVar { name: v.shown.clone(), key, kind });
    }
    for (shown, key) in shown_params.iter().zip(keys.params) {
        out.insert(DecompVar { name: shown.clone(), key: key.clone(), kind: VarKind::Param });
    }
    let shown = NamesShown::of(&text);
    out.into_iter().filter(|v| shown.has(&v.name)).collect()
}

fn in_a_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The names a text shows, to ask of each of many whether it is one: the answer of
/// [`shows_as_name`], with the text read once and not once for each name.
struct NamesShown<'t> {
    text: &'t str,
    /// Every identifier, and every row of them joined by single points, that stands as a
    /// whole name: of `a.b.2 = c`, `a`, `a.b.2` and `c`.
    whole: std::collections::HashSet<&'t str>,
}

impl<'t> NamesShown<'t> {
    fn of(text: &'t str) -> Self {
        let mut whole = std::collections::HashSet::new();
        let end_of_run = |from: usize| text[from..].find(|c| !in_a_name(c)).map_or(text.len(), |n| from + n);
        let mut at = 0;
        while let Some(start) = text[at..].find(in_a_name).map(|n| at + n) {
            let mut end = end_of_run(start);
            if !text[..start].ends_with('.') {
                loop {
                    let next = text[end..].strip_prefix('.').and_then(|rest| rest.chars().next());
                    if !next.is_some_and(|c| c.is_ascii_digit()) {
                        whole.insert(&text[start..end]);
                    }
                    if !next.is_some_and(in_a_name) {
                        break;
                    }
                    end = end_of_run(end + 1);
                }
            }
            at = end;
        }
        NamesShown { text, whole }
    }

    fn has(&self, name: &str) -> bool {
        // What the set can hold; a name of another shape is looked for.
        let of_identifiers = name.split('.').all(|part| !part.is_empty() && part.chars().all(in_a_name));
        if of_identifiers { self.whole.contains(name) } else { shows_as_name(self.text, name) }
    }
}

/// `name` appears in `text` as a whole name: not inside a longer identifier
/// (`v1` in `v10`) and not as the stem of a versioned SSA name (`rsi` in
/// `rsi.2`).
fn shows_as_name(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let start = from + i;
        let end = start + name.len();
        let before = text[..start].chars().next_back().is_none_or(|c| !in_a_name(c) && c != '.');
        let mut rest = text[end..].chars();
        let after = match rest.next() {
            None => true,
            Some('.') => !rest.next().is_some_and(|d| d.is_ascii_digit()),
            Some(c) => !in_a_name(c),
        };
        if before && after {
            return true;
        }
        from = start + text[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The struct name inside a pointer type string: `"Foo *"` → `"Foo"`,
/// `"std::exception *"` → `"std::exception"`. Trailing `*` and whitespace only —
/// a non-pointer type maps to itself (harmless; it just won't match a struct).
fn struct_name_of(ty: &str) -> String {
    ty.trim().trim_end_matches('*').trim().to_string()
}

/// What is said where a variable is declared by its address alone.
const ROOM: &str = "    // only its address is used: this is the room up to the next variable";

/// What is said where an index that nothing bounds goes into a variable.
const UNBOUNDED: &str = "    // nothing here bounds an index into it: this is the room up to the next variable";

/// The typed-locals declaration lines for a function's body — one
/// `type local_XX;` per recovered stack local that actually appears in the
/// rendered `body`, in stack-offset order. Filtering on appearance keeps the
/// block honest: a local the optimizer removed (dead store, fully forwarded)
/// leaves no reference to declare. The `local_XX` name matches the renderer's
/// (both derive it from the offset — single source of truth).
///
/// A slot the body names and no access of a known width reaches is declared too, with the
/// room up to the next place known ([`crate::parts`]) or as a byte where none is, and the
/// line says that its address is all there is of it: the names are distances, and one that
/// is not declared leaves the reader to guess which.
fn local_decls(types: &TypeArtifact, named: &std::collections::BTreeMap<i64, String>, body: &[String]) -> Vec<String> {
    let joined = body.join("\n");
    let words: std::collections::HashSet<&str> = joined.split(|c| !in_a_name(c)).collect();
    // A user's name may be no identifier, and is no one word then.
    let shown = |name: &str| words.contains(name) || !name.chars().all(in_a_name) && joined.contains(name);
    let mut locals: Vec<&crate::typeinfer::LocalVar> = types.locals.iter().filter(|l| shown(&l.name)).collect();
    locals.sort_by_key(|l| l.offset);
    let mut lines: std::collections::BTreeMap<i64, String> = locals
        .iter()
        .map(|l| {
            let inferred = if l.floating { c_number(l.size_bits) } else { c_type(l.size_bits, l.signed) };
            let ty = l.type_override.as_deref().unwrap_or(inferred);
            let elements = l.elements.map(|n| format!("[0x{n:x}]")).unwrap_or_default();
            let room = match l.elements {
                Some(_) if l.unbounded => UNBOUNDED,
                Some(_) if l.access_count == 0 => ROOM,
                _ => "",
            };
            (l.offset, format!("    {ty} {}{elements};{room}", l.name))
        })
        .collect();
    for (offset, name) in named.iter().filter(|(_, name)| shown(name)) {
        lines.entry(*offset).or_insert_with(|| format!("    uint8_t {name};    // only its address is used"));
    }
    lines.into_values().collect()
}

/// Turn each `// block_N: …` anchor into what the reader needs: a **real
/// label** where a `goto` targets it, and nothing where none does.
///
/// A label is only meaningful at a jump target, so on straight-line code these
/// anchors are pure noise (and ~a third of the lines). At a target, a comment
/// is not enough: the output carried `goto block_2;` — a statement — against
/// `// block_2: 0x10a8ce` — a comment — so 6 350 gotos over 1 812 Qt functions
/// jumped to nothing that exists in the text. Anything reading the output,
/// a person included, had to follow a `goto` into a comment.
///
/// A short way out of the function is written at each place that takes it, and a
/// jump may go to any of the copies: the first has the label, for C has one of a name.
///
/// Pure display transform; the un-stripped form stays available to
/// [`crate::ProvenancePass`], which maps a line to an address by this comment.
fn strip_unreferenced_block_labels(lines: Vec<String>) -> Vec<String> {
    let mut targets: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for l in &lines {
        if let Some(rest) = l.split("goto block_").nth(1)
            && let Ok(n) = rest.trim_end().trim_end_matches(';').trim().parse::<usize>()
        {
            targets.insert(n);
        }
    }
    lines
        .into_iter()
        .filter_map(|l| {
            let indent = l.len() - l.trim_start().len();
            let Some(rest) = l.trim_start().strip_prefix("// block_") else { return Some(l) };
            let Some(n) = rest.split(':').next().and_then(|s| s.trim().parse::<usize>().ok()) else {
                return Some(l);
            };
            if !targets.remove(&n) {
                return None;
            }
            // The address the anchor carried stays, as the comment it always
            // was — the label is what becomes real.
            let addr = rest.split_once(':').map(|(_, a)| a.trim()).unwrap_or_default();
            Some(format!("{}block_{n}:    // {addr}", " ".repeat(indent)))
        })
        .collect()
}

/// Does a phi count as a line giving its name a value? The styles that keep SSA as it
/// is print none and a reader knows versions meet there; the coalesced one has spelled
/// out all it means to, as copies.
#[derive(Clone, Copy)]
enum PhiGivesValue {
    Yes,
    No,
}

/// The names a printed line of these blocks gives a value, as they are shown.
fn names_given(blocks: &[SsaBlock], names: &RenderNames, phis: PhiGivesValue) -> std::collections::HashSet<String> {
    let mut given = std::collections::HashSet::new();
    for b in blocks {
        if matches!(phis, PhiGivesValue::Yes) {
            given.extend(b.phis.iter().map(|p| names.var_display(&p.dst)));
        }
        for s in b.stmts.iter().filter(|s| !crate::render::is_noise(&s.stmt, names)) {
            match &s.stmt {
                n0xis_arch::MicroStmt::Assign { dst, .. } | n0xis_arch::MicroStmt::Call { ret: Some(dst), .. } => {
                    given.insert(names.var_display(dst));
                }
                _ => {}
            }
        }
    }
    given
}

/// How many things these statements print without saying: a condition or a value
/// left as a comment, and a name read that no printed line gives a value.
///
/// A name's entry version is the value it came in with, which counts where the caller
/// could have meant it and no parameter is named for it, and the stack pointer's versions
/// are bookkeeping the text does not show, but where one is at no known depth and prints
/// as the value it is. A statement the renderer drops
/// (a flags write, a call's clobbering of a register) gives its name no line, which
/// is how a body comes to read `rcx.1`: nothing on the page says what it holds.
///
/// A version nothing defines, neither a statement nor a phi, is what a register held
/// when a block no branch the engine read leads to was entered: one per such block
/// (see `build_ssa`). It is counted once per register, as the lift's bare name it
/// replaced was, so that a body behind a jump nothing resolved is not marked once for
/// every block of it.
fn unsaid_in_body(blocks: &[SsaBlock], names: &RenderNames, phis: PhiGivesValue) -> usize {
    let given = names_given(blocks, names, phis);
    let mut defined: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for b in blocks {
        defined.extend(b.phis.iter().map(|p| p.dst.as_str()));
        defined.extend(b.stmts.iter().filter_map(|s| match &s.stmt {
            n0xis_arch::MicroStmt::Assign { dst, .. } | n0xis_arch::MicroStmt::Call { ret: Some(dst), .. } => Some(dst.as_str()),
            _ => None,
        }));
    }
    let mut unsaid = 0;
    let mut unset: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut from_caller: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut look = |e: &n0xis_arch::MicroExpr| {
        unsaid += comment_marks(e);
        let mut read = std::collections::BTreeSet::new();
        crate::ssa::collect_expr_vars(e, &mut read);
        for v in read {
            if names.is_unnamed_entry(&v) {
                from_caller.insert(v);
                continue;
            }
            let bookkeeping = names.is_stack_variable(&v) && names.is_named_address(&v);
            let shown = match v.split_once('.') {
                Some((register, _)) if !defined.contains(v.as_str()) => names.var_display(register),
                _ => names.var_display(&v),
            };
            if !crate::ssa::is_entry_version(&v) && !bookkeeping && !given.contains(&shown) {
                unset.insert(shown);
            }
        }
    };
    for b in blocks {
        let prints_no_value = |s: &n0xis_arch::MicroStmt| matches!(s, n0xis_arch::MicroStmt::Return(Some(e)) if names.returns_nothing(e));
        for s in b.stmts.iter().filter(|s| !crate::render::is_noise(&s.stmt, names) && !prints_no_value(&s.stmt)) {
            crate::optimize::stmt_read_exprs(&s.stmt).for_each(&mut look);
        }
        if b.terminator == "cjmp" {
            match &b.condition {
                Some(c) => look(c),
                None => look(&n0xis_arch::MicroExpr::Unknown("?".to_string())),
            }
        }
    }
    unsaid + unset.len() + from_caller.len()
}

/// The calls that end a block because they may throw into a landing pad.
fn throwing_calls(cfg: &CfgArtifact) -> HashSet<Va> {
    if !cfg.pads_are_entered_from_calls() {
        return HashSet::new();
    }
    let throws = |b: &&crate::ir::CfgBlock| b.successors.iter().any(|s| s.kind == crate::ir::EH_EDGE);
    cfg.blocks.iter().filter(throws).filter_map(|b| b.insns.last()).map(|i| i.va).collect()
}

/// What a [`DecompStyle`] prints: the SSA as it stands, or the SSA left — its
/// versions coalesced into names, and the phis coalescing did not merge turned
/// into copies.
enum Shown {
    Goto,
    Structured,
    Left { var_names: HashMap<String, String>, cfg: Box<CfgArtifact>, blocks: Vec<SsaBlock>, kept: Vec<(String, String)> },
}

/// How many comments this expression prints for a value.
fn comment_marks(e: &n0xis_arch::MicroExpr) -> usize {
    match e {
        n0xis_arch::MicroExpr::Unknown(_) | n0xis_arch::MicroExpr::OpaqueFlags { .. } => 1,
        n0xis_arch::MicroExpr::Compare { lhs, rhs, .. } | n0xis_arch::MicroExpr::Binary(_, lhs, rhs) => comment_marks(lhs) + comment_marks(rhs),
        n0xis_arch::MicroExpr::Load { addr: x, .. } | n0xis_arch::MicroExpr::Unary(_, x) | n0xis_arch::MicroExpr::Cast { expr: x, .. } | n0xis_arch::MicroExpr::AddrOf(x) => comment_marks(x),
        n0xis_arch::MicroExpr::Select { cond, a, b } => comment_marks(cond) + comment_marks(a) + comment_marks(b),
        n0xis_arch::MicroExpr::Call { target, args } => {
            let through = if let n0xis_arch::CallTarget::Indirect(t) = target { comment_marks(t) } else { 0 };
            through + args.iter().map(comment_marks).sum::<usize>()
        }
        n0xis_arch::MicroExpr::Var(_) | n0xis_arch::MicroExpr::Const { .. } => 0,
    }
}

fn count_unlifted(blocks: &[SsaBlock]) -> usize {
    blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| matches!(s.stmt, n0xis_arch::MicroStmt::Unlifted { .. }))
        .count()
}

fn addr_to_id(cfg: &CfgArtifact, addr: Va) -> Option<usize> {
    cfg.blocks.iter().find(|b| b.start == addr).map(|b| b.id)
}

/// Flat, labeled rendering — no dominators, no loop/if reconstruction, just
/// blocks and `goto`s. Still uses the exact SSA condition for `cjmp` (that
/// correctness gain isn't specific to structuring).
fn render_goto(cfg: &CfgArtifact, blocks: &[SsaBlock], names: &RenderNames) -> Vec<String> {
    let crate::text_flow::TextFlow { cfg, blocks, .. } = &crate::text_flow::TextFlow::of(cfg, blocks);
    let mut lines = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        if i > 0 {
            lines.push(String::new());
        }
        lines.push(format!("block_{}:    // {}", b.id, b.start));
        for s in &b.stmts {
            if let Some(text) = render_stmt(&s.stmt, names) {
                lines.push(format!("    {text}"));
            }
        }
        match b.terminator.as_str() {
            "ret" | "tail-call" | "int" | "trap" | "call-noreturn" => {}
            "ijmp" => {
                if b.successors.iter().any(|s| s.kind == "switch-case") {
                    let sw = cfg.switches.iter().find(|s| s.at.get() >= b.start.get() && s.at.get() < b.end.get());
                    if let Some(note) = sw.and_then(crate::switch::ResolvedSwitch::unguarded_note) {
                        lines.push(format!("    {note}"));
                    }
                    // Through two tables, the statements above read an entry of the first
                    // and index the second by it; the values below are the first's indexes.
                    lines.push(match sw.and_then(|w| Some((w.through?, w.index_reg.as_deref()?))) {
                        Some((first, reg)) => format!("    // switch dispatch, by what the table at {} is read with ({reg}):", first.table),
                        None => "    // switch dispatch:".to_string(),
                    });
                    // Each target once, under every index of the table that leads to it.
                    // The values are the table's indexes, which is what the statements
                    // above index it by: this style prints no switched expression, so
                    // there is no rebased name for a subtracted base to be added back to.
                    let mut seen = std::collections::BTreeSet::new();
                    for s in b.successors.iter().filter(|s| seen.insert(s.to)) {
                        let Some(j) = addr_to_id(cfg, s.to) else { continue };
                        match crate::switch::case_labels(sw, s.to) {
                            crate::switch::CaseLabels::NotRead => lines.push(format!("    //   case -> goto block_{j};")),
                            crate::switch::CaseLabels::Default => lines.push(format!("    //   default -> goto block_{j};")),
                            crate::switch::CaseLabels::Indexes(cases) => {
                                for i in cases {
                                    lines.push(format!("    //   case 0x{i:x} -> goto block_{j};"));
                                }
                            }
                        }
                    }
                } else {
                    lines.push(format!("    {}", crate::structure::UNRECOVERED_JUMP));
                }
            }
            "jmp" | "fall" => {
                if let Some(j) = b.successors.first().and_then(|s| addr_to_id(cfg, s.to)) {
                    lines.push(format!("    goto block_{j};"));
                }
            }
            "cjmp" => {
                let cond = b.condition.as_ref().map(|e| render_condition(e, names)).unwrap_or_else(|| "/*?*/".to_string());
                let t = b.successors.iter().find(|s| s.kind == "cjmp-true").and_then(|s| addr_to_id(cfg, s.to));
                let f = b.successors.iter().find(|s| s.kind == "cjmp-false").and_then(|s| addr_to_id(cfg, s.to));
                if let Some(t) = t {
                    lines.push(format!("    if ({cond}) goto block_{t};"));
                }
                if let Some(f) = f {
                    lines.push(format!("    goto block_{f};"));
                }
            }
            _ => {}
        }
    }
    lines
}

/// The widest window, in code units (bytes for a C string), read at a candidate
/// literal address. A real literal a decompiler wants to inline is short; a
/// "string" longer than this is treated as not-a-string (data), so the read — and
/// the cost — stay bounded. One bound for every kind [`literal_at`] reads.
const MAX_STRING_LEN: usize = 200;
/// Below this many characters a match is too likely to be a coincidence (a small
/// integer that happens to address printable bytes), so short runs are ignored, except
/// where the code takes the address ([`LiteralReader::short_literal`]).
const MIN_STRING_LEN: usize = 4;

/// Every SSA name that holds what a parameter came in with, by the parameter's register:
/// its entry version, and what a plain copy carried it into.
fn param_holders<'a>(block_sets: &[&[SsaBlock]], params: impl Iterator<Item = &'a str>) -> HashMap<String, &'a str> {
    let mut out = HashMap::new();
    for param in params {
        for blocks in block_sets {
            out.extend(crate::classlayout::alias_set(blocks, &format!("{param}.0")).into_iter().map(|name| (name, param)));
        }
    }
    out
}

/// Recover the `address → literal` map for every address the code takes
/// ([`code_addresses`]) that turns out to be a literal's in the image
/// ([`LiteralReader`]). Reading the bytes and validating them *is* the soundness
/// check: a constant that is not a mapped address, or whose bytes are not a
/// clean literal, simply gets no entry and renders as a number exactly as before.
fn recover_strings(addresses: &AddressesOf, literals: &LiteralReader) -> HashMap<u64, String> {
    addresses.found.iter().filter_map(|&va| literals.read(va, addresses).map(|lit| (va, lit))).collect()
}

/// Every constant in `block_sets` that is an address by where it stands ([`Stands`]).
fn code_addresses(block_sets: &[&[SsaBlock]], numbers_may_be: bool) -> AddressesOf {
    let mut addresses = AddressesOf { numbers_may_be, found: HashSet::new(), taken: HashSet::new(), numbers: HashSet::new() };
    for s in block_sets.iter().flat_map(|blocks| blocks.iter()).flat_map(|b| &b.stmts) {
        addresses.collect_const_addrs(&s.stmt);
    }
    addresses
}

/// The `address → &name` map for every address the code takes that is the
/// exact address of a named symbol (a data object or a function). Used to render
/// a global's address as `&crc_table` rather than a bare number. Sound: only an
/// exact-address hit is taken, so an interior offset never borrows the symbol
/// that precedes it — the same rule the function's own-name recovery uses.
fn recover_data_refs(addresses: &AddressesOf, syms: &dyn n0xis_sources::SymbolProvider) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    // A different question from `ir::symbol_on_entry`: these are **data**
    // addresses whose name is taken (`&g_thing`), not function entries, so the
    // import-stub fallback has nothing to contribute and would cost a read and
    // a decode per address.
    for &va in &addresses.found {
        if let Some(sym) = syms.symbol_at(Va(va)).filter(|s| s.va.0 == va) {
            out.insert(va, format!("&{}", crate::render::render_callee_name(&sym.name)));
        }
    }
    out
}

/// The literal at `va`, as the decompiler prints it, where the bytes there are
/// one of these, tried in this order:
///
/// 1. **A runtime string object**, on an image whose runtime keeps its literals
///    so ([`crate::StringEnds::objects`]): its text, with the object's address
///    in a comment, since the value is the object and not a pointer to the
///    characters. Code takes the object's address, 12 bytes before the text, so
///    neither reader below sees one: that address printed as `(void*)0x…` where
///    the object holds a whole literal. Tried first as its layout is the
///    strictest of the three.
/// 2. **A literal whose length the image states**, on an image whose strings a
///    length ends ([`crate::StringEnds::lengths`]): exactly that many bytes
///    ([`read_counted`]).
/// 3. **A C string** ([`read_c_string`]).
/// 4. **A wide literal** ([`read_wide_string`]), as `L"…"`.
///
/// The third and fourth are read to the NUL after the text, so only on an image
/// whose strings end there ([`crate::StringEnds::reads_text_to_a_nul`]): where a
/// length the code holds cuts them, the text runs on into whatever follows, and
/// the literal printed would be longer than the one the code uses. There the
/// length is the image's, not this body's: one reading of the code for `strings`
/// and for the decompiler, which already settles rustc's `(ptr, 2n+1)` messages.
///
/// The four are held to one strictness: text that is printable, terminated within a
/// window, and not too short to be a coincidence. Text of one-byte units is UTF-8
/// ([`utf8_text`]), of which a table of numbers holds even less than of ASCII: of the
/// addresses compilers formed in 166 static libraries whose bytes read as such text of
/// four bytes and more with a character past ASCII, all 270 were strings. Text of two-byte
/// units is held to ASCII ([`literal_text`]).
/// An address no kind holds gets no entry.
fn literal_at(source: &dyn n0xis_sources::MemorySource, va: u64, ends: &crate::StringEnds) -> Option<Literal> {
    // A length is a read of all the image's code, so it is asked for only where the
    // shortest literal there is could start: with fewer characters than that, no
    // length makes one. Without this any constant in an address (a field's offset,
    // a float in `.rdata`) paid it, for a function that prints no literal at all.
    if matches!(ends, crate::StringEnds::Length(_)) {
        let start = source.read(Va(va), MIN_STRING_LEN).ok().filter(|b| b.len() == MIN_STRING_LEN)?;
        // Cut in the middle of a character, a text is still the start of one.
        let whole = std::str::from_utf8(&start).map_or_else(|e| if e.error_len().is_none() { e.valid_up_to() } else { 0 }, str::len);
        utf8_text(&start[..whole]).filter(|text| !text.is_empty())?;
    }
    let object = ends.objects().and_then(|objects| {
        let units = objects.text_at(source, Va(va), MAX_STRING_LEN - 1)?;
        let text = literal_text(utf16le_units(&units))?;
        // Its first word is a pointer and has been read as one; its text is counted.
        Some(Literal::new(text, 0, |lit| format!("{lit} /* string object 0x{va:x} */")))
    });
    if let Some(refs) = ends.lengths() {
        return refs.length_at(va).and_then(|len| read_counted(source, va, len));
    }
    if object.is_some() || !ends.reads_text_to_a_nul() {
        return object;
    }
    read_c_string(source, va).or_else(|| read_wide_string(source, va))
}

/// A literal [`literal_at`] found.
struct Literal {
    text: String,
    /// The bytes it takes in the image from its address, its terminator with them.
    size: usize,
    /// As the decompiler prints it.
    shown: String,
}

impl Literal {
    fn new(text: Vec<u8>, size: usize, shown: impl FnOnce(String) -> String) -> Self {
        Literal { shown: shown(c_literal(&text)), text: String::from_utf8(text).expect("read as text"), size }
    }
}

/// The literals one body names ([`literal_at`]), less two things that read as text and
/// are none:
///
/// - **A pointer.** A word the loader writes is an address, whatever the file holds
///   there ([`n0xis_sources::StatedImage::loader_writes`]): a table of `(pointer,
///   length)` pairs printed as `">x9C"`, the low bytes of its first pointer.
/// - **The end of a literal.** rustc lays literals side by side, so where one ends
///   another starts, and code that walks a literal backwards takes its end. It printed
///   as the neighbour, which that code never reads. Where the body also takes the start
///   of a literal that ends here, the address is the neighbour's only if the body also
///   holds the neighbour's length: code that uses a literal says how long it is.
struct LiteralReader<'a> {
    ctx: &'a Ctx<'a>,
}

impl LiteralReader<'_> {
    /// The literal at `va`, one of the `addresses` the body takes.
    fn read(&self, va: u64, addresses: &AddressesOf) -> Option<String> {
        let Some(found) = literal_at(self.ctx.source, va, self.ctx.string_ends) else {
            return if addresses.taken.contains(&va) { self.short_literal(va) } else { None };
        };
        if self.ctx.image.is_some_and(|i| i.loader_writes(Va(va), found.size as u64) == Some(true)) {
            return None;
        }
        let walked = |refs: &crate::LiteralRefs| refs.starts_ending_at(va).any(|start| addresses.found.contains(&start));
        // rustc passes a fixed formatting message of n characters as 2n+1.
        let length = found.text.len() as u64;
        let measured = || addresses.numbers.contains(&length) || addresses.numbers.contains(&(2 * length + 1));
        if self.ctx.string_ends.lengths().is_some_and(walked) && !measured() {
            return None;
        }
        Some(found.shown)
    }

    /// A NUL-ended literal shorter than [`MIN_STRING_LEN`] (`"id"`, `"%s"`), of an
    /// address the code forms in bytes that never change. What the longer minimum keeps
    /// out is a number whose bytes read as text, and code reads a number where it lies;
    /// it takes the address of text. Of the addresses compilers formed in static
    /// libraries of C and C++ whose bytes read as text of two or three characters, 34 of
    /// 2 124 were outside the sections for strings, less than among those of four to
    /// eight, and one character is where that ends: 161 of 3 106, tables and fields that
    /// hold `0x32`.
    fn short_literal(&self, va: u64) -> Option<String> {
        const SHORTEST: usize = 2;
        if !self.ctx.string_ends.reads_text_to_a_nul() {
            return None;
        }
        let image = self.ctx.image?;
        (SHORTEST..MIN_STRING_LEN).find_map(|len| {
            let bytes = image.constant_bytes(Va(va), len + 1)?;
            let (&0, text) = bytes.split_last()? else { return None };
            printable(text.iter().map(|&b| u32::from(b))).map(|text| c_literal(&text))
        })
    }
}

/// The `len` bytes at `va` as a C literal, where they are a literal's whole text:
/// as long as a C string's window lets one be ([`MAX_STRING_LEN`] less its NUL),
/// and as strict ([`utf8_text`]).
fn read_counted(source: &dyn n0xis_sources::MemorySource, va: u64, len: u64) -> Option<Literal> {
    let len = usize::try_from(len).ok().filter(|&len| len < MAX_STRING_LEN)?;
    // A read stops where the mapping does, and a literal cut short there is not
    // the one the length states.
    let bytes = source.read(Va(va), len).ok().filter(|b| b.len() == len)?;
    utf8_text(&bytes).filter(|text| text.len() >= MIN_STRING_LEN).map(|text| Literal::new(text, len, |lit| lit))
}

/// Read the bytes at `va` and, if they are a printable NUL-terminated string of
/// at least [`MIN_STRING_LEN`] bytes, return its escaped, quoted C literal.
fn read_c_string(source: &dyn n0xis_sources::MemorySource, va: u64) -> Option<Literal> {
    let bytes = source.read(Va(va), MAX_STRING_LEN).ok()?;
    let nul = bytes.iter().position(|&b| b == 0)?; // must terminate within the window
    utf8_text(&bytes[..nul]).filter(|text| text.len() >= MIN_STRING_LEN).map(|text| Literal::new(text, nul + 1, |lit| lit))
}

/// Read the UTF-16LE code units at `va` and, if they are a printable string
/// ended by a NUL unit, return it as an escaped, quoted `L"…"` literal. A wide
/// literal was never read before: its every other byte is zero, so the C-string
/// reader saw a one-character string and refused it.
///
/// Only at an even address, as a compiler aligns a wide string to its unit; and
/// as the text is held to printable ASCII, a read starting one byte into one
/// gives a unit with a high byte that is not zero and is refused anyway.
fn read_wide_string(source: &dyn n0xis_sources::MemorySource, va: u64) -> Option<Literal> {
    if !va.is_multiple_of(2) {
        return None;
    }
    let bytes = source.read(Va(va), 2 * MAX_STRING_LEN).ok()?;
    let units: Vec<u32> = utf16le_units(&bytes).collect();
    let nul = units.iter().position(|&u| u == 0)?; // must terminate within the window
    literal_text(units[..nul].iter().copied()).map(|text| Literal::new(text, 2 * (nul + 1), |lit| format!("L{lit}")))
}

/// The code units of UTF-16LE bytes, an odd last byte left out.
fn utf16le_units(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes.as_chunks::<2>().0.iter().map(|&p| u32::from(u16::from_le_bytes(p)))
}

/// The text of a literal of two-byte units, its terminator already cut off, as bytes
/// for [`c_literal`], where it is long enough and every unit is printable ASCII or
/// ordinary whitespace: one stray control or high unit means this is data that merely contains a run of text,
/// and below [`MIN_STRING_LEN`] a match is too likely a coincidence.
fn literal_text(units: impl Iterator<Item = u32>) -> Option<Vec<u8>> {
    printable(units).filter(|text| text.len() >= MIN_STRING_LEN)
}

/// The units as text, where every one of them is printable.
fn printable(units: impl Iterator<Item = u32>) -> Option<Vec<u8>> {
    units.map(|u| u8::try_from(u).ok().filter(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))).collect()
}

/// The bytes of a literal of one-byte units as text: UTF-8 whose every character is one
/// `strings` finds in text ([`crate::strings::printable`]).
fn utf8_text(bytes: &[u8]) -> Option<Vec<u8>> {
    std::str::from_utf8(bytes).ok().filter(|text| text.chars().all(crate::strings::printable)).map(|text| text.as_bytes().to_vec())
}

/// These bytes as a quoted C literal, which a C compiler reads back as exactly them.
/// The one place a literal of any kind is written out.
///
/// A character prints as itself, as `strings` prints it, unless nothing would be seen of
/// it. What is left is written in octal, all three digits of it: C reads as many digits
/// after `\x` as there are, so `"\xef\xbc\x9afunc"` lost its `f` to the byte before it,
/// and an octal escape is over at its third. Two question marks in a row are a trigraph's
/// start to a compiler held to the older standards, and the second is escaped.
pub(crate) fn c_literal(text: &[u8]) -> String {
    let mut lit = String::with_capacity(text.len() + 2);
    lit.push('"');
    let mut at = 0;
    while let Some(&b) = text.get(at) {
        let mut taken = 1;
        match b {
            b'"' => lit.push_str("\\\""),
            b'\\' => lit.push_str("\\\\"),
            b'\t' => lit.push_str("\\t"),
            b'\n' => lit.push_str("\\n"),
            b'\r' => lit.push_str("\\r"),
            b'?' if at > 0 && text[at - 1] == b'?' => lit.push_str("\\?"),
            0x20..=0x7e => lit.push(b as char),
            _ => match crate::strings::next_utf8(&text[at..]) {
                Some((c, n)) if crate::strings::printable(c) && !unseen(c) => {
                    lit.push(c);
                    taken = n;
                }
                _ => lit.push_str(&format!("\\{b:03o}")),
            },
        }
        at += taken;
    }
    lit.push('"');
    lit
}

/// Characters that show nothing where they stand, or turn the text around them: joiners
/// and marks of direction, line and paragraph separators, the soft hyphen, the byte order
/// mark. Printed as themselves they make a line of the body read as another one.
fn unseen(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// The constants of a body that are addresses, by where they stand and not by what is
/// mapped there.
struct AddressesOf {
    /// Whether a number of the code (an immediate, a displacement) may be one of the
    /// image's addresses: only where it runs at the addresses it states
    /// ([`n0xis_sources::StatedImage::runs_where_stated`]).
    numbers_may_be: bool,
    found: HashSet<u64>,
    /// Those of them the code forms and holds (a `lea`), not only reads or writes at.
    taken: HashSet<u64>,
    /// Every number of the code, whatever it is there for.
    numbers: HashSet<u64>,
}

/// Where in an expression a constant stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stands {
    /// It flows as a value: a return value, a compared one, an arithmetic operand. The
    /// integer `1000` is no pointer to a string for being mapped.
    AsValue,
    /// It is a part an address is computed from: a displacement, a table's base.
    InAddress,
    /// It is the whole address of an access, or what a `lea` made: an address the code
    /// forms, whatever the image.
    AsAddress,
}

impl AddressesOf {
    /// Add every constant *used as an address* in `stmt`: in the address operand of a
    /// Load/Store, an indirect call target, or anything under an `AddrOf` (a
    /// `lea`/RIP-relative address).
    fn collect_const_addrs(&mut self, stmt: &n0xis_arch::MicroStmt) {
        use n0xis_arch::MicroStmt;
        match stmt {
            // The assigned value is a value; addresses inside it announce themselves
            // via `Load`/`AddrOf` (e.g. `rax = &g_thing` is `AddrOf(Const)`).
            MicroStmt::Assign { value, .. } => self.collect(value, Stands::AsValue),
            MicroStmt::Store { addr, value, .. } => {
                self.collect(addr, Stands::AsAddress);
                self.collect(value, Stands::AsValue);
            }
            MicroStmt::Call { target, args, .. } => {
                // The indirect target is the address jumped to.
                if let n0xis_arch::CallTarget::Indirect(e) = target {
                    self.collect(e, Stands::AsAddress);
                }
                // Arguments are values (a string arg is an `AddrOf(Const)` and still
                // self-announces as an address).
                for a in args {
                    self.collect(a, Stands::AsValue);
                }
            }
            MicroStmt::Return(Some(e)) => self.collect(e, Stands::AsValue),
            MicroStmt::Return(None) | MicroStmt::Nop | MicroStmt::Unlifted { .. } => {}
        }
    }

    /// `Load`/`AddrOf` make their operand an address whatever they stand in; a
    /// `Compare` yields a boolean, so its operands are values; every other node makes
    /// what is in an address a part of it (`base + i*stride`).
    fn collect(&mut self, e: &n0xis_arch::MicroExpr, stands: Stands) {
        use n0xis_arch::MicroExpr;
        let part = if stands == Stands::AsValue { Stands::AsValue } else { Stands::InAddress };
        match e {
            MicroExpr::Const { value, .. } => {
                let address = match stands {
                    Stands::AsValue => false,
                    Stands::InAddress => self.numbers_may_be,
                    Stands::AsAddress => true,
                };
                if let Ok(v) = u64::try_from(*value) {
                    self.numbers.insert(v);
                    if address {
                        self.found.insert(v);
                    }
                }
            }
            // The dereferenced/taken address is an address position; the value a
            // `Load` yields is not, but a `Load` has no other constant children.
            MicroExpr::AddrOf(inner) | MicroExpr::Load { addr: inner, .. } => {
                if let (MicroExpr::AddrOf(_), MicroExpr::Const { value, .. }) = (e, &**inner)
                    && let Ok(v) = u64::try_from(*value)
                {
                    self.taken.insert(v);
                }
                self.collect(inner, Stands::AsAddress);
            }
            MicroExpr::Unary(_, inner) | MicroExpr::Cast { expr: inner, .. } => self.collect(inner, part),
            MicroExpr::Binary(_, l, r) => {
                self.collect(l, part);
                self.collect(r, part);
            }
            // A comparison produces a boolean; its operands are compared as values.
            MicroExpr::Compare { lhs, rhs, .. } => {
                self.collect(lhs, Stands::AsValue);
                self.collect(rhs, Stands::AsValue);
            }
            // The selected value inherits the context (`*(cond ? p : q)` makes both
            // arms addresses); the condition is a boolean.
            MicroExpr::Select { cond, a, b } => {
                self.collect(cond, Stands::AsValue);
                self.collect(a, part);
                self.collect(b, part);
            }
            MicroExpr::Call { target, args } => {
                if let n0xis_arch::CallTarget::Indirect(inner) = target {
                    self.collect(inner, Stands::AsAddress);
                }
                for a in args {
                    self.collect(a, Stands::AsValue);
                }
            }
            MicroExpr::Var(_) | MicroExpr::OpaqueFlags { .. } | MicroExpr::Unknown(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfgInput, CfgPass};
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    /// What each reader prints, which is all these tests ask of one.
    fn read_literal(source: &dyn n0xis_sources::MemorySource, va: u64, ends: &crate::StringEnds) -> Option<String> {
        literal_at(source, va, ends).map(|l| l.shown)
    }
    fn read_c_string(source: &dyn n0xis_sources::MemorySource, va: u64) -> Option<String> {
        super::read_c_string(source, va).map(|l| l.shown)
    }

    fn decomp(code: Vec<u8>, style: DecompStyle) -> PseudoFunction {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        DecompPass.run(&ctx, DecompInput { cfg, style, explain: true, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap()
    }

    /// A32 bytes through the whole pipeline — lift, SSA, render — in the
    /// structured style, which keeps every statement.
    fn decomp_a32(code: Vec<u8>) -> PseudoFunction {
        decomp_a32_as(code, DecompStyle::Structured)
    }

    fn decomp_a32_as(code: Vec<u8>, style: DecompStyle) -> PseudoFunction {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = n0xis_arch::Arm32::a32();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        DecompPass.run(&ctx, DecompInput { cfg, style, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap()
    }

    /// Compiled from C (`clang --target=armv6-none-eabi -marm -O2`), so the
    /// meaning is the source's: `int f(int a) { return a >> 8; }` and
    /// `int f(int a, int b) { return a < b ? 7 : 9; }`. Both are signed, and
    /// both printed as operations on `uint32_t` — `(r0 >> 0x8)`, a logical
    /// shift in C, and `(r0 < r1)`, an unsigned compare.
    #[test]
    fn an_a32_signed_shift_and_compare_render_signed() {
        // e1a00440 asr r0, r0, #8; e12fff1e bx lr
        let f = decomp_a32_as(words(&[0xe1a00440, 0xe12fff1e]), DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("return ((int32_t)r0 >> 0x8);")), "{:#?}", f.pseudo);
        // e3a02009 mov r2, #9; e1500001 cmp r0, r1; b3a02007 movlt r2, #7;
        // e1a00002 mov r0, r2; e12fff1e bx lr
        let f = decomp_a32_as(words(&[0xe3a02009, 0xe1500001, 0xb3a02007, 0xe1a00002, 0xe12fff1e]), DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("((int32_t)r0 < (int32_t)r1)")), "{:#?}", f.pseudo);
    }

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// The `if` line of a structured A32 function.
    fn condition_line(f: &PseudoFunction) -> &str {
        f.pseudo.iter().find(|l| l.trim_start().starts_with("if ")).unwrap_or_else(|| panic!("no `if` in {:#?}", f.pseudo))
    }

    // The sequences below are ones the 0.4 decoder's phantom operands lifted
    // wrong; every word was checked with `llvm-mc --disassemble
    // -triple=armv6-none-eabi`. Each ends `mov r0, #1; bx lr; mov r0, #2; bx lr`
    // (e3a00001 e12fff1e e3a00002 e12fff1e) behind a `beq` (0a000001).

    /// `cmp r4, #0; beq` decompiled to `if ((r0 == 0x0))`: the 0.4 decoder put
    /// the compare's should-be-zero `Rd` field where its first operand belongs.
    #[test]
    fn an_a32_compare_branches_on_the_register_it_compares() {
        let f = decomp_a32(words(&[0xe3540000, 0x0a000001, 0xe3a00001, 0xe12fff1e, 0xe3a00002, 0xe12fff1e]));
        assert!(condition_line(&f).contains("(r4.0 == 0x0)"), "cmp r4, #0 → r4 == 0: {:#?}", f.pseudo);
    }

    /// `tst r1, #255; beq` branches on `(r1 & 0xff) == 0`; it used to stay
    /// `asm` with the branch reading `/*cond(beq)*/`.
    #[test]
    fn an_a32_tst_branches_on_the_masked_register() {
        let f = decomp_a32(words(&[0xe31100ff, 0x0a000001, 0xe3a00001, 0xe12fff1e, 0xe3a00002, 0xe12fff1e]));
        assert!(condition_line(&f).contains("((r1 & 0xff) == 0x0)"), "tst r1, #255 → (r1 & 0xff) == 0: {:#?}", f.pseudo);
    }

    /// `cmp r2, #1; teq r1, #1; beq` — the `teq` stays `asm`, and the branch
    /// must not read the `cmp` it overwrote: a missing condition, not a wrong
    /// one.
    #[test]
    fn an_a32_flag_setter_kept_as_asm_hides_the_earlier_compare() {
        let f = decomp_a32(words(&[0xe3520001, 0xe3310001, 0x0a000001, 0xe3a00001, 0xe12fff1e, 0xe3a00002, 0xe12fff1e]));
        let cond = condition_line(&f);
        assert!(!cond.contains("=="), "the branch must not test the stale `cmp r2, #1`: {cond}");
        assert!(cond.contains("cond(beq)"), "it states that its condition is unknown: {cond}");
    }

    /// `mvn r0, #0` returns 0xffffffff; it decompiled to `return ~r0;`.
    #[test]
    fn an_a32_move_not_of_an_immediate_returns_the_inverted_immediate() {
        let f = decomp_a32(words(&[0xe3e00000, 0xe12fff1e]));
        assert!(f.pseudo.iter().any(|l| l.contains("= 0xffffffff;")), "mvn r0, #0 → 0xffffffff: {:#?}", f.pseudo);
    }

    /// `ldr r3, [r0, #0x24]; asr r3, r3, #8; str r3, [r1, #0xc]` stored the
    /// pointer `r0` itself, because the shifted move read the `Rn` field: the
    /// shift has to be there, applied to the loaded field.
    #[test]
    fn an_a32_shifted_move_keeps_the_value_it_shifts() {
        let f = decomp_a32(words(&[0xe5903024, 0xe1a03443, 0xe581300c, 0xe12fff1e]));
        assert!(f.pseudo.iter().any(|l| l.contains("((int32_t)r3.1 >> 0x8)")), "asr r3, r3, #8 shifts the loaded value, signed: {:#?}", f.pseudo);
    }

    fn decomp_arm64(code: Vec<u8>) -> PseudoFunction {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = n0xis_arch::Arm64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        DecompPass.run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap()
    }

    /// The `return` line of a decompiled function.
    fn return_line(f: &PseudoFunction) -> &str {
        f.pseudo.iter().map(|l| l.trim()).find(|l| l.starts_with("return")).unwrap_or_else(|| panic!("no return in {:#?}", f.pseudo))
    }

    /// `mov x8,#172; svc #0; add x0,x0,#5; ret`, and i386's `mov eax,20; int 0x80; add eax,5;
    /// ret`: a system call comes back, and what it gives is what the next line reads. The
    /// function ended there, and the rest of it stood under a note that nothing leads to it.
    #[test]
    fn a_function_goes_on_after_a_system_call() {
        let arm = decomp_arm64(words(&[0xd2801588, 0xd4000001, 0x91001400, 0xd65f03c0]));
        let code = vec![0xb8, 0x14, 0x00, 0x00, 0x00, 0xcd, 0x80, 0x83, 0xc0, 0x05, 0xc3];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::x86();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        let x86 = DecompPass.run(&ctx, input).unwrap();
        // A32's `svc` came back already, with `r0` as it was: `return r0 + 5` of a parameter.
        let a32 = decomp_a32_as(words(&[0xe3a07014, 0xef000000, 0xe2800005, 0xe12fff1e]), DecompStyle::Ssa);
        assert!(!return_line(&a32).contains("r0 +") && !a32.signature.contains("r0"), "the result is taken for a parameter: {a32:#?}");
        for (f, number) in [(arm, "0xac"), (x86, "0x14")] {
            let text = f.pseudo.join("\n");
            assert!(!text.contains("int / abort") && !text.contains("no branch"), "the function ends at the call: {text}");
            assert!(text.contains("+ 0x5)"), "what follows the call is not in the text: {text}");
            let after = text.split_once(number).unwrap_or_else(|| panic!("the call's number is gone: {text}")).1;
            assert!(!return_line(&f).contains(number) && !after.contains(number), "the number stands for the result: {text}");
        }
    }

    // An instruction the lift leaves as `asm` still reads registers and may
    // touch memory. These are the shapes measured wrong before the `Unlifted`
    // statement said so; every word is llvm-mc's, and each test checks the
    // optimized style, because dead-code elimination and memory forwarding are
    // where the two omissions turned into wrong answers.

    /// `mov r8, r3; strb r8, [r1]; bx lr` — the `strb` is `asm`, and it is the
    /// only reader of `r8`. With no reads on the statement `r8 = r3` was dead,
    /// and `r1` and `r3` vanished from the signature (`sub_1000(uint32_t r0)`).
    /// The same with `uxtb r8, r3` in place of the move. Checked with `strbne`,
    /// which stays `asm`; the unconditional `strb` is lifted.
    #[test]
    fn a_definition_only_an_unlifted_instruction_reads_is_kept() {
        // e1a08003 mov r8, r3; 15c18000 strbne r8, [r1]; e12fff1e bx lr
        let f = decomp_a32_as(words(&[0xe1a08003, 0x15c18000, 0xe12fff1e]), DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("r8.1 = r3;")), "{:#?}", f.pseudo);
        assert!(f.signature.contains("r1") && f.signature.contains("r3"), "r1 and r3 are read: {}", f.signature);
        // e6ef8073 uxtb r8, r3
        let f = decomp_a32_as(words(&[0xe6ef8073, 0x15c18000, 0xe12fff1e]), DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("r8.1 = (uint8_t)r3;")), "{:#?}", f.pseudo);
        assert!(f.signature.contains("r1") && f.signature.contains("r3"), "r1 and r3 are read: {}", f.signature);
    }

    /// x86-64: `mov r8, r9; crc32 eax, r8b; ret`. `r9` is read through the
    /// copy, so it is a parameter, and the copy stays.
    #[test]
    fn a_copy_only_an_unlifted_x64_instruction_reads_is_kept() {
        // 4d 89 c8 mov r8, r9; f2 41 0f 38 f0 c0 crc32 eax, r8b; c3 ret
        let f = decomp(vec![0x4d, 0x89, 0xc8, 0xf2, 0x41, 0x0f, 0x38, 0xf0, 0xc0, 0xc3], DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("r8.1 = r9;")), "{:#?}", f.pseudo);
        assert!(f.signature.contains("r9"), "r9 is read: {}", f.signature);
    }

    /// `str r3, [r1]; strb r2, [r1]; ldr r0, [r1]; bx lr` — the `strb` is `asm`
    /// and overwrites the low byte. It was not a store to anything, so the load
    /// was forwarded the first store's `r3`; the processor returns `r3` with its
    /// low byte replaced by `r2`'s. Nothing here can compute that, so the load
    /// has to stay a load.
    #[test]
    fn an_unlifted_store_is_not_forwarded_across() {
        // e5813000 str r3, [r1]; e5c12000 strb r2, [r1]; e5910000 ldr r0, [r1]
        let f = decomp_a32_as(words(&[0xe5813000, 0xe5c12000, 0xe5910000, 0xe12fff1e]), DecompStyle::Ssa);
        let ret = return_line(&f);
        assert!(!ret.contains("r3") && ret.contains("*(uint32_t*)r1"), "the load reads memory: {ret}");
        // 89 11 mov [rcx], edx; 44 0f c3 01 movnti [rcx], r8d; 8b 01 mov eax, [rcx]; c3 ret
        let f = decomp(vec![0x89, 0x11, 0x44, 0x0f, 0xc3, 0x01, 0x8b, 0x01, 0xc3], DecompStyle::Ssa);
        let ret = return_line(&f);
        assert!(!ret.contains("rdx") && ret.contains("*(uint32_t*)rcx"), "the load reads memory: {ret}");
    }

    /// A read says how wide it is and how it extends, and a write how wide it is,
    /// from the bytes: `movzbl (%rdi),%eax` printed as `(uint32_t)*rdi` reads as a
    /// 32-bit load. 26 of 52 failing held-out bodies, and 469 of 678 functions of
    /// a C library, printed an access with no width.
    #[test]
    fn a_memory_access_states_the_width_and_extension_of_the_instruction() {
        // A register with no later version reads as its entry value, `.0`, which is not what this is about.
        let body = |code: Vec<u8>| decomp(code, DecompStyle::Ssa).pseudo.join("\n").replace(".0", "");
        for (code, want) in [
            (vec![0x0f, 0xb6, 0x07, 0xc3], "*(uint8_t*)rdi"),        // movzbl (%rdi),%eax
            (vec![0x0f, 0xbe, 0x07, 0xc3], "*(int8_t*)rdi"),         // movsbl (%rdi),%eax
            (vec![0x0f, 0xb7, 0x07, 0xc3], "*(uint16_t*)rdi"),       // movzwl (%rdi),%eax
            (vec![0x0f, 0xbf, 0x07, 0xc3], "*(int16_t*)rdi"),        // movswl (%rdi),%eax
            (vec![0x48, 0x63, 0x07, 0xc3], "*(int32_t*)rdi"),        // movslq (%rdi),%rax
            (vec![0x8b, 0x07, 0xc3], "*(uint32_t*)rdi"),             // mov (%rdi),%eax
            (vec![0x48, 0x8b, 0x07, 0xc3], "*(uint64_t*)rdi"),       // mov (%rdi),%rax
            (vec![0x0f, 0xb6, 0x47, 0x10, 0xc3], "*(uint8_t*)&rdi->field_0x10"), // movzbl 0x10(%rdi),%eax
            (vec![0x0f, 0xbe, 0x47, 0xf8, 0xc3], "*(int8_t*)&rdi->field_neg_0x8"), // movsbl -8(%rdi),%eax
            (vec![0x40, 0x88, 0x37, 0xc3], "*(uint8_t*)rdi = "),     // mov %sil,(%rdi)
            (vec![0x66, 0x89, 0x37, 0xc3], "*(uint16_t*)rdi = "),    // mov %si,(%rdi)
            (vec![0x89, 0x77, 0x10, 0xc3], "*(uint32_t*)&rdi->field_0x10 = "), // mov %esi,0x10(%rdi)
            (vec![0x0f, 0xb7, 0x04, 0x77, 0xc3], "((uint16_t*)rdi)[rsi]"), // movzwl (%rdi,%rsi,2),%eax
            (vec![0x48, 0x63, 0x04, 0xb7, 0xc3], "((int32_t*)rdi)[rsi]"), // movslq (%rdi,%rsi,4),%rax
        ] {
            let text = body(code);
            assert!(text.contains(want), "want {want} in:\n{text}");
        }
        // The other lifters state the same through the same printer.
        let a32 = |w: u32| decomp_a32_as(words(&[w, 0xe12fff1e]), DecompStyle::Ssa).pseudo.join("\n").replace(".0", "");
        assert!(a32(0xe5d10000).contains("*(uint8_t*)r1"), "ldrb r0,[r1]: {}", a32(0xe5d10000));
        assert!(a32(0xe1d100d0).contains("*(int8_t*)r1"), "ldrsb r0,[r1]: {}", a32(0xe1d100d0));
        assert!(a32(0xe1c100b0).contains("*(uint16_t*)r1 = "), "strh r0,[r1]: {}", a32(0xe1c100b0));
        let a64 = |w: u32| decomp_arm64(words(&[w, 0xd65f03c0])).pseudo.join("\n").replace(".0", "");
        // AArch64's loads are not lifted at all: the text is the instruction,
        // which states its own width. This holds that gap open.
        assert!(a64(0x39400020).contains("/*ldrb"), "ldrb w0,[x1]: {}", a64(0x39400020));
        assert!(a64(0xb9400020).contains("/*ldr"), "ldr w0,[x1]: {}", a64(0xb9400020));
    }

    fn decomp_long(code: Vec<u8>) -> PseudoFunction {
        let len = code.len();
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), len)).unwrap();
        DecompPass.run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap()
    }

    fn pos_of(text: &str, needle: &str) -> usize {
        text.find(needle).unwrap_or_else(|| panic!("no {needle} in {text}"))
    }

    /// Four cases that each return a different constant, reached by the table at
    /// 0x2000 through `prefix` (which ends by jumping), and a default.
    fn decomp_table_dispatch(prefix: &[u8]) -> Vec<String> {
        let mut code = prefix.to_vec();
        for k in 1..=4u8 {
            code.extend([0xb8, k, 0, 0, 0, 0xc3]); // mov $k,%eax; ret
        }
        code.extend([0x31, 0xc0, 0xc3]); // xor %eax,%eax; ret
        let first_case = 0x1000 + prefix.len() as u64;
        let table: Vec<u8> = (0..4u64).flat_map(|i| (first_case + 6 * i).to_le_bytes()).collect();
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), table).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let f = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap();
        f.pseudo
    }

    /// `and $7,%edi; ...; jmp *(,%rdi,8)` printed `switch (rdi)` beside a correct
    /// `rdi.1`: the register's name, which at that point reads as the unmasked
    /// parameter. 14 behaviour failures, and 34 of 678 functions of a C library.
    #[test]
    fn a_switch_selects_on_the_version_the_table_is_indexed_by() {
        // and $7,%edi; cmp $3,%edi; ja default; jmp *0x2000(,%rdi,8)
        let body = decomp_table_dispatch(&[0x83, 0xe7, 0x07, 0x83, 0xff, 0x03, 0x77, 0x1f, 0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]).join("\n");
        assert!(body.contains("rdi.1 = (uint32_t)((uint32_t)rdi.0 & 0x7);"), "{body}");
        assert!(body.contains("switch (rdi.1) {"), "{body}");
        for label in ["case 0x0:", "case 0x1:", "case 0x2:", "case 0x3:"] {
            assert!(body.contains(label), "{label}: {body}");
        }
    }

    /// Two of four table entries go straight to a join whose phi needs a copy on the
    /// edge, and the block of copies has an address no table holds. It is still that
    /// table's case: every such case printed as `default:` and no value at all.
    #[test]
    fn a_case_reached_through_copies_says_its_value() {
        let mut code = vec![0xb8, 9, 0, 0, 0, 0x83, 0xff, 0x03, 0x77, 0x13, 0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00];
        code.extend([0xb8, 1, 0, 0, 0, 0xeb, 0x05]); // 0x1011: mov $1,%eax; jmp join
        code.extend([0xb8, 2, 0, 0, 0]); // 0x1018: mov $2,%eax
        code.extend([0x01, 0xc0, 0xc3]); // 0x101d join: add %eax,%eax; ret
        let table: Vec<u8> = [0x1011u64, 0x101d, 0x1018, 0x101d].iter().flat_map(|a| a.to_le_bytes()).collect();
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), table).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let body = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap()
            .pseudo
            .join("\n");
        for label in ["case 0x0:", "case 0x1:", "case 0x2:", "case 0x3:"] {
            assert!(body.contains(label), "{label}: {body}");
        }
    }

    /// A table for `'a'..='d'`: the code subtracted `'a'` before indexing, and the
    /// labels say which value each case is for.
    #[test]
    fn a_switch_on_a_rebased_index_reads_as_the_value_it_came_from() {
        // lea -0x61(%rdi),%eax; cmp $3,%eax; ja default; jmp *0x2000(,%rax,8)
        let body = decomp_table_dispatch(&[0x8d, 0x47, 0x9f, 0x83, 0xf8, 0x03, 0x77, 0x1f, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00]).join("\n");
        assert!(body.contains("switch ((uint32_t)rdi.0) {"), "{body}");
        for label in ["case 0x61:", "case 0x62:", "case 0x63:", "case 0x64:"] {
            assert!(body.contains(label), "{label}: {body}");
        }
        assert!(!body.contains("case 0x0:"), "{body}");
        // lea -0x61(%rdi),%eax; cmp $3,%al; ja default; movzbl %al,%eax; jmp *0x2000(,%rax,8):
        // a byte is looked at, and what `rdi` holds above it selects nothing.
        let body = decomp_table_dispatch(&[0x8d, 0x47, 0x9f, 0x3c, 0x03, 0x77, 0x22, 0x0f, 0xb6, 0xc0, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00]).join("\n");
        assert!(body.contains("switch ((uint8_t)rdi.0) {") && body.contains("case 0x64:"), "{body}");
        // lea -0xfe(%rdi),%eax: the third value after 0xfe is 0x0.
        let body = decomp_table_dispatch(&[0x8d, 0x87, 0x02, 0xff, 0xff, 0xff, 0x3c, 0x03, 0x77, 0x22, 0x0f, 0xb6, 0xc0, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00]).join("\n");
        for label in ["switch ((uint8_t)rdi.0) {", "case 0xfe:", "case 0xff:", "case 0x0:", "case 0x1:"] {
            assert!(body.contains(label), "{label}: {body}");
        }
    }

    /// The `goto` style printed a switch as `case -> goto block_5;` once per entry,
    /// without the value the structured style prints over the same table. The table
    /// here is planted out of order, with one body under two indexes, so each label
    /// is checked against the entry at its index: case `i` goes to the block at
    /// `table[i]`, and the block a label names is found by the address it prints.
    #[test]
    fn a_goto_switch_says_each_case_value_the_table_holds() {
        // 0x1000: mov %edi,%eax; cmp $4,%eax; ja 0x1026; jmp *0x2000(,%rax,8)
        let mut code = vec![0x89, 0xf8, 0x83, 0xf8, 0x04, 0x77, 0x1f, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00];
        let bodies: Vec<u64> = (0..4u64).map(|k| 0x1000 + code.len() as u64 + 6 * k).collect();
        for k in 1..=4u8 {
            code.extend([0xb8, k, 0, 0, 0, 0xc3]); // mov $k,%eax; ret
        }
        code.extend([0x31, 0xc0, 0xc3]); // 0x1026: xor %eax,%eax; ret
        let entries = [bodies[2], bodies[0], bodies[3], bodies[0], bodies[1]];
        let table: Vec<u8> = entries.iter().flat_map(|a| a.to_le_bytes()).collect();
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), table).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Goto, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        let lines = DecompPass.run(&ctx, input).unwrap().pseudo;
        let body = lines.join("\n");
        let address_of: std::collections::HashMap<String, u64> = lines
            .iter()
            .filter_map(|l| {
                let (label, addr) = l.split_once(":    // 0x")?;
                Some((label.to_string(), u64::from_str_radix(addr, 16).ok()?))
            })
            .collect();
        let mut said: Vec<(u64, u64)> = lines
            .iter()
            .filter_map(|l| {
                let (case, block) = l.trim().strip_prefix("//   case 0x")?.split_once(" -> goto ")?;
                Some((u64::from_str_radix(case, 16).ok()?, address_of[block.trim_end_matches(';')]))
            })
            .collect();
        said.sort_unstable();
        let want: Vec<(u64, u64)> = entries.iter().enumerate().map(|(i, &to)| (i as u64, to)).collect();
        assert_eq!(said, want, "{body}");
        assert!(!body.contains("default ->"), "every edge out of the dispatch is an entry of the table: {body}");
    }

    /// The image's metadata declares the method at 0x1000 an instance method or a
    /// static one; nothing else is known of it.
    struct Declares(bool);
    impl n0xis_sources::SymbolProvider for Declares {
        fn symbol_at(&self, _va: Va) -> Option<n0xis_contracts::Symbol> {
            None
        }

        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            (va == Va(0x1000)).then_some(n0xis_contracts::DeclaredPrototype { ret: n0xis_contracts::DeclaredType::Void, instance: self.0 })
        }
    }

    /// The prototype line of `code` at 0x1000 (Win64), declared as `declares` says.
    fn declared_prototype_line(code: Vec<u8>, declares: &Declares) -> String {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_symbols(declares);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().pseudo[0].trim_end_matches(" {").to_string()
    }

    /// An instance method whose body never reads `rcx` (a non-capturing lambda, an
    /// instance method of the compiler's singleton) printed `(void)`: the prototype
    /// is the declaration's, and `this` is its first parameter. A static method with
    /// the same body takes nothing. And where the body reads the float register of
    /// the first position, that position is still `this`'s.
    #[test]
    fn a_declared_instance_method_takes_this_whether_or_not_it_reads_it() {
        let ret_only = vec![0x31, 0xc0, 0xc3]; // xor %eax,%eax; ret
        let instance = declared_prototype_line(ret_only.clone(), &Declares(true));
        assert_eq!(instance, "void sub_1000(uint64_t this)");
        let static_one = declared_prototype_line(ret_only, &Declares(false));
        assert_eq!(static_one, "void sub_1000(void)");
        // cvttss2si %xmm0,%eax; ret
        let reads_xmm0 = declared_prototype_line(vec![0xf3, 0x0f, 0x2c, 0xc0, 0xc3], &Declares(true));
        assert!(reads_xmm0.contains("(uint64_t this)"), "{reads_xmm0}");
    }

    /// A rotated fill loop: the test comes after the statements. Printed as
    /// `while (rsi.2 != 0) { ...; rsi.2 = ...` it read a name only set inside it.
    #[test]
    fn a_loop_tested_at_the_bottom_prints_as_one() {
        // 0x1000: movb $0,(%rdi); add $1,%rdi; sub $1,%rsi; jne 0x1000; ret
        let code = vec![0xc6, 0x07, 0x00, 0x48, 0x83, 0xc7, 0x01, 0x48, 0x83, 0xee, 0x01, 0x75, 0xf3, 0xc3];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert!(text.contains("do {") && text.contains("} while ("), "{text}");
        assert!(!text.lines().any(|l| l.trim_start().starts_with("while (")), "a top test reads what the body sets: {text}");
        assert!(pos_of(&text, "*(uint8_t*)") < pos_of(&text, "} while ("), "the store runs before the test: {text}");
        assert!(!text.contains("continue"), "the count is tested by what it was: {text}");
    }

    /// gcd as gcc -O2 compiles it, whose answer is the divisor of the last round:
    /// after the loop the value a back-edge copy would have overwritten is read. In
    /// a `do { ...; rdx.2 = rdx.4; } while (rdx.4 != 0); return rdx.2;` the copy runs
    /// on the way out too, and the body returned the zero that ended the loop.
    #[test]
    fn a_copy_read_after_the_loop_stays_on_the_back_edge() {
        let code = vec![
            0x48, 0x89, 0xf8, 0x48, 0x89, 0xf2, 0x48, 0x85, 0xf6, 0x74, 0x1d, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x48, 0x89, 0xd1, 0x31, 0xd2, 0x48, 0xf7, 0xf1,
            0x48, 0x89, 0xc8, 0x48, 0x85, 0xd2, 0x75, 0xf0, 0x48, 0x89, 0xc8, 0xc3, 0x0f, 0x1f, 0x40, 0x00, 0x48, 0x89, 0xf9, 0x48, 0x89, 0xc8, 0xc3,
        ];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert!(!text.contains("} while ("), "{text}");
        assert!(text.contains("while (1) {"), "{text}");
    }

    /// `sub $1,%edx; jne`, with a statement before it in the same block and a phi
    /// to copy for: printed `while (rdx.2 != 1) { ... }` it ran one iteration short.
    #[test]
    fn a_countdown_tests_after_its_body_and_runs_every_iteration() {
        // mov $0x20,%edx; xor %eax,%eax
        // 0x1007: add %eax,%eax; sub $1,%edx; jne 0x1007; ret
        let code = vec![0xba, 0x20, 0, 0, 0, 0x31, 0xc0, 0x01, 0xc0, 0x83, 0xea, 0x01, 0x75, 0xf9, 0xc3];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        let top_test = text.lines().position(|l| l.trim_start().starts_with("while (") && !l.contains("while (1)"));
        assert_eq!(top_test, None, "the test goes after the body: {text}");
        assert!(text.contains("do {") || text.contains("while (1)"), "{text}");
    }

    /// The same countdown on the other architectures, from their own flags: the
    /// ledger had `subs`/`bne` on A32 printed `while (r1.1 != 1)`, one iteration short.
    #[test]
    fn a_countdown_tests_after_its_body_on_every_architecture() {
        let top_test = |t: &str| t.lines().any(|l| l.trim_start().starts_with("while (") && !l.contains("while (1)"));
        // add r0,r0,r0; subs r1,r1,#1; bne .-8; bx lr
        let text = decomp_a32_as(words(&[0xe0800000, 0xe2511001, 0x1afffffc, 0xe12fff1e]), DecompStyle::Ssa).pseudo.join("\n");
        assert!(!top_test(&text) && text.contains("r1") && (text.contains("do {") || text.contains("while (1)")), "{text}");
        // add x0,x0,x0; subs x1,x1,#1; b.ne .-8; ret
        let text = decomp_arm64(words(&[0x8b000000, 0xf1000421, 0x54ffffc1, 0xd65f03c0])).pseudo.join("\n");
        assert!(!top_test(&text) && (text.contains("do {") || text.contains("while (1)")), "{text}");
    }

    /// A test in the middle: statements before it run first, and those after it only
    /// if it says so. `while (c) { H; B }` had `H` after the test.
    #[test]
    fn a_test_after_statements_in_the_header_stays_after_them() {
        // 0x1000: add $1,%rax; cmp %rcx,%rax; je 0x100e; add %rax,%rdx; jmp 0x1000; ret
        let code = vec![0x48, 0x83, 0xc0, 0x01, 0x48, 0x39, 0xc8, 0x74, 0x05, 0x48, 0x01, 0xc2, 0xeb, 0xf2, 0xc3];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert!(text.contains("while (1) {"), "{text}");
        let top_test = text.lines().any(|l| l.trim_start().starts_with("while (") && !l.contains("while (1)"));
        assert!(!top_test, "{text}");
        assert!(pos_of(&text, "+ 0x1") < pos_of(&text, "if ("), "the header's statement runs before the test: {text}");
        assert!(pos_of(&text, "if (") < pos_of(&text, "break;"), "{text}");
    }

    /// The test really is first where the header has no statements, and the top
    /// test is then the true form: `while (rcx != 0) { rcx -= 1; }`.
    #[test]
    fn a_loop_tested_at_the_top_stays_a_while() {
        // 0x1000: test %rcx,%rcx; je 0x100a; dec %rcx; jmp 0x1000; ret
        let code = vec![0x48, 0x85, 0xc9, 0x74, 0x05, 0x48, 0xff, 0xc9, 0xeb, 0xf6, 0xc3];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert!(text.lines().any(|l| l.trim_start().starts_with("while (") && !l.contains("while (1)")) || text.contains("for ("), "{text}");
        assert!(!text.contains("do {"), "{text}");
    }

    /// The two right shifts were one text, and a 64-bit product of a 32-bit value
    /// printed so that C multiplies in 32 bits. Each read by its C meaning; the
    /// values come from `oracle/decomp-behaviour`, where each body runs against the
    /// processor.
    #[test]
    fn an_operation_prints_so_that_c_does_it_at_the_width_of_the_machine() {
        let ret = |code: Vec<u8>| return_line(&decomp(code, DecompStyle::Ssa)).replace(".0", "");
        // mov %rdi,%rax; mov %esi,%ecx; sar %cl,%rax; ret
        let sar = ret(vec![0x48, 0x89, 0xf8, 0x89, 0xf1, 0x48, 0xd3, 0xf8, 0xc3]);
        assert!(sar.contains("(int64_t)rdi >> "), "{sar}");
        // ... shr %cl,%rax; ret
        let shr = ret(vec![0x48, 0x89, 0xf8, 0x89, 0xf1, 0x48, 0xd3, 0xe8, 0xc3]);
        assert!(shr.contains("(rdi >> ") && !shr.contains("int64_t"), "{shr}");
        // movslq %edi,%rax; imul $0x66666667,%rax,%rax; sar $0x22,%rax; ret
        let div = ret(vec![0x48, 0x63, 0xc7, 0x48, 0x69, 0xc0, 0x67, 0x66, 0x66, 0x66, 0x48, 0xc1, 0xf8, 0x22, 0xc3]);
        assert!(div.contains("(int64_t)(int32_t)") && div.contains("* 0x66666667"), "{div}");
        // mov %edi,%eax; add $1,%rax; ret: `(uint32_t)rdi + 1` wraps at 32 bits in C.
        let add = ret(vec![0x89, 0xf8, 0x48, 0x83, 0xc0, 0x01, 0xc3]);
        assert!(add.contains("(uint64_t)(uint32_t)"), "{add}");
        // A 32-bit shift's operand stays where the machine computes it.
        // mov %edi,%eax; shl $4,%rax; ret
        let shl = ret(vec![0x89, 0xf8, 0x48, 0xc1, 0xe0, 0x04, 0xc3]);
        assert!(shl.contains("(uint64_t)(uint32_t)"), "{shl}");
        // mov %edi,%eax; imul %esi,%eax; ret: 32-bit in the machine, and under its own
        // cast C may compute it in 32 bits too.
        let mul = ret(vec![0x89, 0xf8, 0x0f, 0xaf, 0xc6, 0xc3]);
        assert!(mul.starts_with("return (uint32_t)(") && !mul.contains("uint64_t"), "{mul}");
        // mov %esi,%eax; mov $0xaaaaaaab,%ecx; imul %rcx,%rax; shr $0x21,%rax; neg %rax; ret:
        // `-(esi / 3)`, with all its high ones.
        let neg = ret(vec![0x89, 0xf0, 0xb9, 0xab, 0xaa, 0xaa, 0xaa, 0x48, 0x0f, 0xaf, 0xc1, 0x48, 0xc1, 0xe8, 0x21, 0x48, 0xf7, 0xd8, 0xc3]);
        assert_eq!(neg, "return (uint64_t)-(uint64_t)((uint32_t)rsi / 0x3);");
    }

    /// What a loop hands to its next round is handed over at once.
    #[test]
    fn what_a_loop_hands_on_is_read_before_it_is_written() {
        // xor r8d,r8d; L: mov rcx,r9; mov r9,r8; inc r8; cmp rdi,r8; jne L; mov rax,rcx; ret
        let text = decomp(vec![0x45, 0x31, 0xc0, 0x4c, 0x89, 0xc9, 0x4d, 0x89, 0xc1, 0x49, 0xff, 0xc0, 0x4c, 0x39, 0xc7, 0x75, 0xf2, 0x48, 0x89, 0xc8, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.windows(2).any(|l| l == ["r9.1 = r8.2;", "r8.2 = r8.3;"]), "{text}");
        // Each of two that change places waits for the other. L: xchg rdx,rsi; dec rdi; jne L; mov rax,rsi; ret
        let text = decomp(vec![0x48, 0x87, 0xf2, 0x48, 0xff, 0xcf, 0x75, 0xf8, 0x48, 0x89, 0xf0, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.windows(3).any(|l| l == ["rdx.2 = rdx.1;", "rdx.1 = rsi.1;", "rsi.1 = rdx.2;"]), "{text}");
    }

    /// `rbp` is a register like any other until the function sets it from `rsp`.
    /// `cmpq $0,0x18(%rbp)` on a heap object printed `local_18`, and a store through
    /// it that nothing here read was removed as a dead local.
    #[test]
    fn rbp_is_a_frame_only_where_the_function_set_it_from_rsp() {
        // mov %rdi,%rbp; mov 0x18(%rbp),%rax; ret
        let text = decomp(vec![0x48, 0x89, 0xfd, 0x48, 0x8b, 0x45, 0x18, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(!text.contains("local_18"), "{text}");
        assert!(text.contains("*(uint64_t*)"), "{text}");
        // The entry value is the caller's, not this function's frame: mov 0x18(%rbp),%rax; ret
        let text = decomp(vec![0x48, 0x8b, 0x45, 0x18, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(!text.contains("local_18"), "{text}");
        // A write through it survives: mov %rsi,0x18(%rbp); ret
        let text = decomp(vec![0x48, 0x89, 0x75, 0x18, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(text.contains("0x18") && text.contains(" = rsi"), "the store was removed: {text}");
        // push %rbp; mov %rsp,%rbp; mov -8(%rbp),%rax; pop %rbp; ret: a frame.
        let text = decomp(vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x45, 0xf8, 0x5d, 0xc3], DecompStyle::Structured).pseudo.join("\n");
        assert!(text.contains("local_neg_8"), "{text}");
        // lea 0x10(%rsp),%rbp, the Windows habit: a frame too.
        let text = decomp(vec![0x48, 0x8d, 0x6c, 0x24, 0x10, 0x48, 0x8b, 0x45, 0xf8, 0xc3], DecompStyle::Structured).pseudo.join("\n");
        assert!(text.contains("local_neg_8"), "{text}");
    }

    /// Conditions printed as comments, read by what the operation lets them say. The
    /// values are in `flags_after_arithmetic_agree_with_the_processor`.
    #[test]
    fn a_condition_after_arithmetic_is_an_expression() {
        let branch = |insn: &[u8], jcc: u8| {
            let mut code = insn.to_vec();
            code.extend([jcc, 0x01, 0xc3, 0xc3]); // jcc +1; ret; ret
            let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n").replace(".0", "");
            text.lines().find(|l| l.trim_start().starts_with("if (")).unwrap_or_else(|| panic!("no if in {text}")).trim().to_string()
        };
        // add %rsi,%rdi; jb: the carry is the sum below what was added to.
        let cond = branch(&[0x48, 0x01, 0xf7], 0x72);
        assert!(cond.contains("rdi.1 < /*u*/ rdi"), "{cond}");
        // bt %rsi,%rdi; jb
        let cond = branch(&[0x48, 0x0f, 0xa3, 0xf7], 0x72);
        assert!(cond.contains("(rdi >> (rsi & 0x3f)) & 0x1") && cond.contains("!= 0x0"), "{cond}");
        // bt $5,%rdi; jae
        let cond = branch(&[0x48, 0x0f, 0xba, 0xe7, 0x05], 0x73);
        assert!(cond.contains("(rdi >> 0x5) & 0x1") && cond.contains("== 0x0"), "{cond}");
        // lock decq (%rdx); jne: what memory held, less one, not a re-read past the store.
        let text = decomp(vec![0xf0, 0x48, 0xff, 0x0a, 0x75, 0x01, 0xc3, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(text.contains("old.1 = *(uint64_t*)rdx"), "{text}");
        assert!(text.contains("__atomic_dec(old.1);"), "{text}");
        assert!(!text.contains("/*cond"), "{text}");
        // Nothing reads the flags: the read folds back into the store.
        let text = decomp(vec![0xf0, 0x48, 0xff, 0x0a, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(!text.contains("old."), "{text}");
        // What the operation does not say stays a mark: inc leaves the carry alone.
        let cond = branch(&[0xff, 0x02], 0x72);
        assert!(cond.contains("/*cond(jb)*/"), "{cond}");
    }

    /// An atomic exchange reads memory in the step it writes it, and says so once: what it
    /// held has a name, and no line reads the address again in its place. The values are
    /// in `vector_and_exchange_forms_agree_with_the_processor`.
    #[test]
    fn an_atomic_exchange_reads_memory_once_and_names_what_it_held() {
        let text = |code: &[u8]| decomp(code.to_vec(), DecompStyle::Ssa).pseudo.join("\n").replace(".0", "");
        // `*(uint32_t*)rdi` anywhere but at the left of the write.
        let reads = |text: &str| text.matches("*(uint32_t*)rdi").count() - text.matches("*(uint32_t*)rdi = ").count();
        // mov %esi,%eax; lock xadd %eax,(%rdi); ret
        let xadd = text(&[0x89, 0xf0, 0xf0, 0x0f, 0xc1, 0x07, 0xc3]);
        assert!(xadd.contains("*(uint32_t*)rdi = __atomic_xadd("), "{xadd}");
        assert_eq!(reads(&xadd), 1, "{xadd}");
        // mov %esi,%eax; xchg %eax,(%rdi); ret: atomic with no prefix.
        let xchg = text(&[0x89, 0xf0, 0x87, 0x07, 0xc3]);
        assert!(xchg.contains("*(uint32_t*)rdi = __atomic_xchg("), "{xchg}");
        assert_eq!(reads(&xchg), 1, "{xchg}");
        // xchg %esi,(%rdi); ret: a store in C, and no plain one in the text.
        let store = text(&[0x87, 0x37, 0xc3]);
        assert!(store.contains("*(uint32_t*)rdi = __atomic_xchg("), "{store}");
        // movl $5,(%rdi); mov $1,%eax; lock xadd %eax,(%rdi); ret: another thread may have
        // written since the store, so 5 is not what the exchange read.
        let after_a_store = text(&[0xc7, 0x07, 0x05, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xf0, 0x0f, 0xc1, 0x07, 0xc3]);
        assert_eq!(reads(&after_a_store), 1, "the read was replaced by the last store: {after_a_store}");
        assert!(!after_a_store.contains("return 0x5"), "{after_a_store}");
    }

    /// The loop every other atomic operation is written as: a value is worked on and
    /// written where memory still holds what it was worked out from, and the loop goes
    /// round again with what memory was found to hold where it does not. mov (%rdi),%eax; 1: mov %eax,%edx; imul
    /// %esi,%edx; lock cmpxchg %edx,(%rdi); jne 1b; mov %eax,%eax; ret
    #[test]
    fn a_compare_and_exchange_loop_reads_as_one() {
        let code = vec![0x8b, 0x07, 0x89, 0xc2, 0x0f, 0xaf, 0xd6, 0xf0, 0x0f, 0xb1, 0x17, 0x75, 0xf5, 0x89, 0xc0, 0xc3];
        let text = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert_eq!(text.matches("__atomic_cmpxchg(").count(), 1, "{text}");
        assert!(text.contains("while (") && text.contains("((uint32_t)rax.2 != (uint32_t)old.2)"), "{text}");
        assert!(!text.contains("asm:") && !text.contains("/*cond"), "{text}");
        // Nothing reads the upper half of `rax`, so nothing says which of two it holds.
        assert!(!text.contains(" ? "), "the choice nobody sees is printed: {text}");
        // mov %rsi,%rax; lock cmpxchg %edx,(%rdi); ret: here the caller does.
        let seen = decomp(vec![0x48, 0x89, 0xf0, 0xf0, 0x0f, 0xb1, 0x17, 0xc3], DecompStyle::Ssa).pseudo.join("\n");
        assert!(seen.contains(" ? "), "{seen}");
    }

    /// `cvtsi2sd xmm0,esi` writes eight bytes of sixteen. Stored whole after it, the other
    /// eight are what the register held; stored or returned as the number, it is the number.
    /// It was printed as the number in both, which stored zeroes over what had been loaded.
    #[test]
    fn a_write_of_one_lane_keeps_the_rest_where_it_is_read() {
        let text = |code: &[u8]| decomp(code.to_vec(), DecompStyle::Ssa).pseudo.join("\n");
        let load = [0x0f, 0x10, 0x07]; // movups xmm0,[rdi]
        let store = [0x0f, 0x11, 0x07, 0xc3]; // movups [rdi],xmm0; ret
        let convert: &[u8] = &[0xf2, 0x0f, 0x2a, 0xc6]; // cvtsi2sd xmm0,esi
        // The instruction, and what is stored: movsd, movss, movq between registers.
        let writes: [(&[u8], &str); 7] = [
            (convert, "__movsd("),
            (&[0xc5, 0xfb, 0x2a, 0xc6], "__movsd("), // vcvtsi2sd xmm0,xmm0,esi
            (&[0xc5, 0xfa, 0x2a, 0xc6], "__movss("), // vcvtsi2ss xmm0,xmm0,esi
            (&[0xf3, 0x0f, 0x51, 0xc2], "__movss("), // sqrtss xmm0,xmm2
            (&[0xf2, 0x0f, 0x10, 0xc2], "__movsd("),
            (&[0xf3, 0x0f, 0x10, 0xc2], "__movss("),
            (&[0xf3, 0x0f, 0x7e, 0xc2], "__movq("),
        ];
        for (insn, merge) in writes {
            let body = text(&[&load, insn, &store].concat());
            assert!(body.contains(merge), "{merge} is not said: {body}");
            // movsd [rdi],xmm0 or movss: only the lane.
            let low = [if merge == "__movss(" { 0xf3 } else { 0xf2 }, 0x0f, 0x11, 0x07, 0xc3];
            let body = text(&[&load, insn, &low].concat());
            assert!(!body.contains("__mov"), "nothing reads the rest: {body}");
        }
        // The register was cleared before it: the number is all of it.
        let body = text(&[&[0x66, 0x0f, 0xef, 0xc0], convert, &store].concat());
        assert!(body.contains("__cvtsi2sd(") && !body.contains("__mov"), "{body}");
        // vxorps xmm1,xmm1,xmm1; vcvtsi2sd xmm0,xmm1,esi: so a compiler writes it with AVX.
        let body = text(&[&[0xc5, 0xf0, 0x57, 0xc9, 0xc5, 0xf3, 0x2a, 0xc6], &store[..]].concat());
        assert!(body.contains("__vcvtsi2sd(") && !body.contains("__mov"), "{body}");
        // Returned: a function that computes a number returns one, whatever is above it.
        let body = text(&[convert, &[0xc3]].concat());
        assert!(body.contains("return __cvtsi2sd(") && !body.contains("__mov") && !body.contains("xmm0"), "{body}");
        // A lane moved between registers is the merge a compiler writes `movsd` for, a `double`
        // it copies with `movaps`: returned, all of it is.
        let body = text(&[0xf2, 0x0f, 0x10, 0xc1, 0xc3]);
        assert!(body.contains("return __movsd("), "{body}");
        // cvtsi2ss xmm0,esi; movq rax,xmm0; ret: an integer, of which the number is half.
        let body = text(&[0xf3, 0x0f, 0x2a, 0xc6, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3]);
        assert!(body.contains("__movss("), "an integer cut to the number in it: {body}");
        // call +0x100; cvtsi2sd xmm0,ebx; movups [rbx],xmm0; ret: what a call left is no value.
        let body = text(&[0xe8, 0, 1, 0, 0, 0xf2, 0x0f, 0x2a, 0xc3, 0x0f, 0x11, 0x03, 0xc3]);
        assert!(body.contains("__cvtsi2sd(") && !body.contains("__mov"), "{body}");
        // unpckhpd xmm0,xmm0; movsd [rdi],xmm0; ret: the half the conversion left alone.
        let body = text(&[&load, convert, &[0x66, 0x0f, 0x15, 0xc0, 0xf2, 0x0f, 0x11, 0x07, 0xc3]].concat());
        assert!(body.contains("__movsd("), "{body}");
        // movdqu xmm0,[rdi]; movhlps xmm1,xmm0; movq rax,xmm1; ret: the upper half of xmm0
        // by way of xmm1, whose own nobody looks at. Stored whole, it is looked at.
        let upper = [0xf3, 0x0f, 0x6f, 0x07, 0x0f, 0x12, 0xc8];
        let body = text(&[&upper[..], &[0x66, 0x48, 0x0f, 0x7e, 0xc8, 0xc3]].concat());
        assert!(body.contains("__movhlps(") && !body.contains("xmm1"), "{body}");
        let body = text(&[&upper[..], &[0x0f, 0x11, 0x0f, 0xc3]].concat());
        assert!(body.contains("__movhlps(xmm1,"), "{body}");
    }

    /// `quality` was the share of instructions lifted, and said 1.0 of a body with a
    /// condition left as a comment.
    #[test]
    fn quality_says_what_the_body_leaves_unsaid() {
        let of = |code: Vec<u8>| {
            let f = decomp(code, DecompStyle::Ssa);
            (f.quality, f.pseudo.join("\n"), f.flags.contains(&"low-coverage"))
        };
        // A complete body: mov %rdi,%rax; ret
        let (q, text, _) = of(vec![0x48, 0x89, 0xf8, 0xc3]);
        assert_eq!(q, 1.0, "{text}");
        // A condition left as a comment: `inc` keeps the carry, and `jb` reads it.
        // incq (%rdx); jb +1; ret; ret
        let (q, text, _) = of(vec![0x48, 0xff, 0x02, 0x72, 0x01, 0xc3, 0xc3]);
        assert!(text.contains("/*cond(jb)*/"), "{text}");
        assert!(q < 1.0, "{q}: {text}");
        // A value left as a comment, and the instruction unlifted: aesenc %xmm1,%xmm0; ret
        let (q, text, _) = of(vec![0x66, 0x0f, 0x38, 0xdc, 0xc1, 0xc3]);
        assert!(q < 1.0, "{q}: {text}");
        // A name read that nothing on the page gives a value: a call clobbers rcx,
        // and the next read of it is the clobbered version. The callee is off the
        // page: one on it that leaves rcx alone, as `call +0` to the `mov` and `ret`
        // here does, keeps it.
        // call +0x100; mov %rcx,%rax; ret
        let (q, text, flagged) = of(vec![0xe8, 0, 1, 0, 0, 0x48, 0x89, 0xc8, 0xc3]);
        // The read says the value is unknown rather than naming a version nothing on the page assigns (D13).
        assert!(text.contains("/*call-clobbered*/"), "{text}");
        assert!(q < 1.0, "{q}: {text}");
        // That is not a matter of coverage: every instruction was lifted.
        assert!(!flagged, "{text}");
        // However many instructions there are, a mark is not diluted away.
        let mut long = [0x48, 0xff, 0xc0].repeat(4000); // inc %rax
        long.extend([0x48, 0xff, 0x02, 0x72, 0x01, 0xc3, 0xc3]);
        let f = decomp_long(long);
        assert!(f.quality < 1.0, "{}", f.quality);
    }

    /// `movb $1,0x8(%rsp)` beside a 64-bit access to the same slot: the local is
    /// declared at the wider one, and a bare name would write all eight bytes.
    #[test]
    fn a_narrow_access_to_a_wider_local_states_its_width() {
        // 48 89 7c 24 08  mov %rdi,0x8(%rsp); c6 44 24 08 01  movb $1,0x8(%rsp);
        // 48 8b 44 24 08  mov 0x8(%rsp),%rax; c3 ret
        let code = vec![0x48, 0x89, 0x7c, 0x24, 0x08, 0xc6, 0x44, 0x24, 0x08, 0x01, 0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
        let f = decomp(code.clone(), DecompStyle::Ssa);
        let text = f.pseudo.join("\n");
        assert!(text.contains("uint64_t local_8;") && text.contains("*(uint8_t*)&local_8 = 0x1;"), "{text}");
        // The `goto` style prints no declarations, so even the full-width access says it.
        let text = decomp(code, DecompStyle::Goto).pseudo.join("\n");
        assert!(text.contains("*(uint64_t*)&local_8 = ") && text.contains("*(uint8_t*)&local_8 = 0x1;"), "{text}");
    }

    /// …and an unlifted instruction that touches no memory does **not** stop
    /// forwarding: the fix above must not cost every function with one `asm`
    /// line its forwarded loads.
    #[test]
    fn an_unlifted_instruction_without_a_memory_operand_is_forwarded_across() {
        // e5813000 str r3, [r1]; e1a02162 ror r2, r2, #2; e5910000 ldr r0, [r1]
        let f = decomp_a32_as(words(&[0xe5813000, 0xe1a02162, 0xe5910000, 0xe12fff1e]), DecompStyle::Ssa);
        assert_eq!(return_line(&f), "return r3;", "{:#?}", f.pseudo);
        // 89 11 mov [rcx], edx; f2 45 0f 38 f0 c8 crc32 r9d, r8b; 8b 01 mov eax, [rcx]
        let f = decomp(vec![0x89, 0x11, 0xf2, 0x45, 0x0f, 0x38, 0xf0, 0xc8, 0x8b, 0x01, 0xc3], DecompStyle::Ssa);
        let ret = return_line(&f);
        assert!(ret.contains("rdx") && !ret.contains("*rcx"), "forwarded: {ret}");
    }

    /// `mov [rsp+8], rcx; crc32 eax, dword ptr [rsp+8]; ret` — the `crc32` is
    /// `asm` and reads the slot. It was no load to dead-store elimination, so
    /// the store went, and `rcx` with it: the function read a stack slot
    /// nothing had written.
    #[test]
    fn a_store_an_unlifted_instruction_may_read_is_kept() {
        // 48 89 4c 24 08 mov [rsp+8], rcx; f2 0f 38 f1 44 24 08 crc32 eax, [rsp+8]; c3 ret
        let f = decomp(vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0xf2, 0x0f, 0x38, 0xf1, 0x44, 0x24, 0x08, 0xc3], DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.trim().ends_with("= rcx;")), "the store stays: {:#?}", f.pseudo);
        assert!(f.signature.contains("rcx"), "{}", f.signature);
    }

    /// `mov edi, 1; mov eax, 60; syscall; ret` — the system call consumes
    /// `rdi`, which nothing on this side of it records: iced lists no such
    /// read. Its reads are unknown, so every definition reaching it stays; the
    /// argument used to be deleted as dead.
    #[test]
    fn an_instruction_that_may_read_any_register_keeps_every_definition() {
        // bf 01 00 00 00 mov edi, 1; b8 3c 00 00 00 mov eax, 60; 0f 05 syscall; c3 ret
        let f = decomp(vec![0xbf, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3], DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.contains("rdi.1 = 0x1;")), "the argument stays: {:#?}", f.pseudo);
        assert!(!f.signature.contains("rcx"), "an unknown read is not a parameter: {}", f.signature);
    }

    /// The shape of every system-call wrapper in a C library (`renameat`,
    /// `kill`, …): `mov eax, NR; syscall; cmp rax, -0x1000; ja error; ret`.
    /// The kernel returns in `rax`, and nothing said so — the test compared the
    /// call number `0x108` with the error range, and the success path returned
    /// it.
    #[test]
    fn a_system_call_wrapper_tests_the_result_not_the_call_number() {
        // b8 08 01 00 00 mov eax, 0x108; 0f 05 syscall; 48 3d 00 f0 ff ff
        // cmp rax, -0x1000; 77 01 ja +1; c3 ret; f7 d8 neg eax; c3 ret (llvm-mc)
        let f = decomp(
            vec![0xb8, 0x08, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x3d, 0x00, 0xf0, 0xff, 0xff, 0x77, 0x01, 0xc3, 0xf7, 0xd8, 0xc3],
            DecompStyle::Ssa,
        );
        let cond = f.pseudo.iter().map(|l| l.trim()).find(|l| l.starts_with("if ")).unwrap_or_else(|| panic!("no `if` in {:#?}", f.pseudo));
        let called = f.pseudo.iter().position(|l| l.trim() == "rax.1 = 0x108;").unwrap_or_else(|| panic!("{:#?}", f.pseudo));
        assert!(!cond.contains("rax.1 "), "the test reads what the kernel returned, not the number: {cond}\n{:#?}", f.pseudo);
        assert!(
            !f.pseudo[called + 1..].iter().any(|l| l.contains("rax.1;") || l.contains("rax.1)")),
            "the call number is not read after the system call: {:#?}",
            f.pseudo
        );
    }

    /// The shape of `clock_getres` in a C library, on Win64's registers: an
    /// indirect call that passes the first two arguments through, a third
    /// argument register the code never touches, and a `syscall` reachable
    /// both before and after the call. The syscall may read any register, so
    /// it keeps every register's phi alive, and the coalescing map then named
    /// `r8.0` — which the padding test read as "is a parameter". The call
    /// printed a third argument, `v3`, that does not exist.
    #[test]
    fn a_register_only_a_bound_read_keeps_alive_is_not_a_call_argument() {
        // 48 83 ec 28 sub rsp,0x28; 48 8b 04 25 00 20 00 00 mov rax,[0x2000];
        // 48 85 c0 test rax,rax; 74 22 je sys; 48 89 54 24 08 mov [rsp+8],rdx;
        // 89 4c 24 04 mov [rsp+4],ecx; ff d0 call rax; 48 63 d0 movsxd rdx,eax;
        // 48 83 fa da cmp rdx,-0x26; 8b 4c 24 04 mov ecx,[rsp+4];
        // 48 8b 54 24 08 mov rdx,[rsp+8]; 74 05 je sys; 48 83 c4 28 add rsp,0x28;
        // c3 ret; sys: b8 e5 00 00 00 mov eax,0xe5; 0f 05 syscall;
        // 48 83 c4 28 add rsp,0x28; c3 ret
        let f = decomp(
            vec![
                0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x22,
                0x48, 0x89, 0x54, 0x24, 0x08, 0x89, 0x4c, 0x24, 0x04, 0xff, 0xd0, 0x48, 0x63, 0xd0, 0x48, 0x83, 0xfa,
                0xda, 0x8b, 0x4c, 0x24, 0x04, 0x48, 0x8b, 0x54, 0x24, 0x08, 0x74, 0x05, 0x48, 0x83, 0xc4, 0x28, 0xc3,
                0xb8, 0xe5, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x83, 0xc4, 0x28, 0xc3,
            ],
            DecompStyle::Ssa,
        );
        let call = f.pseudo.iter().find(|l| l.contains("(*rax")).unwrap_or_else(|| panic!("no call in {:#?}", f.pseudo));
        assert!(call.trim().ends_with("(*rax.1)(/* maybe: rcx, rdx */);"), "the two arguments the code passes, and no third: {call}");
    }

    /// `movsd xmm0,[rsi]; aesenc xmm0,xmm1; movsd [rdi],xmm0` stores what
    /// `aesenc` computed. The fallback invalidated `zmm0`, a name nothing in
    /// the IR reads, and the store took the value loaded before it.
    #[test]
    fn an_unlifted_vector_instruction_replaces_the_register_it_writes() {
        let f = decomp(
            vec![0xf2, 0x0f, 0x10, 0x06, 0x66, 0x0f, 0x38, 0xdc, 0xc1, 0xf2, 0x0f, 0x11, 0x07, 0xc3],
            DecompStyle::Ssa,
        );
        let store = f.pseudo.iter().find(|l| l.contains("*(uint64_t*)rdi")).unwrap_or_else(|| panic!("no store in {:#?}", f.pseudo));
        assert!(!store.contains("rsi") && !store.contains("xmm0.1"), "the store is of the aesenc result: {store}");
    }

    /// `ldr r0, [r1], #4; mov r0, r1; bx lr` returns `r1 + 4` — post-indexing
    /// writes the base back. It returned the old `r1`.
    #[test]
    fn a_post_indexed_load_kept_as_asm_writes_its_base_back() {
        // e4910004 ldr r0, [r1], #4; e1a00001 mov r0, r1
        let f = decomp_a32_as(words(&[0xe4910004, 0xe1a00001, 0xe12fff1e]), DecompStyle::Ssa);
        assert_ne!(return_line(&f), "return r1;", "{:#?}", f.pseudo);
    }

    /// `str r3, [sp, #-8]; push {r4, lr}; ldr r0, [sp]; pop {r4, pc}` returns
    /// `r4`: the `push` overwrote the slot the `str` wrote. With no stores on
    /// the `push`, the load was forwarded the `str`'s `r3`.
    #[test]
    fn a_slot_a_push_overwrites_is_not_forwarded_from_before_it() {
        // e50d3008 str r3, [sp, #-8]; e92d4010 push {r4, lr};
        // e59d0000 ldr r0, [sp]; e8bd8010 pop {r4, pc} (llvm-mc)
        let f = decomp_a32_as(words(&[0xe50d3008, 0xe92d4010, 0xe59d0000, 0xe8bd8010]), DecompStyle::Ssa);
        assert_eq!(return_line(&f), "return r4.0;", "{:#?}", f.pseudo);
    }

    /// `push {r4, lr}; mov r4, #9; pop {r4, lr}; mov r0, r4; bx lr` returns
    /// the `r4` it was called with: a callee-saved register comes back off the
    /// stack as itself. The `pop` used to restore an unknown.
    #[test]
    fn a_register_pushed_and_popped_comes_back_as_itself() {
        // e92d4010 push {r4, lr}; e3a04009 mov r4, #9; e8bd4010 pop {r4, lr};
        // e1a00004 mov r0, r4; e12fff1e bx lr (llvm-mc)
        let f = decomp_a32_as(words(&[0xe92d4010, 0xe3a04009, 0xe8bd4010, 0xe1a00004, 0xe12fff1e]), DecompStyle::Ssa);
        assert_eq!(return_line(&f), "return r4.0;", "{:#?}", f.pseudo);
    }

    /// `mov r0, #5; cmp r1, #0; blne f; bx lr` — when the call is taken `r0`
    /// is its result, so the function does not return 5. And the call's
    /// argument registers keep their definitions alive without becoming
    /// parameters: only `r1` is read by this function.
    #[test]
    fn a_conditional_call_kept_as_asm_clobbers_and_claims_no_parameters() {
        // e3a00005 mov r0, #5; e3510000 cmp r1, #0; 1b000000 blne; e12fff1e bx lr
        let f = decomp_a32_as(words(&[0xe3a00005, 0xe3510000, 0x1b000000, 0xe12fff1e]), DecompStyle::Ssa);
        let ret = return_line(&f);
        assert!(!ret.contains("r0.1") && !ret.contains("0x5"), "r0 is the call's on one path: {ret}");
        assert!(!f.signature.contains("r2") && !f.signature.contains("r3"), "a call's argument reads are not parameters: {}", f.signature);
    }

    /// AArch64: `mov x0, #5; ldr d0, [x1]; ret` returns 5. The load's
    /// transfer register is `d0`; reading its field as a general register
    /// invalidated `x0`.
    #[test]
    fn an_arm64_floating_point_load_leaves_x0_alone() {
        // d28000a0 mov x0, #5; fd400020 ldr d0, [x1]; d65f03c0 ret
        let f = decomp_arm64(words(&[0xd28000a0, 0xfd400020, 0xd65f03c0]));
        assert_eq!(return_line(&f), "return 0x5;", "{:#?}", f.pseudo);
    }

    /// The register a `mov _, #5` defined, if the function still states it.
    fn defined_as_five(f: &PseudoFunction) -> Option<String> {
        f.pseudo.iter().find_map(|l| l.trim().strip_suffix(" = 0x5;").map(str::to_string))
    }

    /// Whether `line` names the SSA variable `var` (`x2.1`) as a whole token —
    /// not `x2.10`, not `x12.1`.
    fn names_var(line: &str, var: &str) -> bool {
        line.match_indices(var).any(|(i, _)| {
            let before = line[..i].chars().next_back();
            let after = line[i + var.len()..].chars().next();
            !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && !after.is_some_and(|c| c.is_ascii_digit())
        })
    }

    /// AArch64 instructions the access table had no row for wrote no register
    /// as far as the IR knew, so the value from before them stayed readable:
    /// each of these returned 5. Every word is llvm-mc's (`-triple=aarch64`).
    #[test]
    fn an_arm64_instruction_outside_the_table_replaces_what_it_writes() {
        let cases: &[(&str, &[u32])] = &[
            // d28000a0 mov x0, #5; d53bd040 mrs x0, tpidr_el0
            ("mrs", &[0xd28000a0, 0xd53bd040]),
            // 9e660000 fmov x0, d0
            ("fmov x0, d0", &[0xd28000a0, 0x9e660000]),
            // 0e0c3c20 mov w0, v1.s[1] (umov)
            ("umov", &[0xd28000a0, 0x0e0c3c20]),
            // d28000a2 mov x2, #5; c8027c83 stxr w2, x3, [x4]; aa0203e0 mov x0, x2
            ("stxr status", &[0xd28000a2, 0xc8027c83, 0xaa0203e0]),
            // d28000a5 mov x5, #5; c805fce6 stlxr w5, x6, [x7]; aa0503e0 mov x0, x5
            ("stlxr status", &[0xd28000a5, 0xc805fce6, 0xaa0503e0]),
            // d28000a1 mov x1, #5; c87f0440 ldxp x0, x1, [x2]; aa0103e0 mov x0, x1
            ("ldxp second register", &[0xd28000a1, 0xc87f0440, 0xaa0103e0]),
        ];
        let mut stale = Vec::new();
        for (what, body) in cases {
            let mut code = body.to_vec();
            code.push(0xd65f03c0); // ret
            let f = decomp_arm64(words(&code));
            let ret = return_line(&f);
            if defined_as_five(&f).is_some_and(|v| names_var(ret, &v)) || ret.contains("0x5") {
                stale.push(format!("{what}: {ret}"));
            }
        }
        assert!(stale.is_empty(), "the value from before the instruction is returned:\n  {}", stale.join("\n  "));
    }

    /// A SIMD structure load post-indexed writes its base back: by the bytes it
    /// transferred for the immediate form, by `Xm` for the register form. The
    /// lift returned the old base for both.
    #[test]
    fn an_arm64_simd_post_indexed_load_writes_its_base_back() {
        // 4cdf7020 ld1 {v0.16b}, [x1], #16; aa0103e0 mov x0, x1; d65f03c0 ret
        let f = decomp_arm64(words(&[0x4cdf7020, 0xaa0103e0, 0xd65f03c0]));
        assert!(return_line(&f).contains("(x1 + 0x10)"), "{:#?}", f.pseudo);
        // 4cc3a840 ld1 {v0.4s, v1.4s}, [x2], x3; aa0203e0 mov x0, x2; d65f03c0 ret
        let f = decomp_arm64(words(&[0x4cc3a840, 0xaa0203e0, 0xd65f03c0]));
        assert!(return_line(&f).contains("(x2 + x3)"), "{:#?}", f.pseudo);
    }

    #[test]
    fn recover_data_refs_names_an_exact_symbol_address_only() {
        use n0xis_contracts::{SymKind, Symbol};
        use n0xis_sources::SymbolProvider;

        struct OneGlobal;
        impl SymbolProvider for OneGlobal {
            fn slot_target(&self, _va: Va) -> Option<Va> {
                None
            }

            fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
                None
            }


            fn symbol_at(&self, va: Va) -> Option<Symbol> {
                // A global spanning [0x4000, 0x4100): answers for any interior
                // address, exactly like a real span-attributing provider.
                (0x4000..0x4100).contains(&va.0).then(|| Symbol {
                    va: Va(0x4000),
                    module: String::new(),
                    name: "crc_table".into(),
                    kind: SymKind::Data,
                })
            }
        }

        // Two constants: the global's exact start, and an interior offset. Each is
        // taken as an ADDRESS (`lea`-shaped `AddrOf(Const)`, `x = &g`) — the only
        // position `collect_const_addrs` now treats as an address, so that a plain
        // integer value is never mistaken for a pointer (see the string-recovery
        // test below). A bare `Assign { value: Const }` would be an integer here.
        let stmt = |dst: &str, v: i128| crate::ssa::SsaStmt {
            va: Va(0x1000),
            stmt: n0xis_arch::MicroStmt::Assign {
                dst: dst.into(),
                value: n0xis_arch::MicroExpr::AddrOf(Box::new(n0xis_arch::MicroExpr::constant(v, 64))),
            },
        };
        let blocks = vec![SsaBlock {
            id: 0,
            start: Va(0x1000),
            end: Va(0x1010),
            terminator: "ret".into(),
            successors: Vec::new(),
            phis: Vec::new(),
            stmts: vec![stmt("a", 0x4000), stmt("b", 0x4040)],
            condition: None,
        }];
        let refs = recover_data_refs(&code_addresses(&[&blocks], true), &OneGlobal);
        // The exact address is named; the interior offset is not (sound — it must
        // not borrow the symbol that starts before it).
        assert_eq!(refs.get(&0x4000).map(String::as_str), Some("&crc_table"));
        assert_eq!(refs.get(&0x4040), None);
    }

    #[test]
    fn string_recovery_resolves_a_pointer_but_never_an_integer_that_collides_with_it() {
        // Defect B: `recover_strings` drives off `collect_const_addrs`, which must
        // collect a constant ONLY where it is used as an ADDRESS. A plain integer
        // whose numeric value happens to equal a real string's address (here the
        // return value `mov $0x3000,%eax; ret`) must render as the integer, not
        // the string; a genuine pointer to that same string (`lea 0x3000(%rip)` →
        // `AddrOf(Const)`) must still resolve to the literal. Assert BOTH — a
        // restriction that made real strings vanish would trade one wrong answer
        // for another (the refusal trap).
        let snap = Snapshot::builder().region(Va(0x3000), b"hello, world\0".to_vec()).build();

        let strings_of = |blocks: &[SsaBlock], source: &Snapshot| {
            let arch = X64::new();
            let ctx = Ctx::new(source, &arch).with_string_ends(&crate::StringEnds::Nul);
            recover_strings(&code_addresses(&[blocks], true), &LiteralReader { ctx: &ctx })
        };

        let block = |value: n0xis_arch::MicroExpr| {
            vec![SsaBlock {
                id: 0,
                start: Va(0x1000),
                end: Va(0x1010),
                terminator: "ret".into(),
                successors: Vec::new(),
                phis: Vec::new(),
                stmts: vec![crate::ssa::SsaStmt { va: Va(0x1000), stmt: n0xis_arch::MicroStmt::Return(Some(value)) }],
                condition: None,
            }]
        };

        // (a) The integer 0x3000 returned as a value — NOT an address. It must not
        // be mistaken for the string at 0x3000.
        let int_blocks = block(n0xis_arch::MicroExpr::constant(0x3000, 64));
        let int_strings = strings_of(&int_blocks, &snap);
        assert_eq!(int_strings.get(&0x3000), None, "an integer return value must not resolve to a string");

        // (b) A genuine pointer to the string (`AddrOf(Const)`) still resolves.
        let ptr_blocks = block(n0xis_arch::MicroExpr::AddrOf(Box::new(n0xis_arch::MicroExpr::constant(0x3000, 64))));
        let ptr_strings = strings_of(&ptr_blocks, &snap);
        assert_eq!(ptr_strings.get(&0x3000).map(String::as_str), Some("\"hello, world\""), "a real string reference must still resolve");
    }

    #[test]
    fn read_c_string_recovers_a_real_string_and_rejects_non_strings() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"hi %s\n\0"); // 0x3000: a genuine string (len 6)
        bytes.extend_from_slice(b"abc\x01d\0"); // 0x3007: long enough, but a control byte inside
        bytes.extend_from_slice(b"ab\0"); // 0x300d: too short (< MIN_STRING_LEN)
        bytes.extend_from_slice(b"no terminator within this window"); // 0x3010: never NUL
        let snap = Snapshot::builder().region(Va(0x3000), bytes).build();

        // A clean string is recovered, escaped and quoted.
        assert_eq!(read_c_string(&snap, 0x3000), Some("\"hi %s\\n\"".to_string()));
        // A control byte inside a long-enough run → not a string.
        assert_eq!(read_c_string(&snap, 0x3007), None);
        // Below the minimum length → ignored as a likely coincidence.
        assert_eq!(read_c_string(&snap, 0x300d), None);
        // No terminator before the buffer ends → treated as data, not a string.
        assert_eq!(read_c_string(&snap, 0x3010), None);
        // An unmapped address simply yields nothing.
        assert_eq!(read_c_string(&snap, 0x9999), None);
    }

    /// Planted bytes for the two literals only a C string was read as before:
    /// a runtime string object at 0x2008 (type pointer, count, text, NUL unit)
    /// and a wide literal at 0x2100, with near misses of each beside them, a C
    /// string at 0x2200, and `code` at 0x1000.
    fn planted_literals(code: Vec<u8>) -> (Snapshot, crate::StringObjects) {
        fn wide(text: &str) -> Vec<u8> {
            text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
        }
        fn object(type_pointer: u64, count: i32, text: &str) -> Vec<u8> {
            let mut b = type_pointer.to_le_bytes().to_vec();
            b.extend(count.to_le_bytes());
            b.extend(wide(text));
            b
        }
        let mut data = vec![0u8; 0x400];
        let mut put = |at: usize, bytes: Vec<u8>| data[at..at + bytes.len()].copy_from_slice(&bytes);
        put(0x008, object(0x2000, 12, "PLANTED_TEXT"));
        put(0x040, object(0x2000, 13, "PLANTED_TEXT")); // the count is not the text's length
        put(0x080, object(0x9000, 12, "PLANTED_TEXT")); // the type pointer is not into the image
        put(0x0c0, object(0x2000, 8, "Bad\u{1}Unit")); // a control unit in the text
        put(0x100, wide("PlantedWide"));
        put(0x140, wide("Bad\u{1}Unit")); // a control unit inside
        put(0x180, wide("abc")); // shorter than MIN_STRING_LEN
        put(0x1c1, wide("PlantedWide")); // at an odd address
        put(0x200, b"PlantedNarrow\0".to_vec());
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), data).build();
        (snap, crate::StringObjects { image: vec![(Va(0x1000), 0x1400)] })
    }

    /// The `return` line of `lea rax, [rip+target]; ret` decompiled on the planted
    /// bytes, on an image that ends its strings as `ends` says.
    fn returned_address(target: u64, ends: &crate::StringEnds) -> String {
        let disp = i32::try_from(target as i64 - 0x1007).unwrap();
        let mut code = vec![0x48, 0x8d, 0x05];
        code.extend(disp.to_le_bytes());
        code.push(0xc3);
        let (snap, _) = planted_literals(code);
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch).with_string_ends(ends);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let f = DecompPass
            .run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .unwrap();
        return_line(&f).to_string()
    }

    /// D2: a NativeAOT program's code takes the address of the runtime's string
    /// object, 12 bytes before its text, and that printed as `(void*)0x…` where the
    /// object holds a whole literal; a wide literal printed as a number on every
    /// image. Each now prints as its text, the object with its address beside it.
    #[test]
    fn a_string_object_and_a_wide_literal_print_as_their_text() {
        let (_, objects) = planted_literals(vec![0xc3]);
        let object = returned_address(0x2008, &crate::StringEnds::Objects(objects));
        assert!(object.contains("\"PLANTED_TEXT\" /* string object 0x2008 */"), "{object}");
        let wide = returned_address(0x2100, &crate::StringEnds::Nul);
        assert!(wide.contains("L\"PlantedWide\""), "{wide}");
        // An image whose runtime keeps no string objects reads none.
        let no_objects = returned_address(0x2008, &crate::StringEnds::Nul);
        assert!(no_objects.contains("0x2008") && !no_objects.contains("PLANTED_TEXT"), "{no_objects}");
    }

    /// Nothing changes where the bytes are not a whole literal of either kind.
    #[test]
    fn a_near_miss_of_either_literal_stays_a_number() {
        let (snap, objects) = planted_literals(vec![0xc3]);
        let runtime = crate::StringEnds::Objects(objects);
        for (va, why) in [
            (0x2040, "an object whose count is not its text's length"),
            (0x2080, "an object whose type pointer is not into the image"),
            (0x20c0, "an object whose text has a control unit inside"),
        ] {
            assert_eq!(read_literal(&snap, va, &runtime), None, "{why}");
        }
        for (va, why) in [
            (0x2140, "a wide string with a control unit inside"),
            (0x2180, "a wide string shorter than MIN_STRING_LEN"),
            (0x21c1, "a wide string at an odd address"),
        ] {
            assert_eq!(read_literal(&snap, va, &crate::StringEnds::Nul), None, "{why}");
        }
        assert_eq!(read_literal(&snap, 0x2008, &runtime).as_deref(), Some("\"PLANTED_TEXT\" /* string object 0x2008 */"));
        assert_eq!(read_literal(&snap, 0x2100, &crate::StringEnds::Nul).as_deref(), Some("L\"PlantedWide\""));
    }

    /// Where a length the code holds cuts the image's strings, text is not read
    /// to the NUL after it: on a NativeAOT image a copy of span data printed as
    /// a wide literal running past what the code read, and on an image rustc
    /// built a literal runs on into the next. The runtime's string objects, whose
    /// text is counted, still print.
    #[test]
    fn text_a_length_cuts_is_not_read_to_a_nul() {
        let (snap, objects) = planted_literals(vec![0xc3]);
        let runtime = crate::StringEnds::Objects(objects);
        for (ends, name) in [(&crate::StringEnds::Length(Default::default()), "cut by a length"), (&runtime, "a runtime's string objects")] {
            assert_eq!(read_literal(&snap, 0x2200, ends), None, "a C string on an image whose strings are {name}");
            assert_eq!(read_literal(&snap, 0x2100, ends), None, "a wide string on an image whose strings are {name}");
        }
        let narrow = returned_address(0x2200, &crate::StringEnds::Length(Default::default()));
        assert!(narrow.contains("0x2200") && !narrow.contains("PlantedNarrow"), "{narrow}");
        assert_eq!(read_literal(&snap, 0x2008, &runtime).as_deref(), Some("\"PLANTED_TEXT\" /* string object 0x2008 */"));
        for ends in [&crate::StringEnds::Nul, &crate::StringEnds::NotRead] {
            assert_eq!(read_literal(&snap, 0x2200, ends).as_deref(), Some("\"PlantedNarrow\""));
        }
    }

    /// The image's references are a read of all its code, asked for only where the
    /// bytes could start a literal. Any constant in an address asked for them, so a
    /// function that prints no literal cost seconds on a large image: a small
    /// number, a wide string, text shorter than a literal, an address nothing holds.
    #[test]
    fn lengths_are_read_only_where_a_literal_could_start() {
        let (snap, _) = planted_literals(vec![0xc3]);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ends = {
            let asked = std::sync::Arc::clone(&asked);
            crate::StringEnds::Length(std::sync::Arc::new(crate::StatedLengths::when_asked(move || {
                asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                [(0x2200, 7, crate::CutKind::CodePair, 0x1000)].into_iter().collect()
            })))
        };
        for (va, why) in [(0x8, "a field's offset"), (0x2100, "a wide string"), (0x220b, "two characters and a NUL"), (0x9000, "nothing is mapped there")] {
            assert_eq!(read_literal(&snap, va, &ends), None, "{why}");
            assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 0, "the image's references were read for {va:#x}, where no literal starts: {why}");
        }
        assert_eq!(read_literal(&snap, 0x2200, &ends).as_deref(), Some("\"Planted\""));
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1, "and are read where one does");
    }

    /// The references `strings` cuts by, as the decompiler is handed them.
    fn stated(refs: &[(u64, u64)]) -> crate::StringEnds {
        let by = crate::CutBy { kind: crate::CutKind::CodePair, at: Va(0x1000) };
        crate::StringEnds::Length(std::sync::Arc::new(crate::StatedLengths::read(crate::LiteralRefs(refs.iter().map(|&r| (r, by)).collect()))))
    }

    /// `code` at 0x1000 of a method of `Widget`, whose vtable is known and whose user named
    /// the field at 0x10.
    fn method_of_widget(code: &[u8]) -> String {
        let (snap, arch) = (Snapshot::builder().region(Va(0x1000), code.to_vec()).build(), X64::new());
        let classes = std::sync::Arc::new(HashMap::from([(0x9000u64, "Widget".to_string())]));
        let ctx = Ctx::new(&snap, &arch).with_vtables(&classes, crate::VtableSlots { pointer_size: 8, code_pointers: crate::CodePointers::Address });
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let fields = std::collections::BTreeMap::from([(0x10, "count".to_string())]);
        let input = DecompInput {
            cfg,
            style: DecompStyle::Ssa,
            explain: false,
            strip_block_labels: false,
            var_names: Default::default(),
            var_types: HashMap::from([("rcx".to_string(), "Widget *".to_string())]),
            struct_defs: HashMap::from([("Widget".to_string(), fields)]),
        };
        DecompPass.run(&ctx, input).unwrap().pseudo.join("\n")
    }

    /// `v11->vftable = (uint8_t)rax`: a byte stored through a register that had held
    /// `this`, long after it held something else. The fields were `rcx`'s, whatever `rcx`
    /// held; they are the object's.
    #[test]
    fn a_register_written_again_has_no_field_of_this() {
        // mov rax,[rcx]; mov edx,[rcx+0x10]; mov rcx,[rdx+8]; mov [rcx],rax; mov [rcx+0x10],edx; ret
        let code = [0x48, 0x8b, 0x01, 0x8b, 0x51, 0x10, 0x48, 0x8b, 0x4a, 0x08, 0x48, 0x89, 0x01, 0x89, 0x51, 0x10, 0xc3];
        let text = method_of_widget(&code);
        assert_eq!((text.matches("->vftable").count(), text.matches("->count").count()), (1, 1), "one read of each through `this`, and two writes to another object: {text}");
        // mov r8,rcx; mov ecx,1; mov eax,[r8+0x10]; ret
        let copied = method_of_widget(&[0x49, 0x89, 0xc8, 0xb9, 1, 0, 0, 0, 0x41, 0x8b, 0x40, 0x10, 0xc3]);
        assert!(copied.contains("->count"), "a copy of `this` holds the object too: {copied}");
    }

    /// The vtable pointer is a pointer: a byte at the object's start is not it.
    #[test]
    fn a_narrow_access_is_not_to_the_vtable_pointer() {
        // mov byte [rcx],1; ret
        let text = method_of_widget(&[0xc6, 0x01, 0x01, 0xc3]);
        assert!(text.contains("*(uint8_t*)") && !text.contains("vftable"), "a byte written as a pointer: {text}");
        // mov [rcx],rdx; ret
        let text = method_of_widget(&[0x48, 0x89, 0x11, 0xc3]);
        assert!(text.contains("->vftable = "), "{text}");
    }

    /// An image that states what a test gives it: whether its numbers can be addresses,
    /// the words its loader writes, and the memory no one may.
    struct Stated {
        fixed: bool,
        written: Vec<u64>,
        constant: std::ops::Range<u64>,
        bytes: Snapshot,
    }

    impl n0xis_sources::StatedImage for Stated {
        fn runs_where_stated(&self) -> bool {
            self.fixed
        }
        fn loader_writes(&self, va: Va, len: u64) -> Option<bool> {
            Some(self.written.iter().any(|&w| w < va.0 + len && va.0 < w + 8))
        }
        fn constant_bytes(&self, va: Va, len: usize) -> Option<Vec<u8>> {
            let kept = self.constant.contains(&va.0) && va.0 + len as u64 <= self.constant.end;
            (kept && self.loader_writes(va, len as u64) == Some(false)).then(|| n0xis_sources::MemorySource::read(&self.bytes, va, len).ok())?
        }
    }

    /// The text of `code` at 0x1000 beside `data` at `at`, in an image as `image` makes it
    /// of those bytes, its literals ended as `ends` says; without one, by the bytes alone.
    fn text_beside(code: &[u8], at: u64, data: &[u8], ends: &crate::StringEnds, image: Option<fn(Snapshot) -> Stated>) -> String {
        let bytes = || Snapshot::builder().region(Va(0x1000), code.to_vec()).region(Va(at), data.to_vec()).build();
        let (snap, arch) = (bytes(), X64::new());
        let stated = image.map(|of| of(bytes()));
        let mut ctx = Ctx::new(&snap, &arch).with_string_ends(ends);
        if let Some(stated) = &stated {
            ctx = ctx.with_image(stated);
        }
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).unwrap().pseudo.join("\n")
    }

    /// `lea reg, [rip + to]` at `at`, the register as the byte that names it.
    fn lea(at: u64, reg: u8, to: u64) -> Vec<u8> {
        let mut code = vec![0x48, 0x8d, reg << 3 | 5];
        code.extend(i32::try_from(to as i64 - at as i64 - 7).unwrap().to_le_bytes());
        code
    }

    /// An image that may load anywhere is based at 0, so a field at 0xbe8 is also the
    /// address of whatever is mapped there: `*(rdi + 0xbe8)` printed as `rdi + "..."`.
    /// Its code forms an address from where it runs, and a displacement never is one.
    #[test]
    fn an_offset_is_no_address_in_an_image_that_loads_anywhere() {
        let anywhere = |bytes| Stated { fixed: false, written: vec![], constant: 0..0, bytes };
        let fixed = |bytes| Stated { fixed: true, written: vec![], constant: 0..0, bytes };
        // mov rax, [rdi+rsi*8+0xbe8]; ret
        let table = [0x48, 0x8b, 0x84, 0xf7, 0xe8, 0x0b, 0x00, 0x00, 0xc3];
        let of = |image| text_beside(&table, 0xbe8, b"a note of some library\0", &crate::StringEnds::Nul, image);
        assert!(of(None).contains("\"a note"), "what the bytes alone say, so that the image is what decides: {}", of(None));
        assert!(of(Some(fixed)).contains("\"a note"), "a fixed image states its tables so: {}", of(Some(fixed)));
        let text = of(Some(anywhere));
        assert!(text.contains("0xbe8") && !text.contains("a note"), "a displacement printed as text: {text}");
        // lea rax, [rip+0x2000]; ret
        let formed = [lea(0x1000, 0, 0x2000), vec![0xc3]].concat();
        let text = text_beside(&formed, 0x2000, b"a real literal\0", &crate::StringEnds::Nul, Some(anywhere));
        assert!(text.contains("\"a real literal\""), "{text}");
    }

    /// A table of `(pointer, length)` pairs printed as `">x9C"`: the file's bytes of a
    /// pointer the loader relocates, four of them printable.
    #[test]
    fn a_word_the_loader_writes_is_no_text() {
        let code = [lea(0x1000, 0, 0x2000), vec![0xc3]].concat();
        let of = |image| text_beside(&code, 0x2000, b">x9C\x01\0\0\0", &crate::StringEnds::Nul, Some(image));
        let nul = |image| text_beside(&code, 0x2000, b">x9C\0\0\0\0", &crate::StringEnds::Nul, Some(image));
        let written = |bytes| Stated { fixed: true, written: vec![0x2000], constant: 0..0, bytes };
        let plain = |bytes| Stated { fixed: true, written: vec![], constant: 0..0, bytes };
        assert!(!of(plain).contains("\">x9C"), "not a literal to begin with");
        assert!(nul(plain).contains("\">x9C\""), "text, where nothing writes it: {}", nul(plain));
        assert!(!nul(written).contains("\">x9C"), "a pointer printed as text: {}", nul(written));
    }

    /// A constant read as floating point printed as its address: `xmm0 > *(uint64_t*)(0x...)`.
    /// It prints as its value where an operation reads it as that, in bytes that cannot
    /// change, and as its address everywhere else.
    #[test]
    fn a_constant_read_as_floating_point_prints_as_its_value() {
        // `op` with a 32-bit displacement last, reading `to` from 0x1000 on.
        let reads = |op: &[u8], to: u64| [op, &(to as i32 - 0x1000 - op.len() as i32 - 4).to_le_bytes()].concat();
        let constant = |bytes| Stated { fixed: false, written: vec![], constant: 0x2000..0x2040, bytes };
        let changes = |bytes| Stated { fixed: false, written: vec![], constant: 0..0, bytes };
        let of = |code: Vec<u8>, data: &[u8], image: fn(Snapshot) -> Stated| text_beside(&code, 0x2000, data, &crate::StringEnds::Nul, Some(image));
        let tenth = 0.1f64.to_le_bytes();
        let address = "0x2000";
        // mulsd xmm0, [rip+x]; ret
        let text = of([reads(&[0xf2, 0x0f, 0x59, 0x05], 0x2000), vec![0xc3]].concat(), &tenth, constant);
        assert!(text.contains("__mulsd(xmm0, 0.1)"), "{text}");
        let text = of([reads(&[0xf2, 0x0f, 0x59, 0x05], 0x2000), vec![0xc3]].concat(), &tenth, changes);
        assert!(text.contains(address) && !text.contains("0.1"), "the program may write these bytes: {text}");
        // mulss xmm0, [rip+x]; ret
        let text = of([reads(&[0xf3, 0x0f, 0x59, 0x05], 0x2000), vec![0xc3]].concat(), &0.1f32.to_le_bytes(), constant);
        assert!(text.contains("__mulss(xmm0, 0.1f)"), "{text}");
        // movsd xmm1, [rip+x]; mulsd xmm0, xmm1; mulsd xmm0, xmm1; ret
        let text = of([reads(&[0xf2, 0x0f, 0x10, 0x0d], 0x2000), vec![0xf2, 0x0f, 0x59, 0xc1, 0xf2, 0x0f, 0x59, 0xc1, 0xc3]].concat(), &tenth, constant);
        assert!(text.contains("0.1") && !text.contains(address), "a copy the operations read: {text}");
        // ucomisd xmm0, [rip+x]; seta al; ret
        let text = of([reads(&[0x66, 0x0f, 0x2e, 0x05], 0x2000), vec![0x0f, 0x97, 0xc0, 0xc3]].concat(), &255f64.to_le_bytes(), constant);
        assert!(text.contains("(xmm0 > 255.0)"), "{text}");
        // mov rax, [rip+x]; ret
        let text = of([reads(&[0x48, 0x8b, 0x05], 0x2000), vec![0xc3]].concat(), &tenth, constant);
        assert!(text.contains(address) && !text.contains("0.1"), "read as an integer: {text}");
        // movsd xmm1, [rip+x]; movsd [rdi], xmm1; ret
        let text = of([reads(&[0xf2, 0x0f, 0x10, 0x0d], 0x2000), vec![0xf2, 0x0f, 0x11, 0x0f, 0xc3]].concat(), &tenth, constant);
        assert!(text.contains(address) && !text.contains("0.1"), "eight bytes copied, which nothing reads as a number: {text}");
        // cvtps2pd xmm0, [rip+x]; ret
        let text = of([reads(&[0x0f, 0x5a, 0x05], 0x2000), vec![0xc3]].concat(), &tenth, constant);
        assert!(text.contains(address) && !text.contains("0.1"), "two floats, not a double: {text}");
        // mov eax, 0x3f800000; movd xmm1, eax; mulss xmm0, xmm1; ret
        let text = of(vec![0xb8, 0x00, 0x00, 0x80, 0x3f, 0x66, 0x0f, 0x6e, 0xc8, 0xf3, 0x0f, 0x59, 0xc1, 0xc3], &tenth, constant);
        assert!(text.contains("1.0f") && !text.contains("0x3f800000"), "a number built in a general register: {text}");
    }

    /// `"\xef\xbc\x9afunc"`: C takes every hexadecimal digit after `\x`, so the `f` was
    /// read into the byte before it.
    #[test]
    fn an_escape_ends_before_the_character_after_it() {
        for (bytes, text) in [
            (&b"\xef\xbc\x9afunc"[..], "\"\u{ff1a}func\""),
            (b"\x9afunc", r#""\232func""#),
            (b"\x019", r#""\0019""#),
            (b"\xd0", r#""\320""#),
            ("a\u{202e}b\u{200b}".as_bytes(), r#""a\342\200\256b\342\200\213""#),
            (b"what??=", r#""what?\?=""#),
            (b"\"\\\t\n\r", r#""\"\\\t\n\r""#),
        ] {
            assert_eq!(c_literal(bytes), text, "{bytes:x?}");
        }
    }

    /// The compiler's own word on it: every pair of bytes, and each pair between two
    /// digits, printed as a literal and compiled, is those bytes.
    #[cfg(all(feature = "oracle", target_os = "linux"))]
    #[test]
    fn a_c_compiler_reads_a_printed_literal_back_to_its_bytes() {
        let cases: Vec<Vec<u8>> = (1..=255u8)
            .flat_map(|a| (1..=255u8).map(move |b| vec![a, b]))
            .flat_map(|pair| [pair.clone(), [&b"f"[..], &pair, b"0"].concat()])
            .collect();
        let dir = std::env::temp_dir().join(format!("n0x-literals-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (source, object) = (dir.join("a.c"), dir.join("a"));
        let mut text = String::from("#include <stdio.h>\nstatic const struct { int size; const char *text; } all[] = {\n");
        for c in &cases {
            let lit = c_literal(c);
            text.push_str(&format!("{{ sizeof({lit}), {lit} }},\n"));
        }
        text.push_str("};\nint main(void) { for (unsigned i = 0; i < sizeof all / sizeof *all; i++) fwrite(all[i].text, 1, all[i].size, stdout); return 0; }\n");
        std::fs::write(&source, text).unwrap();
        // The older standards read trigraphs; gcc's own dialect does not.
        for standard in ["-std=c99", "-std=gnu11"] {
            let built = std::process::Command::new("gcc").args([standard, "-w", "-O0", "-o"]).args([&object, &source]).status().expect("gcc");
            assert!(built.success(), "{standard}: the printed literals do not compile");
            let out = std::process::Command::new(&object).output().unwrap().stdout;
            let mut at = 0;
            for c in &cases {
                let read = &out[at..at + c.len() + 1];
                assert_eq!((&read[..c.len()], read[c.len()]), (&c[..], 0), "{standard}: {} is read as other bytes", c_literal(c));
                at += c.len() + 1;
            }
            assert_eq!(at, out.len(), "{standard}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A message in another script printed as its address, and a `printf` format with one
    /// such character in it as escapes.
    #[test]
    fn a_literal_past_ascii_prints_as_its_text() {
        let taken = [lea(0x1000, 0, 0x2000), vec![0xc3]].concat();
        let of = |data: &[u8]| text_beside(&taken, 0x2000, data, &crate::StringEnds::Nul, None);
        let word = "=== \u{6d4b}\u{8bd5} ===";
        assert!(of(format!("{word}\0").as_bytes()).contains(&format!("return \"{word}\"")), "text past ASCII: {}", of(format!("{word}\0").as_bytes()));
        // One byte short of a character, and a character no text carries.
        assert!(!of(b"abcd\xe6\xb5\0").contains("abcd"), "one byte short of a character: {}", of(b"abcd\xe6\xb5\0"));
        assert!(!of("abcd\u{e000}\0".as_bytes()).contains("abcd"), "a character no text carries: {}", of("abcd\u{e000}\0".as_bytes()));
        // By its length, whose first four bytes end inside a character.
        let ends = stated(&[(0x2000, 9)]);
        let text = text_beside(&taken, 0x2000, "ab\u{6d4b}\u{8bd5}!next".as_bytes(), &ends, None);
        assert!(text.contains("\"ab\u{6d4b}\u{8bd5}!\""), "{text}");
    }

    /// `"id"` printed as its address. The longer minimum keeps a number that reads as text
    /// from being called text, and code does not take the address of a number it reads.
    #[test]
    fn a_short_literal_prints_where_its_address_is_taken_in_constant_bytes() {
        let constant = |bytes| Stated { fixed: false, written: vec![], constant: 0x2000..0x2040, bytes };
        let changes = |bytes| Stated { fixed: false, written: vec![], constant: 0..0, bytes };
        let taken = [lea(0x1000, 0, 0x2000), vec![0xc3]].concat();
        let of = |data: &[u8], image| text_beside(&taken, 0x2000, data, &crate::StringEnds::Nul, Some(image));
        assert!(of(b"id\0", constant).contains("return \"id\""), "{}", of(b"id\0", constant));
        assert!(of(b"%s!\0", constant).contains("return \"%s!\""), "{}", of(b"%s!\0", constant));
        assert!(!of(b"id\0", changes).contains("\"id\""), "bytes the program may write: {}", of(b"id\0", changes));
        assert!(!of(b"2\0\0\0", constant).contains("\"2\""), "the number 50: {}", of(b"2\0\0\0", constant));
        // mov eax, [rip+0x2000]; ret
        let read = [&[0x8b, 0x05][..], &(0x2000i32 - 0x1006).to_le_bytes(), &[0xc3]].concat();
        let text = text_beside(&read, 0x2000, b"id\0\0", &crate::StringEnds::Nul, Some(constant));
        assert!(!text.contains("\"id\""), "a number read where it lies: {text}");
    }

    /// A mask of the sign bit alone is what C calls `fabs` and `-`, and to C the bits of a
    /// number are an integer: `xmm0 & ...` in a comparison compared them as one.
    #[test]
    fn the_sign_taken_off_a_number_is_said_as_c_says_it() {
        let constant = |bytes| Stated { fixed: false, written: vec![], constant: 0x2000..0x2050, bytes };
        let masks: Vec<u8> = [[!(1u64 << 63); 2], [1 << 63; 2], [0x7fff_ffff_7fff_ffff; 2], [0x8000_0000_8000_0000; 2], [0xff; 2]].iter().flatten().flat_map(|m| m.to_le_bytes()).collect();
        let of = |code: &str| {
            let code: Vec<u8> = (0..code.len()).step_by(2).map(|i| u8::from_str_radix(&code[i..i + 2], 16).unwrap()).collect();
            text_beside(&code, 0x2000, &masks, &crate::StringEnds::Nul, Some(constant))
        };
        for (code, says) in [
            // andpd xmm0,[0x2000]; xor eax,eax; comisd xmm1,xmm0; seta al; ret
            ("660f5405f80f000031c0660f2fc80f97c0c3", &["(double xmm0, double xmm1)", "(xmm1 > fabs(xmm0))"][..]),
            // xorps xmm0,[0x2030]; movss [rdi+4],xmm0; ret
            ("0f570529100000f30f114704c3", &["(float xmm0", " = -xmm0;"]),
            // xor eax,eax; movq xmm1,rcx; comisd xmm0,xmm1; seta al; ret
            ("31c066480f6ec9660f2fc10f97c0c3", &["(xmm0 > __double_bits(/*from caller*/rcx.0))"]),
            // andpd xmm0,[0x2040]; and the comparison: the lowest byte of the number.
            ("660f54053810000031c0660f2fc80f97c0c3", &["(xmm1 > __double_bits((xmm0 & *(__m128*)(0x2040))))"]),
            // andps xmm0,[0x2020]; andps xmm1,[0x2030]; orps xmm0,xmm1; ret: `copysignf(x, y)`.
            ("0f5405191000000f540d221000000f56c1c3", &["float sub_1000(float xmm0, float xmm1)", "return __float_bits(("]),
            // `if (n) x = y < x ? x + x : y;` by a mask, into the register the parameter is in.
            ("85c974180f28d1f30fc2d0010f28da0f55d9f30f58c00f54c20f56c3c3", &["(float xmm0, float xmm1", "xmm0 = __float_bits(("]),
        ] {
            let text = of(code);
            for line in says {
                assert!(text.contains(line), "`{line}` is not in\n{text}");
            }
        }
    }

    #[test]
    fn a_way_out_written_twice_has_its_label_once() {
        let lines = ["    // block_3: 0x1010", "    return v1;", "        // block_3: 0x1010", "        return v1;", "    goto block_3;", "    // block_4: 0x1020"];
        let said = strip_unreferenced_block_labels(lines.map(String::from).to_vec());
        assert_eq!(said, ["    block_3:    // 0x1010", "    return v1;", "        return v1;", "    goto block_3;"]);
    }

    /// One name for a register that holds an integer and then the bits of a `double` is an
    /// integer to C, and what is returned of it says that its bits are the number.
    #[test]
    fn a_name_that_holds_an_integer_somewhere_is_no_number() {
        // mov rax,rdi; shr rax,2; test dil,1; jne 1; bts rax,63; jmp 2; 1: mov [rsi],rax; 2: movq xmm0,rax; ret
        let code = "4889f848c1e80240f6c7017507480fbae83feb0348890666480f6ec0c3";
        let code: Vec<u8> = (0..code.len()).step_by(2).map(|i| u8::from_str_radix(&code[i..i + 2], 16).unwrap()).collect();
        let text = text_beside(&code, 0x2000, &[], &crate::StringEnds::Nul, None);
        for line in ["double sub_1000(", "v1 = (rdi.0 >> 0x2);", "v1 = (v1 | 0x8000000000000000);", "return __double_bits(v1);"] {
            assert!(text.contains(line), "`{line}` is not in\n{text}");
        }
    }

    /// Rust lays literals side by side, so the end of one is the start of the next, and a
    /// loop that stops at the end of a literal printed its neighbour. Where the body also
    /// takes the start, that address is the neighbour only if the body holds the
    /// neighbour's length too, beside the address or not: compilers load the length first
    /// and the address after it, or in another block.
    #[test]
    fn the_end_of_a_literal_is_not_the_literal_after_it() {
        let ends = stated(&[(0x2000, 8), (0x2008, 10)]);
        let data = b"in orderneighbour!";
        let two = [lea(0x1000, 1, 0x2000), lea(0x1007, 2, 0x2008)].concat();
        // mov [rdi], rcx; mov [rsi], rdx; ret
        let kept = [&two[..], &[0x48, 0x89, 0x0f, 0x48, 0x89, 0x16, 0xc3]].concat();
        let text = text_beside(&kept, 0x2000, data, &ends, None);
        assert!(text.contains("\"in order\""), "{text}");
        assert!(text.contains("0x2008") && !text.contains("neighbour"), "an end pointer printed as the text after it: {text}");
        // mov [rdi], rcx; mov [rsi], rdx; mov qword [rsi+8], 10; ret
        let paired = [&two[..], &[0x48, 0x89, 0x0f, 0x48, 0x89, 0x16, 0x48, 0xc7, 0x46, 0x08, 10, 0, 0, 0, 0xc3]].concat();
        // The same, the length by way of eax and before the addresses.
        let before = [&[0xb8, 10, 0, 0, 0][..], &lea(0x1005, 1, 0x2000), &lea(0x100c, 2, 0x2008), &[0x48, 0x89, 0x0f, 0x48, 0x89, 0x16, 0x48, 0x89, 0x46, 0x08, 0xc3]].concat();
        for code in [paired, before] {
            let text = text_beside(&code, 0x2000, data, &ends, None);
            assert!(text.contains("\"neighbour!\""), "the body gives it its own length: {text}");
        }
        // lea rax, [rip+0x2008]; ret: no start in sight, and nothing says it is an end.
        let alone = [lea(0x1000, 0, 0x2008), vec![0xc3]].concat();
        let text = text_beside(&alone, 0x2000, data, &ends, None);
        assert!(text.contains("\"neighbour!\""), "{text}");
    }

    /// On an image rustc built a literal prints as exactly the bytes the image
    /// states its length to be, not to the NUL after them; and as the address
    /// where the image states no length, two, or one the bytes do not hold.
    #[test]
    fn a_stated_length_reads_exactly_that_many_bytes() {
        let (snap, _) = planted_literals(vec![0xc3]);
        assert_eq!(read_literal(&snap, 0x2200, &stated(&[(0x2200, 7)])).as_deref(), Some("\"Planted\""), "the stated length ends the literal, not the NUL");
        assert_eq!(read_literal(&snap, 0x2207, &stated(&[(0x2207, 6)])).as_deref(), Some("\"Narrow\""), "the stated length ends the literal, not the NUL");
        let line = returned_address(0x2200, &stated(&[(0x2200, 7)]));
        assert!(line.contains("\"Planted\"") && !line.contains("PlantedNarrow"), "{line}");
        for (refs, why) in [
            (&[(0x2200, 7), (0x2200, 13)][..], "two lengths for one address"),
            (&[(0x2207, 6)], "a length stated for another address"),
            (&[(0x2200, 3)], "shorter than MIN_STRING_LEN"),
            (&[(0x2200, 14)], "a NUL inside the length"),
        ] {
            assert_eq!(read_literal(&snap, 0x2200, &stated(refs)), None, "{why}");
        }
        // The bound a C string has, and a mapping that ends inside the length.
        let text = Snapshot::builder().region(Va(0x3000), vec![b'a'; 300]).build();
        let longest = MAX_STRING_LEN as u64 - 1;
        assert!(read_literal(&text, 0x3000, &stated(&[(0x3000, longest)])).is_some_and(|l| l.len() == MAX_STRING_LEN + 1));
        assert_eq!(read_literal(&text, 0x3000, &stated(&[(0x3000, longest + 1)])), None, "longer than a C string may be");
        assert_eq!(read_literal(&text, 0x3118, &stated(&[(0x3118, 40)])), None, "the mapping ends 20 bytes in");
        assert!(read_literal(&text, 0x3118, &stated(&[(0x3118, 20)])).is_some());
    }

    /// The Phase 3 exit-test property (ROADMAP Phase 3 / CONCEPT §6.3):
    /// `rax = f(); count = *(rax+0x68);` must read like C — the pointer
    /// value's origin inlined, no bare register names in the common path.
    #[test]
    fn ssa_style_has_no_bare_registers_and_resolves_the_field_load() {
        let code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0            -> rax = f()
            0x48, 0x8B, 0x50, 0x68, // mov rdx, [rax+0x68]      -> rdx = *(rax+0x68)
            0x48, 0x89, 0xD0, // mov rax, rdx                   -> rax = rdx
            0xC3, // ret
        ];
        let out = decomp(code, DecompStyle::Ssa);
        // Skip the signature line (still a fixed Win64-ABI placeholder —
        // real arity/type recovery is Phase 4) and the closing brace; check
        // only the reconstructed body.
        let body = out.pseudo[1..out.pseudo.len() - 1].join("\n");
        assert!(body.contains("0x68"), "{body}");
        // `rdx.0`/`rcx.0` (the fixed Win64 call-arg forwarding, `.0` meaning
        // "the incoming parameter") are expected and fine; what must *not*
        // survive is a bare, un-collapsed intermediate — the call's own
        // result register (`rax`) or a loaded-then-reused `rdx.1`.
        assert!(!body.contains("rax"), "the call result should have collapsed into its use: {body}");
        assert!(!body.contains("rdx.1"), "the loaded value should have collapsed into the return: {body}");
        assert!(body.contains("sub_1005("), "expected the call inlined as an expression: {body}");
    }

    /// ROADMAP Phase 10, priority 0 — tail-call promotion. `jmp func` at the
    /// end of a function is `return func(...)`, not a dangling branch: before
    /// promotion this block rendered no terminator statement at all (the `jmp`
    /// lifts to nothing and the CFG edge left the function), silently dropping
    /// both the call and the returned value.
    #[test]
    fn a_tail_jmp_renders_as_a_returned_call_in_every_style() {
        // 0x1000 mov rcx, rdx   48 89 D1
        // 0x1003 jmp 0x1500     E9 F8 04 00 00   (outside the function)
        let code = vec![0x48, 0x89, 0xD1, 0xE9, 0xF8, 0x04, 0x00, 0x00];
        for style in [DecompStyle::Goto, DecompStyle::Structured, DecompStyle::Ssa] {
            let out = decomp(code.clone(), style);
            let body = out.pseudo.join("\n");
            assert!(
                body.contains("sub_1500(") && body.contains("return"),
                "{style:?} should render the tail call as a call whose value is returned: {body}"
            );
        }
        // The optimizing styles additionally collapse the two into one
        // expression — the shape a human would write.
        let body = decomp(code, DecompStyle::Ssa).pseudo.join("\n");
        assert!(body.contains("return sub_1500("), "{body}");
    }

    #[test]
    fn a_demangled_prototype_name_is_used_verbatim_not_wrapped() {
        // A demangled C++ name already carries return type + real parameters;
        // wrapping it produced the garbled
        // `uint32_t <full-prototype>(uint64_t rcx, …)` seen on MSVC exports.
        let sig = RecoveredSignature { params: vec![], ret: ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 };
        let name = "unsigned short __cdecl SomeLib::ReadValue(struct SomeLib::SomeFile *, unsigned int, unsigned int)";
        assert_eq!(format_signature(crate::UnnamedFunction::Address(Va(0x1940)), &sig, Some(name), None), name);
    }

    #[test]
    fn a_paren_inside_a_name_is_not_its_parameter_list() {
        let sig = RecoveredSignature { params: Vec::new(), ret: ReturnType::Void, ret_registers: Vec::new(), params_known: true, variadic: false, stack_from: 0 };
        let printed = |name: &str| format_signature(crate::UnnamedFunction::Address(Va(0x1000)), &sig, Some(name), None);
        for name in [
            "<app::Handler as app::IntoConfigs<T, ()>>::run_if",
            "app::call_all<fn(u8, u16)>",
            "Pool<void (*)(int)>::take",
            "(anonymous namespace)::reset",
            "Visitor::operator()",
        ] {
            assert_eq!(printed(name), format!("void {name}(void)"));
        }
        for name in [
            "Visitor::operator()(int) const",
            "(anonymous namespace)::reset(int, void (*)(char))",
            "Pool<void (*)(int)>::take(int) const &",
            "work(int) [clone .cold]",
        ] {
            assert_eq!(printed(name), name);
        }
    }

    #[test]
    fn a_plain_symbol_name_without_args_still_gets_the_recovered_signature() {
        // A plain C export (no parenthesized arg list) keeps the recovered
        // `ret name(params)` rendering — only a full prototype is verbatim.
        let sig = RecoveredSignature { params: vec![], ret: ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 };
        assert_eq!(format_signature(crate::UnnamedFunction::Address(Va(0x1000)), &sig, Some("Compress"), None), "void Compress(void)");
    }

    #[test]
    fn the_ssa_style_emits_a_typed_locals_declaration_block() {
        // A width-mismatched spill/reload keeps a real stack local at [rsp+8]:
        // mov [rsp+8], rcx ; mov eax, [rsp+8] ; ret. The C-like styles now
        // declare it at the top (`uint... local_8;`); `goto` does not.
        let code = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0xc3];
        let ssa = decomp(code.clone(), DecompStyle::Ssa);
        // A declaration line: `local_8` on its own, ending in `;`, no `=`.
        let decl = ssa.pseudo.iter().find(|l| l.contains("local_8;") && !l.contains('='));
        assert!(decl.is_some(), "expected a typed-locals decl for local_8: {:#?}", ssa.pseudo);
        assert!(decl.unwrap().contains("local_8"), "{decl:?}");
        // The declaration precedes the first use of the local in the body.
        let joined = ssa.pseudo.join("\n");
        let decl_pos = ssa.pseudo.iter().position(|l| l.contains("local_8;") && !l.contains('=')).unwrap();
        let use_pos = ssa.pseudo.iter().position(|l| l.contains("local_8") && l.contains('=')).unwrap();
        assert!(decl_pos < use_pos, "decl must precede use: {joined}");
        // `goto` style stays a flat listing — no declaration preamble.
        let goto = decomp(code, DecompStyle::Goto);
        assert!(!goto.pseudo.iter().any(|l| l.contains("local_8;") && !l.contains('=')), "goto should not declare locals: {:#?}", goto.pseudo);
    }

    fn decomp_with(code: Vec<u8>, style: DecompStyle, renames: &[(&str, &str)], types: &[(&str, &str)]) -> PseudoFunction {
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let map = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        DecompPass.run(&ctx, DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: map(renames), var_types: map(types), struct_defs: Default::default() }).unwrap()
    }

    fn decomp_renamed(code: Vec<u8>, style: DecompStyle, renames: &[(&str, &str)]) -> PseudoFunction {
        decomp_with(code, style, renames, &[])
    }

    /// `mov [rsp+8], rcx ; mov eax, [rsp+8] ; ret`: one parameter, one stack local.
    const PARAM_AND_LOCAL: [u8; 10] = [0x48, 0x89, 0x4c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0xc3];

    #[test]
    fn the_variable_list_is_what_the_page_shows() {
        for style in [DecompStyle::Goto, DecompStyle::Structured, DecompStyle::Ssa] {
            let f = decomp_renamed(PARAM_AND_LOCAL.to_vec(), style, &[]);
            let text = f.pseudo.join("\n");
            assert!(!f.variables.is_empty(), "{style:?}: no variables listed for {text}");
            for v in &f.variables {
                assert!(shows_as_name(&text, &v.name), "{style:?}: {v:?} is not on the page: {text}");
            }
            let param = f.variables.iter().find(|v| v.kind == VarKind::Param);
            assert_eq!(param.map(|v| v.key.as_str()), Some("rcx"), "{style:?}: {:?}\n{text}", f.variables);
        }
        let ssa = decomp_renamed(PARAM_AND_LOCAL.to_vec(), DecompStyle::Ssa, &[]);
        assert!(
            ssa.variables.iter().any(|v| v.kind == VarKind::Local && v.key == "local_8" && v.name == "local_8"),
            "{:?}\n{}",
            ssa.variables,
            ssa.pseudo.join("\n")
        );
    }

    #[test]
    fn a_renamed_variable_keeps_the_key_its_rename_is_stored_under() {
        let f = decomp_renamed(PARAM_AND_LOCAL.to_vec(), DecompStyle::Ssa, &[("rcx", "input"), ("local_8", "saved")]);
        let text = f.pseudo.join("\n");
        assert!(text.contains("input") && text.contains("saved"), "{text}");
        assert!(f.variables.contains(&DecompVar { name: "input".into(), key: "rcx".into(), kind: VarKind::Param }), "{:?}\n{text}", f.variables);
        assert!(f.variables.contains(&DecompVar { name: "saved".into(), key: "local_8".into(), kind: VarKind::Local }), "{:?}\n{text}", f.variables);
        assert!(!f.variables.iter().any(|v| v.name == "rcx" || v.name == "local_8"), "an old name is listed: {:?}", f.variables);
        assert!(!f.variables.iter().any(|v| v.key == "input" || v.key == "saved"), "a user's name used as a key: {:?}", f.variables);
    }

    /// `mov [rsp+8], rcx ; mov eax, [rsp+8] ; test rdx, rdx ; je +4 ; add rax, 1 ;
    /// ret`: two parameters, a stack local, and a value the two paths merge into.
    const EVERY_KIND: [u8; 19] = [
        0x48, 0x89, 0x4c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x85, 0xd2, 0x74, 0x04, 0x48, 0x83, 0xc0, 0x01, 0xc3,
    ];

    #[test]
    fn only_a_param_or_a_local_takes_a_type() {
        let plain = decomp_with(EVERY_KIND.to_vec(), DecompStyle::Ssa, &[], &[]);
        let text = plain.pseudo.join("\n");
        for kind in [VarKind::Param, VarKind::Local, VarKind::Value] {
            assert!(plain.variables.iter().any(|v| v.kind == kind), "no {kind:?} to test with: {:?}\n{text}", plain.variables);
        }
        for v in &plain.variables {
            let typed = decomp_with(EVERY_KIND.to_vec(), DecompStyle::Ssa, &[], &[(v.key.as_str(), "struct Probe *")]);
            let changed = typed.pseudo != plain.pseudo;
            assert_eq!(changed, v.kind != VarKind::Value, "{v:?}: a type {} the text\n{text}", if changed { "changed" } else { "did not change" });
        }
    }

    #[test]
    fn a_name_counts_only_as_a_whole_name() {
        assert!(shows_as_name("v1 = 0;", "v1"));
        assert!(!shows_as_name("v10 = 0;", "v1"));
        assert!(!shows_as_name("rsi.2 = 0;", "rsi"));
        assert!(shows_as_name("return rsi;", "rsi"));
        assert!(shows_as_name("x = (rsi.2 + 1.5);", "rsi.2"));
        assert!(shows_as_name("лічильник = 1;", "лічильник"));
        assert!(!shows_as_name("мій_лічильник = 1;", "лічильник"));
        assert!(!shows_as_name("anything", ""));
    }

    /// `local_8` is no part of a body that names `local_80`.
    #[test]
    fn a_local_is_declared_where_its_whole_name_is_printed() {
        let local = |offset: i64, name: &str| crate::typeinfer::LocalVar { offset, name: name.to_string(), size_bits: 32, signed: false, floating: false, access_count: 1, type_override: None, elements: None, unbounded: false };
        let signature = crate::typeinfer::RecoveredSignature { params: Vec::new(), ret: crate::typeinfer::ReturnType::Unknown, ret_registers: Vec::new(), params_known: true, variadic: false, stack_from: 0 };
        let types = TypeArtifact { locals: vec![local(-0x80, "local_80"), local(-0x8, "local_8")], structs: Vec::new(), signature };
        let named = [(-0x18, "local_18".to_string()), (-0x1, "local_1".to_string())].into();
        let body = ["    local_80 = 0x1;".to_string(), "    f(&local_18);".to_string()];
        assert_eq!(local_decls(&types, &named, &body), ["    uint32_t local_80;", "    uint8_t local_18;    // only its address is used"]);
    }

    /// Read once for all the names, a text gives each the answer it gives when it is gone
    /// through for that name alone: every part of a line with each shape there is.
    #[test]
    fn a_text_read_once_shows_the_names_it_shows() {
        let text = "v1.2 = a.b.c(v10, *v1..x, .5, 1.5) + ns::f<int>(мій.3); v1. b_2.x4.0.y v";
        let shown = NamesShown::of(text);
        let places: Vec<usize> = text.char_indices().map(|(i, _)| i).chain([text.len()]).collect();
        let (mut yes, mut no) = (0, 0);
        for (n, &from) in places.iter().enumerate() {
            for name in places[n..].iter().map(|&to| &text[from..to]) {
                let alone = shows_as_name(text, name);
                assert_eq!(shown.has(name), alone, "read once, the text tells {name:?} otherwise");
                *(if alone { &mut yes } else { &mut no }) += 1;
            }
        }
        assert!(yes > 100 && no > 100, "{yes} shown, {no} not");
        assert!(!shown.has("absent") && !shown.has("a.b.d"));
    }

    #[test]
    fn goto_and_structured_styles_still_produce_sound_output() {
        let code = vec![0x48, 0x89, 0xC8, 0xC3]; // mov rax, rcx ; ret
        for style in [DecompStyle::Goto, DecompStyle::Structured] {
            let out = decomp(code.clone(), style);
            assert!(!out.pseudo.is_empty());
            assert!(out.pseudo.iter().any(|l| l.contains("return")), "{:?}: {:#?}", style, out.pseudo);
        }
    }
    /// `(void)` is a claim; `()` is C's own notation for "unspecified". The
    /// renderer printed the first when it meant the second — on a 32-bit
    /// caller-cleanup ABI nothing measures the arity, and seven of ten
    /// functions on a purpose-built target were told they take no arguments
    /// while taking one to three.
    #[test]
    fn an_unmeasured_parameter_list_renders_as_unspecified_not_as_none() {
        let unknown = RecoveredSignature { params: vec![], ret: ReturnType::Void, ret_registers: vec![], params_known: false, variadic: false, stack_from: 0 };
        assert_eq!(format_signature(crate::UnnamedFunction::Address(Va(0x1000)), &unknown, Some("f"), None), "void f()");
        let none = RecoveredSignature { params: vec![], ret: ReturnType::Void, ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 };
        assert_eq!(format_signature(crate::UnnamedFunction::Address(Va(0x1000)), &none, Some("f"), None), "void f(void)");
    }


    /// A body read to the end of its window with no end in it says where it stops and
    /// why, first, and claims at most half. One cut at start + 0x1000 said quality 1.0,
    /// with no return and no word. The window here ends inside an instruction, as a
    /// real one does as often as not.
    /// gcc -O2's `int x[4]; x[0] = 1; x[k & 3] += 2; return x[k & 3] + x[1];`, the
    /// stack protector left out: the indexed access steps from the slot `local_0`
    /// already names, and says so. It printed `((uint32_t*)rsp.1)[rdi.1]`, a second
    /// name for that slot and one nothing in the text defines.
    #[test]
    fn an_indexed_frame_slot_is_named_by_the_slot_it_steps_from() {
        let code = vec![
            0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
            0x83, 0xe7, 0x03, // and edi, 3
            0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00, // mov dword [rsp], 1
            0x83, 0x04, 0xbc, 0x02, // add dword [rsp+rdi*4], 2
            0x8b, 0x04, 0xbc, // mov eax, [rsp+rdi*4]
            0x03, 0x44, 0x24, 0x04, // add eax, [rsp+4]
            0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
            0xc3, // ret
        ];
        let f = decomp(code, DecompStyle::Ssa);
        let text = f.pseudo.join("\n");
        assert!(text.contains("((uint32_t*)&local_0)[rdi.1]"), "{text}");
        assert!(!text.contains("rsp."), "a stack register's version is no name for a slot: {text}");
        // `and edi,3` leaves four elements of four bytes. Declared as `uint32_t local_0`, the
        // text wrote and read past its variable: with 2 for the index and a frame of zeros the
        // processor returns 2, and the text returned what its compiler had put there.
        assert!(f.pseudo.iter().any(|l| l.trim() == "uint8_t local_0[0x10];"), "the slots it steps over are declared: {text}");
        // Declared also where no access names it but the index's.
        let only_indexed = vec![0x48, 0x83, 0xec, 0x18, 0x83, 0xe7, 0x03, 0x8b, 0x04, 0xbc, 0x03, 0x44, 0x24, 0x04, 0x48, 0x83, 0xc4, 0x18, 0xc3];
        let f = decomp(only_indexed, DecompStyle::Ssa);
        let text = f.pseudo.join("\n");
        assert!(text.contains("((uint32_t*)&local_0)["), "{text}");
        assert!(f.pseudo.iter().any(|l| l.trim() == "uint8_t local_0[0x10];"), "declared by the index alone: {text}");
    }

    #[test]
    fn a_body_cut_by_the_window_says_so() {
        // 40 times `mov eax, 1`, five bytes each, no `ret`, in a 128-byte window.
        let code: Vec<u8> = std::iter::repeat_n([0xb8, 1, 0, 0, 0], 40).flatten().collect();
        let f = decomp(code, DecompStyle::Ssa);
        let cut = f.cut.as_ref().unwrap_or_else(|| panic!("the body says it was cut: {:#?}", f.pseudo));
        assert_eq!(cut.at, Va(0x1000 + 128), "where the window ends");
        assert!(f.pseudo[1].contains("cut at 0x1080"), "said first, in words: {:#?}", f.pseudo);
        assert!(f.quality <= 0.5, "a cut body with no stated extent claims at most half: {}", f.quality);
        assert!(f.flags.contains(&"cut"), "{:?}", f.flags);
    }

    /// A function that ends inside its window is not cut.
    #[test]
    fn a_body_that_ends_in_its_window_is_not_cut() {
        let code: Vec<u8> = std::iter::repeat_n([0xb8, 1, 0, 0, 0], 4).flatten().chain([0xc3]).collect();
        let f = decomp(code, DecompStyle::Ssa);
        assert!(f.cut.is_none(), "{:#?}", f.pseudo);
        assert!(!f.flags.contains(&"cut"));
    }

    /// `push rbx; mov rax,[rcx]; mov r9,[rax+0x18]; mov edx,5; pop rbx; jmp r9`: the
    /// frame is given back and the jump goes through an object's slot. It is a call
    /// whose result is this function's, and what was put in `edx` is its argument. It
    /// printed `// indirect jump (unrecovered)`, and the `5` went as dead.
    #[test]
    fn a_jump_through_a_slot_with_the_frame_given_back_is_a_tail_call() {
        let code = vec![0x53, 0x48, 0x8b, 0x01, 0x4c, 0x8b, 0x48, 0x18, 0xba, 0x05, 0x00, 0x00, 0x00, 0x5b, 0x41, 0xff, 0xe1];
        let f = decomp(code, DecompStyle::Ssa);
        assert!(!f.pseudo.iter().any(|l| l.contains(crate::structure::UNRECOVERED_JUMP)), "{:#?}", f.pseudo);
        let ret = f.pseudo.iter().find(|l| l.trim_start().starts_with("return (*")).unwrap_or_else(|| panic!("a call through the slot, returned: {:#?}", f.pseudo));
        assert!(ret.contains("(rcx, 0x5)"), "the argument put in `edx` is passed: {ret}");
        assert!(f.flags.contains(&"has-tail"), "{:?}", f.flags);
    }

    /// The same jump with `rbx` still pushed: the return address is not on top of the
    /// stack, so this is not a call, and the body says it does not know where it goes.
    #[test]
    fn a_jump_with_the_frame_still_up_is_not_a_tail_call() {
        let code = vec![0x53, 0x48, 0x8b, 0x01, 0x4c, 0x8b, 0x48, 0x18, 0xba, 0x05, 0x00, 0x00, 0x00, 0x41, 0xff, 0xe1];
        let f = decomp(code, DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.trim() == crate::structure::UNRECOVERED_JUMP), "{:#?}", f.pseudo);
        assert!(f.quality < 1.0, "an unread jump is a mark: {}", f.quality);
    }

    /// `lea rax,[rip+0x100]; and edi,1; jmp [rax+rdi*8]` with no frame: the stack is
    /// as at entry, but the address is a table's entry, a computed `goto` (no bound,
    /// so the table is not read). Its targets are this function's, not a callee.
    #[test]
    fn a_jump_through_a_table_with_no_frame_is_not_a_tail_call() {
        let code = vec![0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00, 0x83, 0xe7, 0x01, 0xff, 0x24, 0xf8];
        let f = decomp(code, DecompStyle::Ssa);
        assert!(f.pseudo.iter().any(|l| l.trim() == crate::structure::UNRECOVERED_JUMP), "{:#?}", f.pseudo);
        assert!(!f.pseudo.iter().any(|l| l.contains("return (*")), "{:#?}", f.pseudo);
        assert!(f.quality < 1.0, "an unread jump is a mark: {}", f.quality);
    }

    /// `if (edi > 10) return -1;` then a jump through a table that is not there to
    /// read, and a case past it that no branch the graph has leads to. The arm holding
    /// only the jump was empty to the structurer and went whole, and the case printed
    /// as the next statements: `eax = 0xb; return eax;` at quality 1.0, as if every
    /// index in range returned 11 (an i686 `switch`, audit 2026-11-06).
    #[test]
    fn an_unread_jump_is_said_and_what_it_may_reach_is_set_apart() {
        let code = vec![
            0x83, 0xff, 0x0a, 0x77, 0x10, 0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00, 0xff, 0x24, 0xf8, //
            0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3,
        ];
        let f = decomp(code, DecompStyle::Ssa);
        let jump = f.pseudo.iter().position(|l| l.trim() == crate::structure::UNRECOVERED_JUMP).unwrap_or_else(|| panic!("the jump is said: {:#?}", f.pseudo));
        let apart = f.pseudo.iter().position(|l| l.contains(crate::structure::UNREACHED_PREFIX) && l.contains("0x100f")).unwrap_or_else(|| panic!("the case is set apart: {:#?}", f.pseudo));
        assert!(jump < apart, "{:#?}", f.pseudo);
        assert!(f.quality < 1.0, "an unread jump is a mark: {}", f.quality);
    }

    /// i386: `push esi; mov esi,[esp+8]; mov eax,[esi]; mov dword [esp+0xc],7;
    /// mov eax,[eax+4]; pop esi; jmp eax`. The arguments of a jump with the frame given
    /// back are in the caller's slots: the first passed on as it came, the second
    /// written with 7. Asked as a call's, both slots had been read here first, so they
    /// read as locals and the call was given nothing.
    ///
    /// Behind twelve `push eax; pop eax`: the object is loaded from a slot named through
    /// the stack pointer's two dozen versions, and followed down them the search for a
    /// table ran out of depth and kept the mark.
    #[test]
    fn an_i386_jump_through_a_slot_is_given_the_slots_it_rewrites() {
        let mut code: Vec<u8> = std::iter::repeat_n([0x50, 0x58], 12).flatten().collect();
        code.extend_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08, 0x8b, 0x06, 0xc7, 0x44, 0x24, 0x0c, 0x07, 0x00, 0x00, 0x00, 0x8b, 0x40, 0x04, 0x5e, 0xff, 0xe0]);
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::x86();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let f = DecompPass.run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap();
        let ret = f.pseudo.iter().find(|l| l.trim_start().starts_with("return (*")).unwrap_or_else(|| panic!("a call through the slot, returned: {:#?}", f.pseudo));
        assert!(ret.ends_with("(arg0, 0x7);"), "{ret}");
    }

    /// `emu_base_switch_renamed` of `oracle/base_switch.S`: the index, the byte it picks and
    /// what the cases give are one register's, and meet at the end. Under one name for the
    /// three the body read `v2 = table[v2]; switch (v2)`, over the labels of what `v2` was.
    #[test]
    fn a_switch_selects_on_a_name_that_still_holds_the_index() {
        let code: Vec<u8> = vec![
            0x89, 0xfa, 0x83, 0xe2, 0x07, 0x83, 0xea, 0x01, 0x83, 0xfa, 0x04, 0x77, 0x31, 0x4c, 0x8d, 0x0d,
            0x9c, 0xfe, 0xff, 0xff, 0x48, 0x63, 0xd2, 0x41, 0x0f, 0xb6, 0x94, 0x11, 0xa0, 0x01, 0x00, 0x00,
            0x41, 0x8b, 0x84, 0x91, 0x94, 0x01, 0x00, 0x00, 0x4c, 0x01, 0xc8, 0xff, 0xe0, 0xba, 0x00, 0x66,
            0x00, 0x00, 0xeb, 0x0a, 0xba, 0x01, 0x66, 0x00, 0x00, 0xeb, 0x03, 0x83, 0xc6, 0x01, 0x8d, 0x42,
            0x01, 0xc3, 0x66, 0x90, 0x7d, 0x01, 0x00, 0x00, 0x84, 0x01, 0x00, 0x00, 0x8b, 0x01, 0x00, 0x00,
            0x02, 0x00, 0x01, 0x01, 0x02,
        ];
        let (snap, arch) = (Snapshot::builder().region(Va(0x1000), code).build(), X64::new());
        let stated = [crate::StatedFunction::new(Va(0x1000), Va(0x1042), crate::origin::StatedBy::EhFrame)];
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 128)).unwrap();
        let f = DecompPass.run(&ctx, DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap();
        let at = f.pseudo.iter().position(|l| l.trim_start().starts_with("switch (")).unwrap_or_else(|| panic!("a switch: {:#?}", f.pseudo));
        let selects = f.pseudo[at].trim().trim_start_matches("switch (").trim_end_matches(") {").rsplit(')').next().expect("a name").to_string();
        let written: Vec<&String> = f.pseudo[..at].iter().filter(|l| l.trim_start().starts_with(&format!("{selects} = "))).collect();
        assert_eq!(written.len(), 1, "`{selects}` holds the index and nothing after it: {:#?}", f.pseudo);
        assert!(written[0].contains("rdi"), "what is selected on is worked out of the argument: {}", written[0]);
    }

    /// A `switch` as gcc writes it at `-O0`, and in place of its second case's store of 0 what
    /// the test gives: `as` made the bytes, and its table is at 0x1040.
    fn dispatched_at_o0(second: Option<[u8; 7]>, style: DecompStyle) -> Vec<String> {
        let mut code: Vec<u8> = vec![
            0x83, 0xff, 0x02, 0x77, 0x38, // cmp edi,2; ja 0x103d
            0x89, 0xf8, 0x48, 0x8d, 0x14, 0x85, 0, 0, 0, 0, // mov eax,edi; lea rdx,[rax*4]
            0x48, 0x8d, 0x05, 0x2a, 0, 0, 0, 0x8b, 0x04, 0x02, // lea rax,[0x1040]; mov eax,[rdx+rax]
            0x48, 0x98, 0x48, 0x8d, 0x15, 0x1e, 0, 0, 0, // cdqe; lea rdx,[0x1040]
            0x48, 0x01, 0xd0, 0xff, 0xe0, // add rax,rdx; jmp rax
            0x31, 0xc0, 0xeb, 0x11, 0x90, 0x90, // xor eax,eax; jmp 0x103c, where another case ends
            0x48, 0xc7, 0x06, 0, 0, 0, 0, 0x31, 0xc0, 0xc3, // 102d: mov qword [rsi],0; xor eax,eax; ret
            0xb8, 0x03, 0, 0, 0, 0xc3, // mov eax,3; 103c: ret
            0x31, 0xc0, 0xc3, // 103d: xor eax,eax; ret
            0xe7, 0xff, 0xff, 0xff, 0xed, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff,
        ];
        if let Some(second) = second {
            code[0x2d..0x34].copy_from_slice(&second);
        }
        let (snap, arch) = (Snapshot::builder().region(Va(0x1000), code).build(), X64::new());
        let stated = [crate::StatedFunction::new(Va(0x1000), Va(0x1040), crate::origin::StatedBy::EhFrame)];
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).unwrap();
        let lines = DecompPass.run(&ctx, DecompInput { cfg, style, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() }).unwrap().pseudo;
        assert_eq!(lines.iter().filter(|l| l.contains("switch ")).count(), 1, "{lines:#?}");
        lines
    }

    /// The `switch` stands for the jump, and says nothing of the address it went to.
    #[test]
    fn a_switch_leaves_no_word_of_the_address_it_replaced() {
        for style in [DecompStyle::Ssa, DecompStyle::Structured] {
            let lines = dispatched_at_o0(None, style);
            assert!(!lines.iter().any(|l| l.contains("0x1040")), "the table is read for the jump alone: {lines:#?}");
            assert!(lines.iter().any(|l| l.contains("*(uint64_t*)") && l.trim_end().ends_with("= 0x0;")), "the store in a case: {lines:#?}");
        }
        // This style prints the table's indexes and no expression: the statements are all
        // that says what is indexed.
        assert!(dispatched_at_o0(None, DecompStyle::Goto).iter().any(|l| l.contains("0x1040")));
    }

    /// What the dispatch worked out and a case reads is the case's too.
    #[test]
    fn what_a_case_reads_of_the_dispatch_is_printed() {
        // `mov [rsi],rdx`, the table's address, and a `nop` of four.
        let table = dispatched_at_o0(Some([0x48, 0x89, 0x16, 0x0f, 0x1f, 0x40, 0]), DecompStyle::Structured);
        let of_table: Vec<&str> = table.iter().filter(|l| l.contains("0x1040")).map(|l| l.trim()).collect();
        assert_eq!(of_table, ["rdx.2 = (void*)0x1040;"], "the address a case stores, and no read of the table: {table:#?}");
        assert!(table.iter().any(|l| l.ends_with(" = rdx.2;")), "{table:#?}");
        // `mov [rsi],rax`, the address jumped to: every part of it is read.
        for style in [DecompStyle::Ssa, DecompStyle::Structured] {
            let target = dispatched_at_o0(Some([0x48, 0x89, 0x06, 0x0f, 0x1f, 0x40, 0]), style);
            let at = target.iter().position(|l| l.trim_start().starts_with("switch (")).unwrap();
            let (dst, value) = target[at - 1].trim().trim_end_matches(';').split_once(" = ").unwrap_or_else(|| panic!("the address above the switch: {target:#?}"));
            assert!(value.contains(" + ") && target[at..].iter().any(|l| l.ends_with(&format!(" = {dst};"))), "{target:#?}");
        }
    }
}
