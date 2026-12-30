// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! # n0xis-core — pure analysis
//!
//! The analysis brain: a set of [`Pass`]es over the [`Arch`](n0xis_arch::Arch)
//! seam and the source seams ([`MemorySource`](n0xis_sources::MemorySource) &
//! friends). **No I/O, no OS** — this crate names only abstractions, so it can
//! be tested end-to-end against the [`Snapshot`](n0xis_sources::Snapshot) mock
//! with zero Windows APIs linked. That property is the Phase 1 exit test and
//! the proof the boundaries hold (CONCEPT §4).
//!
//! Phase 1 ships the pass framework and one trivial pass, [`DecodePass`]. The
//! optimizing decompiler passes (SSA, propagate/fold, DCE, structuring) are
//! added in Phase 3 as more `impl Pass` — same shape, same context.

mod alloca;
mod aob;
mod aot;
mod aslr;
mod bindings;
mod callers;
mod constident;
mod decode;
mod declared;
mod demand;
mod decomp;
mod interface;
mod deobfuscate;
mod demangle;
mod diff;
mod devirt;
mod discover;
mod dissect;
mod divide;
mod dom;
mod dot;
mod eh;
mod emulate;
mod floats;
mod frame;
mod concept_grep;
mod icalls;
mod coalesce;
mod klass;
mod ir;
mod landing_pad;
mod lift;
mod manifest;
mod merged_flags;
mod noreturn;
mod noreturn_ipa;
mod optimize;
mod parts;
mod pointer;
mod pointer_tail;
mod profile;
mod prototypes;
mod provenance;
mod render;
mod scan;
mod signatures;
mod classlayout;
mod summary;
mod tail_jump;
mod typeprop;
mod slice;
mod ssa;
mod structural;
mod callee;
mod ceiling;
mod stack;
mod stack_args;
mod structure;
mod strings;
mod sigvalidate;
mod rtti;
mod switch;
mod text_flow;
mod trace;
mod trampoline;
mod typeinfer;
mod ui_locate;
mod unnamed;
mod origin;
mod valueset;
mod itanium_structure;
mod xref;
mod xref_edges;
mod xref_string;
mod sweep;
mod literals;
mod listed_tables;

pub use stack::{on_analysis_stack, ANALYSIS_STACK_BYTES};
pub use ceiling::{lift_while_writing, parse_memory_size, set_memory_ceiling, CeilingAlloc, LiftedWhileWriting};
pub use aob::{match_offsets, parse_aob, AobArtifact, AobByte, AobInput, AobScanPass, AobSweepInput, AobSweepPass, PastEnd};
pub use aot::{has_ready_to_run_header, parse_aot, AotArtifact, AotSymbol, RvaSize};
#[cfg(feature = "oracle")]
pub use aot::{audit_invoke_owners, AotOwnerAudit};
pub use aslr::{rebase, rva_of, va_at};
pub use bindings::{Binding, BindingsArtifact, BindingsInput, BindingsPass};
pub use constident::{identify_f64, identify_u64, ConstMatch};
pub use concept_grep::{rank as concept_grep_rank, Document, ConceptGrepArtifact, RankOptions, RankedHit, TermHit};
pub use sigvalidate::{
    parse_mask, parse_sample, validate as sig_validate, MaskByte, MaskFinding, SigValidateArtifact,
    SigValidateInput, MIN_INDEPENDENT_SAMPLES,
};
pub use structural::{FieldSpec, StructuralHit, StructuralScanArtifact, StructuralScanInput, StructuralScanPass};
pub use ui_locate::{
    aabb_plausible, rect_overlap, Aabb, AabbLayout, CoordSpace, Rect, SpaceBound, UiElementHit,
    UiLocateArtifact, UiLocateInput, UiLocatePass,
};
pub use decode::{DecodeInput, DecodeOutput, DecodePass, Shortfall};
pub use listed_tables::{list_with_tables, CodeTables, DataRow, ListedAs, Listing, ListingRow, NearFunction, TableOf};
pub use decomp::{DecompInput, DecompPass, DecompStyle, PseudoFunction};
pub use callee::{with_kept_answers, AnswerStore, KeptAnswers};
pub use deobfuscate::{DeobfuscateArtifact, DeobfuscatePass, JunkInsn, OpaqueBranch};
pub use demangle::{demangle, elf_unversioned, i386_coff_undecorated, i386_unsized, qualified_name_only};
pub use diff::{DiffArtifact, DiffHunk, DiffInput, DiffOp, DiffPass};
pub use klass::{ClassScanArtifact, ClassScanInput, ClassScanPass, ClassSummary, KlassArtifact, KlassField, KlassInput, KlassPass, LayoutEvidence};
pub use icalls::{Icall, IcallArtifact, IcallInput, IcallPass, ResolverCount};
pub use discover::{discover_entries, discover_pdata, function_index, DiscoverArtifact, DiscoverInput, DiscoverPass, Discovered, DiscoveredStart, FunctionCandidate, StatedEnd};
pub use origin::{EndFrom, EndRule, NameFrom, Sources, StartSource, StatedBy, StatedFunction};
pub use summary::{summarize, FunctionSummary, SummaryInput, SummaryPass};
pub use devirt::{devirtualize, Devirtualized};
pub use typeprop::{TypePropInput, TypePropagatePass, TypeStore};
pub use classlayout::{
    ClassLayout, ClassLayoutInput, ClassLayoutPass, FieldObs, LayoutStore, this_class_of,
};
pub use eh::{landing_pads, scan_eh_frame, scan_pdata, EhFunction, EhRegion, PadEntry};
pub use profile::{advisories, assemble_profile, profile_image, Advisory, EngineHint, ExportInfo, FoldedExports, ImageProfile, SectionInfo};
pub use dissect::{DissectArtifact, DissectField, DissectInput, DissectPass, GuessedKind, NO_NATIVE_POINTERS};
pub use dot::{DotArtifact, dot};
pub use ir::{
    CfgArtifact, CfgBlock, CfgInput, CfgPass, CfgStats, Callsite, Cut, DefUse, GraphEnd, IrInsn, Successor, explain,
};
pub use emulate::{
    BodyMap, CALLER_FRAME, CallPolicy, CodeProvider, DEFAULT_FS_BASE, DEFAULT_GS_BASE,
    DEFAULT_STACK_TOP, EmuConfig, EmuError, EmuResult, Emulator, RETURN_SENTINEL,
};
pub use lift::{LiftPass, LiftedBlock, LiftedFunction, LiftedStmt};
pub use manifest::{Counted, ManifestArtifact, ManifestCandidate, ManifestEntry, ManifestInput, ManifestPass};
pub use noreturn::is_known_noreturn;
pub use noreturn_ipa::{propagate_noreturn, NoReturnArtifact, NoReturnInput, NoReturnPropagatePass, Returns};
pub use optimize::{OptArtifact, OptDeltaEntry, OptimizePass};
pub use pointer::{resolve_pointer_path, PointerPath, PointerPathArtifact, PointerPathInput, PointerPathPass, PointerRoot};
pub use provenance::{ProvenanceEntry, ProvenanceGraph, ProvenanceHit, ProvenanceInput, ProvenancePass};
pub use render::{render_condition, render_expr, render_stmt, negate_condition, RenderNames};
pub use scan::{
    FilterCriterion, FilterInput, FilterPass, GroupArtifact, GroupField, GroupFieldHit, GroupHit, GroupScanInput, GroupScanPass, RegionData,
    RegionState, ScanCriterion, ScanInput, ScanMatch, ScanPass, ScanReport, ScanState, ScanValue, Slot, ValueType, PREVIEW_LIMIT,
};
pub use signatures::{known_signature, KnownParam, KnownSignature};
pub use frame::{slot_names_of_parameters, slots_named_as_written};
pub use slice::{SliceArtifact, SliceNode, slice};
pub use ssa::{Phi, PhiInput, SsaArtifact, SsaBlock, SsaPass, SsaStmt};
pub use structure::{StructuredOutput, structure};
pub use rtti::{
    demangle_rtti_name, rtti_symbol_map, scan_itanium_rtti, scan_msvc_rtti, Bases, BasesUnknown, CodePointers, ItaniumScan,
    RefusedVtable, RttiRefusal, RttiSymbols, RttiVtable, Subclasses, VtableRefusal, VtableSlots,
};
pub use switch::{ResolvedSwitch, SWITCH_CASE_CONFIDENCE, TableBases, TableBasesSource, TableEnd, UNGUARDED_TABLE, resolve_switch};
pub use typeinfer::{
    CType, FieldAccess, LocalVar, ParamInfo, RecoveredSignature, RecoveredType, ReturnType,
    TypeArtifact, TypeInferInput, TypeInferPass, abi_arg_registers, earlier_stack_local_slots, is_stack_local_name,
};
pub use trace::{NotFollowed, TraceArtifact, TraceInput, TraceNode, TracePass};
pub use trampoline::{build_trampoline, near_jmp};
pub use unnamed::{function_name, function_name_and_source, listed_name, unnamed_at, unnamed_function_name, UnnamedFunction};
pub use valueset::{alias, AliasResult, ValueSet, ValueSetArtifact, ValueSetPass};
pub use itanium_structure::{ImageWords, method_owners, read_slots, scan_itanium_structure};
pub use xref_edges::XrefEdges;
pub use xref::{CodeReferences, StatedValues, build_xref_index_with, indexed_kind, not_searched,
    ElementRef, HeldIn, InFunction, IndexedDispatch, LandsOn, IndexedJump, JumpTableAnswer, JumpTableReferences, SearchedCode, SearchedData, SearchedElements, SearchedJumps, XrefArtifact, XrefDir, XrefEntry, XrefIndex, XrefInput, XrefPass, XrefSearched, build_xref_index, held_references, jump_table_from, jump_table_references, xref_entry, xref_kind};
pub use strings::{find_strings, utf16_strings, utf8_strings, FoundString, StringEncoding};
pub use literals::{cut_run, CutBy, CutKind, LiteralCuts, LiteralEvidence, LiteralRefRow, LiteralRefs, NotCut, StatedLengths, CODE_PAIR_MAX_LEN, CODE_PAIR_WINDOW};
pub use xref_string::{RuntimeStrings, StringEnds, StringHit, StringObjects, StringOccurrences, StringSearched, StringXrefArtifact, StringXrefInput, StringXrefPass};

use n0xis_arch::Arch;
use n0xis_sources::{MemorySource, ModuleProvider, SymbolProvider};

/// Anything a pass can fail with.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Source(#[from] n0xis_sources::SourceError),
    #[error(transparent)]
    Decode(#[from] n0xis_arch::DecodeError),
    #[error("{0}")]
    Other(String),
}

/// The analysis context handed to every [`Pass`]: the seams it may use, and
/// nothing else. A pass reads bytes through [`source`](Ctx::source), decodes
/// through [`arch`](Ctx::arch), and optionally resolves names/modules — it can
/// never reach past these to an OS call.
///
/// `Copy`, because every field is a shared reference: a pass that needs the same
/// context with one more seam attached (`ctx.with_type_flow(&store)`) should not
/// have to rebuild it from parts and risk dropping one.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub source: &'a dyn MemorySource,
    pub arch: &'a dyn Arch,
    pub symbols: Option<&'a dyn SymbolProvider>,
    pub modules: Option<&'a dyn ModuleProvider>,
    /// Entry addresses of functions proven never to return — the output of the
    /// whole-program noreturn fixpoint ([`NoReturnPropagatePass`]). When set, a
    /// direct `call` to one of these ends its block like a call to a known
    /// noreturn import, so a caller's dead fall-through is pruned even when the
    /// callee is one of N0xis's *own* discovered functions, not a named import
    /// (ROADMAP Phase 10, priority 0 — the CFG-fidelity follow-on). `None` =
    /// intraprocedural analysis with imports as the only noreturn oracle.
    pub noreturn: Option<&'a std::collections::HashSet<n0xis_contracts::Va>>,
    /// Ask a direct call's local target, from its own body, whether it comes back,
    /// and stop the caller's graph there if it does not ([`crate::callee`]). A choice
    /// of the command: a graph built with it differs from one built without, and
    /// everything that lists a function's extent reads the one without.
    pub noreturn_on_demand: bool,
    /// Whether lifting a function to SSA may ask what the functions it calls take and give.
    /// The answer is read off *their* SSA form, so it is read off one that asks nothing
    /// ([`Ctx::asking_nothing`]): with both the same, two functions that call each other
    /// were lifted for each other without an end.
    pub(crate) lift_asks_callees: bool,
    /// Recovered C++ vtable address → class name, from [`scan_msvc_rtti`] or
    /// [`scan_itanium_rtti`] (ROADMAP Phase 10 item 7), with the width of the
    /// slots in them. The frontend scans once and attaches the map so a pass can
    /// name a vtable constant: the constructor idiom `*this = 0x180021548` reads
    /// `*this = &std::exception::vtable`, and the `this` pointer types to that
    /// class. `None` where no RTTI was recovered (live, stripped) — every such
    /// site renders exactly as before.
    pub vtables: Option<Vtables<'a>>,
    /// Which classes may have a **subclass in this image** ([`Subclasses`]).
    ///
    /// A virtual dispatch resolved through a *declared* type — of a field, or of
    /// a parameter — is sound as a type and unsound as a vtable: the object may
    /// be of a derived class whose slot holds a different method. With this,
    /// [`devirtualize`] refuses exactly those and keeps every other basis; where
    /// any class's bases could not be read, every class may have a subclass.
    /// `None` = no hierarchy attached, and the refusal cannot be made.
    pub subclassed: Option<&'a std::sync::Arc<Subclasses>>,
    /// Exception edges for the function under analysis: protected ranges and the
    /// landing pads they unwind to ([`scan_eh_frame`]). A landing pad has **no
    /// incoming branch** — the personality routine enters it during unwinding —
    /// so without this it is an unreachable island in the CFG, or (before the
    /// extent was known) not decoded at all. With it, the pad becomes a block
    /// leader, and each call of its range ends a block with an `eh` edge to it
    /// (on Windows, every block overlapping the range has one). `None` = no such
    /// edge, so a stripped image or a target with no `.eh_frame` is unaffected.
    pub eh: Option<&'a [crate::EhRegion]>,
    /// Function starts and exclusive ends the **image itself states** — ELF
    /// `.eh_frame` FDEs, a PE `.pdata` table ([`scan_eh_frame`]/[`scan_pdata`]).
    ///
    /// Discovery is a prologue *scan*, and a byte pattern is not evidence of a
    /// function: on one Qt build it invented 4 483 candidates an independent
    /// function table calls the middle of other functions, and missed 1 533
    /// starts the binary declares outright. A stated start is a fact and goes
    /// in first; the scan then fills the gaps it leaves. `None` = the scan
    /// alone, exactly as before.
    ///
    /// **Sorted by start address**, which every consumer relies on to look a
    /// function up rather than walk the list once per query.
    ///
    /// With the image's word on whether they are all its functions
    /// ([`StatedFunctions::coverage`]): where they are (a WebAssembly
    /// module's bodies), discovery takes them and nothing else.
    pub functions: Option<StatedFunctions<'a>>,
    /// Whole-program propagated types ([`TypePropagatePass`]), as
    /// `(function VA, parameter index) → type name` and `VA → return type`.
    /// Consulted **only where local inference found nothing better** — a type a
    /// function proved about itself always wins over one inferred from its
    /// callers. `None` = per-function typing exactly as before.
    pub type_flow: Option<&'a dyn crate::TypeFlowLookup>,
    /// The program-wide field layout of every class RTTI named
    /// ([`ClassLayoutPass`]), as `(class, field offset) → type name`.
    ///
    /// What it buys is one thing per-function recovery structurally cannot
    /// have: an aggregate with a **program-wide identity**. A field typed by the
    /// constructor that fills it is typed in every method that reads it — which
    /// is what lets a dispatch through `this->impl` resolve at all. `None` =
    /// per-function layout exactly as before.
    pub layout: Option<&'a dyn crate::ClassLayoutLookup>,
    /// Where the image's jump-table bases come from ([`TableBases`]): every address
    /// its code takes, from the `xref` index, built when a graph first meets a table.
    /// A table ends where the next begins, and a graph that knew only its own code's
    /// read into the next function's. `None` = the function's own code's.
    pub table_bases: Option<&'a dyn crate::TableBasesSource>,
    /// How the image ends its strings ([`StringEnds`]): whether a constant that is
    /// the address of text is read as a literal to the NUL after it, and the
    /// runtime's string objects, each of which prints as its text. The frontend
    /// decides it from the image. [`StringEnds::NotRead`] unless attached: text is
    /// read to a NUL, exactly as before.
    pub string_ends: &'a StringEnds,
    /// What the image on disk states of its bytes ([`n0xis_sources::StatedImage`]):
    /// whether a number in its code can be one of its addresses, and which bytes the
    /// loader writes. `None` for a source with no such tables (a process, bytes): then a
    /// number that is a mapped address may be one.
    pub image: Option<&'a dyn n0xis_sources::StatedImage>,
}

/// The function extents an image states, and whether they are all of its
/// functions ([`n0xis_sources::StartCoverage`]) — one value, so a list
/// cannot be attached without saying which it is.
#[derive(Clone, Copy, Debug)]
pub struct StatedFunctions<'a> {
    /// Sorted by `(start, exclusive end)`, one entry per distinct pair
    /// ([`StatedFunction::merged`]), each with what states it; `end <= start`
    /// is a start with no stated extent.
    pub extents: &'a [StatedFunction],
    pub coverage: n0xis_sources::StartCoverage,
    /// Whether any of `extents` has a part apart
    /// ([`StatedFunction::detached`]): worked out once where the list is
    /// attached, so a lookup on an image with none (every ELF) never walks
    /// the list for one.
    any_detached: bool,
}

/// The recovered vtables a pass may read, and how their slots are read.
///
/// One value because the two are one fact: a vtable address means nothing to
/// [`devirtualize`] without the size of the slots it reads out of it, and what
/// a slot's low bit means. The width was a constant eight bytes there, which on
/// a 32-bit image read two slots as one value. Held together, a map cannot be
/// attached without saying how its slots are read, and no `Ctx` carries a slot
/// format that nothing has stated.
#[derive(Clone, Copy)]
pub struct Vtables<'a> {
    /// Vtable address (the vptr an object stores) → class name.
    pub classes: &'a std::sync::Arc<std::collections::HashMap<u64, String>>,
    /// The image's slot width and code-pointer format ([`VtableSlots`]).
    pub slots: VtableSlots,
}

/// The whole-program type store, as the decompiler consumes it. A trait so the
/// core never depends on where the store came from (a live pass, or the JSON
/// `analyze` persisted) — the same Code-seam discipline as `SymbolProvider`.
pub trait TypeFlowLookup {
    /// Propagated type of parameter `index` of the function at `va`.
    fn param(&self, va: u64, index: usize) -> Option<&str>;
    /// Propagated return type of the function at `va`.
    fn ret(&self, va: u64) -> Option<&str>;

    /// A token identifying **which types this store will give**, folded into the
    /// decompile-cache key. Load-bearing for the same reason
    /// [`SymbolProvider::symbol_fingerprint`](n0xis_sources::SymbolProvider::symbol_fingerprint)
    /// is: a decompile cached before `analyze --typeflow` ran embeds the old,
    /// untyped rendering, and without this it would keep being served.
    fn type_flow_fingerprint(&self) -> String {
        String::new()
    }
}

/// The unified per-class field layout, as the decompiler consumes it. A trait
/// for the same reason [`TypeFlowLookup`] is one: the core never learns whether
/// the store came from a live pass or from the JSON `analyze --layout`
/// persisted.
pub trait ClassLayoutLookup {
    /// The proven type of `class`'s field at `offset`. `None` when nothing
    /// proved one, or when two methods disagreed.
    fn field_type(&self, class: &str, offset: i64) -> Option<&str>;

    /// A token identifying **which layouts this store will give**, folded into
    /// the decompile-cache key — a decompile rendered before the layout existed
    /// embeds the unresolved dispatch and must not keep being served.
    fn layout_fingerprint(&self) -> String {
        String::new()
    }
}

/// What a [`Ctx`] knows of how its image ends its strings until it is told.
static NOT_READ: StringEnds = StringEnds::NotRead;

impl<'a> Ctx<'a> {
    pub fn new(source: &'a dyn MemorySource, arch: &'a dyn Arch) -> Self {
        Ctx {
            source,
            arch,
            symbols: None,
            modules: None,
            noreturn: None,
            noreturn_on_demand: false,
            lift_asks_callees: true,
            vtables: None,
            subclassed: None,
            eh: None,
            functions: None,
            type_flow: None,
            layout: None,
            table_bases: None,
            string_ends: &NOT_READ,
            image: None,
        }
    }
    pub fn with_symbols(mut self, symbols: &'a dyn SymbolProvider) -> Self {
        self.symbols = Some(symbols);
        self
    }
    pub fn with_modules(mut self, modules: &'a dyn ModuleProvider) -> Self {
        self.modules = Some(modules);
        self
    }
    /// Attach a set of proven-noreturn function addresses (see the field docs).
    pub fn with_noreturn(mut self, noreturn: &'a std::collections::HashSet<n0xis_contracts::Va>) -> Self {
        self.noreturn = Some(noreturn);
        self
    }
    /// This context, for lifting a function whose callees are not asked about.
    pub(crate) fn asking_nothing(&self) -> Self {
        Ctx { lift_asks_callees: false, ..*self }
    }

    /// Ask callees whether they come back (see the field docs).
    pub fn with_noreturn_on_demand(mut self) -> Self {
        self.noreturn_on_demand = true;
        self
    }
    /// Attach how the image ends its strings (see the field docs).
    pub fn with_string_ends(mut self, string_ends: &'a StringEnds) -> Self {
        self.string_ends = string_ends;
        self
    }
    /// Attach what the image states of its bytes (see the field docs).
    pub fn with_image(mut self, image: &'a dyn n0xis_sources::StatedImage) -> Self {
        self.image = Some(image);
        self
    }
    /// Attach the recovered vtable-address → class-name map and how the
    /// image's slots are read (see [`Vtables`]).
    pub fn with_vtables(mut self, classes: &'a std::sync::Arc<std::collections::HashMap<u64, String>>, slots: VtableSlots) -> Self {
        self.vtables = Some(Vtables { classes, slots });
        self
    }
    /// Attach the set of classes that have a subclass here (see the field docs).
    pub fn with_subclassed(mut self, s: &'a std::sync::Arc<Subclasses>) -> Self {
        self.subclassed = Some(s);
        self
    }
    /// Attach this function's exception regions (see the field docs).
    pub fn with_eh(mut self, eh: &'a [crate::EhRegion]) -> Self {
        self.eh = Some(eh);
        self
    }
    /// Attach the function starts/ends the image states, and whether they are
    /// every function it has (see the field docs).
    pub fn with_stated_functions(
        mut self,
        extents: &'a [StatedFunction],
        coverage: n0xis_sources::StartCoverage,
    ) -> Self {
        let any_detached = extents.iter().any(|f| !f.detached().is_empty());
        self.functions = Some(StatedFunctions { extents, coverage, any_detached });
        self
    }

    /// The stated function `at` is code of, in `[start, end)` or in a part
    /// apart ([`StatedFunction::holds`]) — the one answer to "which function
    /// holds this address" every reader of [`Self::functions`] asks.
    ///
    /// By start first: the nearest starts at or below `at` (a few, since an
    /// export with no length and an unwind entry can share one start). Only
    /// where that misses and the list has parts apart are they asked, since
    /// a part can lie anywhere, below its function's start too.
    pub fn function_holding(&self, at: n0xis_contracts::Va) -> Option<&'a StatedFunction> {
        let f = self.functions?;
        let i = f.extents.partition_point(|s| s.start.0 <= at.0);
        if let Some(hit) = f.extents[..i].iter().rev().take(8).find(|s| s.holds(at)) {
            return Some(hit);
        }
        if f.any_detached {
            return f.extents.iter().find(|s| s.detached().iter().any(|p| p.holds(at)));
        }
        None
    }
    /// The code around `at` that no stated function holds: from the end of the nearest
    /// before it to the start of the nearest after. A start stated with no extent (an
    /// export's) ends it too, on either side. `None` where a function holds `at`, or
    /// where none is stated on one of its sides.
    pub fn between_functions(&self, at: n0xis_contracts::Va) -> Option<(n0xis_contracts::Va, n0xis_contracts::Va)> {
        if self.function_holding(at).is_some() {
            return None;
        }
        let f = self.functions?;
        let i = f.extents.partition_point(|s| s.start.0 <= at.0);
        let mut from = f.extents[..i].iter().rev().take(8).map(|s| s.start.0.max(s.end.0)).max()?;
        let mut to = f.extents.get(i)?.start.0;
        if f.any_detached {
            for p in f.extents.iter().flat_map(|s| s.detached()) {
                if p.start.0 > at.0 {
                    to = to.min(p.start.0);
                } else {
                    from = from.max(p.end.0);
                }
            }
        }
        Some((n0xis_contracts::Va(from), n0xis_contracts::Va(to)))
    }
    /// Attach the whole-program type store (see the field docs).
    pub fn with_type_flow(mut self, flow: &'a dyn crate::TypeFlowLookup) -> Self {
        self.type_flow = Some(flow);
        self
    }
    /// Attach the program-wide class-layout store (see the field docs).
    /// Attach where the image's jump-table bases come from (see the field docs).
    pub fn with_table_bases(mut self, bases: &'a dyn crate::TableBasesSource) -> Self {
        self.table_bases = Some(bases);
        self
    }
    pub fn with_layout(mut self, layout: &'a dyn crate::ClassLayoutLookup) -> Self {
        self.layout = Some(layout);
        self
    }
}

/// One analysis step with a typed input/output contract, à la LLVM passes /
/// Bevy systems. Every capability in N0xis is (or becomes) a `Pass`, and each
/// emits a schema'd artifact the frontends can request individually.
pub trait Pass {
    type In;
    type Out;

    /// Stable id, linked to the emitted schema (see `n0xis-contracts::schema`).
    fn name(&self) -> &'static str;

    /// Run the pass against `ctx`.
    fn run(&self, ctx: &Ctx, input: Self::In) -> Result<Self::Out, CoreError>;
}
