// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The analysis DB (ROADMAP Phase 6): user/agent-asserted **names, type
//! notes, and comments** at an address, kept as **versioned truth** — every
//! change is appended to that address's `history` rather than silently
//! overwriting the previous value, so "what did we used to think this was"
//! is always answerable. Complements `patch` (Phase 2's already-versioned
//! byte-level journal, `applied`/`undone` with timestamps) rather than
//! replacing it — together they're the "names/types/comments/patches"
//! versioned truth ROADMAP Phase 6 asks for. Storage: the same storage-only
//! split as [`selection`](crate::selection)/[`table`](crate::table), one map
//! of records keyed by address per [`Scope`]:
//!
//! - **each native image** (PE, ELF; a live process by its main module's
//!   file) has a map of its own, under the digest of the image's file, in
//!   `.n0x/annotations-images.json`
//!   (`BTreeMap<identity, BTreeMap<va-hex, AnnotationRecord>>`). A record made
//!   on one image applied to every image at the same address until
//!   2026-11-14: a rename of `t1`'s function was printed as the name of
//!   whatever another image held there, unflagged (audit 2026-11-06). The
//!   records still key by **absolute address** within an image: a process the
//!   loader placed elsewhere (ASLR) has them at the wrong addresses, a known
//!   limit;
//! - **records made before that**, which carry no image, stay in
//!   `.n0x/annotations.json`: **unbound**, listed as such, never applied to
//!   output, until `annotate bind --file <image>` moves them under that
//!   image ([`bind_unbound`]);
//! - **each WebAssembly module** has a map of its own, under the module's
//!   identity, in `.n0x/annotations-modules.json`
//!   (`BTreeMap<identity, BTreeMap<va-hex, AnnotationRecord>>`).
//!
//! A module's positions are offsets into the module, so every module's code
//! sits at small numbers from 0: two modules in one project keyed by address
//! alone would share keys, and a rename saved on one would land on whatever
//! the other has at that offset (docs/design/WASM.md §5 decision 1). The
//! modules have their own file so that a build from before scopes, which
//! reads `annotations.json` alone, never reads a module's record as a native
//! one.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use n0xis_contracts::Va;
use serde::{Deserialize, Serialize};

use crate::resolve;

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One recorded change to a single field of an [`AnnotationRecord`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnotationChange {
    /// `"name"` | `"type"` | `"comment"`.
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    pub unix: u64,
}

/// The current facts about one address, plus the full history that produced
/// them. Any field can be absent (nothing asserted yet).
///
/// Variable annotations live in three pairs of maps, one per naming of stack
/// locals. A stack local's key is its synthesized name, and what that name says
/// changed twice ([`EarlierNaming`]): it was the **magnitude** of the offset its
/// address was formed with, then that offset with its sign, and is now the slot's
/// distance from one origin the function has. A key saved before a change may be
/// the name of another slot now, and read as a current key it silently lands
/// there. So a key of an earlier naming is never stored where current keys are: it
/// is kept in the maps of its own naming and placed by [`Self::placed_vars`] among
/// the variables a function actually has. There is no version to consult in
/// memory; which map a key is in *is* which naming it was written under.
///
/// On disk the record is [`RecordOnDisk`], which carries that version as
/// `var_key_version`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(try_from = "RecordOnDisk", into = "RecordOnDisk")]
pub struct AnnotationRecord {
    pub va: Va,
    pub name: Option<String>,
    pub type_note: Option<String>,
    pub comment: Option<String>,
    /// Per-function local/parameter renames, keyed by the variable's **displayed**
    /// name in the decompiler (`local_78`, `rcx`, `v3`) → the user's chosen name.
    /// Lives on the function-start record (the `va` a decompile is addressed by),
    /// so one record carries the whole function's variable renames. Every key
    /// here is exact: it is the name the variable has now.
    pub var_names: BTreeMap<String, String>,
    /// Per-function C-type overrides, keyed by the variable's **synthesized**
    /// displayed name (`local_78`, `rcx`, `v3`) → a C-type string, plus the
    /// reserved key `"@return"` for the return type. Parallel to [`Self::var_names`].
    pub var_types: BTreeMap<String, String>,
    /// Renames stored under a key of [`EarlierNaming::Magnitude`] that has not
    /// been settled onto one slot: never applied as an exact key, only placed by
    /// that naming's rule ([`Self::placed_vars`]). Private, so nothing outside
    /// this module can move a key between the namings.
    earlier_var_names: BTreeMap<String, String>,
    /// Types stored the same way. Parallel to [`Self::earlier_var_names`].
    earlier_var_types: BTreeMap<String, String>,
    /// Renames stored under a key of [`EarlierNaming::AsWritten`], kept the same
    /// way. Apart from the magnitude naming's, since `local_8` of one is not
    /// `local_8` of the other and a record can hold both.
    version_2_var_names: BTreeMap<String, String>,
    /// Types stored the same way. Parallel to [`Self::version_2_var_names`].
    version_2_var_types: BTreeMap<String, String>,
    /// User bookmark ("favorite") on this address — so a Bookmarks/Notes panel can
    /// list it even when nothing else is asserted here (a plain "remember this
    /// line/function"). A function rename or a line comment is already navigable;
    /// this flag is for addresses the user marks without renaming/commenting.
    pub bookmark: bool,
    pub history: Vec<AnnotationChange>,
}

/// The variable-key naming every record is written under now: a stack local is
/// named by its distance from the function's one origin. A record without
/// `var_key_version` is version 1. Only this version is written.
const VAR_KEY_VERSION: u64 = 3;

/// A naming of stack locals that is not the one of now. Each is what a file's
/// `var_key_version` says its keys were written under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlierNaming {
    /// Version 1: the magnitude of the offset the address was formed with, so
    /// `rsp + 8` and `rsp - 8` were both `local_8`.
    Magnitude,
    /// Version 2: that offset with its sign, from whichever register version the
    /// address was formed from, so one slot was `local_8` before a `push` and
    /// `local_10` after it, and two slots could share one name.
    AsWritten,
}

impl EarlierNaming {
    const ALL: [EarlierNaming; 2] = [EarlierNaming::Magnitude, EarlierNaming::AsWritten];

    /// The naming a file of this version has its keys in; `None` is the one of
    /// now. A version this build does not know is an error, not a guess: reading
    /// a newer naming's keys by an older rule is the wrong answer the version
    /// exists to prevent.
    fn of_version(version: Option<u64>) -> std::result::Result<Option<EarlierNaming>, u64> {
        match version {
            None | Some(1) => Ok(Some(EarlierNaming::Magnitude)),
            Some(2) => Ok(Some(EarlierNaming::AsWritten)),
            Some(VAR_KEY_VERSION) => Ok(None),
            Some(other) => Err(other),
        }
    }

    fn version(self) -> u64 {
        match self {
            EarlierNaming::Magnitude => 1,
            EarlierNaming::AsWritten => 2,
        }
    }

    /// The slots a key of this naming could mean, as the offsets their addresses
    /// were formed with. Those are the names the slots have now only in a function
    /// whose slots kept theirs ([`FunctionVars::slots_named_as_written`]). A key
    /// that naming never printed stands for itself.
    fn candidates(self, key: &str) -> Vec<String> {
        let slots = match self {
            EarlierNaming::Magnitude => n0xis_core::earlier_stack_local_slots(key),
            EarlierNaming::AsWritten => None,
        };
        slots.unwrap_or_else(|| vec![key.to_string()])
    }
}

/// The variables a function has, as a saved annotation is placed among them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionVars {
    /// The key of each, under the naming of now.
    pub keys: BTreeSet<String>,
    /// Every stack slot of the function is shown to be called what it was called
    /// while a name was the offset its address was formed with
    /// (`n0xis_core::slots_named_as_written`). Where it is not, a key of an earlier
    /// naming may be the name of another slot now, and is applied to none.
    pub slots_named_as_written: bool,
    /// The slots over the return address, which the earlier namings called slots of the
    /// frame, with the parameter each is now (`n0xis_core::slot_names_of_parameters`).
    pub parameters: BTreeMap<String, String>,
}

impl FunctionVars {
    /// The variable that is at `slot` now, if the function has one: the slot itself, or
    /// the parameter it turned out to be.
    fn at_slot(&self, slot: String) -> Option<String> {
        if self.keys.contains(&slot) {
            return Some(slot);
        }
        self.parameters.get(&slot).filter(|p| self.keys.contains(*p)).cloned()
    }
}

/// An [`AnnotationRecord`] as `annotations.json` (and every answer that
/// carries a record) spells it.
#[derive(Serialize, Deserialize)]
struct RecordOnDisk {
    va: Va,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    type_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    var_names: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    var_types: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    earlier_var_names: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    earlier_var_types: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    version_2_var_names: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    version_2_var_types: BTreeMap<String, String>,
    /// Which naming the keys of `var_names` / `var_types` were written under
    /// ([`EarlierNaming::of_version`]). Absent: version 1, a file from before the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    var_key_version: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bookmark: bool,
    #[serde(default)]
    history: Vec<AnnotationChange>,
}

impl TryFrom<RecordOnDisk> for AnnotationRecord {
    type Error = String;

    /// The keys of a record of an earlier version are sorted by naming as they are
    /// read: every stack local's goes to the maps of the naming it was written
    /// under, and the rest, which all namings spell alike, stay exact.
    fn try_from(d: RecordOnDisk) -> std::result::Result<Self, String> {
        let written_under = EarlierNaming::of_version(d.var_key_version).map_err(|other| {
            format!("the record at {} has var_key_version {other}, which is newer than this build reads (it knows 1 to {VAR_KEY_VERSION})", d.va)
        })?;
        let mut record = AnnotationRecord {
            va: d.va,
            name: d.name,
            type_note: d.type_note,
            comment: d.comment,
            var_names: d.var_names,
            var_types: d.var_types,
            earlier_var_names: d.earlier_var_names,
            earlier_var_types: d.earlier_var_types,
            version_2_var_names: d.version_2_var_names,
            version_2_var_types: d.version_2_var_types,
            bookmark: d.bookmark,
            history: d.history,
        };
        let Some(naming) = written_under else { return Ok(record) };
        for which in VarMap::BOTH {
            let (locals, rest): (BTreeMap<String, String>, _) = std::mem::take(which.of_mut(&mut record)).into_iter().partition(|(key, _)| n0xis_core::is_stack_local_name(key));
            *which.of_mut(&mut record) = rest;
            for (key, value) in locals {
                if which.earlier_mut(naming, &mut record).insert(key.clone(), value).is_some() {
                    // Only a hand-edited file can get here; dropping either
                    // value would lose one the user saved.
                    return Err(format!(
                        "the record at {} holds the {} of `{key}` twice under the naming of version {}",
                        record.va,
                        which.label(),
                        naming.version()
                    ));
                }
            }
        }
        Ok(record)
    }
}

impl From<AnnotationRecord> for RecordOnDisk {
    fn from(r: AnnotationRecord) -> Self {
        RecordOnDisk {
            va: r.va,
            name: r.name,
            type_note: r.type_note,
            comment: r.comment,
            var_names: r.var_names,
            var_types: r.var_types,
            earlier_var_names: r.earlier_var_names,
            earlier_var_types: r.earlier_var_types,
            version_2_var_names: r.version_2_var_names,
            version_2_var_types: r.version_2_var_types,
            var_key_version: Some(VAR_KEY_VERSION),
            bookmark: r.bookmark,
            history: r.history,
        }
    }
}

/// One of a record's two kinds of variable annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarMap {
    Names,
    Types,
}

impl VarMap {
    const BOTH: [VarMap; 2] = [VarMap::Names, VarMap::Types];

    /// The exact map.
    fn of(self, record: &AnnotationRecord) -> &BTreeMap<String, String> {
        match self {
            VarMap::Names => &record.var_names,
            VarMap::Types => &record.var_types,
        }
    }

    fn of_mut(self, record: &mut AnnotationRecord) -> &mut BTreeMap<String, String> {
        match self {
            VarMap::Names => &mut record.var_names,
            VarMap::Types => &mut record.var_types,
        }
    }

    /// The map of keys written under an earlier naming.
    fn earlier(self, naming: EarlierNaming, record: &AnnotationRecord) -> &BTreeMap<String, String> {
        match (naming, self) {
            (EarlierNaming::Magnitude, VarMap::Names) => &record.earlier_var_names,
            (EarlierNaming::Magnitude, VarMap::Types) => &record.earlier_var_types,
            (EarlierNaming::AsWritten, VarMap::Names) => &record.version_2_var_names,
            (EarlierNaming::AsWritten, VarMap::Types) => &record.version_2_var_types,
        }
    }

    fn earlier_mut(self, naming: EarlierNaming, record: &mut AnnotationRecord) -> &mut BTreeMap<String, String> {
        match (naming, self) {
            (EarlierNaming::Magnitude, VarMap::Names) => &mut record.earlier_var_names,
            (EarlierNaming::Magnitude, VarMap::Types) => &mut record.earlier_var_types,
            (EarlierNaming::AsWritten, VarMap::Names) => &mut record.version_2_var_names,
            (EarlierNaming::AsWritten, VarMap::Types) => &mut record.version_2_var_types,
        }
    }

    /// Every key of `record` written under an earlier naming, with its naming.
    fn earlier_keys(self, record: &AnnotationRecord) -> impl Iterator<Item = (EarlierNaming, &String, &String)> {
        EarlierNaming::ALL.into_iter().flat_map(move |naming| self.earlier(naming, record).iter().map(move |(k, v)| (naming, k, v)))
    }

    fn of_placed(self, placed: &mut PlacedVars) -> &mut BTreeMap<String, String> {
        match self {
            VarMap::Names => &mut placed.var_names,
            VarMap::Types => &mut placed.var_types,
        }
    }

    /// The history field a change to one entry is recorded under (`var:<key>`).
    fn history_prefix(self) -> &'static str {
        match self {
            VarMap::Names => "var",
            VarMap::Types => "vartype",
        }
    }

    /// What the value is, for a sentence.
    fn label(self) -> &'static str {
        match self {
            VarMap::Names => "name",
            VarMap::Types => "type",
        }
    }

    /// The command that stores one, for a note telling the user how to re-apply it.
    fn command(self) -> &'static str {
        match self {
            VarMap::Names => "annotate var",
            VarMap::Types => "annotate vartype",
        }
    }
}

/// What became of one earlier-naming annotation among a function's variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EarlierOutcome {
    /// The function has exactly one of the candidates, and no value of its own
    /// stored under that slot's name: applied there.
    Applied(String),
    /// The function has more than one candidate: applying it to one would be
    /// a guess, so it is applied to none.
    Ambiguous(Vec<String>),
    /// The function has exactly one candidate, but that slot carries its own
    /// value stored under its current name, which wins.
    Taken(String),
    /// The function has none of the candidates.
    Absent,
    /// The function's slots are not shown to have the names they had, so the key
    /// may be another slot's name now: applied to none, whichever it has.
    SlotsRenamed,
    /// No function was looked at (no image was named).
    Unchecked,
}

/// One earlier-naming annotation and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierVar {
    which: VarMap,
    pub naming: EarlierNaming,
    pub key: String,
    pub value: String,
    /// The slots the key could mean ([`EarlierNaming::candidates`]).
    pub candidates: Vec<String>,
    pub outcome: EarlierOutcome,
}

/// A saved variable name or type that is applied to no variable, as an answer
/// about the function lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitingVar {
    /// `"name"` or `"type"`.
    pub field: &'static str,
    /// The variable's name when it was saved.
    pub key: String,
    pub value: String,
    /// The `var_key_version` whose naming `key` is in.
    pub key_version: u64,
    /// `slots-renamed`, `ambiguous`, `taken`, `absent`, `unchecked` or `not-printed`.
    pub why: &'static str,
    /// The same said in a sentence, with how to set it again.
    pub note: String,
}

impl EarlierVar {
    /// `"name"` or `"type"`.
    pub fn field(&self) -> &'static str {
        self.which.label()
    }

    /// The sentence every answer that shows the function's annotations
    /// carries for it — the decompile, `annotate show`, a variable write.
    pub fn note(&self) -> String {
        let EarlierVar { which, naming, key, value, candidates, outcome } = self;
        let (field, command) = (which.label(), which.command());
        let head = match naming {
            EarlierNaming::Magnitude => format!(
                "variable {field} `{value}` is stored under `{key}`, a key of the earlier stack-local naming, which gave {} that one name",
                quoted(candidates)
            ),
            EarlierNaming::AsWritten => format!("variable {field} saved under an earlier slot naming: `{key}` = `{value}`"),
        };
        match outcome {
            EarlierOutcome::Applied(slot) => format!(
                "{head}; this function has only `{slot}`, so it is applied there, and the next variable write to this function stores it under `{slot}`"
            ),
            EarlierOutcome::Ambiguous(present) => format!(
                "{head}; this function has {}, so it is applied to none — re-apply it to the one it meant (`{command} --var <one> --value '{value}'`)",
                quoted(present)
            ),
            EarlierOutcome::Taken(slot) => format!(
                "{head}; this function has only `{slot}`, which has its own {field} stored under that name, so `{key}` is not applied"
            ),
            EarlierOutcome::Absent => {
                let none = if candidates.len() == 1 { format!("no `{}`", candidates[0]) } else { "none of them".to_string() };
                format!("{head}; this function has {none}, so it is not applied")
            }
            EarlierOutcome::SlotsRenamed => format!(
                "{head}; slots of this function may have other names now, so it is applied to none — set it again on the slot it belongs to (`{command} --var <slot> --value '{value}'`)"
            ),
            EarlierOutcome::Unchecked => {
                format!("{head}; it applies only where the function shows which slot it meant — name the image (`--file`) to see")
            }
        }
    }

    /// The entry an answer lists it by, unless it is applied.
    pub fn waiting(&self) -> Option<WaitingVar> {
        let why = match &self.outcome {
            EarlierOutcome::Applied(_) => return None,
            EarlierOutcome::Ambiguous(_) => "ambiguous",
            EarlierOutcome::Taken(_) => "taken",
            EarlierOutcome::Absent => "absent",
            EarlierOutcome::SlotsRenamed => "slots-renamed",
            EarlierOutcome::Unchecked => "unchecked",
        };
        Some(WaitingVar { field: self.field(), key: self.key.clone(), value: self.value.clone(), key_version: self.naming.version(), why, note: self.note() })
    }

    /// Is it applied under the very name it was saved under? The page then shows
    /// what the user saved where they saved it, and there is nothing to say.
    fn applied_as_saved(&self) -> bool {
        self.naming == EarlierNaming::AsWritten && matches!(self.outcome, EarlierOutcome::Applied(_))
    }
}

/// One sentence per annotation of an earlier naming that has something to say.
pub fn earlier_notes(earlier: &[EarlierVar]) -> Vec<String> {
    earlier.iter().filter(|e| !e.applied_as_saved()).map(EarlierVar::note).collect()
}

/// Those applied to no variable, as an answer lists them.
pub fn waiting_vars(earlier: &[EarlierVar]) -> Vec<WaitingVar> {
    earlier.iter().filter_map(EarlierVar::waiting).collect()
}

fn quoted(names: &[String]) -> String {
    names.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(" and ")
}

/// A record's variable annotations as they apply to one function: keyed by the
/// names the function's variables have now, plus what became of every
/// earlier-naming one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacedVars {
    pub var_names: BTreeMap<String, String>,
    pub var_types: BTreeMap<String, String>,
    pub earlier: Vec<EarlierVar>,
}

impl PlacedVars {
    /// See [`earlier_notes`].
    pub fn notes(&self) -> Vec<String> {
        earlier_notes(&self.earlier)
    }

    /// Those of the stack slots that are given to the page and are on none of its
    /// variables, whose keys are `on_page`: the bytes of such a slot are now a part of a
    /// larger variable, or the page prints nothing of it. The decompiler drops them
    /// without a word, and the page alone cannot tell.
    pub fn not_printed(&self, on_page: &BTreeSet<&str>) -> Vec<WaitingVar> {
        let given = [(VarMap::Names, &self.var_names), (VarMap::Types, &self.var_types)];
        let of_slots = given.into_iter().flat_map(|(which, map)| map.iter().map(move |(key, value)| (which, key, value)));
        of_slots
            .filter(|(_, key, _)| n0xis_core::is_stack_local_name(key) && !on_page.contains(key.as_str()))
            .map(|(which, key, value)| WaitingVar {
                field: which.label(),
                key: key.clone(),
                value: value.clone(),
                key_version: VAR_KEY_VERSION,
                why: "not-printed",
                note: format!(
                    "variable {} `{value}` is saved for `{key}`, and no variable of this page is that slot: it is not printed here, or its bytes are in a larger one, `uint8_t local_..[..]`, whose name says where it starts; to have it shown, set it on the variable the page has (`{} --var <one> --value '{value}'`)",
                    which.label(),
                    which.command()
                ),
            })
            .collect()
    }
}

/// What a variable write stored, and what became of the record's
/// earlier-naming annotations among the function's variables.
#[derive(Debug, Clone)]
pub struct VarWrite {
    pub record: AnnotationRecord,
    pub earlier: Vec<EarlierVar>,
    /// The keys of earlier namings whose value this write set again, and which so
    /// no longer wait.
    pub replaced: Vec<String>,
}

impl AnnotationRecord {
    /// **The** rule of the earlier namings: where the entry `key` that
    /// `naming` wrote in `which` lands among the variables the function has
    /// (`None` when there is no function to look at). Every reader of a record's
    /// variable annotations and the rekeying on write ask here.
    fn place_earlier(&self, which: VarMap, naming: EarlierNaming, key: &str, function: Option<&FunctionVars>) -> EarlierOutcome {
        let Some(function) = function else { return EarlierOutcome::Unchecked };
        if !function.slots_named_as_written {
            return EarlierOutcome::SlotsRenamed;
        }
        let present: Vec<String> = naming.candidates(key).into_iter().filter_map(|s| function.at_slot(s)).collect();
        // What was saved later says more: the current naming's value, then the one
        // saved while names were as written.
        let taken = |slot: &String| {
            which.of(self).contains_key(slot) || (naming == EarlierNaming::Magnitude && which.earlier(EarlierNaming::AsWritten, self).contains_key(slot))
        };
        match present.as_slice() {
            [] => EarlierOutcome::Absent,
            [slot] if taken(slot) => EarlierOutcome::Taken(slot.clone()),
            [slot] => EarlierOutcome::Applied(slot.clone()),
            _ => EarlierOutcome::Ambiguous(present),
        }
    }

    /// Whether placing this record's variable annotations needs the function's
    /// variables: it holds an earlier-naming one. A record without one applies
    /// the same whatever the function has.
    pub fn needs_function_vars(&self) -> bool {
        VarMap::BOTH.into_iter().any(|which| which.earlier_keys(self).next().is_some())
    }

    /// This record's variable annotations placed among the variables the
    /// function has. Exact keys apply as they are; an earlier-naming key
    /// lands per [`Self::place_earlier`] and is reported either way.
    /// `function_vars` answers the function's variables, or `None` when there is
    /// no function to look at; it is called only when the record holds an
    /// earlier-naming annotation ([`Self::needs_function_vars`]), so a reader
    /// pays for listing the variables only when the answer can change.
    pub fn placed_vars<E>(
        &self,
        function_vars: impl FnOnce() -> std::result::Result<Option<FunctionVars>, E>,
    ) -> std::result::Result<PlacedVars, E> {
        let vars = if self.needs_function_vars() { function_vars()? } else { None };
        Ok(self.place_among(vars.as_ref()))
    }

    fn place_among(&self, function: Option<&FunctionVars>) -> PlacedVars {
        let mut out = PlacedVars { var_names: self.var_names.clone(), var_types: self.var_types.clone(), earlier: Vec::new() };
        for which in VarMap::BOTH {
            for (naming, key, value) in which.earlier_keys(self) {
                let outcome = self.place_earlier(which, naming, key, function);
                if let EarlierOutcome::Applied(slot) = &outcome {
                    which.of_placed(&mut out).insert(slot.clone(), value.clone());
                }
                out.earlier.push(EarlierVar {
                    which,
                    naming,
                    key: key.clone(),
                    value: value.clone(),
                    candidates: naming.candidates(key),
                    outcome,
                });
            }
        }
        out
    }

    /// Settle what the function can settle: every earlier-naming entry that
    /// lands on one slot moves to the exact map under that slot's name.
    /// The value is untouched, and every other earlier entry stays where it is;
    /// nothing is ever dropped.
    fn rekey(&mut self, function: Option<&FunctionVars>) {
        let mut moves: Vec<(VarMap, EarlierNaming, String, String)> = Vec::new();
        for which in VarMap::BOTH {
            for (naming, key, _) in which.earlier_keys(self) {
                if let EarlierOutcome::Applied(slot) = self.place_earlier(which, naming, key, function) {
                    moves.push((which, naming, key.clone(), slot));
                }
            }
        }
        for (which, naming, key, slot) in moves {
            if let Some(value) = self.take_earlier(which, naming, &key, &slot) {
                which.of_mut(self).insert(slot, value);
            }
        }
    }

    /// Take an earlier-naming entry out, whose value is `slot`'s from now on,
    /// recorded in history as `var-key` / `vartype-key` (old key → new key) unless
    /// the two are spelled alike.
    fn take_earlier(&mut self, which: VarMap, naming: EarlierNaming, key: &str, slot: &str) -> Option<String> {
        let value = which.earlier_mut(naming, self).remove(key)?;
        if key != slot {
            self.history.push(AnnotationChange {
                field: format!("{}-key", which.history_prefix()),
                old: Some(key.to_string()),
                new: Some(slot.to_string()),
                unix: now_unix_secs(),
            });
        }
        Some(value)
    }

    /// `value` was just set on `slot`: the waiting entry it replaces waits no
    /// longer. That is the one saved with this very value, for a user who finds
    /// `local_18` = `count` waiting sets `count` on the slot it belongs to; under the
    /// same name if there is one, and otherwise only where one entry has the value,
    /// for of two the write does not say which it meant. An entry with another value
    /// is about another slot, whatever its key, and stays. Returns the keys taken.
    fn settle_replaced(&mut self, which: VarMap, slot: &str, value: &str) -> Vec<String> {
        let mut same: Vec<(EarlierNaming, String)> =
            which.earlier_keys(self).filter(|(_, _, v)| *v == value).map(|(naming, key, _)| (naming, key.clone())).collect();
        if same.iter().any(|(_, key)| key == slot) {
            same.retain(|(_, key)| key == slot);
        } else if same.len() > 1 {
            return Vec::new();
        }
        same.into_iter().filter_map(|(naming, key)| self.take_earlier(which, naming, &key, slot).map(|_| key)).collect()
    }
}

/// Which target a record belongs to.
///
/// Every reader and writer of the store names one, so none can read or write
/// without saying whose records it means. There is no scope of "every native
/// target": a record is about one image.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// One native image, by the digest of its file ([`image_digest`]): a live
    /// process by its main module's file, so it is the same identity `--file`
    /// gives that image.
    Image(String),
    /// One WebAssembly module, by its identity (its `build_id` section, else a
    /// hash of its bytes): a map of its own. A native record never applies to
    /// a module, and a module's never to anything else.
    Module(String),
    /// A target whose identity could not be read (a snapshot, a remote
    /// process, an image file that cannot be read), and why: it holds no
    /// record, and a write to it is refused with this reason.
    Unidentified(String),
}

/// The file records made before images were told apart are kept in: unbound.
pub const NATIVE_STORE: &str = "annotations.json";
/// The file every native image's records are kept in, by identity.
pub const IMAGE_STORE: &str = "annotations-images.json";
/// The file every module's records are kept in, by identity.
pub const MODULE_STORE: &str = "annotations-modules.json";
/// Digests of image files already read, by path, size and modification time.
const DIGEST_CACHE: &str = "image-digests.json";

fn store_path(name: &str) -> Result<std::path::PathBuf> {
    Ok(resolve()?.dir.join(name))
}

/// A store file's contents, or the empty map when it does not exist or holds
/// nothing.
fn read_store<T: Default + serde::de::DeserializeOwned>(name: &str) -> Result<T> {
    let path = store_path(name)?;
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

fn write_store<T: Serialize>(name: &str, value: &T) -> Result<()> {
    let path = store_path(name)?;
    let json = serde_json::to_string_pretty(value).with_context(|| format!("serialize {name}"))?;
    fs::write(&path, json).with_context(|| format!("write {}", path.display()))
}

type Records = BTreeMap<String, AnnotationRecord>;

/// The store a keyed scope lives in.
fn keyed(scope: &Scope) -> Option<(&'static str, &str)> {
    match scope {
        Scope::Image(identity) => Some((IMAGE_STORE, identity)),
        Scope::Module(identity) => Some((MODULE_STORE, identity)),
        Scope::Unidentified(_) => None,
    }
}

fn load_all(scope: &Scope) -> Result<Records> {
    match keyed(scope) {
        Some((store, identity)) => Ok(read_store::<BTreeMap<String, Records>>(store)?.remove(identity).unwrap_or_default()),
        None => Ok(Records::new()),
    }
}

fn save_all(scope: &Scope, records: &Records) -> Result<()> {
    let Some((store, identity)) = keyed(scope) else {
        let Scope::Unidentified(why) = scope else { unreachable!("every other scope is keyed") };
        anyhow::bail!("a record is kept for the image it is about, and this target's cannot be told: {why}");
    };
    let mut all: BTreeMap<String, Records> = read_store(store)?;
    if records.is_empty() {
        all.remove(identity);
    } else {
        all.insert(identity.to_string(), records.clone());
    }
    write_store(store, &all)
}

/// The digest that names a native image: `fnv1a64:<hex>` of every byte of its
/// file, the form a WebAssembly module without a build id is named by. Read
/// once per file and kept in `.n0x/image-digests.json` by path, size and
/// modification time, so a large image is not read again for each command.
/// An error, with the path and why, when the file cannot be read.
pub fn image_digest(path: &std::path::Path) -> Result<String> {
    #[derive(Serialize, Deserialize, PartialEq)]
    struct Seen {
        size: u64,
        modified_ns: u128,
        digest: String,
    }
    let meta = fs::metadata(path).with_context(|| format!("read the image file {}", path.display()))?;
    let modified_ns = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned();
    let mut cache: BTreeMap<String, Seen> = read_store(DIGEST_CACHE).unwrap_or_default();
    if let Some(seen) = cache.get(&key)
        && seen.size == meta.len()
        && seen.modified_ns == modified_ns
    {
        return Ok(seen.digest.clone());
    }
    let bytes = fs::read(path).with_context(|| format!("read the image file {}", path.display()))?;
    let digest = format!("fnv1a64:{:016x}", fnv1a64(&bytes));
    cache.insert(key, Seen { size: meta.len(), modified_ns, digest: digest.clone() });
    // A cache that cannot be written costs a read next time, nothing more.
    let _ = write_store(DIGEST_CACHE, &cache);
    Ok(digest)
}

/// FNV-1a, 64-bit: stable across builds and toolchains, as an identity kept on
/// disk must be.
fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3))
}

/// Records made before images were told apart: they carry no image, and are
/// applied to none. What `annotate list` names, with the command that binds them.
pub fn unbound() -> Result<Vec<AnnotationRecord>> {
    Ok(read_store::<Records>(NATIVE_STORE)?.into_values().collect())
}

/// Bind every unbound record to the image `identity` names: each moves into
/// that image's map, unless the image already holds a record at its address,
/// in which case it stays unbound. Returns `(bound, left unbound)`.
pub fn bind_unbound(identity: &str) -> Result<(usize, usize)> {
    let scope = Scope::Image(identity.to_string());
    let unbound: Records = read_store(NATIVE_STORE)?;
    let mut bound = load_all(&scope)?;
    let mut left = Records::new();
    let mut moved = 0usize;
    for (key, record) in unbound {
        match bound.entry(key) {
            std::collections::btree_map::Entry::Occupied(held) => {
                left.insert(held.key().clone(), record);
            }
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(record);
                moved += 1;
            }
        }
    }
    save_all(&scope, &bound)?;
    write_store(NATIVE_STORE, &left)?;
    Ok((moved, left.len()))
}

/// Every module identity the store holds records for, with how many: what a
/// listing of one scope says it did not list.
pub fn module_scopes() -> Result<Vec<(String, usize)>> {
    Ok(read_store::<BTreeMap<String, Records>>(MODULE_STORE)?.into_iter().map(|(id, r)| (id, r.len())).collect())
}

/// Whether every store file can be read: `Ok` when each is absent or parses.
/// What a reader that renders without the store checks to say why.
pub fn readable() -> Result<()> {
    read_store::<Records>(NATIVE_STORE)?;
    read_store::<BTreeMap<String, Records>>(IMAGE_STORE)?;
    read_store::<BTreeMap<String, Records>>(MODULE_STORE)?;
    Ok(())
}

/// Set one field (`"name"`, `"type"`, or `"comment"`) on the record at `va`,
/// appending a history entry iff the value actually changes. `value: None`
/// clears the field (still recorded in history, so "we un-named this" is
/// visible too). Returns the updated record.
fn set_field(scope: &Scope, va: Va, field: &str, value: Option<String>) -> Result<AnnotationRecord> {
    let mut all = load_all(scope)?;
    let key = va.to_string();
    // Clearing a field where there is no record changes nothing, and makes no
    // record: one was written, with a history entry of `None` to `None`, and
    // `annotate list` counted an annotation nobody made (audit 2026-11-06).
    if value.is_none() && !all.contains_key(&key) {
        return Ok(AnnotationRecord { va, ..Default::default() });
    }
    let record = all.entry(key).or_insert_with(|| AnnotationRecord { va, ..Default::default() });

    let old = match field {
        "name" => record.name.clone(),
        "type" => record.type_note.clone(),
        "comment" => record.comment.clone(),
        other => anyhow::bail!("unknown annotation field '{other}'"),
    };
    if old != value {
        record.history.push(AnnotationChange { field: field.to_string(), old, new: value.clone(), unix: now_unix_secs() });
        match field {
            "name" => record.name = value,
            "type" => record.type_note = value,
            "comment" => record.comment = value,
            _ => unreachable!(),
        }
    }
    let result = record.clone();
    save_all(scope, &all)?;
    Ok(result)
}

pub fn set_name(scope: &Scope, va: Va, name: Option<String>) -> Result<AnnotationRecord> {
    set_field(scope, va, "name", name)
}
pub fn set_type(scope: &Scope, va: Va, type_note: Option<String>) -> Result<AnnotationRecord> {
    set_field(scope, va, "type", type_note)
}
pub fn set_comment(scope: &Scope, va: Va, comment: Option<String>) -> Result<AnnotationRecord> {
    set_field(scope, va, "comment", comment)
}

/// Rename (or, with `value: None`, clear) one decompiled variable on the function
/// whose start is `va`. `key` is the variable's current **displayed** name
/// (`local_78`, `rcx`, `v3`). Appended to history as `var:<key>` so the rename is
/// versioned truth like every other annotation.
///
/// `function_vars` answers the variables the function has, or
/// `None` when there is no function to look at; it is asked only when the
/// record holds an earlier-naming annotation. With them, each such
/// annotation that lands on one slot is first settled under that slot's name
/// ([`AnnotationRecord::placed_vars`] says where each lands).
pub fn set_var_name<E: std::fmt::Display>(
    scope: &Scope,
    va: Va,
    key: &str,
    value: Option<String>,
    function_vars: impl FnOnce() -> std::result::Result<Option<FunctionVars>, E>,
) -> Result<VarWrite> {
    set_var(scope, va, VarMap::Names, key, value, function_vars)
}

/// Set (or, with `value: None`/empty, clear) one variable's C type on the
/// function at `va`. `key` is the variable's displayed name (`local_78`, `rcx`,
/// `v3`) or the reserved `"@return"`. Appended to history as `vartype:<key>`.
/// `function_vars` as for [`set_var_name`].
pub fn set_var_type<E: std::fmt::Display>(
    scope: &Scope,
    va: Va,
    key: &str,
    value: Option<String>,
    function_vars: impl FnOnce() -> std::result::Result<Option<FunctionVars>, E>,
) -> Result<VarWrite> {
    set_var(scope, va, VarMap::Types, key, value, function_vars)
}

fn set_var<E: std::fmt::Display>(
    scope: &Scope,
    va: Va,
    which: VarMap,
    key: &str,
    value: Option<String>,
    function_vars: impl FnOnce() -> std::result::Result<Option<FunctionVars>, E>,
) -> Result<VarWrite> {
    let mut all = load_all(scope)?;
    let record = all.entry(va.to_string()).or_insert_with(|| AnnotationRecord { va, ..Default::default() });
    let vars = if record.needs_function_vars() {
        function_vars().map_err(|e| anyhow::anyhow!("the function's variables could not be listed: {e}"))?
    } else {
        None
    };
    record.rekey(vars.as_ref());
    // `key` is a current name: it goes to the exact map, and an earlier-naming
    // value stored under the same spelling stays where it is.
    let old = which.of(record).get(key).cloned();
    if old != value {
        record.history.push(AnnotationChange {
            field: format!("{}:{key}", which.history_prefix()),
            old,
            new: value.clone(),
            unix: now_unix_secs(),
        });
        match value {
            Some(v) if !v.trim().is_empty() => {
                which.of_mut(record).insert(key.to_string(), v);
            }
            _ => {
                which.of_mut(record).remove(key);
            }
        }
    }
    let replaced = match which.of(record).get(key).cloned() {
        Some(set) => record.settle_replaced(which, key, &set),
        None => Vec::new(),
    };
    let write = VarWrite { record: record.clone(), earlier: record.place_among(vars.as_ref()).earlier, replaced };
    save_all(scope, &all)?;
    Ok(write)
}

/// Set (or clear) the bookmark flag on `va`. Recorded in history like any other
/// field so "when did we bookmark this" is answerable.
pub fn set_bookmark(scope: &Scope, va: Va, on: bool) -> Result<AnnotationRecord> {
    let mut all = load_all(scope)?;
    let record = all.entry(va.to_string()).or_insert_with(|| AnnotationRecord { va, ..Default::default() });
    if record.bookmark != on {
        record.history.push(AnnotationChange {
            field: "bookmark".to_string(),
            old: Some(record.bookmark.to_string()),
            new: Some(on.to_string()),
            unix: now_unix_secs(),
        });
        record.bookmark = on;
    }
    let result = record.clone();
    save_all(scope, &all)?;
    Ok(result)
}

/// The record at `va`, if anything has ever been asserted about it.
pub fn get(scope: &Scope, va: Va) -> Result<Option<AnnotationRecord>> {
    Ok(load_all(scope)?.remove(&va.to_string()))
}

/// Every annotated address, va-sorted (the map is already keyed that way
/// since `Va::to_string()` zero-pads implicitly via consistent hex width —
/// re-sorted numerically here to be robust regardless).
pub fn list(scope: &Scope) -> Result<Vec<AnnotationRecord>> {
    let mut records: Vec<AnnotationRecord> = load_all(scope)?.into_values().collect();
    records.sort_by_key(|r| r.va.0);
    Ok(records)
}

/// Drop every field and the full history at `va`. Returns `true` if a record existed.
pub fn remove(scope: &Scope, va: Va) -> Result<bool> {
    let mut all = load_all(scope)?;
    let removed = all.remove(&va.to_string()).is_some();
    if removed {
        save_all(scope, &all)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CWD_TEST_LOCK;

    /// The identity the tests' image is kept under.
    const IMG: &str = "fnv1a64:0000000000000001";

    fn img() -> Scope {
        Scope::Image(IMG.into())
    }

    fn in_temp_project<T>(f: impl FnOnce() -> T) -> T {
        let _guard = CWD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "n0xis-annotate-test-{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(tmp.join(".n0x")).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        let result = f();
        std::env::set_current_dir(prev).unwrap();
        fs::remove_dir_all(&tmp).ok();
        result
    }

    /// Clearing a field at an address with no record makes none; clearing
    /// one that exists records the change.
    #[test]
    fn clearing_nothing_makes_no_record() {
        in_temp_project(|| {
            set_name(&img(), Va(0x1234), None).unwrap();
            set_comment(&img(), Va(0x1234), None).unwrap();
            assert!(list(&img()).unwrap().is_empty());
            set_name(&img(), Va(0x1234), Some("f".into())).unwrap();
            let rec = set_name(&img(), Va(0x1234), None).unwrap();
            assert_eq!((rec.name, rec.history.len()), (None, 2));
        });
    }

    #[test]
    fn set_name_type_comment_and_read_back() {
        in_temp_project(|| {
            assert!(get(&img(), Va(0x1000)).unwrap().is_none());

            let rec = set_name(&img(), Va(0x1000), Some("parse_header".to_string())).unwrap();
            assert_eq!(rec.name.as_deref(), Some("parse_header"));
            assert_eq!(rec.history.len(), 1);

            let rec = set_type(&img(), Va(0x1000), Some("int(char*, size_t)".to_string())).unwrap();
            assert_eq!(rec.type_note.as_deref(), Some("int(char*, size_t)"));
            let rec = set_comment(&img(), Va(0x1000), Some("bounds-checks then parses".to_string())).unwrap();
            assert_eq!(rec.comment.as_deref(), Some("bounds-checks then parses"));
            assert_eq!(rec.history.len(), 3, "one history entry per distinct field set");

            let fetched = get(&img(), Va(0x1000)).unwrap().expect("record exists");
            assert_eq!(fetched.name.as_deref(), Some("parse_header"));
            assert_eq!(fetched.type_note.as_deref(), Some("int(char*, size_t)"));
        });
    }

    /// Two modules in one project, one offset, two names — and a native
    /// record at the same number: each reads back its own and nothing else
    /// (docs/design/WASM.md §5 decision 1). A module's code sits at small
    /// offsets from 0 whatever the module, so keyed by the offset alone the
    /// second rename overwrote the first, and either showed on the other
    /// module and on every native image with a function at `0x95`.
    #[test]
    fn two_modules_keep_two_names_at_one_offset() {
        in_temp_project(|| {
            let a = Scope::Module("build-id:0011".into());
            let b = Scope::Module("fnv1a64:00000000deadbeef".into());
            set_name(&a, Va(0x95), Some("parse".into())).unwrap();
            set_name(&b, Va(0x95), Some("render".into())).unwrap();
            set_name(&img(), Va(0x95), Some("native_entry".into())).unwrap();

            assert_eq!(get(&a, Va(0x95)).unwrap().and_then(|r| r.name).as_deref(), Some("parse"));
            assert_eq!(get(&b, Va(0x95)).unwrap().and_then(|r| r.name).as_deref(), Some("render"));
            assert_eq!(get(&img(), Va(0x95)).unwrap().and_then(|r| r.name).as_deref(), Some("native_entry"));
            assert_eq!(list(&a).unwrap().len(), 1);
            assert!(get(&Scope::Module("build-id:ffff".into()), Va(0x95)).unwrap().is_none(), "an unknown module has no records");

            // The image's map holds the image's record and nothing else, and
            // nothing is written where records without an image are kept.
            let images: BTreeMap<String, Records> = read_store(IMAGE_STORE).unwrap();
            assert_eq!(images[IMG].len(), 1);
            assert_eq!(images[IMG]["0x95"].name.as_deref(), Some("native_entry"));
            assert!(unbound().unwrap().is_empty());
            assert_eq!(module_scopes().unwrap().len(), 2);

            assert!(remove(&a, Va(0x95)).unwrap());
            assert_eq!(module_scopes().unwrap(), vec![("fnv1a64:00000000deadbeef".to_string(), 1)], "an emptied module leaves the store");
            assert_eq!(get(&b, Va(0x95)).unwrap().and_then(|r| r.name).as_deref(), Some("render"));
        });
    }

    #[test]
    fn renaming_never_loses_the_old_name_versioned_truth() {
        in_temp_project(|| {
            set_name(&img(), Va(0x2000), Some("sub_2000".to_string())).unwrap();
            let rec = set_name(&img(), Va(0x2000), Some("compute_checksum".to_string())).unwrap();
            assert_eq!(rec.name.as_deref(), Some("compute_checksum"));
            assert_eq!(rec.history.len(), 2);
            assert_eq!(rec.history[0].old, None);
            assert_eq!(rec.history[0].new.as_deref(), Some("sub_2000"));
            assert_eq!(rec.history[1].old.as_deref(), Some("sub_2000"));
            assert_eq!(rec.history[1].new.as_deref(), Some("compute_checksum"));
        });
    }

    #[test]
    fn setting_the_same_value_again_does_not_grow_history() {
        in_temp_project(|| {
            set_name(&img(), Va(0x3000), Some("f".to_string())).unwrap();
            let rec = set_name(&img(), Va(0x3000), Some("f".to_string())).unwrap();
            assert_eq!(rec.history.len(), 1, "idempotent set must not add a duplicate history entry");
        });
    }

    /// A function whose slots are called what they always were.
    fn vars(keys: &[&str]) -> FunctionVars {
        FunctionVars { keys: keys.iter().map(|k| k.to_string()).collect(), slots_named_as_written: true, ..Default::default() }
    }

    /// One whose slots are not shown to be.
    fn renamed_vars(keys: &[&str]) -> FunctionVars {
        FunctionVars { slots_named_as_written: false, ..vars(keys) }
    }

    fn names(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// A record as a file from before `var_key_version` holds it.
    fn version_1(var_names: &[(&str, &str)]) -> AnnotationRecord {
        serde_json::from_value(serde_json::json!({ "va": "0x1000", "var_names": names(var_names) })).unwrap()
    }

    fn placed(record: &AnnotationRecord, function_vars: Option<&[&str]>) -> PlacedVars {
        record.placed_vars(|| Ok::<_, ()>(function_vars.map(vars))).unwrap()
    }

    fn outcomes(placed: &PlacedVars) -> Vec<(&str, &EarlierOutcome)> {
        placed.earlier.iter().map(|e| (e.key.as_str(), &e.outcome)).collect()
    }

    /// Plant the test image's whole map in the temp project.
    fn plant(records: &[AnnotationRecord]) {
        save_all(&img(), &records.iter().map(|r| (r.va.to_string(), r.clone())).collect()).unwrap();
    }

    /// The four places a version-1 `local_<hex>` can land, by which of its two
    /// slots the function has — every one reported — a slot's key that naming
    /// never printed, which stands for itself, and a register's, exact and silent.
    #[test]
    fn an_earlier_stack_local_key_lands_by_the_slots_the_function_has() {
        let record = version_1(&[("local_8", "saved"), ("rcx", "counter"), ("local_neg_10", "kept")]);
        let untouched = names(&[("rcx", "counter")]);
        let never_printed = ("local_neg_10", &EarlierOutcome::Absent);

        let only_above = placed(&record, Some(&["local_8", "rcx"]));
        assert_eq!(only_above.var_names, names(&[("local_8", "saved"), ("rcx", "counter")]));
        assert_eq!(outcomes(&only_above), vec![("local_8", &EarlierOutcome::Applied("local_8".into())), never_printed]);

        let only_below = placed(&record, Some(&["local_neg_8", "rcx"]));
        assert_eq!(only_below.var_names, names(&[("local_neg_8", "saved"), ("rcx", "counter")]));
        assert_eq!(outcomes(&only_below), vec![("local_8", &EarlierOutcome::Applied("local_neg_8".into())), never_printed]);

        let both = placed(&record, Some(&["local_8", "local_neg_8"]));
        assert_eq!(both.var_names, untouched, "applied to neither");
        let both_slots = vec!["local_8".to_string(), "local_neg_8".to_string()];
        assert_eq!(outcomes(&both), vec![("local_8", &EarlierOutcome::Ambiguous(both_slots)), never_printed]);
        let note = &both.notes()[0];
        assert!(note.contains("`local_8`") && note.contains("`local_neg_8`") && note.contains("saved"), "{note}");

        let neither = placed(&record, Some(&["local_10"]));
        assert_eq!(neither.var_names, untouched);
        assert_eq!(outcomes(&neither), vec![("local_8", &EarlierOutcome::Absent), never_printed]);
    }

    /// A key written now is exact: `local_8` is the `+8` slot, though the
    /// function has `-8` too, and nothing about it depends on the function.
    #[test]
    fn a_current_stack_local_key_is_exact() {
        let json = serde_json::json!({ "va": "0x1000", "var_names": { "local_8": "now" }, "var_key_version": 3 });
        let record: AnnotationRecord = serde_json::from_value(json).unwrap();
        assert!(!record.needs_function_vars(), "nothing in it depends on the function");
        let both = placed(&record, Some(&["local_8", "local_neg_8"]));
        assert_eq!(both.var_names, names(&[("local_8", "now")]));
        assert!(both.earlier.is_empty());
    }

    /// The one slot an earlier key can mean already has its own value under
    /// its current name: that one is applied, the earlier one reported. With
    /// no function to look at, an earlier key is reported, not guessed.
    #[test]
    fn an_earlier_key_is_never_applied_over_a_current_value_or_without_a_function() {
        let mut record = version_1(&[("local_8", "earlier")]);
        record.var_names.insert("local_neg_8".into(), "current".into());
        let below = placed(&record, Some(&["local_neg_8"]));
        assert_eq!(below.var_names, names(&[("local_neg_8", "current")]));
        assert_eq!(outcomes(&below), vec![("local_8", &EarlierOutcome::Taken("local_neg_8".into()))]);

        let unchecked = placed(&version_1(&[("local_8", "earlier")]), None);
        assert!(unchecked.var_names.is_empty());
        assert_eq!(outcomes(&unchecked), vec![("local_8", &EarlierOutcome::Unchecked)]);
    }

    /// A word over the return address was a slot, `local_8`, and is a parameter, `arg6`. A
    /// name saved for the slot is the parameter's: it was applied to nothing, for the
    /// function has no `local_8`. Beside the slot under the entry both are present still.
    #[test]
    fn an_earlier_key_of_a_word_over_the_return_address_is_the_parameters() {
        let of = |keys: &[&str]| FunctionVars { parameters: names(&[("local_8", "arg6"), ("local_10", "arg7")]), ..vars(keys) };
        for record in [version_1(&[("local_8", "size")]), version_2(&[("local_8", "size")], &[])] {
            let placed = record.place_among(Some(&of(&["arg6", "rax.1"])));
            assert_eq!(placed.var_names, names(&[("arg6", "size")]));
            assert_eq!(outcomes(&placed), vec![("local_8", &EarlierOutcome::Applied("arg6".into()))]);
            // Where the function reads another word and not this one, the name is of nothing.
            assert_eq!(outcomes(&record.place_among(Some(&of(&["arg7"])))), vec![("local_8", &EarlierOutcome::Absent)]);
        }
        let both = version_1(&[("local_8", "size")]).place_among(Some(&of(&["arg6", "local_neg_8"])));
        assert!(matches!(outcomes(&both)[0].1, EarlierOutcome::Ambiguous(slots) if slots.len() == 2), "{both:?}");
    }

    /// Reading a version-1 record sorts its keys by naming: a stack slot's goes
    /// aside, one that names no slot stays exact.
    /// Every record is written as version 3 and reads back the same; a
    /// version this build does not know is refused.
    #[test]
    fn a_version_1_record_reads_into_two_namings_and_writes_as_version_3() {
        let record = version_1(&[("local_8", "a"), ("local_0", "b"), ("local_neg_8", "c"), ("rcx", "d"), ("local_8000000000000000", "e")]);
        assert_eq!(record.var_names, names(&[("rcx", "d")]));
        assert_eq!(record.earlier_var_names, names(&[("local_8", "a"), ("local_0", "b"), ("local_neg_8", "c"), ("local_8000000000000000", "e")]));

        let written = serde_json::to_value(&record).unwrap();
        assert_eq!(written["var_key_version"], 3);
        assert_eq!(written["earlier_var_names"]["local_8"], "a");
        let again: AnnotationRecord = serde_json::from_value(written.clone()).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), written, "it reads back as written");

        let newer = serde_json::json!({ "va": "0x1000", "var_key_version": 99 });
        let refused = serde_json::from_value::<AnnotationRecord>(newer).unwrap_err().to_string();
        assert!(refused.contains("99"), "{refused}");
        let doubled = serde_json::json!({ "va": "0x1000", "var_names": { "local_8": "a" }, "earlier_var_names": { "local_8": "b" } });
        assert!(serde_json::from_value::<AnnotationRecord>(doubled).is_err(), "never drops one of two values for a key");
    }

    /// A record as a build that named a slot by the offset as written holds it.
    fn version_2(var_names: &[(&str, &str)], var_types: &[(&str, &str)]) -> AnnotationRecord {
        let json = serde_json::json!({ "va": "0x1000", "var_names": names(var_names), "var_types": names(var_types), "var_key_version": 2 });
        serde_json::from_value(json).unwrap()
    }

    /// A slot's name saved while it was the offset as written is applied where the
    /// function's slots are shown to have kept theirs, and nowhere else, though the
    /// function has a slot of that name: that one is another. What names no slot
    /// applies either way.
    #[test]
    fn a_slots_name_as_written_waits_where_the_slots_were_renamed() {
        let record = version_2(&[("local_18", "count"), ("rcx", "counter"), ("v3", "total")], &[("local_18", "int"), ("@return", "long")]);
        let has = ["local_18", "local_8", "rcx", "v3"];

        let renamed = record.placed_vars(|| Ok::<_, ()>(Some(renamed_vars(&has)))).unwrap();
        assert_eq!(renamed.var_names, names(&[("rcx", "counter"), ("v3", "total")]), "what was saved for another slot is not this one's");
        assert_eq!(renamed.var_types, names(&[("@return", "long")]));
        let waiting = waiting_vars(&renamed.earlier);
        let said: Vec<_> = waiting.iter().map(|w| (w.field, w.key.as_str(), w.value.as_str(), w.key_version, w.why)).collect();
        assert_eq!(said, vec![("name", "local_18", "count", 2, "slots-renamed"), ("type", "local_18", "int", 2, "slots-renamed")]);
        assert!(waiting[0].note.contains("`local_18` = `count`") && waiting[0].note.contains("set it again on the slot it belongs to"), "{}", waiting[0].note);
        assert_eq!(renamed.notes().len(), 2);

        let kept = placed(&record, Some(&has));
        assert_eq!(kept.var_names, names(&[("local_18", "count"), ("rcx", "counter"), ("v3", "total")]));
        assert_eq!(kept.var_types, names(&[("local_18", "int"), ("@return", "long")]));
        assert!(waiting_vars(&kept.earlier).is_empty() && kept.notes().is_empty(), "shown where it was saved, so there is nothing to say");

        let gone = placed(&record, Some(&["local_8"]));
        assert_eq!(waiting_vars(&gone.earlier)[0].why, "absent");
        assert_eq!(waiting_vars(&placed(&record, None).earlier)[0].why, "unchecked");
    }

    /// `count` was given to `local_8`, whose bytes are printed as the second half of
    /// `local_0` since: the page has no variable to show it on, and the answer says so. What
    /// names no slot is not listed: a style prints its own registers.
    #[test]
    fn a_name_saved_for_a_slot_the_page_has_no_variable_of_is_listed() {
        let placed = PlacedVars { var_names: names(&[("local_0", "head"), ("local_8", "count"), ("v3", "total")]), var_types: names(&[("local_18", "int")]), earlier: Vec::new() };
        let listed = placed.not_printed(&BTreeSet::from(["local_0", "rcx"]));
        let said: Vec<_> = listed.iter().map(|w| (w.field, w.key.as_str(), w.value.as_str(), w.key_version, w.why)).collect();
        assert_eq!(said, vec![("name", "local_8", "count", 3, "not-printed"), ("type", "local_18", "int", 3, "not-printed")]);
        assert!(listed[0].note.contains("`count` is saved for `local_8`") && listed[0].note.contains("annotate var --var <one> --value 'count'"), "{}", listed[0].note);
        assert!(placed.not_printed(&BTreeSet::from(["local_0", "local_8", "local_18"])).is_empty());
    }

    /// The magnitude naming's rule speaks of offsets as written too: where the slots
    /// were renamed its key is applied to none, the one candidate the function has
    /// included. Of one slot's two earlier names the later saved is applied.
    #[test]
    fn a_magnitude_key_waits_where_the_slots_were_renamed() {
        let record = version_1(&[("local_8", "saved")]);
        let renamed = record.placed_vars(|| Ok::<_, ()>(Some(renamed_vars(&["local_neg_8"])))).unwrap();
        assert!(renamed.var_names.is_empty());
        assert_eq!(outcomes(&renamed), vec![("local_8", &EarlierOutcome::SlotsRenamed)]);

        let mut both = version_2(&[("local_8", "later")], &[]);
        both.earlier_var_names = names(&[("local_8", "earlier")]);
        let one = placed(&both, Some(&["local_8"]));
        assert_eq!(one.var_names, names(&[("local_8", "later")]));
        assert_eq!(outcomes(&one)[0], ("local_8", &EarlierOutcome::Taken("local_8".into())));
    }

    /// Read and written back, a record keeps every key and value a user saved, each
    /// under the naming it was saved in, and says the version of now.
    #[test]
    fn a_record_of_any_version_keeps_every_key_when_written() {
        let mut version_2 = version_2(&[("local_18", "count"), ("rcx", "counter")], &[("local_neg_8", "int")]);
        version_2.earlier_var_names = names(&[("local_18", "older")]);
        let written = serde_json::to_value(&version_2).unwrap();
        assert_eq!(written["var_key_version"], 3);
        assert_eq!(written["var_names"], serde_json::json!({ "rcx": "counter" }));
        assert_eq!(written["version_2_var_names"], serde_json::json!({ "local_18": "count" }));
        assert_eq!(written["version_2_var_types"], serde_json::json!({ "local_neg_8": "int" }));
        assert_eq!(written["earlier_var_names"], serde_json::json!({ "local_18": "older" }));
        let again: AnnotationRecord = serde_json::from_value(written.clone()).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), written);

        // What is written now is exact, whatever the function's slots were called.
        let now: AnnotationRecord =
            serde_json::from_value(serde_json::json!({ "va": "0x1000", "var_names": { "local_18": "now" }, "var_key_version": 3 })).unwrap();
        assert!(!now.needs_function_vars());
        assert_eq!(placed(&now, None).var_names, names(&[("local_18", "now")]));

        let twice = serde_json::json!({ "va": "0x1000", "var_key_version": 2, "var_names": { "local_8": "a" }, "version_2_var_names": { "local_8": "b" } });
        assert!(serde_json::from_value::<AnnotationRecord>(twice).is_err(), "never drops one of two values for a key");
    }

    /// Setting a waiting name again, on the slot it belongs to, ends its wait and is
    /// in the record's history. Another name given to the slot spelled as the waiting
    /// one is says nothing of it: that is another slot.
    #[test]
    fn a_waiting_name_set_again_waits_no_longer() {
        in_temp_project(|| {
            plant(&[version_2(&[("local_18", "count"), ("local_20", "size")], &[("local_18", "int"), ("local_20", "int")])]);
            let function = || Ok::<_, String>(Some(renamed_vars(&["local_18", "local_8"])));
            let other = set_var_name(&img(), Va(0x1000), "local_18", Some("saved_rbp".into()), function).unwrap();
            assert!(other.replaced.is_empty());
            assert_eq!(other.record.var_names, names(&[("local_18", "saved_rbp")]));
            assert_eq!(other.record.version_2_var_names, names(&[("local_18", "count"), ("local_20", "size")]));

            let again = set_var_name(&img(), Va(0x1000), "local_8", Some("count".into()), function).unwrap();
            assert_eq!(again.replaced, vec!["local_18"]);
            assert_eq!(again.record.version_2_var_names, names(&[("local_20", "size")]));
            let last = again.record.history.last().unwrap();
            assert_eq!((last.field.as_str(), last.old.as_deref(), last.new.as_deref()), ("var-key", Some("local_18"), Some("local_8")));

            // Two wait with this type, and the write does not say which it meant.
            let either = set_var_type(&img(), Va(0x1000), "local_8", Some("int".into()), function).unwrap();
            assert!(either.replaced.is_empty());
            assert_eq!(either.record.version_2_var_types.len(), 2);
        });
    }

    /// A write settles every earlier key that lands on one slot under that
    /// slot's name, value and all, and records the move.
    #[test]
    fn a_variable_write_settles_what_the_function_settles() {
        in_temp_project(|| {
            let mut record = version_1(&[("local_8", "saved")]);
            record.earlier_var_types = names(&[("local_8", "int64_t")]);
            plant(&[record]);

            let write = set_var_name(&img(), Va(0x1000), "rcx", Some("counter".into()), || Ok::<_, String>(Some(vars(&["local_neg_8", "rcx"])))).unwrap();
            let record = write.record;
            assert_eq!(record.var_names, names(&[("local_neg_8", "saved"), ("rcx", "counter")]));
            assert_eq!(record.var_types, names(&[("local_neg_8", "int64_t")]));
            assert!(!record.needs_function_vars(), "nothing left under the earlier naming");
            assert!(write.earlier.is_empty());
            let moves: Vec<(&str, Option<&str>, Option<&str>)> =
                record.history.iter().filter(|h| h.field.ends_with("-key")).map(|h| (h.field.as_str(), h.old.as_deref(), h.new.as_deref())).collect();
            assert_eq!(moves, vec![("var-key", Some("local_8"), Some("local_neg_8")), ("vartype-key", Some("local_8"), Some("local_neg_8"))]);
        });
    }

    /// An ambiguous earlier key survives a write to the same spelling: the new
    /// value is the `+8` slot's, the earlier one stays aside with its note,
    /// and both are on disk.
    #[test]
    fn an_ambiguous_earlier_key_survives_a_write_to_the_same_name() {
        in_temp_project(|| {
            plant(&[version_1(&[("local_8", "earlier")])]);
            let both = || Ok::<_, String>(Some(vars(&["local_8", "local_neg_8"])));
            let write = set_var_name(&img(), Va(0x1000), "local_8", Some("current".into()), both).unwrap();
            assert_eq!(write.record.var_names, names(&[("local_8", "current")]));
            assert_eq!(write.record.earlier_var_names, names(&[("local_8", "earlier")]));
            assert!(matches!(write.earlier[0].outcome, EarlierOutcome::Ambiguous(_)), "{:?}", write.earlier);

            let raw: serde_json::Value = serde_json::from_str(&fs::read_to_string(store_path(IMAGE_STORE).unwrap()).unwrap()).unwrap();
            let raw = &raw[IMG];
            assert_eq!(raw["0x1000"]["var_key_version"], 3);
            assert_eq!(raw["0x1000"]["var_names"]["local_8"], "current");
            assert_eq!(raw["0x1000"]["earlier_var_names"]["local_8"], "earlier");
        });
    }

    /// A write with no image settles nothing and keeps the earlier key aside;
    /// a later write whose image has one of its slots settles it.
    #[test]
    fn a_later_write_settles_a_key_once_the_image_disambiguates() {
        in_temp_project(|| {
            plant(&[version_1(&[("local_8", "earlier")])]);
            let unchecked = set_var_name(&img(), Va(0x1000), "rcx", Some("counter".into()), || Ok::<_, String>(None)).unwrap();
            assert_eq!(unchecked.record.earlier_var_names, names(&[("local_8", "earlier")]));
            assert_eq!(unchecked.earlier[0].outcome, EarlierOutcome::Unchecked);

            let settled = set_var_type(&img(), Va(0x1000), "rcx", Some("int".into()), || Ok::<_, String>(Some(vars(&["local_neg_8", "rcx"])))).unwrap();
            assert_eq!(settled.record.var_names, names(&[("local_neg_8", "earlier"), ("rcx", "counter")]));
            assert!(settled.record.earlier_var_names.is_empty());
        });
    }

    /// A store this build cannot read is never written over: a record of a
    /// newer version at one address makes every read fail and every write to
    /// any address fail, and the file keeps its bytes.
    #[test]
    fn an_unreadable_store_refuses_every_write() {
        in_temp_project(|| {
            let newer = r#"{ "fnv1a64:0000000000000001": { "0x2000": { "va": "0x2000", "var_names": { "local_8": "kept" }, "var_key_version": 99 } } }"#;
            fs::write(store_path(IMAGE_STORE).unwrap(), newer).unwrap();
            assert!(get(&img(), Va(0x1000)).is_err());
            assert!(list(&img()).is_err());
            assert!(set_name(&img(), Va(0x1000), Some("f".into())).is_err());
            assert!(set_var_name(&img(), Va(0x1000), "rcx", Some("x".into()), || Ok::<_, String>(None)).is_err());
            assert!(set_bookmark(&img(), Va(0x1000), true).is_err());
            assert!(remove(&img(), Va(0x2000)).is_err());
            assert_eq!(fs::read_to_string(store_path(IMAGE_STORE).unwrap()).unwrap(), newer, "the file keeps its bytes");
        });
    }

    /// A record of one image is not another's; a record with no image is
    /// listed as unbound, applies to none, and `bind_unbound` moves it under
    /// an image, leaving one whose address that image already holds.
    #[test]
    fn records_belong_to_one_image_and_unbound_ones_are_bound_by_asking() {
        in_temp_project(|| {
            let other = Scope::Image("fnv1a64:0000000000000002".into());
            set_name(&img(), Va(0x1139), Some("t1_target".into())).unwrap();
            assert!(get(&other, Va(0x1139)).unwrap().is_none(), "another image has no record there");

            let old = r#"{ "0x1139": { "va": "0x1139", "name": "old_one" }, "0x2000": { "va": "0x2000", "name": "old_two" } }"#;
            fs::write(store_path(NATIVE_STORE).unwrap(), old).unwrap();
            assert_eq!(unbound().unwrap().len(), 2);
            assert!(get(&other, Va(0x2000)).unwrap().is_none(), "an unbound record applies to no image");

            assert_eq!(bind_unbound(IMG).unwrap(), (1, 1), "0x1139 is held by the image already");
            assert_eq!(get(&img(), Va(0x2000)).unwrap().and_then(|r| r.name).as_deref(), Some("old_two"));
            assert_eq!(get(&img(), Va(0x1139)).unwrap().and_then(|r| r.name).as_deref(), Some("t1_target"));
            assert_eq!(unbound().unwrap().len(), 1);
        });
    }

    /// A target that cannot be told is given no record, and a write to it
    /// says why.
    #[test]
    fn a_target_with_no_identity_holds_nothing_and_refuses_a_write() {
        in_temp_project(|| {
            let none = Scope::Unidentified("a snapshot names no image file".into());
            assert!(list(&none).unwrap().is_empty());
            let e = set_name(&none, Va(0x10), Some("f".into())).unwrap_err().to_string();
            assert!(e.contains("a snapshot names no image file"), "{e}");
        });
    }

    /// The digest is the file's, read once: a file changed in size or time is
    /// read again.
    #[test]
    fn an_image_digest_is_its_files_and_is_kept() {
        in_temp_project(|| {
            let path = std::env::current_dir().unwrap().join("image.bin");
            fs::write(&path, b"abc").unwrap();
            // FNV-1a 64 of "abc", by its published constants.
            assert_eq!(image_digest(&path).unwrap(), "fnv1a64:e71fa2190541574b");
            let cache: serde_json::Value = serde_json::from_str(&fs::read_to_string(store_path(DIGEST_CACHE).unwrap()).unwrap()).unwrap();
            assert_eq!(cache.as_object().unwrap().len(), 1);
            fs::write(&path, b"abcd").unwrap();
            assert_ne!(image_digest(&path).unwrap(), "fnv1a64:e71fa2190541574b");
            assert!(image_digest(&path.with_extension("gone")).unwrap_err().to_string().contains("image.gone"));
        });
    }

    #[test]
    fn list_is_va_sorted_and_remove_drops_everything() {
        in_temp_project(|| {
            set_name(&img(), Va(0x3000), Some("c".to_string())).unwrap();
            set_name(&img(), Va(0x1000), Some("a".to_string())).unwrap();
            set_name(&img(), Va(0x2000), Some("b".to_string())).unwrap();
            let all = list(&img()).unwrap();
            assert_eq!(all.iter().map(|r| r.va).collect::<Vec<_>>(), vec![Va(0x1000), Va(0x2000), Va(0x3000)]);

            assert!(remove(&img(), Va(0x2000)).unwrap());
            assert!(!remove(&img(), Va(0x2000)).unwrap(), "already removed");
            assert_eq!(list(&img()).unwrap().len(), 2);
        });
    }
}
