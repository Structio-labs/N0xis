// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`StringXrefPass`] — find a string literal and who references it (`xref
//! string`).
//!
//! Two independent windows, because they're usually different sections: a
//! **data** window is searched for the byte needle, a **code** window is
//! swept once ([`crate::sweep`]) for `lea`-style RIP-relative references (via
//! the same [`DecodedInsn::rip_target`](n0xis_arch::DecodedInsn) field
//! [`XrefPass`](crate::XrefPass) already uses) that land on a match. Only
//! matches with at least one referencing instruction are reported — an
//! unreferenced byte sequence that happens to match is noise, not a "string".
//! They are **counted** in `found_unreferenced` all the same, because "absent"
//! and "present but unreferenced" are opposite facts that must not share one
//! zero.
//!
//! A reference need not land on the text's first byte. A linker merges tails, so
//! `"not found\n"` and `"found\n"` are one string and the second is its end; a
//! format's middle is what is searched for as often as its start. So what reaches
//! an occurrence is any reference from the start of its string to its own last
//! byte, marked with where it lands ([`XrefEntry::string_offset`]). What is called
//! unreferenced is what nothing in the [`StringSearched`] reaches.
//!
//! **A runtime's string object.** Where the text is a managed string, code does not
//! name the text: it names the object, whose type pointer and length come before
//! it. On an image whose runtime's objects are known ([`StringObjects`]), a
//! reference to the start of the object reaches its text too, and says so
//! ([`XrefEntry::lands_on`]). It was measured on a NativeAOT image: a literal that
//! 25 instructions take the address of answered `count: 0, found_unreferenced: 4`,
//! as the NUL unit that is the high half of the object's length was taken for the
//! start of its string, after the header every reference lands on.

use std::ops::ControlFlow;

use n0xis_contracts::Va;
use serde::Serialize;

use crate::sweep::{SWEEP_CHUNK, sweep_code};
use crate::xref::{HeldIn, LandsOn, SearchedCode, SearchedData, XrefEntry};
use crate::{Ctx, CoreError, Pass};

/// What to search for and where.
#[derive(Clone, Debug)]
pub struct StringXrefInput {
    /// Window searched for `query` (typically `.rdata`).
    pub data_start: Va,
    pub data_size: usize,
    /// Ranges decoded and scanned for referencing instructions (typically `.text`).
    pub code: Vec<(Va, usize)>,
    pub query: String,
    /// Cap on reported hits (each hit may carry several xrefs).
    pub limit: usize,
    /// Words of data that reach an occurrence ([`StringOccurrences::reaches`]).
    pub held: Vec<n0xis_sources::HeldWord>,
    /// Whether a word-sized value in an instruction is an address here: only on an
    /// image that runs where it says, whose code names data that way.
    pub references: crate::xref::CodeReferences,
    /// What the words of data were read from, for the answer.
    pub words: SearchedData,
    /// Whether a string here ends at a NUL. Where it does not, a reference before the
    /// text says nothing of the text ([`StringOccurrences::find`]).
    pub strings_are_terminated: bool,
    /// Whether this answer read the runtime's string objects: the objects UTF-16
    /// text here may be the text of, an image whose runtime keeps none, or a
    /// source that was not read for its runtime at all.
    pub string_objects: RuntimeStrings,
}

/// What an answer knows of the runtime's string objects. Three cases, because
/// "this image has none" and "this source was not asked" give the same answer
/// and must not read the same: the second says what it did not look for.
#[derive(Clone, Debug)]
pub enum RuntimeStrings {
    /// An image file whose runtime keeps its literals as string objects.
    Objects(StringObjects),
    /// An image file whose runtime the engine reads, and keeps no such objects.
    NoneInThisImage,
    /// A process or a snapshot: not read for its runtime.
    NotRead,
}

impl RuntimeStrings {
    /// The objects, where there are any to look for.
    pub fn objects(&self) -> Option<&StringObjects> {
        match self {
            Self::Objects(o) => Some(o),
            Self::NoneInThisImage | Self::NotRead => None,
        }
    }
}

/// How an image ends its strings: the one fact a reader of text at an address
/// asks before it takes the bytes there, up to the NUL after them, for a whole
/// string. The decompiler asks it ([`Self::reads_text_to_a_nul`], [`Self::lengths`]), and `xref
/// string` states the same in its input ([`Self::strings_are_terminated`],
/// [`Self::runtime_strings`]).
///
/// Measured where a NUL does not end one: on an image rustc built, every literal
/// runs on into the next; on a NativeAOT image, the UTF-16 text that is not a
/// string object's is span data, and a 16-byte copy of it printed as
/// `L"StructStorage…array has , trunca"` where the code read eight characters, in
/// nine overlapping pieces of one function.
#[derive(Clone, Debug)]
pub enum StringEnds {
    /// Each string ends at a NUL (a NUL byte, or a NUL code unit for wide text):
    /// an image file with nothing that says otherwise.
    Nul,
    /// Strings are cut by a length the code holds, and the bytes do not say where
    /// one ends: an image rustc built ([`n0xis_sources::rustc_evidence`]). With the
    /// references the image states, each with its length ([`crate::LiteralRefs`]):
    /// the one fact `strings` cuts its runs by and the decompiler reads a literal
    /// by, so the two cannot disagree on where one ends. Empty where the image
    /// gave none (its relocations were not read, or nothing refers to its text).
    /// Read only when a literal is to be printed ([`crate::StatedLengths`]).
    Length(std::sync::Arc<crate::StatedLengths>),
    /// The runtime keeps its literals as string objects ([`StringObjects`]), whose
    /// text is counted and ends at a NUL unit; other text here is not taken to
    /// end where the next NUL is.
    Objects(StringObjects),
    /// A process, a snapshot or a remote agent: not read for how its image was
    /// built. Text at an address is read to the NUL after it, as it always was.
    NotRead,
}

impl StringEnds {
    /// The runtime's string objects, where it keeps them.
    pub fn objects(&self) -> Option<&StringObjects> {
        match self {
            Self::Objects(o) => Some(o),
            Self::Nul | Self::Length(_) | Self::NotRead => None,
        }
    }

    /// The references with their lengths, where a length ends the image's strings:
    /// read the first time any caller asks, so ask only to print a literal.
    pub fn lengths(&self) -> Option<&crate::LiteralRefs> {
        match self {
            Self::Length(lengths) => Some(lengths.refs()),
            Self::Nul | Self::Objects(_) | Self::NotRead => None,
        }
    }

    /// Whether text at an address is taken to end at the NUL after it, so that
    /// the bytes up to it are read as one literal.
    pub fn reads_text_to_a_nul(&self) -> bool {
        match self {
            Self::Nul | Self::NotRead => true,
            Self::Length(_) | Self::Objects(_) => false,
        }
    }

    /// [`StringXrefInput::strings_are_terminated`] as `xref string` sets it
    /// today: false only where rustc cut the strings. On a NativeAOT image its
    /// search still walks back to a NUL to find where a text starts.
    pub fn strings_are_terminated(&self) -> bool {
        !matches!(self, Self::Length(_))
    }

    /// What `xref string` takes as [`StringXrefInput::string_objects`].
    pub fn runtime_strings(&self) -> RuntimeStrings {
        match self {
            Self::Objects(o) => RuntimeStrings::Objects(o.clone()),
            Self::Nul | Self::Length(_) => RuntimeStrings::NoneInThisImage,
            Self::NotRead => RuntimeStrings::NotRead,
        }
    }
}

impl StringXrefInput {
    /// Code ranges alone, with no words of data and no value in an instruction
    /// taken for an address.
    pub fn of_code(data_start: Va, data_size: usize, code: Vec<(Va, usize)>, query: String, limit: usize) -> Self {
        let words = SearchedData::NotSearched { why: "no words of data were read for this answer".to_string() };
        Self {
            data_start,
            data_size,
            code,
            query,
            limit,
            held: Vec::new(),
            references: Default::default(),
            words,
            strings_are_terminated: true,
            string_objects: RuntimeStrings::NoneInThisImage,
        }
    }
}

/// What `found_unreferenced` is out of.
#[derive(Clone, Debug, Serialize)]
pub struct StringSearched {
    pub code: Vec<SearchedCode>,
    pub data: SearchedData,
    /// Forms of reference this answer does not look for.
    pub not_searched: Vec<&'static str>,
}

/// A .NET runtime's string objects on a 64-bit image, the layout a NativeAOT
/// image's literals are frozen in: an 8-byte pointer to the string type, an int32
/// count of UTF-16 code units, the text, and a NUL code unit. (An 8-byte header
/// word before the object belongs to the runtime, not to what is referenced.)
///
/// A UTF-16 text whose whole string is laid out so — the pointer into the image,
/// the count equal to the string's length to its NUL — is reached by a reference
/// to the object's first byte as well as by one into the text.
#[derive(Clone, Debug)]
pub struct StringObjects {
    /// The image's sections, `(start, size)`: what the type pointer must be into.
    pub image: Vec<(Va, u64)>,
}

/// The bytes of a string object before its text: the type pointer and the count.
const OBJECT_HEADER: usize = 12;

impl StringObjects {
    /// The text of the string object `bytes` start with, as its UTF-16LE bytes
    /// without the NUL unit, where they hold one whole: the type pointer into the
    /// image, the count, that many code units none of them NUL, and the NUL unit.
    ///
    /// The one reading of the layout: `xref string` asks it of the bytes before a
    /// text it found, the decompiler of the bytes at a constant its code takes
    /// (`decomp::read_literal`), so the two cannot come to disagree on what an
    /// object is.
    pub fn text_of<'d>(&self, bytes: &'d [u8]) -> Option<&'d [u8]> {
        let header = bytes.get(..OBJECT_HEADER)?;
        let type_pointer = u64::from_le_bytes(header[..8].try_into().ok()?);
        if !self.image.iter().any(|&(at, size)| type_pointer >= at.0 && type_pointer - at.0 < size) {
            return None;
        }
        let units = usize::try_from(i32::from_le_bytes(header[8..].try_into().ok()?)).ok()?;
        let end = OBJECT_HEADER.checked_add(units.checked_mul(2)?)?;
        if bytes.get(end..end.checked_add(2)?)? != [0, 0] {
            return None;
        }
        // The count is the text's length: no NUL unit before its end.
        let text = &bytes[OBJECT_HEADER..end];
        text.as_chunks::<2>().0.iter().all(|u| *u != [0, 0]).then_some(text)
    }

    /// The text of the string object at `va` in `source` ([`Self::text_of`]),
    /// where its text is at most `max_units` code units: only that many are read.
    pub fn text_at(&self, source: &dyn n0xis_sources::MemorySource, va: Va, max_units: usize) -> Option<Vec<u8>> {
        let bytes = source.read(va, OBJECT_HEADER + 2 * max_units + 2).ok()?;
        self.text_of(&bytes).map(<[u8]>::to_vec)
    }

    /// The index in `data` of the string object whose text starts at `start`
    /// and holds `[start, end_of_match)`, where it is one.
    fn around(&self, data: &[u8], start: usize, end_of_match: usize) -> Option<usize> {
        let object = start.checked_sub(OBJECT_HEADER)?;
        let text = self.text_of(&data[object..])?;
        (start + text.len() >= end_of_match).then_some(object)
    }

    /// What is not looked for: the start of an object is only found from a text
    /// whose string start [`Encoded::find`] finds.
    const NOT_SEARCHED: &'static str =
        "a reference to a runtime string object whose text has a NUL unit before the match, or starts more than 4096 bytes before it";
    /// Said by every answer on a process or a snapshot: string objects are looked
    /// for only in an image file, where the runtime is read from its header.
    pub const NOT_READ_LIVE: &'static str =
        "a reference to a runtime string object (a NativeAOT program's literal): looked for in an image file only, not in a process or a snapshot";
}

/// Each place a query's text is in a window of data, in each encoding it is
/// looked for, with the start of the string around it.
///
/// **UTF-8 and UTF-16LE.** The query used to be looked for as its UTF-8 bytes
/// only, so a wide literal (`L"..."`, `u"..."`, how a PE's text is often held)
/// answered `count: 0, found_unreferenced: 0`, the shape of "not in this
/// binary", over a string `strings` lists (audit 2026-11-06). The two are kept
/// apart, each in address order, since what starts a string differs: a NUL
/// byte, a NUL code unit.
#[derive(Clone, Debug)]
pub struct StringOccurrences {
    by: Vec<(crate::StringEncoding, Encoded)>,
}

/// One encoding's occurrences.
#[derive(Clone, Debug)]
struct Encoded {
    /// `(the occurrence, the start of its string)`, in address order.
    at: Vec<(u64, u64)>,
    len: u64,
    /// `(the start of the string object an occurrence is the text of, the
    /// occurrence's index in `at`)`, in address order ([`StringObjects`]).
    objects: Vec<(u64, usize)>,
    /// The code unit in bytes, and whether a string here ends at a NUL one.
    unit: usize,
    terminated: bool,
}

/// The most a hit's preview shows of the bytes at the match.
const PREVIEW_BYTES: usize = 64;

/// The furthest before a text a reference still reaches it from. A C literal longer
/// than this is rare, and a run of text this long with no NUL in it is rarely one
/// literal: on one image built by rustc, 118 160 bytes of `.rodata` have none.
const MAX_BEFORE: usize = 4096;

impl Encoded {
    /// `unit` is the encoding's code unit in bytes: a string starts after the
    /// last NUL unit at a whole number of units before the text.
    fn find(data: &[u8], data_start: Va, needle: &[u8], terminated: bool, unit: usize, string_objects: Option<&StringObjects>) -> Self {
        let mut at = Vec::new();
        let mut objects = Vec::new();
        let mut pos = 0usize;
        if !needle.is_empty() {
            while let Some(rel) = data[pos..].windows(needle.len()).position(|w| w == needle) {
                let idx = pos + rel;
                let start = if terminated {
                    let floor = idx.saturating_sub(MAX_BEFORE);
                    let mut s = idx;
                    while s >= floor + unit && s >= unit && data[s - unit..s].iter().any(|&b| b != 0) {
                        s -= unit;
                    }
                    s
                } else {
                    idx
                };
                if let Some(object) = string_objects.and_then(|o| o.around(data, start, idx + needle.len())) {
                    objects.push((data_start.0 + object as u64, at.len()));
                }
                at.push((data_start.0 + idx as u64, data_start.0 + start as u64));
                pos = idx + 1;
            }
        }
        objects.sort_unstable();
        Self { at, len: needle.len() as u64, objects, unit, terminated }
    }

    /// Where the preview of the occurrence at `idx` of `data` ends, as an index of
    /// `data`: [`PREVIEW_BYTES`] on, or before that the NUL unit that ends its text,
    /// at a whole number of units after the match. It ran on into whatever followed:
    /// a runtime string object's text, the NUL, the next object's header and text
    /// (`ReadSettings............ReadSett`). A string object's text ends at that same
    /// NUL, as the length it states is taken only where it reaches exactly there
    /// ([`StringObjects::around`]). Where strings here are cut by a length and not a
    /// NUL, the bytes do not say where one ends, and the preview is as it was.
    fn preview_end(&self, data: &[u8], idx: usize) -> usize {
        let cap = idx.saturating_add(PREVIEW_BYTES).min(data.len());
        if !self.terminated {
            return cap;
        }
        let mut end = idx + self.len as usize;
        while end + self.unit <= cap && data[end..end + self.unit].iter().any(|&b| b != 0) {
            end += self.unit;
        }
        end.min(cap)
    }

    /// The occurrences a reference to `target` reaches: those whose string starts
    /// at or before it, and which do not end before it; and those whose string
    /// object starts at it, with what it lands on.
    fn reached_by(&self, target: u64) -> impl Iterator<Item = (usize, Option<LandsOn>)> + '_ {
        let first = self.at.partition_point(|&(occ, _)| occ + self.len <= target);
        let text = (first..self.at.len()).take_while(move |&i| self.at[i].1 <= target).map(|i| (i, None));
        let header = self.objects.partition_point(|&(object, _)| object < target);
        let objects = self.objects[header..].iter().take_while(move |&&(object, _)| object == target).map(|&(_, i)| (i, Some(LandsOn::StringObjectHeader)));
        text.chain(objects)
    }
}

impl StringOccurrences {
    /// `terminated` says whether a string here ends at a NUL. An image rustc built
    /// cuts its literals by a length, so the bytes before a text are other literals,
    /// and a reference to them does not reach it: only one on the text's own bytes
    /// does. It was measured: taken as NUL-terminated, every `lea` of a neighbouring
    /// literal called the text referenced.
    ///
    /// `string_objects`: the runtime string objects a UTF-16 occurrence may be the
    /// text of ([`StringObjects`]); a UTF-8 one never is.
    pub fn find(data: &[u8], data_start: Va, query: &str, terminated: bool, string_objects: Option<&StringObjects>) -> Self {
        // A query of one code unit is not looked for wide: `a` in UTF-16LE is
        // `61 00`, the end of every C string ending in `a`, and each would be
        // called a wide `a`.
        let wide: Vec<u8> = if query.encode_utf16().nth(1).is_some() { query.encode_utf16().flat_map(u16::to_le_bytes).collect() } else { Vec::new() };
        Self {
            by: vec![
                (crate::StringEncoding::Utf8, Encoded::find(data, data_start, query.as_bytes(), terminated, 1, None)),
                (crate::StringEncoding::Utf16le, Encoded::find(data, data_start, &wide, terminated, 2, string_objects)),
            ],
        }
    }

    /// Every occurrence, as `(encoding index, occurrence index)` with its address,
    /// in address order.
    fn all(&self) -> Vec<((usize, usize), u64)> {
        let mut out: Vec<((usize, usize), u64)> =
            self.by.iter().enumerate().flat_map(|(e, (_, enc))| enc.at.iter().enumerate().map(move |(i, &(occ, _))| ((e, i), occ))).collect();
        out.sort_by_key(|&(key, address)| (address, key));
        out
    }

    fn reached_by(&self, target: u64) -> impl Iterator<Item = ((usize, usize), Option<LandsOn>)> + '_ {
        self.by.iter().enumerate().flat_map(move |(e, (_, enc))| enc.reached_by(target).map(move |(i, lands_on)| ((e, i), lands_on)))
    }

    /// The preview of an occurrence in `data`, which starts at `data_start`: the
    /// bytes at the match to [`Encoded::preview_end`], in its encoding.
    fn preview(&self, (e, i): (usize, usize), data: &[u8], data_start: Va) -> String {
        let (encoding, enc) = &self.by[e];
        let idx = (enc.at[i].0 - data_start.0) as usize;
        let bytes = &data[idx..enc.preview_end(data, idx)];
        match encoding {
            crate::StringEncoding::Utf8 => preview_ascii(bytes),
            crate::StringEncoding::Utf16le => preview_utf16le(bytes),
        }
    }

    fn address(&self, (e, i): (usize, usize)) -> u64 {
        self.by[e].1.at[i].0
    }

    /// Whether a reference to `target` reaches any occurrence.
    pub fn reaches(&self, target: u64) -> bool {
        self.reached_by(target).next().is_some()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StringHit {
    pub address: Va,
    /// Which encoding of the query is here: written only when it is not UTF-8,
    /// so a UTF-8 hit reads as it did before wide text was looked for.
    #[serde(skip_serializing_if = "is_utf8")]
    pub encoding: crate::StringEncoding,
    /// Up to 64 bytes at the match, non-printable bytes shown as `.`; for a
    /// UTF-16LE hit, up to 32 code units. It stops at the string's end where the
    /// bytes say where that is ([`StringOccurrences::preview`]).
    pub preview: String,
    pub xrefs: Vec<XrefEntry>,
}

fn is_utf8(e: &crate::StringEncoding) -> bool {
    *e == crate::StringEncoding::Utf8
}

/// The string-xref artifact (`n0xis.xref.string.v1`).
#[derive(Clone, Debug, Serialize)]
pub struct StringXrefArtifact {
    pub query: String,
    pub count: usize,
    /// Occurrences of `query` that were found in the data window but had **no**
    /// referencing instruction, and so are not in `hits`.
    ///
    /// Without this, `count: 0` means two opposite things — "that text is not in
    /// this binary" and "it is there, nothing in the scanned code points at it"
    /// — and both read as a confident negative. Measured cost of the confusion:
    /// a session concluded an IL2CPP build resolved its engine calls by some other
    /// mechanism, when the truth was that the sweep never reached the code doing
    /// it.
    pub found_unreferenced: usize,
    pub hits: Vec<StringHit>,
    /// What was read for references: `found_unreferenced` is out of this.
    pub searched: StringSearched,
}

/// String cross-reference pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct StringXrefPass;

impl Pass for StringXrefPass {
    type In = StringXrefInput;
    type Out = StringXrefArtifact;

    fn name(&self) -> &'static str {
        "xref.string"
    }

    fn run(&self, ctx: &Ctx, input: StringXrefInput) -> Result<StringXrefArtifact, CoreError> {
        self.run_in(ctx, input, SWEEP_CHUNK)
    }
}

impl StringXrefPass {
    /// [`Pass::run`] with the sweep's window size given, so a test can show the
    /// answer does not depend on it.
    pub(crate) fn run_in(&self, ctx: &Ctx, input: StringXrefInput, chunk: u64) -> Result<StringXrefArtifact, CoreError> {
        let mut not_searched = crate::xref::not_searched(&input.references);
        if !input.strings_are_terminated {
            not_searched.push("a reference to bytes before the text: this image cuts its strings by a length, so those are other strings");
        }
        match input.string_objects {
            RuntimeStrings::Objects(_) => not_searched.push(StringObjects::NOT_SEARCHED),
            RuntimeStrings::NotRead => not_searched.push(StringObjects::NOT_READ_LIVE),
            RuntimeStrings::NoneInThisImage => {}
        }
        let searched = StringSearched {
            code: input.code.iter().map(|&(start, size)| SearchedCode { start, size: size as u64 }).collect(),
            data: input.words.clone(),
            not_searched,
        };
        if input.query.is_empty() {
            return Ok(StringXrefArtifact { query: input.query, count: 0, found_unreferenced: 0, hits: Vec::new(), searched });
        }

        let data = ctx.source.read(input.data_start, input.data_size)?;
        let occurrences = StringOccurrences::find(&data, input.data_start, &input.query, input.strings_are_terminated, input.string_objects.objects());
        // Every reference that reaches an occurrence, as (occurrence, row). One
        // sweep answers every occurrence at once. Each occurrence used to filter the
        // whole decoded window, which had to be held to be filtered again, and took
        // the code's length times the occurrences.
        let row = |(occ, lands_on): ((usize, usize), Option<LandsOn>), from: Va, target: Va, kind: &str, text: String| -> ((usize, usize), XrefEntry) {
            let offset = target.0 as i64 - occurrences.address(occ) as i64;
            let mut entry = crate::xref_entry(ctx, from, Some(target), None, kind, text);
            entry.sym = None; // the target is a string literal, not a named symbol
            entry.string_offset = (offset != 0).then_some(offset);
            entry.lands_on = lands_on;
            (occ, entry)
        };
        let mut referencing: Vec<((usize, usize), XrefEntry)> = Vec::new();
        // Each instruction that reaches an occurrence, so a word a relocation writes
        // inside one is not listed again as a word of data.
        let mut instructions: Vec<(u64, u64)> = Vec::new();
        let mut scan = crate::xref::CodeScan::new(&input.references);
        for &(code_start, code_size) in &input.code {
            sweep_code(ctx, code_start, code_size as u64, chunk, |ins| {
                let named = ins.rip_target.map(|t| (t, "data")).into_iter().chain(scan.of(ctx, &ins.bare()));
                for (t, kind) in named {
                    for occ in occurrences.reached_by(t.0) {
                        referencing.push(row(occ, ins.va, t, kind, ins.text.clone()));
                        instructions.push((ins.va.0, ins.va.0 + u64::from(ins.len)));
                    }
                }
                ControlFlow::Continue(())
            })?;
        }
        for w in input.held.iter().filter(|w| !instructions.iter().any(|&(s, e)| w.at >= s && w.at < e)) {
            for occ in occurrences.reached_by(w.holds) {
                let (occ, mut entry) = row(occ, Va(w.at), Va(w.holds), "data_word", format!("word in {} holds {}", w.section, Va(w.holds)));
                entry.held = Some(HeldIn { slot: Va(w.at), section: Some(w.section.clone()), evidence: w.by, relative_to: None });
                referencing.push((occ, entry));
            }
        }
        // By occurrence, each one's references kept in the order they were found.
        let mut by_occurrence: std::collections::BTreeMap<(usize, usize), Vec<XrefEntry>> = std::collections::BTreeMap::new();
        for (occ, entry) in referencing {
            by_occurrence.entry(occ).or_default().push(entry);
        }

        let mut hits = Vec::new();
        let mut found_unreferenced = 0usize;
        // Every occurrence, past `limit` too: the limit is on what is listed, and
        // `found_unreferenced` is a statement about the whole of the window.
        for (occ, address) in occurrences.all() {
            let xrefs = by_occurrence.remove(&occ).unwrap_or_default();
            if xrefs.is_empty() {
                found_unreferenced += 1;
            } else if hits.len() < input.limit {
                let encoding = occurrences.by[occ.0].0;
                let preview = occurrences.preview(occ, &data, input.data_start);
                hits.push(StringHit { address: Va(address), encoding, preview, xrefs });
            }
        }

        Ok(StringXrefArtifact { query: input.query, count: hits.len(), found_unreferenced, hits, searched })
    }
}

/// A UTF-16LE preview: each code unit that is printable ASCII, as itself;
/// any other, `.`.
fn preview_utf16le(bytes: &[u8]) -> String {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u16::from_le_bytes(p))
        .map(|u| if (32..=126).contains(&u) { u as u8 as char } else { '.' })
        .collect()
}

/// Printable-ASCII preview; non-printable bytes render as `.`.
fn preview_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if (32..=126).contains(&b) { b as char } else { '.' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    #[test]
    fn finds_a_string_referenced_by_lea() {
        // Data: "Hello, world!\0" at 0x2000.
        // Code at 0x1000: lea rcx, [rip+disp] -> 0x2000 ; call somewhere ; ret
        let mut data = b"Hello, world!".to_vec();
        data.push(0);
        // lea rcx, [rip+0x0ff6]  (48 8D 0D d0 0f 00 00) chosen so rip(after insn)+disp = 0x2000
        // next_ip = 0x1007; disp = 0x2000 - 0x1007 = 0xFF9
        let disp: i32 = 0x2000 - 0x1007;
        let mut code = vec![0x48, 0x8D, 0x0D];
        code.extend_from_slice(&disp.to_le_bytes());
        code.push(0xC3); // ret

        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .region(Va(0x2000), data)
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = StringXrefPass
            .run(
                &ctx,
                StringXrefInput::of_code(Va(0x2000), 64, vec![(Va(0x1000), 64)], "Hello, world!".into(), 10),
            )
            .expect("string xref runs");

        assert_eq!(art.count, 1);
        let hit = &art.hits[0];
        assert_eq!(hit.address, Va(0x2000));
        assert!(hit.preview.starts_with("Hello, world!"));
        assert_eq!(hit.xrefs.len(), 1);
        assert_eq!(hit.xrefs[0].from, Va(0x1000));
        assert_eq!(hit.xrefs[0].kind, "data");
    }

    #[test]
    fn an_unreferenced_match_is_counted_so_the_zero_can_be_read() {
        // "not in this binary" and "here, but nothing scanned points at it" are
        // opposite facts. Sharing one zero between them is what turned a swept
        // -too-little scan into a confident claim about a target's codegen.
        let snap = Snapshot::builder().region(Va(0x1000), vec![0x90, 0xC3]).region(Va(0x2000), b"orphan-string\0".to_vec()).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = StringXrefPass
            .run(&ctx, StringXrefInput::of_code(Va(0x2000), 32, vec![(Va(0x1000), 2)], "orphan".into(), 10))
            .unwrap();
        assert_eq!(art.count, 0);
        assert_eq!(art.found_unreferenced, 1, "the string is there; say so");
    }

    /// A wide literal is found, and a reference into it reaches it from the
    /// string's start, which is after the last NUL code unit, not byte.
    #[test]
    fn a_utf16le_literal_and_its_reference_are_found() {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        // At 0x2000: "x\0" in UTF-16LE, then "WIDE_PLANTED" at 0x2004.
        let mut data = wide("x");
        data.extend([0, 0]);
        data.extend(wide("pre:WIDE_PLANTED"));
        data.extend([0, 0]);
        // lea rcx, [rip+disp] -> 0x2004, the start of "pre:WIDE_PLANTED".
        let disp: i32 = 0x2004 - 0x1007;
        let mut code = vec![0x48, 0x8D, 0x0D];
        code.extend_from_slice(&disp.to_le_bytes());
        code.push(0xC3);
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), data).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let art = StringXrefPass.run(&ctx, StringXrefInput::of_code(Va(0x2000), 64, vec![(Va(0x1000), 8)], "WIDE_PLANTED".into(), 10)).unwrap();
        assert_eq!((art.count, art.found_unreferenced), (1, 0), "{art:?}");
        let hit = &art.hits[0];
        assert_eq!(hit.address, Va(0x200c));
        assert_eq!(hit.encoding, crate::StringEncoding::Utf16le);
        assert!(hit.preview.starts_with("WIDE_PLANTED"), "{}", hit.preview);
        assert_eq!(hit.xrefs[0].string_offset, Some(-8));
        // A UTF-8 hit says nothing of its encoding, as before.
        let utf8 = serde_json::to_value(StringHit { address: Va(1), encoding: crate::StringEncoding::Utf8, preview: String::new(), xrefs: Vec::new() }).unwrap();
        assert!(utf8.get("encoding").is_none());
    }

    /// A runtime string object at 0x2008, after the runtime's 8-byte header word:
    /// its type pointer `type_pointer`, its count `units`, the text, a NUL unit.
    /// Code at 0x1000 takes the address of the object, then of the text.
    fn string_object(type_pointer: u64, units: i32) -> (Snapshot, Vec<u8>) {
        let mut data = vec![0u8; 8];
        data.extend(type_pointer.to_le_bytes());
        data.extend(units.to_le_bytes());
        data.extend("PLANTED_TEXT".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0, 0]);
        let lea = |next_ip: i32, target: i32| {
            let mut insn = vec![0x48, 0x8D, 0x0D];
            insn.extend((target - next_ip).to_le_bytes());
            insn
        };
        let mut code = lea(0x1007, 0x2008);
        code.extend(lea(0x100E, 0x2014));
        code.push(0xC3);
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), data.clone()).build();
        (snap, data)
    }

    fn objects_here() -> RuntimeStrings {
        RuntimeStrings::Objects(StringObjects { image: vec![(Va(0x1000), 0x2000)] })
    }

    fn search(snap: &Snapshot, query: &str, string_objects: RuntimeStrings) -> StringXrefArtifact {
        let arch = X64::new();
        let ctx = Ctx::new(snap, &arch);
        let input = StringXrefInput { string_objects, ..StringXrefInput::of_code(Va(0x2000), 0x2E, vec![(Va(0x1000), 15)], query.into(), 10) };
        StringXrefPass.run(&ctx, input).unwrap()
    }

    /// Code names a managed string by its object, whose type pointer and count
    /// come before the text, so a reference to the object's start reaches the
    /// text, and says it lands on the header. The NUL unit that is the high half
    /// of the count was taken for the start of the string, and the object's 25
    /// references on a NativeAOT image reached nothing (`count: 0`).
    #[test]
    fn a_reference_to_a_runtime_string_object_reaches_its_text() {
        let (snap, _) = string_object(0x1000, 12);
        let art = search(&snap, "PLANTED_TEXT", objects_here());
        assert_eq!((art.count, art.found_unreferenced), (1, 0), "{art:?}");
        let hit = &art.hits[0];
        assert_eq!(hit.address, Va(0x2014));
        let rows: Vec<(Va, Option<i64>, Option<LandsOn>)> = hit.xrefs.iter().map(|x| (x.from, x.string_offset, x.lands_on)).collect();
        assert_eq!(rows, vec![(Va(0x1000), Some(-12), Some(LandsOn::StringObjectHeader)), (Va(0x1007), None, None)]);
        let json = serde_json::to_value(&hit.xrefs).unwrap();
        assert_eq!(json[0]["lands_on"], "string_object_header");
        assert!(json[1].get("lands_on").is_none(), "a reference to the text is as it was: {json}");
        assert!(art.searched.not_searched.contains(&StringObjects::NOT_SEARCHED));
        // What it names is what [`Encoded::find`] walks back over.
        assert!(StringObjects::NOT_SEARCHED.contains(&format!(" {MAX_BEFORE} bytes ")), "{}", StringObjects::NOT_SEARCHED);

        // Inside the text, the header is further before the match.
        let art = search(&snap, "TEXT", objects_here());
        let header = art.hits[0].xrefs.iter().find(|x| x.lands_on.is_some()).expect("the header reaches the middle of the text");
        assert_eq!(header.string_offset, Some(0x2008 - 0x2024));

        // A word of data holding the object reaches the text as well.
        let (_, data) = string_object(0x1000, 12);
        assert!(StringOccurrences::find(&data, Va(0x2000), "PLANTED_TEXT", true, objects_here().objects()).reaches(0x2008));
    }

    /// Only a whole object is one: a count that is not the text's length, or a type
    /// pointer into no section, leaves the header reaching nothing; and on an image
    /// with no known runtime string objects nothing changes.
    #[test]
    fn only_a_whole_string_object_is_reached_by_its_header() {
        let only_the_text = |art: &StringXrefArtifact| art.hits.iter().flat_map(|h| &h.xrefs).map(|x| (x.from, x.lands_on)).collect::<Vec<_>>();
        for (type_pointer, units, why) in [(0x1000, 11, "a count short of the text"), (0x1000, 13, "a count past its NUL"), (0x9000, 12, "a type pointer into no section")] {
            let (snap, _) = string_object(type_pointer, units);
            assert_eq!(only_the_text(&search(&snap, "PLANTED_TEXT", objects_here())), vec![(Va(0x1007), None)], "{why}");
        }
        let (snap, data) = string_object(0x1000, 12);
        let art = search(&snap, "PLANTED_TEXT", RuntimeStrings::NoneInThisImage);
        assert_eq!(only_the_text(&art), vec![(Va(0x1007), None)]);
        assert!(!art.searched.not_searched.contains(&StringObjects::NOT_SEARCHED));
        assert!(!art.searched.not_searched.contains(&StringObjects::NOT_READ_LIVE));
        assert!(!StringOccurrences::find(&data, Va(0x2000), "PLANTED_TEXT", true, None).reaches(0x2008));
    }

    /// A process or a snapshot is not read for its runtime: the header reference is
    /// not found there, and the answer names that form among what it did not look for.
    #[test]
    fn a_source_not_read_for_its_runtime_says_string_objects_were_not_looked_for() {
        let (snap, _) = string_object(0x1000, 12);
        let art = search(&snap, "PLANTED_TEXT", RuntimeStrings::NotRead);
        assert_eq!(art.hits.iter().flat_map(|h| &h.xrefs).filter(|x| x.lands_on.is_some()).count(), 0);
        assert!(art.searched.not_searched.contains(&StringObjects::NOT_READ_LIVE), "{:?}", art.searched.not_searched);
    }

    /// A preview stops where its string does. It ran on for 64 bytes, past the NUL
    /// into what followed: on a NativeAOT image a literal's preview read
    /// `ReadSettings............ReadSett`, the next string object's header and text.
    /// Planted here: two C strings, then two runtime string objects back to back,
    /// each object's text followed by its NUL unit and then the next object.
    #[test]
    fn a_preview_stops_at_the_end_of_its_string() {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let object = |text: &str| {
            let mut o = vec![0u8; 8]; // the runtime's header word
            o.extend(0x1000u64.to_le_bytes()); // the type pointer, into the image
            o.extend((text.encode_utf16().count() as i32).to_le_bytes());
            o.extend(wide(text));
            o.extend([0, 0]);
            o
        };
        let mut data = b"Hello, world!\0Next one\0\0".to_vec(); // to 0x2018
        data.extend(object("PLANTED_TEXT")); // the object at 0x2020, its text at 0x202c
        data.extend(object("SECOND"));
        assert_eq!(data.len(), 0x68);
        let lea = |next_ip: i32, target: i32| {
            let mut insn = vec![0x48, 0x8D, 0x0D];
            insn.extend((target - next_ip).to_le_bytes());
            insn
        };
        let mut code = lea(0x1007, 0x2000);
        code.extend(lea(0x100E, 0x2020)); // the object
        code.extend(lea(0x1015, 0x202c)); // its text
        code.push(0xC3);
        let snap = Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), data).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let preview = |query: &str, string_objects: RuntimeStrings| {
            let input = StringXrefInput { string_objects, ..StringXrefInput::of_code(Va(0x2000), 0x68, vec![(Va(0x1000), 0x16)], query.into(), 10) };
            let art = StringXrefPass.run(&ctx, input).unwrap();
            assert_eq!(art.count, 1, "{query}: {art:?}");
            art.hits[0].preview.clone()
        };
        assert_eq!(preview("Hello, world!", RuntimeStrings::NoneInThisImage), "Hello, world!");
        assert_eq!(preview("world", RuntimeStrings::NoneInThisImage), "world!", "from the match to the end of its string");
        assert_eq!(preview("PLANTED_TEXT", objects_here()), "PLANTED_TEXT", "an object's text, to the length it states");
        assert_eq!(preview("PLANTED_TEXT", RuntimeStrings::NoneInThisImage), "PLANTED_TEXT", "wide text, to its NUL unit");
        assert_eq!(preview("TEXT", objects_here()), "TEXT");
    }

    #[test]
    fn unreferenced_match_is_not_reported() {
        // The string exists in data but nothing in the code window points to it.
        let data = b"orphan-string\0".to_vec();
        let code = vec![0x90, 0xC3]; // nop; ret — no lea
        let snap = Snapshot::builder()
            .region(Va(0x1000), code)
            .region(Va(0x2000), data)
            .build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);

        let art = StringXrefPass
            .run(
                &ctx,
                StringXrefInput::of_code(Va(0x2000), 64, vec![(Va(0x1000), 64)], "orphan-string".into(), 10),
            )
            .expect("string xref runs");
        assert_eq!(art.count, 0);
    }
}
