// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! # NativeAOT stack-trace metadata reader
//!
//! Universal `RVA ↔ method name` recovery for .NET **NativeAOT** images (ILC /
//! `PublishAot`). NativeAOT strips ordinary symbols, so `disasm`/`decomp` see
//! only `sub_XXXX`. But the compiler still emits a compact *stack-trace
//! metadata* blob so managed exception stacks stay readable — and that blob is
//! the most direct `method start RVA → fully-qualified name` map in the image.
//! This module parses it, for any .NET 8 NativeAOT image, with **no hardcode**
//! for a particular application, and for an image built by .NET 10, whose
//! linear map is the same but whose metadata handles pack a 7-bit tag beside a
//! 25-bit offset ([`HandleLayout`]); a handle layout it does not recognise is
//! refused by name, not read.
//!
//! The format is documented in-tree (`dotnet/runtime`, release/8.0):
//! - `ReadyToRunHeader` + `ReadyToRunSectionType` — `Runtime/inc/ModuleHeaders.h`
//! - blob ids — `Common/src/Internal/Runtime/MetadataBlob.cs`
//! - the RVA→token linear blob — `Compiler/.../StackTraceMethodMappingNode.cs`
//!   read back by `System.Private.StackTraceMetadata/.../StackTraceMetadata.cs`
//! - the NativeFormat metadata records — `Internal/Metadata/NativeFormat/*`
//! - the name formatter — `.../StackTraceMetadata/MethodNameFormatter.cs`
//!
//! We read bytes through the [`MemorySource`] seam, so the exact same parser
//! runs against a `--file` PE and a live `--pid` (native or under Wine), just
//! like every other pass.

use std::collections::HashMap;

use n0xis_sources::MemorySource;
use n0xis_contracts::{DeclaredPrototype, DeclaredType, Scalar, Va};

use crate::CoreError;

/// `RTR\0` — [`ReadyToRunHeaderConstants::Signature`], little-endian `0x00525452`.
const RTR_MAGIC: [u8; 4] = [0x52, 0x54, 0x52, 0x00];
/// Metadata blob header signature (`MetadataHeader.Signature`).
const METADATA_SIGNATURE: u32 = 0xDEAD_DFFD;
/// `ReadyToRunSectionType.ReadonlyBlobRegionStart`; a blob's section id is this
/// plus its [`ReflectionMapBlob`] value.
const READONLY_BLOB_REGION_START: i32 = 300;
/// `ReflectionMapBlob.EmbeddedMetadata`.
const BLOB_EMBEDDED_METADATA: i32 = 13;
/// `ReflectionMapBlob.BlobIdStackTraceMethodRvaToTokenMapping`.
const BLOB_STACKTRACE_RVA_TO_TOKEN: i32 = 27;
/// `ReflectionMapBlob.InvokeMap` — reflection method → entrypoint hashtable.
const BLOB_INVOKE_MAP: i32 = 6;
/// `ReflectionMapBlob.CommonFixupsTable` — external-references table the
/// InvokeMap indexes into for entrypoint RVAs.
const BLOB_COMMON_FIXUPS: i32 = 8;
/// `ReflectionMapBlob.TypeMap` — `MethodTable` → `TypeDefinition` hashtable,
/// through which an InvokeMap entry's declaring type is named.
const BLOB_TYPE_MAP: i32 = 1;

/// `InvokeTableFlags` bits we branch on (`MappingTableFlags.cs`).
const INVOKE_HAS_METADATA_HANDLE: u32 = 0x04;
const INVOKE_HAS_ENTRYPOINT: u32 = 0x20;

// `StackTraceDataCommand` bits.
const CMD_UPDATE_OWNING_TYPE: u8 = 0x01;
const CMD_UPDATE_NAME: u8 = 0x02;
const CMD_UPDATE_SIGNATURE: u8 = 0x04;
const CMD_UPDATE_GENERIC_SIGNATURE: u8 = 0x08;

// `HandleType` values we dispatch on (`NativeFormatReaderCommonGen.cs`).
mod ht {
    pub const NULL: u8 = 0x0;
    pub const ARRAY_SIGNATURE: u8 = 0x1;
    pub const BY_REFERENCE_SIGNATURE: u8 = 0x2;
    pub const CONSTANT_STRING_VALUE: u8 = 0x1a;
    pub const FUNCTION_POINTER_SIGNATURE: u8 = 0x25;
    pub const GENERIC_PARAMETER: u8 = 0x26;
    pub const METHOD_TYPE_VARIABLE_SIGNATURE: u8 = 0x2c;
    pub const NAMESPACE_DEFINITION: u8 = 0x2f;
    pub const NAMESPACE_REFERENCE: u8 = 0x30;
    pub const POINTER_SIGNATURE: u8 = 0x32;
    pub const SZARRAY_SIGNATURE: u8 = 0x37;
    pub const TYPE_DEFINITION: u8 = 0x3a;
    pub const TYPE_INSTANTIATION_SIGNATURE: u8 = 0x3c;
    pub const TYPE_REFERENCE: u8 = 0x3d;
    pub const TYPE_SPECIFICATION: u8 = 0x3e;
    pub const TYPE_VARIABLE_SIGNATURE: u8 = 0x3f;
}

/// How a NativeFormat handle packs its type tag beside its record offset. The
/// packing is not the same in every ILC: a .NET 8 image spends 8 bits on the
/// tag and 24 on the offset, while an image whose ReadyToRunHeader reads 16.0
/// and whose runtime reports itself as 10.0.10 spends 7 and 25. Read under the
/// wrong one, every handle names a record that is not there: the formatter then
/// copied a megabyte-long "string" from wherever the offset fell into each of
/// tens of thousands of names, and the command ran out of memory on a 73 MB
/// image instead of answering. So no handle can be decoded without a layout in
/// hand, and the layout is read from the image ([`HandleLayout::detect`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandleLayout {
    /// `type << 24 | offset` (.NET 8).
    Tag8Offset24,
    /// `type << 25 | offset` (seen built by .NET 10).
    Tag7Offset25,
}

impl HandleLayout {
    const fn offset_bits(self) -> u32 {
        match self {
            HandleLayout::Tag8Offset24 => 24,
            HandleLayout::Tag7Offset25 => 25,
        }
    }

    const fn offset_mask(self) -> u32 {
        (1 << self.offset_bits()) - 1
    }

    /// The offset of a **typed** handle (the field implies the type; the wire
    /// value carries the offset in its low bits).
    fn offset(self, raw: u32) -> u32 {
        raw & self.offset_mask()
    }

    /// From a raw in-memory token (`type << bits | offset`), as stored by the
    /// RVA→token blob (`Handle.FromIntToken`).
    fn token(self, token: u32) -> Handle {
        Handle { ty: (token >> self.offset_bits()) as u8, off: self.offset(token) }
    }

    /// From a stream-encoded **generic** handle varint (`offset << tag bits | type`).
    fn stream(self, raw: u32) -> Handle {
        let tag_bits = 32 - self.offset_bits();
        Handle { ty: (raw & ((1 << tag_bits) - 1)) as u8, off: raw >> tag_bits }
    }

    /// Whether every InvokeMap entry carries a metadata method handle. A .NET 8
    /// image says so per entry with `HasMetadataHandle` (`0x04`) and otherwise
    /// writes a name-and-signature vertex in its place; the 7-bit-tag image never
    /// sets that bit (no entry of 119 630 does) and writes the handle in every
    /// entry: all 116 638 entries with an entrypoint read as a method whose
    /// name is an ASCII string, where the flag test kept none of them. That the
    /// two changes travel together is measured on that one image, not read
    /// from the producer's source.
    const fn invoke_entries_always_carry_a_handle(self) -> bool {
        matches!(self, HandleLayout::Tag7Offset25)
    }

    /// Whether a generic `MethodTable`'s definition is read at the offset
    /// [`generic_definition_rva`] computes. That offset follows the
    /// `MethodTable` of the runtime whose image packs a 7-bit tag, and on such
    /// an image it took 11 004 InvokeMap entries to a definition whose method
    /// list holds their record, with none that did not. The field list before
    /// it is a property of the runtime version, and the .NET 8 one was neither
    /// read from its source nor measured on one of its images here, so an
    /// 8-bit-tag image's generic declaring types are not followed: their
    /// entries are refused and counted rather than read at a guessed offset.
    const fn generic_definition_is_read(self) -> bool {
        matches!(self, HandleLayout::Tag7Offset25)
    }

    /// Read the layout from the RVA→token map itself: its first entry always
    /// sets the owning type (the running owning type starts null), and that
    /// token's tag is one of the type-handle kinds. The two layouts put those
    /// kinds in disjoint top bytes (`3a..3e` against `74..7d`), so one token
    /// decides, and [`parse_rva_to_token`] then holds every later token to it.
    fn detect(map: &[u8]) -> Result<Self, String> {
        let declared = map.get(0..4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let Some(&command) = map.get(4) else {
            return Err(format!("the RVA→token map holds no entry (declared count {declared:?})"));
        };
        if command & CMD_UPDATE_OWNING_TYPE == 0 {
            return Err(format!("its first entry (command 0x{command:02x}) sets no owning type"));
        }
        let Some(t) = map.get(5..9) else {
            return Err("the RVA→token map ends inside its first entry".into());
        };
        let token = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        [HandleLayout::Tag8Offset24, HandleLayout::Tag7Offset25]
            .into_iter()
            .find(|l| is_owning_type_tag(l.token(token).ty))
            .ok_or_else(|| {
                format!(
                    "its first owning-type token 0x{token:08x} names no type under an 8-bit or a 7-bit handle tag"
                )
            })
    }
}

/// The handle kinds a method's owning type can be, in either layout's numbering
/// (the tag values themselves did not change, only the width they are packed in).
fn is_owning_type_tag(ty: u8) -> bool {
    matches!(
        ty,
        ht::TYPE_DEFINITION | ht::TYPE_REFERENCE | ht::TYPE_SPECIFICATION | ht::TYPE_INSTANTIATION_SIGNATURE
    )
}

/// One recovered method: its start RVA and the name we reconstructed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AotSymbol {
    /// Method-start RVA (module-relative).
    pub rva: u32,
    /// `rva` mapped to this image's preferred/live base.
    pub va: Va,
    /// Fully-qualified, signature-free name — `Namespace.Type.Method`. This is
    /// the stable key and what `symbol_at` hands to the decompiler.
    pub name: String,
    /// Parenthesized parameter list — `(Int32, Boolean)`.
    pub signature: String,
    /// Return type as spelled in metadata — `Void`, `Int32`, …
    pub return_type: String,
    /// Human display used in listings — `Void Namespace.Type.Method(Int32, Boolean)`.
    pub display: String,
    /// What the signature declares, for a prototype: the return type's kind
    /// and whether the method takes `this`. Not part of the listing, which
    /// spells the same signature in `return_type` and `signature`.
    #[serde(skip)]
    pub prototype: DeclaredPrototype,
    /// Which metadata table this name came from: `"stacktrace"` (the
    /// RVA→token map — framework/generic-heavy) or `"invoke"` (the reflection
    /// InvokeMap — the reflection-registered surface, incl. application methods).
    pub source: &'static str,
}

impl AotSymbol {
    /// The method at `rva` named `full`, with the signature at `sig_off`
    /// spelled for the listing and read for a prototype. One reading for both
    /// metadata tables, so a name from either carries the same kind of answer.
    fn new(meta: &Meta<'_>, sig_off: u32, rva: u32, va: Va, full: String, source: &'static str) -> Self {
        let sig = meta.method_signature(sig_off);
        let return_type = sig
            .as_ref()
            .map(|s| {
                let mut rf = Formatter::new(meta);
                rf.emit_type_name(s.ret, false);
                rf.out
            })
            .unwrap_or_default();
        let parts: Vec<String> = sig
            .iter()
            .flat_map(|s| &s.params)
            .map(|&p| {
                let mut pf = Formatter::new(meta);
                // Namespace-qualify parameters: strictly more informative for RE
                // and matches how the runtime's own stack printer spells them.
                pf.emit_type_name(p, true);
                pf.out
            })
            .collect();
        let signature = format!("({})", parts.join(", "));
        let display = if return_type.is_empty() {
            format!("{full}{signature}")
        } else {
            format!("{return_type} {full}{signature}")
        };
        // A signature that could not be read declares nothing: its return is
        // not `void` but not known, and the prototype says only that.
        let prototype = match &sig {
            Some(s) => DeclaredPrototype { ret: meta.declared_type(s.ret, 0), instance: s.calling_convention & SIG_HAS_THIS != 0 },
            None => DeclaredPrototype { ret: DeclaredType::Opaque(String::new()), instance: false },
        };
        AotSymbol { rva, va, name: full, signature, return_type, display, prototype, source }
    }
}

/// A `(rva, size)` window into the image.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct RvaSize {
    pub rva: u32,
    pub size: u32,
}

/// The parsed stack-trace metadata for one NativeAOT module.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AotArtifact {
    /// RVA of the `ReadyToRunHeader` we located.
    pub header_rva: u32,
    /// `ReadyToRunHeader.MajorVersion`.`MinorVersion`.
    pub version: String,
    /// The `EmbeddedMetadata` blob location.
    pub embedded_metadata: RvaSize,
    /// The `StackTraceMethodRvaToTokenMapping` blob location.
    pub rva_to_token: RvaSize,
    /// Total distinct methods recovered across both sources.
    pub method_count: usize,
    /// How many names came from the stack-trace map.
    pub stacktrace_count: usize,
    /// How many names came from the reflection InvokeMap.
    pub invoke_count: usize,
    /// How many InvokeMap entries with a body and a method record were given
    /// no name because the type declaring the method could not be established
    /// the way the runtime establishes it (declaring `MethodTable`, through its
    /// generic definition when it is an instantiation, to a `TypeDefinition`
    /// by the `TypeMap`, whose method list must hold the record).
    pub invoke_refused: usize,
    /// Recovered symbols (already sorted by RVA).
    pub symbols: Vec<AotSymbol>,
}

/// Read `len` bytes at `rva` through the source, mapped at `image_base`.
fn read_rva(src: &dyn MemorySource, image_base: u64, rva: u32, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    src.read(Va(image_base + rva as u64), len).ok()
}

/// Peak scan buffer — read data sections a window at a time rather than whole,
/// so a 25–44 MB `.rdata`/`.managed` never lands in memory at once (an OOM risk
/// on a loaded machine). The magic is 4-byte aligned and section RVAs are page
/// aligned, so a window boundary (multiple of 4) never splits it.
const SCAN_WINDOW: usize = 1 << 20;
/// Upper bound on a `ReadyToRunHeader` + its section table (2000 rows × 24 B).
const HEADER_MAX: usize = 16 + 2000 * 24;

/// Scan the given data regions, a bounded window at a time, for a valid
/// `ReadyToRunHeader`. Returns `(header_rva, version, sections)`.
fn find_header(
    src: &dyn MemorySource,
    image_base: u64,
    scan_regions: &[(u32, u32)],
) -> Option<(u32, String, Vec<ModuleInfoRow>)> {
    for &(region_rva, region_len) in scan_regions {
        let region_len = region_len as usize;
        let mut off = 0usize;
        while off < region_len {
            let want = SCAN_WINDOW.min(region_len - off);
            let bytes = match read_rva(src, image_base, region_rva + off as u32, want) {
                Some(b) if !b.is_empty() => b,
                // Unreadable window (e.g. a `hydrated` section with no file
                // bytes statically) — give up on this region.
                _ => break,
            };
            let mut i = 0usize;
            while i + 4 <= bytes.len() {
                if bytes[i..i + 4] == RTR_MAGIC {
                    let header_rva = region_rva + (off + i) as u32;
                    if let Some(hb) = read_rva(src, image_base, header_rva, HEADER_MAX)
                        && let Some((version, sections)) = parse_header(&hb, image_base)
                    {
                        return Some((header_rva, version, sections));
                    }
                }
                i += 4;
            }
            // A short read means the readable tail ended inside this window.
            if bytes.len() < want {
                break;
            }
            off += want;
        }
    }
    None
}

/// One `ModuleInfoRow` from the section table (x64: 24 bytes).
#[derive(Debug, Clone, Copy)]
struct ModuleInfoRow {
    section_id: i32,
    start_rva: u32,
    size: u32,
}

/// Validate + decode a `ReadyToRunHeader` at the start of `buf`.
fn parse_header(buf: &[u8], image_base: u64) -> Option<(String, Vec<ModuleInfoRow>)> {
    if buf.len() < 16 || buf[0..4] != RTR_MAGIC {
        return None;
    }
    let major = u16::from_le_bytes([buf[4], buf[5]]);
    let minor = u16::from_le_bytes([buf[6], buf[7]]);
    let num_sections = u16::from_le_bytes([buf[12], buf[13]]) as usize;
    let entry_size = buf[14];
    // Sanity gate — reject the code-byte false positives.
    if !(1..=20).contains(&major) || num_sections == 0 || num_sections >= 2000 || entry_size != 24 {
        return None;
    }
    let table = &buf[16..];
    if table.len() < num_sections * 24 {
        return None;
    }
    // `ModuleInfoFlags.HasEndPointer` — when clear, `End` is null and the
    // section carries no size (e.g. TypeManagerIndirection). Such a row must not
    // sink the whole header; only the blob sections we want carry end pointers.
    const HAS_END_POINTER: i32 = 0x1;
    // `ReadyToRunSectionType` values live in 200..=212 and 300..=399 — this is
    // the decisive gate against false positives. `.rdata` is full of relocated
    // pointer arrays (all ≥ image_base, so a naive start-check passes), and a
    // stray `52 54 52 00` inside one would otherwise be accepted as a header
    // with garbage section sizes, leading to a multi-gigabyte over-allocation.
    // A real header's every row carries a small enum id; pointer garbage never
    // will for all rows at once.
    const SECTION_ID_MIN: i32 = 100;
    const SECTION_ID_MAX: i32 = 999;
    // A section VA must land within a generous window above the base.
    const IMAGE_SPAN_MAX: u64 = 0x8000_0000; // 2 GiB
    let mut rows = Vec::with_capacity(num_sections);
    let mut has_blob_row = false;
    for k in 0..num_sections {
        let e = &table[k * 24..k * 24 + 24];
        let section_id = i32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let flags = i32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let start = u64::from_le_bytes([e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]]);
        let end = u64::from_le_bytes([e[16], e[17], e[18], e[19], e[20], e[21], e[22], e[23]]);
        // Every row must look like a real `ModuleInfoRow`, or this isn't a
        // header — reject the whole candidate rather than trust one garbage row.
        if !(SECTION_ID_MIN..=SECTION_ID_MAX).contains(&section_id)
            || flags & !HAS_END_POINTER != 0
            || start < image_base
            || start - image_base >= IMAGE_SPAN_MAX
        {
            return None;
        }
        if (300..=399).contains(&section_id) {
            has_blob_row = true;
        }
        let size = if flags & HAS_END_POINTER != 0 && end >= start && end - image_base < IMAGE_SPAN_MAX {
            (end - start) as u32
        } else {
            0
        };
        rows.push(ModuleInfoRow {
            section_id,
            start_rva: (start - image_base) as u32,
            size,
        });
    }
    // The real header carries at least one blob section (300..=399); a table of
    // all-low ids that somehow passed is still not what we're after.
    if !has_blob_row {
        return None;
    }
    Some((format!("{major}.{minor}"), rows))
}

/// Read the section table from the PE header mapped at `base` and return the
/// `(rva, virtual_size)` windows worth scanning for the `ReadyToRunHeader`.
///
/// Executable sections are skipped (the header lives in read-only data), and
/// `.rdata`-named sections are tried first — a portable heuristic, not a
/// per-target hardcode, since `.rdata` is where ILC emits the header.
fn pe_scan_regions(src: &dyn MemorySource, base: u64) -> Option<Vec<(u32, u32)>> {
    let head = src.read(Va(base), 0x1000).ok()?;
    if head.len() < 0x40 || &head[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(head[0x3c..0x40].try_into().ok()?) as usize;
    if head.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let num_sections = u16::from_le_bytes(head[coff + 2..coff + 4].try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(head[coff + 16..coff + 18].try_into().ok()?) as usize;
    let sec_off = coff + 20 + opt_size;
    let table_end = sec_off + num_sections * 40;
    // Section table may spill past the first page — re-read enough if so.
    let head = if table_end > head.len() {
        src.read(Va(base), table_end).ok()?
    } else {
        head
    };
    let mut regions: Vec<(String, u32, u32, u32)> = Vec::with_capacity(num_sections);
    for k in 0..num_sections {
        let e = head.get(sec_off + k * 40..sec_off + k * 40 + 40)?;
        let name = String::from_utf8_lossy(&e[0..8]).trim_end_matches('\0').to_string();
        let vsize = u32::from_le_bytes(e[8..12].try_into().ok()?);
        let vaddr = u32::from_le_bytes(e[12..16].try_into().ok()?);
        let chars = u32::from_le_bytes(e[36..40].try_into().ok()?);
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
        if chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0 || vsize == 0 {
            continue;
        }
        regions.push((name, vaddr, vsize, chars));
    }
    // `.rdata` first, then the rest in file order.
    regions.sort_by_key(|(name, ..)| if name == ".rdata" { 0 } else { 1 });
    Some(regions.into_iter().map(|(_, rva, vsize, _)| (rva, vsize)).collect())
}

/// Whether the PE mapped at `image_base` in `src` is a NativeAOT image: one of its
/// data sections holds a `ReadyToRunHeader` that parses, the test [`parse_aot`]
/// starts from. Nothing past the header is read, so an image built without
/// stack-trace metadata is one too: what follows from the answer is the runtime's
/// layout of its objects, which the metadata has nothing to do with.
pub fn has_ready_to_run_header(src: &dyn MemorySource, image_base: Va) -> bool {
    let base = image_base.0;
    pe_scan_regions(src, base).is_some_and(|regions| find_header(src, base, &regions).is_some())
}

/// Top-level entry: locate + parse the stack-trace metadata for the NativeAOT
/// image mapped at `image_base` in `src`. Works identically for a `--file` PE
/// and a live `--pid` — bytes come through the same [`MemorySource`] seam.
pub fn parse_aot(src: &dyn MemorySource, image_base: Va) -> Result<AotArtifact, CoreError> {
    let read = read_sources(src, image_base)?;
    let stacktrace_count = read.stacktrace.len();
    let mut symbols = read.stacktrace;
    let (invoke_count, invoke_refused) = match read.invoke {
        Some(inv) => {
            let n = inv.named.len();
            symbols.extend(inv.named.into_iter().map(|n| n.symbol));
            (n, inv.refused)
        }
        None => (0, 0),
    };

    symbols.sort_by(|a, b| a.rva.cmp(&b.rva).then(a.source.cmp(b.source)));
    symbols.dedup_by_key(|s| s.rva);

    Ok(AotArtifact {
        header_rva: read.header_rva,
        version: read.version,
        embedded_metadata: read.embedded,
        rva_to_token: read.map,
        method_count: read.method_count.max(symbols.len()),
        stacktrace_count,
        invoke_count,
        invoke_refused,
        symbols,
    })
}

/// Both of an image's name sources as read, before they are merged.
struct Sources {
    header_rva: u32,
    version: String,
    embedded: RvaSize,
    map: RvaSize,
    /// Entries in the RVA→token map.
    method_count: usize,
    stacktrace: Vec<AotSymbol>,
    /// `None` when the image has no InvokeMap or CommonFixups, or they could
    /// not be read.
    invoke: Option<InvokeNames>,
}

fn read_sources(src: &dyn MemorySource, image_base: Va) -> Result<Sources, CoreError> {
    let base = image_base.0;
    let scan_regions = pe_scan_regions(src, base)
        .ok_or_else(|| CoreError::Other("not a PE image at the given base".into()))?;
    let (header_rva, version, sections) = find_header(src, base, &scan_regions)
        .ok_or_else(|| CoreError::Other("no NativeAOT ReadyToRunHeader found".into()))?;

    let find_blob = |blob_id: i32| -> Option<RvaSize> {
        let id = READONLY_BLOB_REGION_START + blob_id;
        sections
            .iter()
            .find(|s| s.section_id == id)
            .map(|s| RvaSize { rva: s.start_rva, size: s.size })
    };

    let embedded = find_blob(BLOB_EMBEDDED_METADATA).ok_or_else(|| {
        CoreError::Other("NativeAOT image has no EmbeddedMetadata blob".into())
    })?;
    let map = find_blob(BLOB_STACKTRACE_RVA_TO_TOKEN).ok_or_else(|| {
        CoreError::Other(
            "NativeAOT image has no stack-trace RVA→token blob (built without stack-trace metadata?)"
                .into(),
        )
    })?;

    // Defence in depth: even past the strict header check, never read a blob
    // whose size is implausible for a metadata section.
    const MAX_BLOB: u32 = 256 << 20;
    if embedded.size > MAX_BLOB || map.size > MAX_BLOB {
        return Err(CoreError::Other("NativeAOT metadata blob size implausible".into()));
    }

    let meta_bytes = read_rva(src, base, embedded.rva, embedded.size as usize)
        .ok_or_else(|| CoreError::Other("cannot read EmbeddedMetadata blob".into()))?;
    let map_bytes = read_rva(src, base, map.rva, map.size as usize)
        .ok_or_else(|| CoreError::Other("cannot read RVA→token blob".into()))?;

    if meta_bytes.len() < 4 || u32::from_le_bytes([meta_bytes[0], meta_bytes[1], meta_bytes[2], meta_bytes[3]]) != METADATA_SIGNATURE {
        return Err(CoreError::Other("EmbeddedMetadata signature mismatch".into()));
    }

    let layout = HandleLayout::detect(&map_bytes).map_err(|why| {
        CoreError::Other(format!(
            "NativeAOT metadata handle layout not recognised (ReadyToRunHeader {version}): {why}"
        ))
    })?;
    let meta = Meta { b: &meta_bytes, layout };
    let entries = parse_rva_to_token(&map_bytes, map.rva, layout)?;
    let method_count = entries.len();

    let mut symbols = Vec::with_capacity(entries.len().min(1 << 16));
    for e in &entries {
        let name = meta.string(e.name_off).unwrap_or_default();
        let mut f = Formatter::new(&meta);
        f.emit_type_name(e.owning_type, true);
        let type_name = std::mem::take(&mut f.out);
        let full = if type_name.is_empty() {
            name.clone()
        } else {
            format!("{type_name}.{name}")
        };

        symbols.push(AotSymbol::new(&meta, e.signature_off, e.rva, Va(base + e.rva as u64), full, "stacktrace"));
    }

    // The stack-trace map is framework/generic-heavy; the reflection InvokeMap
    // holds the reflection-registered surface (where an application's own methods live).
    // Parse it too when present — it is the second, complementary RVA→name
    // source, and the one that resolves application-level methods.
    let invoke = find_blob(BLOB_INVOKE_MAP)
        .zip(find_blob(BLOB_COMMON_FIXUPS))
        .and_then(|(imap, fixups)| parse_invoke_map(src, base, &meta, imap, fixups, find_blob(BLOB_TYPE_MAP)).ok());

    Ok(Sources {
        header_rva,
        version,
        embedded,
        map,
        method_count,
        stacktrace: symbols,
        invoke,
    })
}

/// A decoded `MethodSignature`.
struct MethodSig {
    calling_convention: u32,
    ret: Handle,
    params: Vec<Handle>,
}

/// `SignatureCallingConvention.HasThis`: an instance method, `this` its first
/// argument.
const SIG_HAS_THIS: u32 = 0x20;

/// `TypeAttributes.Interface`.
const TYPE_ATTR_INTERFACE: u32 = 0x20;

/// The .NET primitive a namespace-qualified type name is, with a width.
fn system_scalar(qualified: &str) -> Option<Scalar> {
    Some(match qualified {
        "System.Boolean" => Scalar::Bool,
        "System.Byte" => Scalar::U8,
        "System.SByte" => Scalar::I8,
        // A UTF-16 code unit.
        "System.Char" | "System.UInt16" => Scalar::U16,
        "System.Int16" => Scalar::I16,
        "System.UInt32" => Scalar::U32,
        "System.Int32" => Scalar::I32,
        "System.UInt64" => Scalar::U64,
        "System.Int64" => Scalar::I64,
        "System.IntPtr" => Scalar::IntPtr,
        "System.UIntPtr" => Scalar::UIntPtr,
        "System.Single" => Scalar::F32,
        "System.Double" => Scalar::F64,
        _ => return None,
    })
}

/// One decoded RVA→token entry.
struct MapEntry {
    rva: u32,
    owning_type: Handle,
    name_off: u32,
    signature_off: u32,
}

/// Parse the linear `StackTraceMethodRvaToTokenMapping` blob. `blob_rva` is the
/// blob's own RVA, needed to resolve the position-relative method pointers.
fn parse_rva_to_token(buf: &[u8], blob_rva: u32, layout: HandleLayout) -> Result<Vec<MapEntry>, CoreError> {
    if buf.len() < 4 {
        return Err(CoreError::Other("RVA→token blob too small".into()));
    }
    let declared = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).max(0) as usize;
    // An entry is at minimum a command byte plus a 4-byte relative pointer, so
    // the blob can hold at most `len / 5` of them. Never allocate on the
    // untrusted header count — a wrong header would otherwise request gigabytes.
    let count = declared.min(buf.len() / 5);
    let mut cur = Cursor { b: buf, p: 4 };

    let mut owning_type = Handle::null();
    let mut name_off = 0u32;
    let mut signature_off = 0u32;

    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let command = cur.u8().ok_or_else(|| CoreError::Other("truncated RVA→token blob".into()))?;

        if command & CMD_UPDATE_OWNING_TYPE != 0 {
            let token = cur.u32_le().ok_or_else(trunc)?;
            owning_type = layout.token(token);
            // Every owning type is a type handle. One that is not means the
            // layout, or this reading of the blob, is wrong, and every name
            // after it would be read from the wrong record.
            if !is_owning_type_tag(owning_type.ty) {
                return Err(CoreError::Other(format!(
                    "RVA→token entry {} carries owning-type token 0x{token:08x}, which names no type under the {layout:?} handle layout",
                    out.len()
                )));
            }
        }
        if command & CMD_UPDATE_NAME != 0 {
            name_off = cur.unsigned().ok_or_else(trunc)?;
        }
        if command & (CMD_UPDATE_SIGNATURE | CMD_UPDATE_GENERIC_SIGNATURE) != 0 {
            signature_off = cur.unsigned().ok_or_else(trunc)?;
            if command & CMD_UPDATE_GENERIC_SIGNATURE != 0 {
                // methodInst offset — read to stay aligned; unused for naming.
                let _ = cur.unsigned().ok_or_else(trunc)?;
            }
        }

        // Position-relative 32-bit pointer to the method entrypoint.
        let rel_pos = cur.p;
        let rel = cur.i32_le().ok_or_else(trunc)?;
        let rva = (blob_rva as i64 + rel_pos as i64 + rel as i64) as u32;

        out.push(MapEntry { rva, owning_type, name_off, signature_off });
    }
    Ok(out)
}

fn trunc() -> CoreError {
    CoreError::Other("truncated RVA→token blob".into())
}

fn u16le(b: &[u8], p: usize) -> usize {
    b.get(p..p + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize).unwrap_or(0)
}
fn u32le(b: &[u8], p: usize) -> usize {
    b.get(p..p + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize).unwrap_or(0)
}

/// Resolve a `CommonFixupsTable` index to an RVA. Each slot is a position-
/// relative `i32` (`ExternalReferencesTable.GetAddressFromIndex`).
fn fixup_rva(fixups: &[u8], fixups_rva: u32, idx: u32) -> Option<u32> {
    let pos = (idx as usize).checked_mul(4)?;
    let s = fixups.get(pos..pos + 4)?;
    let rel = i32::from_le_bytes([s[0], s[1], s[2], s[3]]);
    Some((fixups_rva as i64 + pos as i64 + rel as i64) as u32)
}

/// Enumerate every entry-data offset in a `NativeHashtable` blob
/// (`NativeHashtable.AllEntriesEnumerator`). Each entry is `[low-hash u8]
/// [relative-offset signed-varint]`; the data sits at that relative offset.
fn native_hashtable_entries(b: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let Some(&header) = b.first() else { return out };
    let shift = (header >> 2) as u32;
    if shift > 28 {
        return out; // implausible bucket count — not a real hashtable
    }
    let bucket_mask = (1u32 << shift) - 1;
    let entry_index_size = header & 3;
    let base = 1usize;
    for bkt in 0..=bucket_mask {
        let (start, end) = match entry_index_size {
            0 => {
                let bo = base + bkt as usize;
                (*b.get(bo).unwrap_or(&0) as usize, *b.get(bo + 1).unwrap_or(&0) as usize)
            }
            1 => {
                let bo = base + 2 * bkt as usize;
                (u16le(b, bo), u16le(b, bo + 2))
            }
            _ => {
                let bo = base + 4 * bkt as usize;
                (u32le(b, bo), u32le(b, bo + 4))
            }
        };
        let mut p = base + start;
        let endp = base + end;
        while p < endp && p < b.len() {
            p += 1; // low hashcode byte
            let pos = p;
            let Some((delta, n)) = decode_signed(b, p) else { break };
            p += n;
            let entry = pos as i64 + delta as i64;
            if entry >= 0 && (entry as usize) < b.len() {
                out.push(entry as usize);
            }
        }
        if out.len() > 5_000_000 {
            break; // runaway guard on malformed input
        }
    }
    out
}

/// `MethodTable` flag bits that decide where `ETF_GenericDefinition` sits
/// (`EETypeFlags`, `MethodTable.Constants.cs`).
const MT_HAS_DISPATCH_MAP: u32 = 0x0004_0000;
const MT_IS_DYNAMIC_TYPE: u32 = 0x0008_0000;
const MT_HAS_FINALIZER: u32 = 0x0010_0000;
const MT_HAS_SEALED_VTABLE_ENTRIES: u32 = 0x0040_0000;
const MT_IS_GENERIC: u32 = 0x0200_0000;
/// The fixed part of a 64-bit `MethodTable`: flags, base size, related type,
/// vtable slot count, interface count, hash code.
const MT_FIXED_SIZE: u32 = 24;

/// What the `TypeMap` says about one `MethodTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeMapEntry {
    /// The offset of the one `TypeDefinition` the table names for it.
    Definition(u32),
    /// The table names it twice, as two different definitions. Neither is
    /// taken: a type the table itself contradicts on is not established.
    Contradicted,
}

/// Read the `TypeMap` (`TypeMetadataMapNode`): a `NativeHashtable` of
/// `(CommonFixups index, full metadata handle token)` pairs, which is how the
/// runtime goes from a `MethodTable` to its `TypeDefinition`
/// (`TryGetMetadataForNamedType`). Keyed by the `MethodTable`'s RVA. A token
/// that is not a `TypeDefinition` is not a definition to name a method by, so
/// it is left out.
fn read_type_map(map: &[u8], layout: HandleLayout, fixups: &[u8], fixups_rva: u32) -> HashMap<u32, TypeMapEntry> {
    let mut out: HashMap<u32, TypeMapEntry> = HashMap::new();
    for entry in native_hashtable_entries(map) {
        let Some((index, n)) = decode_unsigned(map, entry) else { continue };
        let Some((token, _)) = decode_unsigned(map, entry + n) else { continue };
        let h = layout.token(token);
        if h.ty != ht::TYPE_DEFINITION {
            continue;
        }
        let Some(mt) = fixup_rva(fixups, fixups_rva, index) else { continue };
        out.entry(mt)
            .and_modify(|seen| {
                if *seen != TypeMapEntry::Definition(h.off) {
                    *seen = TypeMapEntry::Contradicted;
                }
            })
            .or_insert(TypeMapEntry::Definition(h.off));
    }
    out
}

/// The `MethodTable` of the generic type definition behind the generic
/// instantiation `mt` (`MethodTable.GenericDefinition`), read where
/// `MethodTable.GetFieldOffset(ETF_GenericDefinition)` puts it in a static
/// image: past the fixed part, the vtable and the interface list come the
/// 4-byte relative pointers to the type manager indirection and the writable
/// data, then one each for the dispatch map, the finalizer and the sealed
/// vtable entries when the flags say the type has them, then the generic
/// definition. `None` when `mt` is not generic, when it is a dynamic type
/// (whose fields are full pointers and which a file never holds), or when the
/// bytes cannot be read.
fn generic_definition_rva(src: &dyn MemorySource, base: u64, mt: u32) -> Option<u32> {
    let head = read_rva(src, base, mt, MT_FIXED_SIZE as usize)?;
    let head = head.get(..MT_FIXED_SIZE as usize)?;
    let flags = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if flags & MT_IS_GENERIC == 0 || flags & MT_IS_DYNAMIC_TYPE != 0 {
        return None;
    }
    let vtable_slots = u32::from(u16::from_le_bytes([head[16], head[17]]));
    let interfaces = u32::from(u16::from_le_bytes([head[18], head[19]]));
    let mut field = MT_FIXED_SIZE + 8 * vtable_slots + 8 * interfaces + 4 + 4;
    for flag in [MT_HAS_DISPATCH_MAP, MT_HAS_FINALIZER, MT_HAS_SEALED_VTABLE_ENTRIES] {
        if flags & flag != 0 {
            field += 4;
        }
    }
    let at = mt.checked_add(field)?;
    let rel = read_rva(src, base, at, 4)?;
    let rel = i32::from_le_bytes(rel.get(..4)?.try_into().ok()?);
    u32::try_from(i64::from(at) + i64::from(rel)).ok()
}

/// The `TypeDefinition` that declares the method record at `method`, found
/// the way the runtime finds it for an InvokeMap entry
/// (`TryGetMethodForOriginalLdFtnResult_InvokeMap_Inner`): the entry's
/// declaring `MethodTable`, or the generic definition behind it when it is an
/// instantiation, mapped through the `TypeMap`; and then held to the runtime's
/// own assertion that the method record is in that definition's method list.
///
/// The record alone cannot answer this. NativeFormat metadata stores each
/// distinct record once, so identical methods of different types share one
/// `Method` record, and a `Method` does not name its owner: on a 73 MB .NET 10
/// image 7 015 of 65 179 `Method` records sit in more than one
/// `TypeDefinition`'s list. Taking whichever list holds the record named
/// seven different `Process` bodies after one class, and gave 42 786 of
/// 116 638 entries a class other than the runtime's. So `None` here means no
/// name: there is no fallback to the lists.
fn invoke_owner(
    src: &dyn MemorySource,
    base: u64,
    meta: &Meta,
    type_map: &HashMap<u32, TypeMapEntry>,
    methods_of: &mut HashMap<u32, Option<Vec<u32>>>,
    declaring_mt: u32,
    method: u32,
) -> Option<u32> {
    let owner = type_definition_of(src, base, meta.layout, type_map, declaring_mt)?;
    let methods = methods_of.entry(owner).or_insert_with(|| {
        meta.type_def_ext(owner).map(|(.., mut methods)| {
            methods.sort_unstable();
            methods
        })
    });
    methods.as_ref()?.binary_search(&method).is_ok().then_some(owner)
}

/// One InvokeMap name, with the `TypeDefinition` it was named after.
struct InvokeName {
    symbol: AotSymbol,
    /// Read only by the vtable audit ([`audit_invoke_owners`]).
    #[cfg_attr(not(feature = "oracle"), allow(dead_code))]
    owner: u32,
}

/// The `TypeDefinition` the `TypeMap` gives the `MethodTable` at `mt`: its
/// own, or, when the map does not hold it, its generic definition's (when the
/// layout's definition offset is known, [`HandleLayout::generic_definition_is_read`]).
/// `None` when neither is in the map, or the map contradicts itself on it.
///
/// The `MethodTable` is looked up as it is first, and only one the `TypeMap`
/// does not hold is taken to its generic definition. The runtime tests the
/// generic flag first instead; the two orders differ only for a generic
/// `MethodTable` the `TypeMap` holds, and on the 73 MB image none of the
/// 116 638 entries' declaring types was one (11 004 were generic and not in the
/// map, 105 634 neither).
fn type_definition_of(
    src: &dyn MemorySource,
    base: u64,
    layout: HandleLayout,
    type_map: &HashMap<u32, TypeMapEntry>,
    mt: u32,
) -> Option<u32> {
    let entry = match type_map.get(&mt) {
        Some(e) => *e,
        None if layout.generic_definition_is_read() => *type_map.get(&generic_definition_rva(src, base, mt)?)?,
        None => return None,
    };
    match entry {
        TypeMapEntry::Definition(td) => Some(td),
        TypeMapEntry::Contradicted => None,
    }
}

/// What the InvokeMap gave: the names, how many entries with a body and a
/// method record were refused one because their owner could not be
/// established ([`invoke_owner`]), and the `TypeMap` the owners were read by.
struct InvokeNames {
    named: Vec<InvokeName>,
    refused: usize,
    /// Read only by the vtable audit ([`audit_invoke_owners`]).
    #[cfg_attr(not(feature = "oracle"), allow(dead_code))]
    type_map: HashMap<u32, TypeMapEntry>,
    /// The handle layout the `TypeMap` was read under.
    #[cfg_attr(not(feature = "oracle"), allow(dead_code))]
    layout: HandleLayout,
}

/// Parse the reflection `InvokeMap` and resolve `RVA ↔ name` for every entry
/// that carries a metadata method handle and an entrypoint, and whose
/// declaring type is established ([`invoke_owner`]).
fn parse_invoke_map(
    src: &dyn MemorySource,
    base: u64,
    meta: &Meta,
    imap: RvaSize,
    fixups: RvaSize,
    tmap: Option<RvaSize>,
) -> Result<InvokeNames, CoreError> {
    const MAX_BLOB: u32 = 256 << 20;
    if imap.size > MAX_BLOB || fixups.size > MAX_BLOB || tmap.is_some_and(|t| t.size > MAX_BLOB) {
        return Err(CoreError::Other("InvokeMap/CommonFixups/TypeMap blob size implausible".into()));
    }
    let invoke = read_rva(src, base, imap.rva, imap.size as usize)
        .ok_or_else(|| CoreError::Other("cannot read InvokeMap blob".into()))?;
    let fixups_bytes = read_rva(src, base, fixups.rva, fixups.size as usize)
        .ok_or_else(|| CoreError::Other("cannot read CommonFixups blob".into()))?;
    // An image without a TypeMap establishes no owner, so every entry with a
    // method record is refused, and counted.
    let type_map = match tmap {
        Some(t) => {
            let bytes = read_rva(src, base, t.rva, t.size as usize)
                .ok_or_else(|| CoreError::Other("cannot read TypeMap blob".into()))?;
            read_type_map(&bytes, meta.layout, &fixups_bytes, fixups.rva)
        }
        None => HashMap::new(),
    };

    let mut methods_of: HashMap<u32, Option<Vec<u32>>> = HashMap::new();
    let mut owner_names: HashMap<u32, String> = HashMap::new();
    let mut out = Vec::new();
    let mut refused = 0usize;

    for entry_off in native_hashtable_entries(&invoke) {
        let mut o = entry_off;
        let Some((flags, n)) = decode_unsigned(&invoke, o) else { continue };
        o += n;
        if flags & INVOKE_HAS_ENTRYPOINT == 0 {
            continue;
        }
        // Method handle (metadata) or a NameAndSig vertex — only the former is
        // resolvable to a metadata name.
        let method_off = if meta.layout.invoke_entries_always_carry_a_handle() || flags & INVOKE_HAS_METADATA_HANDLE != 0 {
            let Some((v, n)) = decode_unsigned(&invoke, o) else { continue };
            o += n;
            Some(meta.layout.offset(v))
        } else {
            let Some((_v, n)) = decode_unsigned(&invoke, o) else { continue };
            o += n;
            None
        };
        // The declaring type: an index into CommonFixups, naming its MethodTable.
        let Some((declaring, n)) = decode_unsigned(&invoke, o) else { continue };
        o += n;
        // entrypoint index into CommonFixups.
        let Some((eidx, _n)) = decode_unsigned(&invoke, o) else { continue };

        let Some(method_off) = method_off else { continue };
        let owner = fixup_rva(&fixups_bytes, fixups.rva, declaring)
            .and_then(|mt| invoke_owner(src, base, meta, &type_map, &mut methods_of, mt, method_off));
        let Some(owner) = owner else {
            refused += 1;
            continue;
        };
        let Some(rva) = fixup_rva(&fixups_bytes, fixups.rva, eidx) else { continue };
        let Some((name_off, sig_off)) = meta.method_name_and_sig(method_off) else { continue };
        let mname = meta.string(name_off).unwrap_or_default();
        if mname.is_empty() {
            continue;
        }
        let type_name = owner_names.entry(owner).or_insert_with(|| {
            let mut f = Formatter::new(meta);
            f.emit_type_name(Handle::typed(ht::TYPE_DEFINITION, owner), true);
            f.out
        });
        let full = if type_name.is_empty() { mname } else { format!("{type_name}.{mname}") };

        let symbol = AotSymbol::new(meta, sig_off, rva, Va(base + rva as u64), full, "invoke");
        out.push(InvokeName { symbol, owner });
    }
    Ok(InvokeNames { named: out, refused, type_map, layout: meta.layout })
}

/// What the image's own vtables say about the owners the InvokeMap names were
/// given ([`audit_invoke_owners`]).
#[cfg(feature = "oracle")]
#[derive(Debug, Clone, Default)]
pub struct AotOwnerAudit {
    /// InvokeMap entries that were given a name.
    pub invoke_named: usize,
    /// InvokeMap entries refused a name ([`AotArtifact::invoke_refused`]).
    pub invoke_refused: usize,
    /// `MethodTable`s the `TypeMap` names a `TypeDefinition` for, and of
    /// them, how many hold at least one vtable slot.
    pub method_tables: usize,
    pub method_tables_with_slots: usize,
    /// Named bodies that sit in some such `MethodTable`'s vtable: the ones the
    /// vtables can judge.
    pub judged: usize,
    /// Of those, how many name a type that is one of those `MethodTable`s'
    /// own type or a base of one.
    pub owner_on_chain: usize,
    /// …and how many name a type that is neither: the vtables contradict them.
    pub owner_off_chain: usize,
    /// Up to ten contradicted names, with the body's RVA.
    pub off_chain_examples: Vec<(u32, String)>,
    /// Bodies both the stack-trace map and the InvokeMap name, and of them,
    /// how many the two name differently (the two names compared whole).
    pub both_sources: usize,
    pub sources_differ: usize,
    /// Up to ten such pairs: `(rva, stack-trace name, invoke name)`.
    pub differ_examples: Vec<(u32, String, String)>,
}

/// Judge every InvokeMap name's owner by the image's vtables, a source the
/// naming does not read: a virtual method's body sits in the vtable of the type
/// that declares it and of the types derived from it, so a body named after a
/// type that is neither a holder of the slot nor a base of a holder was named
/// after the wrong type. The holders are the `MethodTable`s the `TypeMap`
/// names; a base is followed through each `MethodTable`'s related-type
/// pointer, and a generic base taken to its definition the way the naming
/// takes a declaring type. A body no vtable holds (a static or non-virtual
/// method) is not judged, and counted apart.
///
/// An instrument for the tests that need a real image (`oracle` feature), not
/// a part of naming.
#[cfg(feature = "oracle")]
pub fn audit_invoke_owners(src: &dyn MemorySource, image_base: Va) -> Result<AotOwnerAudit, CoreError> {
    use std::collections::HashSet;

    let base = image_base.0;
    let read = read_sources(src, image_base)?;
    let invoke = read
        .invoke
        .ok_or_else(|| CoreError::Other("the image's InvokeMap was not read".into()))?;
    let type_map = &invoke.type_map;
    let mut audit = AotOwnerAudit {
        invoke_named: invoke.named.len(),
        invoke_refused: invoke.refused,
        ..AotOwnerAudit::default()
    };

    let u64_at = |rva: u32| -> Option<u64> {
        let b = read_rva(src, base, rva, 8)?;
        Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
    };
    let definition = |mt: u32| type_definition_of(src, base, invoke.layout, type_map, mt);
    // The base type's `MethodTable`: `_relatedType`, a full pointer.
    let parent = |mt: u32| -> Option<u32> {
        let va = u64_at(mt.checked_add(8)?)?;
        u32::try_from(va.checked_sub(base)?).ok().filter(|&r| r != 0)
    };

    // Body RVA → the MethodTables whose vtable holds it.
    let mut holders: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&mt, entry) in type_map {
        if !matches!(entry, TypeMapEntry::Definition(_)) {
            continue;
        }
        audit.method_tables += 1;
        let Some(head) = read_rva(src, base, mt, MT_FIXED_SIZE as usize) else { continue };
        let Some(head) = head.get(..MT_FIXED_SIZE as usize) else { continue };
        let slots = usize::from(u16::from_le_bytes([head[16], head[17]]));
        if slots == 0 {
            continue;
        }
        let Some(table) = read_rva(src, base, mt + MT_FIXED_SIZE, slots * 8) else { continue };
        audit.method_tables_with_slots += 1;
        for slot in table.chunks_exact(8) {
            let va = u64::from_le_bytes(slot.try_into().expect("8 bytes"));
            if let Some(rva) = va.checked_sub(base).and_then(|r| u32::try_from(r).ok()).filter(|&r| r != 0) {
                holders.entry(rva).or_default().push(mt);
            }
        }
    }

    // Every type a MethodTable is or derives from, memoized per MethodTable.
    let mut chains: HashMap<u32, HashSet<u32>> = HashMap::new();
    let mut chain_of = |mt: u32| -> HashSet<u32> {
        chains
            .entry(mt)
            .or_insert_with(|| {
                let mut types = HashSet::new();
                let mut at = Some(mt);
                for _ in 0..64 {
                    let Some(m) = at else { break };
                    if let Some(td) = definition(m) {
                        types.insert(td);
                    }
                    at = parent(m);
                }
                types
            })
            .clone()
    };

    for n in &invoke.named {
        let Some(hs) = holders.get(&n.symbol.rva) else { continue };
        audit.judged += 1;
        if hs.iter().any(|&h| chain_of(h).contains(&n.owner)) {
            audit.owner_on_chain += 1;
        } else {
            audit.owner_off_chain += 1;
            if audit.off_chain_examples.len() < 10 {
                audit.off_chain_examples.push((n.symbol.rva, n.symbol.name.clone()));
            }
        }
    }

    let stacktrace: HashMap<u32, &str> = read.stacktrace.iter().map(|s| (s.rva, s.name.as_str())).collect();
    for n in &invoke.named {
        let Some(st) = stacktrace.get(&n.symbol.rva) else { continue };
        audit.both_sources += 1;
        if *st != n.symbol.name {
            audit.sources_differ += 1;
            if audit.differ_examples.len() < 10 {
                audit.differ_examples.push((n.symbol.rva, st.to_string(), n.symbol.name.clone()));
            }
        }
    }
    Ok(audit)
}

/// A byte cursor over a blob using NativeFormat integer encodings.
struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u32_le(&mut self) -> Option<u32> {
        let s = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn i32_le(&mut self) -> Option<i32> {
        self.u32_le().map(|v| v as i32)
    }
    fn unsigned(&mut self) -> Option<u32> {
        let (v, n) = decode_unsigned(self.b, self.p)?;
        self.p += n;
        Some(v)
    }
}

/// `NativePrimitiveDecoder.DecodeUnsigned` — low-bit run-length varint.
/// Returns `(value, bytes_consumed)`.
fn decode_unsigned(b: &[u8], p: usize) -> Option<(u32, usize)> {
    let v0 = *b.get(p)? as u32;
    if v0 & 1 == 0 {
        Some((v0 >> 1, 1))
    } else if v0 & 2 == 0 {
        let b1 = *b.get(p + 1)? as u32;
        Some(((v0 >> 2) | (b1 << 6), 2))
    } else if v0 & 4 == 0 {
        let b1 = *b.get(p + 1)? as u32;
        let b2 = *b.get(p + 2)? as u32;
        Some(((v0 >> 3) | (b1 << 5) | (b2 << 13), 3))
    } else if v0 & 8 == 0 {
        let b1 = *b.get(p + 1)? as u32;
        let b2 = *b.get(p + 2)? as u32;
        let b3 = *b.get(p + 3)? as u32;
        Some(((v0 >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20), 4))
    } else if v0 & 16 == 0 {
        let s = b.get(p + 1..p + 5)?;
        Some((u32::from_le_bytes([s[0], s[1], s[2], s[3]]), 5))
    } else {
        None
    }
}

/// `NativePrimitiveDecoder.DecodeSigned` — same widths, sign-extended.
fn decode_signed(b: &[u8], p: usize) -> Option<(i32, usize)> {
    let v0 = *b.get(p)? as i32;
    if v0 & 1 == 0 {
        Some(((v0 as i8 as i32) >> 1, 1))
    } else if v0 & 2 == 0 {
        let b1 = *b.get(p + 1)? as i8 as i32;
        Some(((v0 >> 2) | (b1 << 6), 2))
    } else if v0 & 4 == 0 {
        let b1 = *b.get(p + 1)? as u32 as i32;
        let b2 = *b.get(p + 2)? as i8 as i32;
        Some(((v0 >> 3) | (b1 << 5) | (b2 << 13), 3))
    } else if v0 & 8 == 0 {
        let b1 = *b.get(p + 1)? as u32 as i32;
        let b2 = *b.get(p + 2)? as u32 as i32;
        let b3 = *b.get(p + 3)? as i8 as i32;
        Some(((v0 >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20), 4))
    } else if v0 & 16 == 0 {
        let s = b.get(p + 1..p + 5)?;
        Some((i32::from_le_bytes([s[0], s[1], s[2], s[3]]), 5))
    } else {
        None
    }
}

/// A NativeFormat handle: an 8-bit type tag and a 24-bit blob offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Handle {
    ty: u8,
    off: u32,
}

impl Handle {
    fn null() -> Self {
        Handle { ty: ht::NULL, off: 0 }
    }
    fn is_null(&self) -> bool {
        self.ty == ht::NULL
    }
    /// A handle with a known type and explicit offset (for typed-handle fields).
    fn typed(ty: u8, off: u32) -> Self {
        Handle { ty, off }
    }
}

/// A decoded `TypeDefinition`: `(nsOff, nameOff, encOff, nestedTypeOffs,
/// methodOffs)` — the shape [`Meta::type_def_ext`] returns.
type TypeDefExt = (u32, u32, u32, Vec<u32>, Vec<u32>);

/// A reader over the `EmbeddedMetadata` blob. Handle offsets are absolute byte
/// offsets into `b` (which begins with the metadata signature).
struct Meta<'a> {
    b: &'a [u8],
    layout: HandleLayout,
}

impl<'a> Meta<'a> {
    /// Read a **generic** `Handle` member at `off` — the wire form carries the
    /// type in the low byte and the offset in the high bits.
    fn handle(&self, off: u32) -> Option<(Handle, u32)> {
        let (raw, n) = decode_unsigned(self.b, off as usize)?;
        Some((self.layout.stream(raw), off + n as u32))
    }

    /// Read a **typed** handle member at `off` (e.g. `ConstantStringValueHandle`,
    /// `NamespaceDefinitionHandle`): the type is implied by the field, so the
    /// wire value is the record offset in its low 24 bits (`value & 0xFFFFFF`).
    /// A zero offset is the null handle. Returns `(offset, next)`.
    fn typed_off(&self, off: u32) -> Option<(u32, u32)> {
        let (raw, n) = decode_unsigned(self.b, off as usize)?;
        Some((self.layout.offset(raw), off + n as u32))
    }

    /// Read an unsigned member at `off` → `(value, next)`.
    fn unsigned(&self, off: u32) -> Option<(u32, u32)> {
        let (v, n) = decode_unsigned(self.b, off as usize)?;
        Some((v, off + n as u32))
    }

    /// Read a signed member at `off` → `(value, next)`.
    fn signed(&self, off: u32) -> Option<(i32, u32)> {
        let (v, n) = decode_signed(self.b, off as usize)?;
        Some((v, off + n as u32))
    }

    /// Read a handle collection member at `off` → `(handles, next)`.
    fn handle_collection(&self, off: u32) -> Option<(Vec<Handle>, u32)> {
        let (count, consumed) = decode_unsigned(self.b, off as usize)?;
        let mut p = off as usize + consumed;
        // A handle is at least one varint byte, so a collection can never hold
        // more elements than the blob has bytes. Never pre-allocate on the raw
        // count — a mis-resolved offset yields a garbage count and, unchecked,
        // a multi-gigabyte reservation that OOM-kills the process.
        let count = (count as usize).min(self.b.len());
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let (raw, n) = decode_unsigned(self.b, p)?;
            out.push(self.layout.stream(raw));
            p += n;
        }
        Some((out, p as u32))
    }

    /// Read a **typed** handle collection at `off` → `(offsets, next)`.
    fn typed_collection(&self, off: u32) -> Option<(Vec<u32>, u32)> {
        let (count, consumed) = decode_unsigned(self.b, off as usize)?;
        let mut p = off as usize + consumed;
        let count = (count as usize).min(self.b.len());
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let (raw, n) = decode_unsigned(self.b, p)?;
            out.push(self.layout.offset(raw));
            p += n;
        }
        Some((out, p as u32))
    }

    /// `Method` → `(nameOffset, signatureOffset)`. Name and signature are typed
    /// handles; the collections that follow are not needed here.
    fn method_name_and_sig(&self, off: u32) -> Option<(u32, u32)> {
        let (_flags, o) = self.unsigned(off)?;
        let (_impl, o) = self.unsigned(o)?;
        let (name_off, o) = self.typed_off(o)?;
        let (sig_off, _o) = self.typed_off(o)?;
        Some((name_off, sig_off))
    }

    /// `TypeDefinition` → `(nsOff, nameOff, encOff, nestedTypeOffs, methodOffs)`.
    fn type_def_ext(&self, off: u32) -> Option<TypeDefExt> {
        let (_flags, o) = self.unsigned(off)?;
        let (_base, o) = self.handle(o)?;
        let (ns_off, o) = self.typed_off(o)?;
        let (name_off, o) = self.typed_off(o)?;
        let (_size, o) = self.unsigned(o)?;
        let (_pack, o) = self.unsigned(o)?;
        let (enc_off, o) = self.typed_off(o)?;
        let (nested, o) = self.typed_collection(o)?;
        let (methods, _o) = self.typed_collection(o)?;
        Some((ns_off, name_off, enc_off, nested, methods))
    }

    /// `ConstantStringValue.Value` at handle offset `off`. Offset 0 is the null
    /// handle (e.g. the root namespace's empty name) — never a real record, and
    /// reading it would decode the metadata signature as a giant length.
    ///
    /// ILC writes these strings as UTF-8, so bytes that are not UTF-8 are not a
    /// string record: the offset is wrong, and the read is refused rather than
    /// copied. A lossy decode here once turned each misread handle into up to a
    /// megabyte and a half of text; on the image that showed it, 200 979 611
    /// bytes of return-type "names" read under the wrong handle layout came
    /// down to 2 271 that happen to be UTF-8.
    fn string(&self, off: u32) -> Option<String> {
        if off == 0 {
            return Some(String::new());
        }
        let (len, consumed) = decode_unsigned(self.b, off as usize)?;
        let start = off as usize + consumed;
        let bytes = self.b.get(start..start.checked_add(len as usize)?)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }

    /// `MethodSignature`: its calling convention, return type and parameters.
    fn method_signature(&self, off: u32) -> Option<MethodSig> {
        let (calling_convention, o) = self.unsigned(off)?;
        let (_gpc, o) = self.signed(o)?; // genericParameterCount
        let (ret, o) = self.handle(o)?;
        let (params, _o) = self.handle_collection(o)?;
        Some(MethodSig { calling_convention, ret, params })
    }

    /// `TypeDefinition` → `(flags, baseType)`.
    fn type_flags_and_base(&self, off: u32) -> Option<(u32, Handle)> {
        let (flags, o) = self.unsigned(off)?;
        let (base, _o) = self.handle(o)?;
        Some((flags, base))
    }

    /// A type of a signature, as much of it as a machine-level prototype can
    /// use: the .NET primitives by their `System` names, anything the runtime
    /// passes as an address (a class, an interface, an array, a pointer, a
    /// managed reference), and the rest — a value type, a generic parameter —
    /// by name only, since its layout is not read here.
    ///
    /// A class and a value type are told apart by what the type definition
    /// derives from: a value type's base is `System.ValueType` or
    /// `System.Enum`, which are themselves classes. A type known only by a
    /// reference to another module carries no base, and is not guessed at.
    fn declared_type(&self, h: Handle, depth: u32) -> DeclaredType {
        let name = |qualified: bool| {
            let mut f = Formatter::new(self);
            f.emit_type_name(h, qualified);
            f.out
        };
        if depth > 16 {
            return DeclaredType::Opaque(name(false));
        }
        match h.ty {
            ht::SZARRAY_SIGNATURE | ht::ARRAY_SIGNATURE | ht::POINTER_SIGNATURE | ht::BY_REFERENCE_SIGNATURE | ht::FUNCTION_POINTER_SIGNATURE => {
                DeclaredType::Pointer(name(false))
            }
            ht::TYPE_SPECIFICATION => match self.type_specification(h.off) {
                Some(sig) => self.declared_type(sig, depth + 1),
                None => DeclaredType::Opaque(name(false)),
            },
            // `List<T>` is a class and `Nullable<T>` a value type: the generic
            // definition says which, and the name is the definition's.
            ht::TYPE_INSTANTIATION_SIGNATURE => match self.type_instantiation(h.off).map(|g| self.declared_type(g, depth + 1)) {
                Some(DeclaredType::Pointer(_)) => DeclaredType::Pointer(name(false)),
                _ => DeclaredType::Opaque(name(false)),
            },
            ht::TYPE_DEFINITION | ht::TYPE_REFERENCE => {
                let qualified = name(true);
                if qualified == "System.Void" {
                    return DeclaredType::Void;
                }
                if let Some(s) = system_scalar(&qualified) {
                    return DeclaredType::Scalar(s);
                }
                if matches!(qualified.as_str(), "System.String" | "System.Object") {
                    return DeclaredType::Pointer(name(false));
                }
                if h.ty == ht::TYPE_REFERENCE {
                    return DeclaredType::Opaque(name(false));
                }
                let Some((flags, base)) = self.type_flags_and_base(h.off) else { return DeclaredType::Opaque(name(false)) };
                if flags & TYPE_ATTR_INTERFACE != 0 {
                    return DeclaredType::Pointer(name(false));
                }
                if base.is_null() {
                    return DeclaredType::Opaque(name(false));
                }
                let mut f = Formatter::new(self);
                f.emit_type_name(base, true);
                match f.out.as_str() {
                    "System.ValueType" | "System.Enum" => DeclaredType::Opaque(name(false)),
                    "" => DeclaredType::Opaque(name(false)),
                    _ => DeclaredType::Pointer(name(false)),
                }
            }
            _ => DeclaredType::Opaque(name(false)),
        }
    }

    // Record accessors return only the members the formatter needs.

    /// `TypeReference` → `(parentNamespaceOrType [generic], typeName offset)`.
    fn type_reference(&self, off: u32) -> Option<(Handle, u32)> {
        let (parent, o) = self.handle(off)?;
        let (name_off, _o) = self.typed_off(o)?;
        Some((parent, name_off))
    }

    /// `TypeDefinition` → `(namespaceDefinition off, name off, enclosingType off)`.
    /// `baseType` is a generic handle; `namespaceDefinition`/`name`/`enclosingType`
    /// are typed handles (offset only).
    fn type_definition(&self, off: u32) -> Option<(u32, u32, u32)> {
        let (_flags, o) = self.unsigned(off)?;
        let (_base, o) = self.handle(o)?;
        let (ns_off, o) = self.typed_off(o)?;
        let (name_off, o) = self.typed_off(o)?;
        let (_size, o) = self.unsigned(o)?;
        let (_pack, o) = self.unsigned(o)?;
        let (enc_off, _o) = self.typed_off(o)?;
        Some((ns_off, name_off, enc_off))
    }

    /// `NamespaceReference` → `(parentScopeOrNamespace [generic], name offset)`.
    fn namespace_reference(&self, off: u32) -> Option<(Handle, u32)> {
        let (parent, o) = self.handle(off)?;
        let (name_off, _o) = self.typed_off(o)?;
        Some((parent, name_off))
    }

    /// `NamespaceDefinition` → `(parentScopeOrNamespace [generic], name offset)`.
    fn namespace_definition(&self, off: u32) -> Option<(Handle, u32)> {
        let (parent, o) = self.handle(off)?;
        let (name_off, _o) = self.typed_off(o)?;
        Some((parent, name_off))
    }

    /// `TypeSpecification.Signature`.
    fn type_specification(&self, off: u32) -> Option<Handle> {
        Some(self.handle(off)?.0)
    }

    /// `TypeInstantiationSignature.GenericType`.
    fn type_instantiation(&self, off: u32) -> Option<Handle> {
        Some(self.handle(off)?.0)
    }

    /// A one-`type` record (`SZArray`/`Pointer`/`ByReference`) → its element.
    fn single_type(&self, off: u32) -> Option<Handle> {
        Some(self.handle(off)?.0)
    }

    /// `ArraySignature` → `(elementType, rank)`. The runtime allows at most 32
    /// dimensions; a rank past that is a misread record, and printing it would
    /// spend one comma per claimed dimension (up to two billion of them).
    fn array_signature(&self, off: u32) -> Option<(Handle, i32)> {
        const MAX_RANK: i32 = 32;
        let (elem, o) = self.handle(off)?;
        let (rank, _o) = self.signed(o)?;
        (rank <= MAX_RANK).then_some((elem, rank))
    }

    /// `TypeVariableSignature`/`MethodTypeVariableSignature` → `Number`.
    fn variable_number(&self, off: u32) -> Option<u32> {
        Some(self.unsigned(off)?.0)
    }

    /// `GenericParameter.Name` — flags, then a handle we skip, then name; but
    /// the formatter only needs the name and generic parameters are rare in our
    /// path, so decode conservatively and fall back to empty.
    fn generic_parameter_name(&self, off: u32) -> Option<String> {
        // GenericParameter: { kind:enum, number:ushort, flags:enum, name:handle, ... }
        let (_kind, o) = self.unsigned(off)?;
        let (_number, o) = self.unsigned(o)?;
        let (_flags, o) = self.unsigned(o)?;
        let (name, _o) = self.handle(o)?;
        self.string(name.off)
    }
}

/// Ports `MethodNameFormatter` — assembles a type/method name into `out`.
struct Formatter<'a> {
    meta: &'a Meta<'a>,
    out: String,
    depth: u32,
}

impl<'a> Formatter<'a> {
    fn new(meta: &'a Meta<'a>) -> Self {
        Formatter { meta, out: String::new(), depth: 0 }
    }

    fn emit_string(&mut self, off: u32) {
        if let Some(s) = self.meta.string(off) {
            self.out.push_str(&s);
        }
    }

    fn emit_type_name(&mut self, h: Handle, namespace_qualified: bool) {
        // Guard against a cyclic / malformed blob.
        if self.depth > 64 {
            self.out.push_str("...");
            return;
        }
        self.depth += 1;
        self.emit_type_name_inner(h, namespace_qualified);
        self.depth -= 1;
    }

    fn emit_type_name_inner(&mut self, h: Handle, namespace_qualified: bool) {
        match h.ty {
            ht::TYPE_REFERENCE => self.emit_type_reference(h.off, namespace_qualified),
            ht::TYPE_DEFINITION => self.emit_type_definition(h.off, namespace_qualified),
            ht::TYPE_SPECIFICATION => {
                if let Some(sig) = self.meta.type_specification(h.off) {
                    self.emit_type_name(sig, namespace_qualified);
                }
            }
            ht::TYPE_INSTANTIATION_SIGNATURE => {
                if let Some(g) = self.meta.type_instantiation(h.off) {
                    self.emit_type_name(g, namespace_qualified);
                }
            }
            ht::SZARRAY_SIGNATURE => {
                if let Some(e) = self.meta.single_type(h.off) {
                    self.emit_type_name(e, namespace_qualified);
                }
                self.out.push_str("[]");
            }
            ht::ARRAY_SIGNATURE => {
                if let Some((e, rank)) = self.meta.array_signature(h.off) {
                    self.emit_type_name(e, namespace_qualified);
                    self.out.push('[');
                    if rank > 1 {
                        for _ in 0..rank - 1 {
                            self.out.push(',');
                        }
                    } else {
                        self.out.push('*');
                    }
                    self.out.push(']');
                }
            }
            ht::POINTER_SIGNATURE => {
                if let Some(t) = self.meta.single_type(h.off) {
                    self.emit_type_name(t, false);
                }
                self.out.push('*');
            }
            ht::BY_REFERENCE_SIGNATURE => {
                if let Some(t) = self.meta.single_type(h.off) {
                    self.emit_type_name(t, false);
                }
                self.out.push('&');
            }
            ht::FUNCTION_POINTER_SIGNATURE => self.out.push_str("IntPtr"),
            ht::CONSTANT_STRING_VALUE => self.emit_string(h.off),
            ht::GENERIC_PARAMETER => {
                if let Some(name) = self.meta.generic_parameter_name(h.off) {
                    self.out.push_str(&name);
                }
            }
            // Generic type/method variables need the instantiation context,
            // which stack-trace metadata only carries as string args; render an
            // IL-style placeholder rather than resolving (never hit by the
            // non-generic methods that dominate a stack-trace map).
            ht::TYPE_VARIABLE_SIGNATURE => {
                let n = self.meta.variable_number(h.off).unwrap_or(0);
                self.out.push_str(&format!("!{n}"));
            }
            ht::METHOD_TYPE_VARIABLE_SIGNATURE => {
                let n = self.meta.variable_number(h.off).unwrap_or(0);
                self.out.push_str(&format!("!!{n}"));
            }
            ht::NULL => {}
            _ => self.out.push_str("???"),
        }
    }

    fn emit_type_reference(&mut self, off: u32, namespace_qualified: bool) {
        let Some((parent, name_off)) = self.meta.type_reference(off) else {
            return;
        };
        if !parent.is_null() {
            if parent.ty != ht::NAMESPACE_REFERENCE {
                // Nested type: qualify by the enclosing type.
                self.emit_type_name(parent, namespace_qualified);
                self.out.push('.');
            } else if namespace_qualified {
                let before = self.out.len();
                self.emit_namespace_reference(parent.off);
                if self.out.len() > before {
                    self.out.push('.');
                }
            }
        }
        self.emit_string(name_off);
    }

    fn emit_type_definition(&mut self, off: u32, namespace_qualified: bool) {
        let Some((ns_off, name_off, enc_off)) = self.meta.type_definition(off) else {
            return;
        };
        if enc_off != 0 {
            // Nested type: qualify by the enclosing type.
            self.emit_type_name(Handle::typed(ht::TYPE_DEFINITION, enc_off), namespace_qualified);
            self.out.push('.');
        } else if namespace_qualified && ns_off != 0 {
            let before = self.out.len();
            self.emit_namespace_definition(ns_off);
            if self.out.len() > before {
                self.out.push('.');
            }
        }
        self.emit_string(name_off);
    }

    fn emit_namespace_reference(&mut self, off: u32) {
        if self.depth > 64 || off == 0 {
            return;
        }
        self.depth += 1;
        if let Some((parent, name_off)) = self.meta.namespace_reference(off) {
            if !parent.is_null() && parent.ty == ht::NAMESPACE_REFERENCE {
                let before = self.out.len();
                self.emit_namespace_reference(parent.off);
                if self.out.len() > before {
                    self.out.push('.');
                }
            }
            self.emit_string(name_off);
        }
        self.depth -= 1;
    }

    fn emit_namespace_definition(&mut self, off: u32) {
        if self.depth > 64 || off == 0 {
            return;
        }
        self.depth += 1;
        if let Some((parent, name_off)) = self.meta.namespace_definition(off) {
            if !parent.is_null() && parent.ty == ht::NAMESPACE_DEFINITION {
                let before = self.out.len();
                self.emit_namespace_definition(parent.off);
                if self.out.len() > before {
                    self.out.push('.');
                }
            }
            self.emit_string(name_off);
        }
        self.depth -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `NativePrimitiveEncoder.WriteUnsigned`, for the widths these fixtures need.
    fn uns(out: &mut Vec<u8>, v: u32) {
        if v < 1 << 7 {
            out.push((v << 1) as u8);
        } else if v < 1 << 14 {
            out.extend([((v << 2) | 1) as u8, (v >> 6) as u8]);
        } else {
            assert!(v < 1 << 21);
            out.extend([((v << 3) | 3) as u8, (v >> 5) as u8, (v >> 13) as u8]);
        }
    }

    fn string_record(blob: &mut Vec<u8>, s: &[u8]) -> u32 {
        let off = blob.len() as u32;
        uns(blob, s.len() as u32);
        blob.extend_from_slice(s);
        off
    }

    /// A metadata blob holding `Outer.Inner.Widget` the way a 7-bit-tag image
    /// lays it out: the namespaces chain through **generic** handles, whose wire
    /// form is `offset << 7 | tag`. Returns `(blob, widget typedef offset)`.
    fn tag7_metadata() -> (Vec<u8>, u32) {
        let mut b = METADATA_SIGNATURE.to_le_bytes().to_vec();
        let outer = string_record(&mut b, b"Outer");
        let inner = string_record(&mut b, b"Inner");
        let widget = string_record(&mut b, b"Widget");
        // Each namespace record sits at an odd offset, so that its 8-bit-tag
        // reading (`raw & 0xff` of `offset << 7 | tag`) is `0xaf`, not a namespace.
        let ns_record = |b: &mut Vec<u8>, parent: u32, name: u32| -> u32 {
            if b.len().is_multiple_of(2) {
                b.push(0);
            }
            let off = b.len() as u32;
            uns(b, if parent == 0 { 0 } else { (parent << 7) | ht::NAMESPACE_DEFINITION as u32 });
            uns(b, name);
            off
        };
        let root = ns_record(&mut b, 0, 0);
        let ns_outer = ns_record(&mut b, root, outer);
        let ns_inner = ns_record(&mut b, ns_outer, inner);
        let typedef = b.len() as u32;
        for v in [0, 0, ns_inner, widget, 0, 0, 0, 0, 0] {
            uns(&mut b, v); // flags, base, namespace, name, size, pack, enclosing, nested, methods
        }
        (b, typedef)
    }

    /// A metadata blob (7-bit tags) with `System.Object`, `System.ValueType`,
    /// `System.Enum`, `System.Void`, `System.Boolean` and four types of an
    /// application — a class, a struct, an enum and an interface — and one
    /// method signature returning each, plus one returning an array of the
    /// struct. Returns the blob and, per returned type, its signature's offset.
    fn typed_metadata() -> (Vec<u8>, Vec<(&'static str, u32)>) {
        // The values ECMA-335 gives them, written out rather than taken from
        // the reader, so a reader with the wrong bit fails here.
        const HAS_THIS: u32 = 0x20;
        const INTERFACE: u32 = 0x20;
        let mut b = METADATA_SIGNATURE.to_le_bytes().to_vec();
        let handle = |off: u32, tag: u8| (off << 7) | u32::from(tag);
        let root = b.len() as u32;
        uns(&mut b, 0);
        uns(&mut b, 0);
        let ns = |b: &mut Vec<u8>, name: &[u8]| {
            let name = string_record(b, name);
            let off = b.len() as u32;
            uns(b, handle(root, ht::NAMESPACE_DEFINITION));
            uns(b, name);
            off
        };
        let system = ns(&mut b, b"System");
        let app = ns(&mut b, b"App");
        let typedef = |b: &mut Vec<u8>, flags: u32, base: u32, ns: u32, name: &[u8]| {
            let name = string_record(b, name);
            let off = b.len() as u32;
            for v in [flags, if base == 0 { 0 } else { handle(base, ht::TYPE_DEFINITION) }, ns, name, 0, 0, 0, 0, 0] {
                uns(b, v); // flags, base, namespace, name, size, pack, enclosing, nested, methods
            }
            off
        };
        let object = typedef(&mut b, 0, 0, system, b"Object");
        let value_type = typedef(&mut b, 0, object, system, b"ValueType");
        let enum_ = typedef(&mut b, 0, value_type, system, b"Enum");
        let void = typedef(&mut b, 0, value_type, system, b"Void");
        let boolean = typedef(&mut b, 0, value_type, system, b"Boolean");
        let widget = typedef(&mut b, 0, object, app, b"Widget");
        let point = typedef(&mut b, 0, value_type, app, b"Point");
        let mode = typedef(&mut b, 0, enum_, app, b"Mode");
        let thing = typedef(&mut b, INTERFACE, 0, app, b"IThing");
        let points = b.len() as u32;
        uns(&mut b, handle(point, ht::TYPE_DEFINITION));
        let sig = |b: &mut Vec<u8>, cc: u32, ret: u32| {
            let off = b.len() as u32;
            for v in [cc, 0, ret, 0] {
                uns(b, v); // callingConvention, genericParameterCount, returnType, no parameters
            }
            off
        };
        let returning = [
            ("void", sig(&mut b, 0, handle(void, ht::TYPE_DEFINITION))),
            ("bool", sig(&mut b, HAS_THIS, handle(boolean, ht::TYPE_DEFINITION))),
            ("class", sig(&mut b, HAS_THIS, handle(widget, ht::TYPE_DEFINITION))),
            ("struct", sig(&mut b, 0, handle(point, ht::TYPE_DEFINITION))),
            ("enum", sig(&mut b, 0, handle(mode, ht::TYPE_DEFINITION))),
            ("interface", sig(&mut b, 0, handle(thing, ht::TYPE_DEFINITION))),
            ("array", sig(&mut b, 0, handle(points, ht::SZARRAY_SIGNATURE))),
        ];
        (b, returning.to_vec())
    }

    /// A signature's return type is a pointer for what the runtime passes as
    /// an address — a class, an interface, an array — and a name only for a
    /// value type, an enum included, whose layout is not read; a primitive by
    /// its `System` name has its width, and `HasThis` is `this`.
    #[test]
    fn a_class_is_a_pointer_and_a_value_type_only_a_name() {
        let (blob, returning) = typed_metadata();
        let meta = Meta { b: &blob, layout: HandleLayout::Tag7Offset25 };
        let proto = |what: &str| {
            let off = returning.iter().find(|(w, _)| *w == what).unwrap().1;
            AotSymbol::new(&meta, off, 0x1000, Va(0x1000), "App.X.M".into(), "stacktrace").prototype
        };
        let p = |ret: DeclaredType, instance: bool| DeclaredPrototype { ret, instance };
        assert_eq!(proto("void"), p(DeclaredType::Void, false));
        assert_eq!(proto("bool"), p(DeclaredType::Scalar(Scalar::Bool), true));
        assert_eq!(proto("class"), p(DeclaredType::Pointer("Widget".into()), true));
        assert_eq!(proto("struct"), p(DeclaredType::Opaque("Point".into()), false));
        assert_eq!(proto("enum"), p(DeclaredType::Opaque("Mode".into()), false));
        assert_eq!(proto("interface"), p(DeclaredType::Pointer("IThing".into()), false));
        assert_eq!(proto("array"), p(DeclaredType::Pointer("Point[]".into()), false));
    }

    /// The RVA→token map with one entry whose owning type is `token`.
    fn one_entry_map(token: u32) -> Vec<u8> {
        let mut m = 1i32.to_le_bytes().to_vec();
        m.push(CMD_UPDATE_OWNING_TYPE);
        m.extend(token.to_le_bytes());
        m.extend(0i32.to_le_bytes());
        m
    }

    /// The shape of the defect: an image whose handles carry a 7-bit tag. Read
    /// as 8-bit, the owning type's tag is `0x74` (no type at all) and the
    /// namespace chain breaks; read as the image lays it out, the name is whole.
    #[test]
    fn a_seven_bit_tag_image_is_read_in_its_own_layout() {
        let (blob, typedef) = tag7_metadata();
        let map = one_entry_map(((ht::TYPE_DEFINITION as u32) << 25) | typedef);
        let layout = HandleLayout::detect(&map).expect("layout from the first owning-type token");
        assert_eq!(layout, HandleLayout::Tag7Offset25);
        let entries = parse_rva_to_token(&map, 0x1000, layout).expect("map");
        let meta = Meta { b: &blob, layout };
        let mut f = Formatter::new(&meta);
        f.emit_type_name(entries[0].owning_type, true);
        assert_eq!(f.out, "Outer.Inner.Widget");
    }

    #[test]
    fn an_eight_bit_tag_token_is_still_read_as_eight_bit() {
        let map = one_entry_map(((ht::TYPE_REFERENCE as u32) << 24) | 0x12);
        assert_eq!(HandleLayout::detect(&map), Ok(HandleLayout::Tag8Offset24));
    }

    /// A token that is a type in neither layout is refused with what was seen,
    /// and so is a later token that breaks the layout the first one chose.
    #[test]
    fn an_owning_type_token_in_no_known_layout_is_refused() {
        let err = HandleLayout::detect(&one_entry_map(0x5500_0010)).unwrap_err();
        assert!(err.contains("0x55000010"), "{err}");

        let mut map = one_entry_map(((ht::TYPE_DEFINITION as u32) << 25) | 4);
        map[0] = 2; // two entries, the second with an 8-bit-tag owning type
        map.push(CMD_UPDATE_OWNING_TYPE);
        map.extend((((ht::TYPE_DEFINITION as u32) << 24) | 4).to_le_bytes());
        map.extend(0i32.to_le_bytes());
        let layout = HandleLayout::detect(&map).unwrap();
        let err = parse_rva_to_token(&map, 0, layout).err().expect("refused").to_string();
        assert!(err.contains("entry 1") && err.contains("0x3a000004"), "{err}");
    }

    /// A count read from the file bounds nothing that is allocated or printed:
    /// an array signature claiming a million dimensions is a misread record,
    /// not a million commas.
    #[test]
    fn an_array_rank_past_the_runtime_limit_prints_no_dimensions() {
        let mut b = METADATA_SIGNATURE.to_le_bytes().to_vec();
        let name = string_record(&mut b, b"Int32");
        let elem = b.len() as u32;
        for v in [0, 0, 0, name, 0, 0, 0] {
            uns(&mut b, v);
        }
        let arr = b.len() as u32;
        uns(&mut b, (elem << 8) | ht::TYPE_DEFINITION as u32);
        // +1 000 000: below 2^20, a value's signed and unsigned encodings agree.
        uns(&mut b, 1_000_000);
        assert_eq!(meta_rank(&b, arr), Some(1_000_000));
        let meta = Meta { b: &b, layout: HandleLayout::Tag8Offset24 };
        let mut f = Formatter::new(&meta);
        f.emit_type_name(Handle::typed(ht::ARRAY_SIGNATURE, arr), false);
        assert!(f.out.len() < 64, "{} bytes printed", f.out.len());
    }

    /// The oversized-count fixture for the map itself: a header claiming two
    /// billion entries over a 13-byte blob.
    #[test]
    fn a_map_count_larger_than_its_blob_is_bounded_by_the_blob() {
        let mut map = one_entry_map(((ht::TYPE_DEFINITION as u32) << 24) | 4);
        map[0..4].copy_from_slice(&i32::MAX.to_le_bytes());
        // At most `13 / 5` entries fit; the second is truncated, and says so.
        let r = parse_rva_to_token(&map, 0, HandleLayout::Tag8Offset24);
        assert!(r.is_err());
    }

    fn meta_rank(b: &[u8], arr: u32) -> Option<i32> {
        let meta = Meta { b, layout: HandleLayout::Tag8Offset24 };
        let (_elem, o) = meta.handle(arr)?;
        Some(meta.signed(o)?.0)
    }

    /// Bytes that are not UTF-8 are not a string record.
    #[test]
    fn a_string_record_that_is_not_utf8_is_refused() {
        let mut b = METADATA_SIGNATURE.to_le_bytes().to_vec();
        let bad = string_record(&mut b, &[0x41, 0xff, 0xfe, 0x42]);
        let good = string_record(&mut b, b"Name");
        let meta = Meta { b: &b, layout: HandleLayout::Tag8Offset24 };
        assert_eq!(meta.string(bad), None);
        assert_eq!(meta.string(good).as_deref(), Some("Name"));
    }

    const BASE: u64 = 0x1_8000_0000;

    /// A generic `MethodTable` at RVA `0x1000` with two vtable slots and one
    /// interface, whose flags are `extra | generic`, and a relative pointer to
    /// `0x5000` planted where the generic definition sits when the flags hold
    /// a dispatch map, a finalizer and sealed vtable entries: 24 + 16 + 8, the
    /// type manager and writable data cells, then three optional cells.
    fn planted_generic(extra: u32) -> n0xis_sources::Snapshot {
        let mut mt = vec![0u8; 0x60];
        mt[0..4].copy_from_slice(&(MT_IS_GENERIC | extra).to_le_bytes());
        mt[16..18].copy_from_slice(&2u16.to_le_bytes());
        mt[18..20].copy_from_slice(&1u16.to_le_bytes());
        let field = 24 + 16 + 8 + 4 + 4 + 12;
        mt[field..field + 4].copy_from_slice(&(0x5000i32 - (0x1000 + field as i32)).to_le_bytes());
        n0xis_sources::Snapshot::builder().region(Va(BASE + 0x1000), mt).build()
    }

    #[test]
    fn a_generic_definition_sits_past_every_cell_the_flags_announce() {
        let all = MT_HAS_DISPATCH_MAP | MT_HAS_FINALIZER | MT_HAS_SEALED_VTABLE_ENTRIES;
        assert_eq!(generic_definition_rva(&planted_generic(all), BASE, 0x1000), Some(0x5000));
        // One cell fewer announced: the pointer is read 4 bytes early, so the
        // planted one is not what is found.
        let two = MT_HAS_DISPATCH_MAP | MT_HAS_FINALIZER;
        assert_ne!(generic_definition_rva(&planted_generic(two), BASE, 0x1000), Some(0x5000));
        // A dynamic type's cells are full pointers: not read.
        assert_eq!(generic_definition_rva(&planted_generic(all | MT_IS_DYNAMIC_TYPE), BASE, 0x1000), None);
    }

    #[test]
    fn a_method_table_that_is_not_generic_has_no_definition_to_follow() {
        let snap = planted_generic(0);
        let mut mt = snap.read(Va(BASE + 0x1000), 0x60).unwrap();
        mt[0..4].copy_from_slice(&0u32.to_le_bytes());
        let plain = n0xis_sources::Snapshot::builder().region(Va(BASE + 0x1000), mt).build();
        assert_eq!(generic_definition_rva(&plain, BASE, 0x1000), None);
    }

    /// A metadata blob with one `TypeDefinition` whose method list holds the
    /// one offset `method`. Returns `(blob, typedef offset)`.
    fn one_type_holding(method: u32) -> (Vec<u8>, u32) {
        let mut b = METADATA_SIGNATURE.to_le_bytes().to_vec();
        let typedef = b.len() as u32;
        for v in [0, 0, 0, 0, 0, 0, 0, 0, 1, method] {
            uns(&mut b, v); // flags, base, namespace, name, size, pack, enclosing, nested, methods (1: method)
        }
        (b, typedef)
    }

    /// The owner is the TypeMap's definition only when that definition's
    /// method list holds the record; a table that contradicts itself, a
    /// `MethodTable` it does not hold and a definition that does not list the
    /// method each give no owner.
    #[test]
    fn an_owner_is_the_type_maps_definition_only_when_it_lists_the_method() {
        let (b, td) = one_type_holding(0x40);
        let meta = Meta { b: &b, layout: HandleLayout::Tag7Offset25 };
        let empty = n0xis_sources::Snapshot::builder().build();
        let map = HashMap::from([(0x1000, TypeMapEntry::Definition(td)), (0x2000, TypeMapEntry::Contradicted)]);
        let owner = |mt: u32, method: u32| invoke_owner(&empty, BASE, &meta, &map, &mut HashMap::new(), mt, method);
        assert_eq!(owner(0x1000, 0x40), Some(td));
        assert_eq!(owner(0x1000, 0x41), None, "a definition that does not list the method");
        assert_eq!(owner(0x2000, 0x40), None, "a MethodTable the TypeMap names twice");
        assert_eq!(owner(0x3000, 0x40), None, "a MethodTable the TypeMap does not hold");
    }

    /// A `TypeMap` that names one `MethodTable` as two definitions holds it as
    /// contradicted; one that names it twice the same keeps the definition.
    #[test]
    fn a_type_map_that_names_a_method_table_twice_differently_is_contradicted() {
        let layout = HandleLayout::Tag7Offset25;
        let token = |off: u32| (u32::from(ht::TYPE_DEFINITION) << 25) | off;
        // CommonFixups: slot 0 → RVA 0x1000, slot 1 → RVA 0x2000 (relative to
        // the slot, the blob at RVA 0x100).
        let mut fixups = Vec::new();
        fixups.extend_from_slice(&(0x1000i32 - 0x100).to_le_bytes());
        fixups.extend_from_slice(&(0x2000i32 - 0x104).to_le_bytes());
        // One bucket, byte-wide offsets: the header, then the bucket's start and
        // end (both counted from the byte after the header), then entries of
        // `[low hash][relative offset to the payload]`, then the payloads.
        let payloads = [(0u32, token(0x10)), (0, token(0x20)), (1, token(0x30)), (1, token(0x30))];
        let mut entries = Vec::new();
        let mut data = Vec::new();
        for (slot, tok) in payloads {
            let mut p = Vec::new();
            uns(&mut p, slot);
            // a 5-byte unsigned for the full token
            p.push(0x0f);
            p.extend_from_slice(&tok.to_le_bytes());
            data.push(p);
        }
        let header_len = 3usize;
        let entries_len = 2 * payloads.len();
        let mut at = header_len + entries_len;
        for (k, p) in data.iter().enumerate() {
            let pos = header_len + 2 * k + 1; // where the relative offset is read
            let rel = at as i32 - pos as i32;
            assert!((-64..64).contains(&rel));
            entries.push(0u8);
            entries.push(((rel << 1) as u8) & 0xfe);
            at += p.len();
        }
        let mut map = vec![0u8, 2, 2 + entries_len as u8];
        map.extend(entries);
        for p in data {
            map.extend(p);
        }
        let read = read_type_map(&map, layout, &fixups, 0x100);
        assert_eq!(read.get(&0x1000), Some(&TypeMapEntry::Contradicted));
        assert_eq!(read.get(&0x2000), Some(&TypeMapEntry::Definition(0x30)));
    }

    /// A PE of one data section at RVA 0x1000 that holds `rdata`, mapped at `base`.
    fn planted_pe(base: u64, rdata: Vec<u8>) -> n0xis_sources::Snapshot {
        let mut head = vec![0u8; 0x1000];
        head[..2].copy_from_slice(b"MZ");
        head[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        head[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        head[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        head[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        head[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        let section = coff + 20 + 0xF0;
        head[section..section + 6].copy_from_slice(b".rdata");
        head[section + 8..section + 12].copy_from_slice(&(rdata.len() as u32).to_le_bytes());
        head[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        head[section + 36..section + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        n0xis_sources::Snapshot::builder().region(Va(base), head).region(Va(base + 0x1000), rdata).build()
    }

    /// The test `xref string` asks before it reads a runtime's string objects:
    /// a header that parses is one; the same bytes without its magic are not.
    #[test]
    fn a_ready_to_run_header_is_what_makes_an_image_native_aot() {
        let base = 0x1_4000_0000u64;
        let mut rdata = vec![0u8; HEADER_MAX + 0x100];
        rdata[..4].copy_from_slice(&RTR_MAGIC);
        rdata[4..6].copy_from_slice(&9u16.to_le_bytes()); // major
        rdata[12..14].copy_from_slice(&1u16.to_le_bytes()); // one section
        rdata[14] = 24; // a 64-bit row
        let row = &mut rdata[16..40];
        row[..4].copy_from_slice(&(READONLY_BLOB_REGION_START + BLOB_EMBEDDED_METADATA).to_le_bytes());
        row[4..8].copy_from_slice(&1i32.to_le_bytes()); // has an end
        row[8..16].copy_from_slice(&(base + 0x1100).to_le_bytes());
        row[16..24].copy_from_slice(&(base + 0x1110).to_le_bytes());
        assert!(has_ready_to_run_header(&planted_pe(base, rdata.clone()), Va(base)));
        rdata[..4].fill(0);
        assert!(!has_ready_to_run_header(&planted_pe(base, rdata), Va(base)));
    }
}
