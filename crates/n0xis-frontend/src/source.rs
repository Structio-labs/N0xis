// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The source seam as every frontend sees it: five ways to name a target,
//! one resolution path.
//!
//! This replaces the two hand-maintained copies that used to live in
//! `n0xis-cli` (`build_source`) and `n0xis-mcp` (`source::resolve`). They had
//! already drifted — see [`resolve`]'s note on the session default.

use n0xis_contracts::Va;
use n0xis_sources::{LiveTarget, MemorySource, ModuleProvider, RemoteAgent, Snapshot, ImageSource, split_command_line};

/// A stable `(code, message)` pair. Frontends turn it into their own error
/// shape — `{ok:false,error:{code,message}}` for both the CLI and MCP, which
/// is why the codes are part of the contract and not free text.
pub type FrontendError = (String, String);

/// The byte order of the processor this build runs on, and so of every live
/// process it attaches to ([`Src::section_in_order`]).
const HOST_ORDER: n0xis_sources::ByteOrder =
    if cfg!(target_endian = "big") { n0xis_sources::ByteOrder::Big } else { n0xis_sources::ByteOrder::Little };

fn err(code: &str, message: impl Into<String>) -> FrontendError {
    (code.to_string(), message.into())
}

/// A resolved analysis source. An enum rather than a boxed trait object
/// because range resolution and symbol wiring legitimately differ per adapter,
/// while the passes above stay uniform.
///
/// `Live` holds `Box<dyn LiveTarget>` and — unlike every other arm here once
/// did — carries **no `cfg`**. The trait is OS-free and always compiled, so the
/// variant is nameable on every platform; only the concrete adapter behind it
/// (Win32 `LiveProcess`, `/proc` `LinuxProcess`) comes and goes with the
/// target, and that choice is confined to [`resolve`]. This is what removed the
/// `#[cfg(windows)]` that used to sit on ~20 match arms across this crate and
/// the two frontends: adding an OS is now an adapter, not an edit to every
/// `match`.
pub enum Src {
    Live(Box<dyn LiveTarget>),
    // `Arc` (not `Box`) so a persistent `serve` process can keep the parsed image
    // in memory and hand out cheap clones — re-loading a 233 MB PE per call is
    // the ~90 ms click latency; the in-process cache in `resolve` removes it.
    Static(std::sync::Arc<ImageSource>),
    Snap(Snapshot),
    Remote(Box<RemoteAgent>),
}

impl Src {
    pub fn as_mem(&self) -> &dyn MemorySource {
        match self {
            Src::Live(l) => l.as_ref(),
            Src::Static(p) => p.as_ref(),
            Src::Snap(s) => s,
            Src::Remote(r) => r.as_ref(),
        }
    }

    /// The live target behind this source, if it is one. Lets a caller reach
    /// the live-only surface (regions, code caves, pid) without matching on the
    /// variant — and without knowing which OS adapter is underneath.
    pub fn as_live(&self) -> Option<&dyn LiveTarget> {
        match self {
            Src::Live(l) => Some(l.as_ref()),
            _ => None,
        }
    }

    pub fn label(&self) -> String {
        self.as_mem().label()
    }

    /// The `.text` range, when the source is a mapped image.
    pub fn text_range(&self) -> Option<(Va, u64)> {
        match self {
            Src::Live(l) => l.text_range(),
            Src::Static(p) => p.text_range(),
            Src::Snap(_) | Src::Remote(_) => None,
        }
    }

    /// **Every** executable range of the source, in address order — the honest
    /// answer to "where is the code", which `.text` alone is not on an IL2CPP
    /// IL2CPP image (measured: `.text` 7 247 840 bytes, `il2cpp` 61 303 411,
    /// identical characteristics). Empty when the source cannot say.
    pub fn code_ranges(&self) -> Vec<(Va, u64)> {
        self.as_mem().code_ranges()
    }

    /// [`code_ranges`](Self::code_ranges) for a named module, by case-insensitive
    /// substring.
    ///
    /// Without this a live IL2CPP target cannot be scanned at all: the main
    /// module is a thin launcher executable (measured: 2 exports, 319 functions)
    /// and every fact worth having is in `GameAssembly.dll` (386 exports,
    /// 277 199). Defaulting to the main module is right for ordinary targets and
    /// exactly wrong for this one, so the caller gets to say which.
    ///
    /// An unmatched name yields an empty list rather than silently falling back
    /// to the main module — asking for a module that is not loaded and being
    /// handed a different one's code is the kind of quiet substitution that
    /// makes a wrong answer look right.
    pub fn code_ranges_of(&self, module: Option<&str>) -> Vec<(Va, u64)> {
        let Some(needle) = module.map(str::to_lowercase) else {
            return self.code_ranges();
        };
        let Some(m) = self.modules().into_iter().find(|m| m.name.to_lowercase().contains(&needle)) else {
            return Vec::new();
        };
        match self {
            Src::Live(l) => l.code_ranges_of(m.base),
            // A static image is one module; if the name matched it, its own
            // ranges are the answer.
            Src::Static(_) => self.code_ranges(),
            Src::Snap(_) | Src::Remote(_) => Vec::new(),
        }
    }

    /// A named section's range in a named module.
    ///
    /// The data-side twin of [`code_ranges_of`](Self::code_ranges_of), and it
    /// exists because fixing only the code side is worse than fixing neither:
    /// pointing `xref string` at `GameAssembly.dll`'s code while it searched
    /// the *launcher executable's* `.rdata` scanned 61 MB to find nothing, slowly
    /// and convincingly.
    pub fn section_range_in(&self, module: Option<&str>, name: &str) -> Option<(Va, u64)> {
        let Some(needle) = module.map(str::to_lowercase) else {
            return self.section_range(name);
        };
        let m = self.modules().into_iter().find(|m| m.name.to_lowercase().contains(&needle))?;
        match self {
            Src::Live(l) => l.section_range_of(m.base, name),
            Src::Static(_) => self.section_range(name),
            Src::Snap(_) | Src::Remote(_) => None,
        }
    }

    /// The primary code window of a named module, the default a range-scoped
    /// command scans: a native module's `.text`, as [`Self::section_range_in`]
    /// answers it, and a WebAssembly module's code section
    /// ([`n0xis_sources::ImageSource::text_range`]), which no section name of
    /// a native format names.
    pub fn text_range_in(&self, module: Option<&str>) -> Option<(Va, u64)> {
        match self {
            // A static image is one module: a name that matches it asks for
            // its own window, as `section_range_in` reads the name.
            Src::Static(img) => {
                let named = module.is_none_or(|m| img.module().name.to_lowercase().contains(&m.to_lowercase()));
                named.then(|| img.text_range()).flatten()
            }
            _ => self.section_range_in(module, ".text"),
        }
    }

    /// A named section's range (`.rdata`, `.data`, …), when the source is a
    /// mapped image.
    pub fn section_range(&self, name: &str) -> Option<(Va, u64)> {
        match self {
            Src::Live(l) => l.section_range(name),
            Src::Static(p) => p.section_range(name),
            Src::Snap(_) | Src::Remote(_) => None,
        }
    }

    /// A named section's range together with the byte order its multi-byte
    /// fields are written in: the two facts a reader of a section's *tables*
    /// (`.eh_frame` and the LSDAs it points at) needs, answered by the one
    /// call so that neither can be had without the other.
    ///
    /// A static image's order is the one its header states
    /// ([`ImageSource::byte_order`]) — not sniffed again here. A live process
    /// is one this machine is running (`LiveTarget`'s adapters are a Win32
    /// debuggee and a `/proc` process, never a remote one), and a process the
    /// processor executes holds its data in the processor's order — the order
    /// this build was compiled for. `None` exactly where
    /// [`Self::section_range`] is: a snapshot or a remote agent has no
    /// sections, so there is no table whose order could go unstated.
    pub fn section_in_order(&self, name: &str) -> Option<((Va, u64), n0xis_sources::ByteOrder)> {
        match self {
            Src::Live(l) => l.section_range(name).map(|r| (r, HOST_ORDER)),
            Src::Static(p) => p.section_range(name).map(|r| (r, p.byte_order())),
            Src::Snap(_) | Src::Remote(_) => None,
        }
    }

    /// Modules known to this source (empty for `Snap`/`Remote`, which do not
    /// implement `ModuleProvider`).
    pub fn modules(&self) -> Vec<n0xis_contracts::Module> {
        match self {
            Src::Live(l) => ModuleProvider::modules(l.as_ref()).to_vec(),
            Src::Static(p) => ModuleProvider::modules(p.as_ref()).to_vec(),
            Src::Snap(_) | Src::Remote(_) => Vec::new(),
        }
    }

    /// The base an RVA is measured from: a static image's preferred base, or a
    /// live process's main module base. `None` for sources that are not a
    /// mapped image (inline bytes, a bare snapshot region, a remote agent) —
    /// there is no module to be relative *to*, and guessing one would silently
    /// produce addresses wrong by a whole image base.
    pub fn module_base(&self) -> Option<Va> {
        match self {
            Src::Live(l) => l.main_module().map(|m| m.base),
            Src::Static(p) => Some(p.image_base()),
            Src::Snap(_) | Src::Remote(_) => None,
        }
    }

    /// How this source's image ends its strings ([`n0xis_core::StringEnds`]): a
    /// NativeAOT image file keeps its literals as string objects whose type
    /// pointer is into one of its sections; an image file rustc built cuts them
    /// by a length ([`n0xis_sources::rustc_evidence`]); any other image file ends
    /// them at a NUL; a process, a snapshot or a remote agent is not read for how
    /// it was built. The decompiler asks it, to know which text it may print.
    ///
    /// `xref string` states the same in its handler (`registry.rs`), from the same
    /// two reads; [`n0xis_core::StringEnds::strings_are_terminated`] and
    /// [`n0xis_core::StringEnds::runtime_strings`] give what it sets today, so the
    /// two are to be one by that handler calling this.
    ///
    /// Kept per image for the process: on an image with no `ReadyToRunHeader` the
    /// answer is a scan of every data section, on an image rustc built the
    /// references to its text ([`crate::strings_caps::image_literal_refs`]), read
    /// when first asked for, and every `decomp`, `ir` and `cfg` call asks. Measured on an 85 MB PE in `serve`, a decompile answered from
    /// the cache took 15 ms before and 23 ms with the scan on every call.
    pub fn string_ends(&self) -> n0xis_core::StringEnds {
        type Memo = Option<(n0xis_sources::SourceId, n0xis_core::StringEnds)>;
        static MEMO: std::sync::Mutex<Memo> = std::sync::Mutex::new(None);
        let Src::Static(img) = self else {
            return n0xis_core::StringEnds::NotRead;
        };
        let id = img.identity();
        if let Some(id) = &id
            && let Ok(memo) = MEMO.lock()
            && let Some((kept, answer)) = memo.as_ref()
            && kept == id
        {
            return answer.clone();
        }
        let answer = if n0xis_core::has_ready_to_run_header(img.as_ref(), img.image_base()) {
            n0xis_core::StringEnds::Objects(n0xis_core::StringObjects {
                image: img.image().sections().iter().filter(|s| s.in_image).map(|s| (s.va, s.size)).collect(),
            })
        } else if n0xis_sources::rustc_evidence(img.image()).is_some() {
            // A sweep of every code range, made the first time a literal is to be
            // printed and kept with this answer, so once per image. It holds the
            // image: the references are of these bytes, read whenever that is.
            let image = std::sync::Arc::clone(img);
            n0xis_core::StringEnds::Length(std::sync::Arc::new(n0xis_core::StatedLengths::when_asked(move || {
                crate::strings_caps::image_literal_refs(&Src::Static(std::sync::Arc::clone(&image)))
            })))
        } else {
            n0xis_core::StringEnds::Nul
        };
        if let Some(id) = id
            && let Ok(mut memo) = MEMO.lock()
        {
            *memo = Some((id, answer.clone()));
        }
        answer
    }

    /// Every initialized / read-only data range a string literal, a vtable, or
    /// a binding name can live in — enumerated across formats in ONE place so no
    /// caller has to remember the section list. This is *the* single statement
    /// of "where initialized data lives"; every data-window default routes
    /// through it.
    ///
    /// A PE keeps read-only data in `.rdata` (and a mingw build sometimes in
    /// `.data`); an ELF keeps read-only data in `.rodata`, relocated-then-
    /// readonly constants in `.data.rel.ro`, and writable initialized data in
    /// `.data`. Naming only `.rdata` — the PE section — returned nothing for
    /// every ELF: `xref string` reported `count: 0` for a C string plainly
    /// present in `.rodata`, and the MSVC RTTI list missed the same section, one
    /// section over from where it looked. Absent sections are skipped, so the
    /// full list is safe to state for every format (a PE has no `.rodata`, an ELF
    /// no `.rdata`).
    ///
    /// `.rdata` leads so it is the primary window for single-window callers on a
    /// PE; `.rodata` leads on an ELF (whose `.rdata` is absent) — the section
    /// each format actually keeps its string literals in.
    pub fn data_ranges_of(&self, module: Option<&str>) -> Vec<(Va, u64)> {
        [".rdata", ".rodata", ".data.rel.ro", ".data"].iter().filter_map(|s| self.section_range_in(module, s)).collect()
    }

    /// A program or a library ([`n0xis_sources::Linkage`]): a static image's
    /// own headers say. A live process is read through its main module, the
    /// program. A snapshot, bytes or a remote agent have no headers to say it,
    /// and are taken for a library, the answer that claims less
    /// ([`n0xis_core::Subclasses::Open`]).
    pub fn linkage(&self) -> n0xis_sources::Linkage {
        match self {
            Src::Static(img) => img.linkage(),
            Src::Live(_) => n0xis_sources::Linkage::Executable,
            Src::Snap(_) | Src::Remote(_) => n0xis_sources::Linkage::SharedLibrary,
        }
    }

    /// The width of the source's data pointers in bytes, where it has one
    /// address space for them to point into. A static image answers from its
    /// own header — 4 for PE32 and `ELFCLASS32`, 8 for PE32+ and
    /// `ELFCLASS64` — and a WebAssembly module answers `None`: its data lives
    /// in linear memories, each with its own index type, and no width is the
    /// module's ([`n0xis_sources::AddressModel`]). A live process, snapshot or
    /// remote agent says 8: this seam does not carry their width yet, so they
    /// stay x64 as before.
    ///
    /// A *structural* fact, not a formatting one: MSVC's RTTI is a different
    /// layout at each width — 4-byte slots and absolute pointers on 32-bit
    /// against 8-byte slots and image-relative RVAs on 64-bit — so reading one
    /// as the other finds nothing at all rather than something slightly wrong.
    pub fn pointer_size(&self) -> Option<u8> {
        match self {
            Src::Static(img) => img.pointer_size(),
            Src::Live(_) | Src::Snap(_) | Src::Remote(_) => Some(8),
        }
    }

    /// The image's Itanium C++ vtables, from its own `_ZTV` symbols and read at
    /// its own pointer width ([`n0xis_core::scan_itanium_rtti`]). `Ok(None)` for
    /// anything but a static ELF, which is the only source that has the
    /// symbols; an error where the image's RTTI is not read at all
    /// ([`Self::rtti_refusal`]).
    ///
    /// One place because there were four — `analyze`, the `rtti scan`
    /// capability, the decompiler's vtable map and its set of subclassed
    /// classes — each passing the width on its own. Forcing it to 8 at either of
    /// the decompiler's two failed no test, and at the subclass set no test can
    /// see it yet: what reads that set (the `field` basis of devirtualization)
    /// resolves nothing on a 32-bit image today.
    pub fn itanium_vtables(&self) -> Result<Option<n0xis_core::ItaniumScan>, n0xis_core::RttiRefusal> {
        if let Some(refused) = self.rtti_refusal() {
            return Err(refused);
        }
        // Only an ELF's symbols are scanned for `_ZTV` today; the scan becomes
        // a metadata unit that any image with the symbols can feed
        // (IMAGE_FORMATS.md §5 step 5).
        let Src::Static(img) = self else { return Ok(None) };
        if img.format() != n0xis_sources::ImageFormat::Elf {
            return Ok(None);
        }
        let pointer_size = self.pointer_size().ok_or(n0xis_core::RttiRefusal::NoNativePointers)?;
        let code = self.code_ranges();
        let mut scan = n0xis_core::scan_itanium_rtti(self.as_mem(), &img.data_symbols(), &code, pointer_size, img.relocated_words());
        // What symbols do not name, `strip` having taken them or a class's table being
        // hidden, its structure does. A class a symbol named, reported or refused, is
        // not asked about again, so no symbol's answer moves.
        let (relocated, rule) = img.relocated_addresses();
        let ranges = img.pointer_ranges();
        let not_read = match rule {
            n0xis_sources::WordRule::NotRead(why) => Some(format!("{why:?}")),
            _ if ranges.is_empty() => Some("NoSections".to_string()),
            _ => None,
        };
        if not_read.is_none() {
            let known: std::collections::HashSet<String> = scan.vtables.iter().map(|v| v.mangled.clone()).chain(scan.refused.iter().map(|r| r.mangled.clone())).collect();
            let words = n0xis_core::ImageWords {
                relocated: &relocated,
                written: img.relocated_words(),
                stored_values_are_addresses: rule == n0xis_sources::WordRule::StoredValues,
                ranges: &ranges,
            };
            let found = n0xis_core::scan_itanium_structure(self.as_mem(), &words, &code, pointer_size, &known);
            scan.vtables.extend(found.vtables);
            scan.vtables.sort_by_key(|v| v.vtable.get());
            scan.refused.extend(found.refused);
        }
        scan.structure_not_read = not_read;
        Ok(Some(scan))
    }

    /// Which class each function in an Itanium class's own table was written in
    /// ([`n0xis_core::method_owners`]). Empty for anything but a static ELF whose
    /// relocations were read.
    pub fn itanium_method_owners(&self) -> std::collections::HashMap<u64, String> {
        let (Src::Static(img), Some(pointer_size), Ok(Some(scan))) = (self, self.pointer_size(), self.itanium_vtables()) else {
            return Default::default();
        };
        if scan.structure_not_read.is_some() {
            return Default::default();
        }
        let (relocated, rule) = img.relocated_addresses();
        let ranges = img.pointer_ranges();
        let code = self.code_ranges();
        let words = n0xis_core::ImageWords {
            relocated: &relocated,
            written: img.relocated_words(),
            stored_values_are_addresses: rule == n0xis_sources::WordRule::StoredValues,
            ranges: &ranges,
        };
        // A table read by symbol carries no slots, and is walked here. A word past its
        // end that a relocation writes reads as an unknown slot, which owns nothing.
        n0xis_core::method_owners(scan.vtables.iter().map(|v| {
            let slots = if v.slots.is_empty() { n0xis_core::read_slots(self.as_mem(), &words, &code, v.vtable.get(), pointer_size, &|_| false) } else { v.slots.clone() };
            (v.name.as_str(), &v.bases, slots)
        }))
    }

    /// What code in this source names besides branches and RIP-relative operands
    /// ([`n0xis_core::CodeReferences`]), by the image's own relocations. Nothing for a
    /// source that is not an image. A session asks with every function that has a jump table.
    pub fn code_references(&self) -> std::sync::Arc<n0xis_core::CodeReferences> {
        static KEPT: crate::kept::Kept<n0xis_sources::SourceId, n0xis_core::CodeReferences> = crate::kept::Kept::new();
        let Src::Static(img) = self else { return Default::default() };
        KEPT.or_make(img.identity(), || self.read_code_references(img))
    }

    fn read_code_references(&self, img: &n0xis_sources::ImageSource) -> n0xis_core::CodeReferences {
        if img.pointer_size().is_none() {
            return Default::default();
        }
        let (relocated, rule) = img.relocated_addresses();
        let code = self.code_ranges();
        let stated = match rule {
            n0xis_sources::WordRule::StoredValues => {
                n0xis_core::StatedValues::InImage(img.sections_detailed().into_iter().filter(|&(_, _, size, _)| size > 0).map(|(_, va, size, _)| (va.0, size)).collect())
            }
            n0xis_sources::WordRule::Relocated => n0xis_core::StatedValues::WhereRelocated(
                relocated.iter().map(|&(at, _)| at).filter(|&at| code.iter().any(|&(s, n)| at >= s.0 && at - s.0 < n)).collect(),
            ),
            n0xis_sources::WordRule::NotRead(_) => n0xis_core::StatedValues::NotRead,
        };
        let pic_register = img.format() == n0xis_sources::ImageFormat::Elf && img.machine() == "x86";
        n0xis_core::CodeReferences { stated, pic_register }
    }

    /// Why this source's C++ RTTI is not read at all, if it is not: a
    /// big-endian image, whose pointers every RTTI reader would read
    /// byte-swapped, and an image with no pointer width (a WebAssembly
    /// module). Asked by every RTTI path — `rtti scan`, `analyze`'s RTTI
    /// naming, and the decompiler's vtable map and subclass set — through
    /// [`Self::itanium_vtables`] or directly.
    pub fn rtti_refusal(&self) -> Option<n0xis_core::RttiRefusal> {
        match self {
            Src::Static(img) if img.pointer_size().is_none() => Some(n0xis_core::RttiRefusal::NoNativePointers),
            Src::Static(img) if img.byte_order() == n0xis_sources::ByteOrder::Big => Some(n0xis_core::RttiRefusal::BigEndian),
            _ => None,
        }
    }

    /// How this image's vtable slots are read: its pointer width, and — on a
    /// 32-bit ARM ELF (`EM_ARM`) — that bit 0 of a code pointer is the Thumb
    /// indication ([`n0xis_core::VtableSlots::method`]'s interim refusal).
    ///
    /// The one place the slot format is decided from the image. Only the ELF
    /// machine is asked, as decided: an ARM PE (`0x01c0`/`0x01c4`, which
    /// [`n0xis_sources::ImageSource::machine`] also calls `arm`; ARMNT is
    /// Thumb-2 only) is not covered yet — an open item.
    ///
    /// `None` for an image with no pointer width, whose slots there is no
    /// width to read with: a WebAssembly module.
    pub fn vtable_slots(&self) -> Option<n0xis_core::VtableSlots> {
        let arm_elf = matches!(self, Src::Static(img) if img.format() == n0xis_sources::ImageFormat::Elf && img.machine() == "arm");
        Some(n0xis_core::VtableSlots {
            pointer_size: self.pointer_size()?,
            code_pointers: if arm_elf { n0xis_core::CodePointers::ArmInterworking } else { n0xis_core::CodePointers::Address },
        })
    }

    /// What instruction set the target says it holds, when it can say.
    ///
    /// A static image states its machine in its own header; a live process,
    /// snapshot or remote agent is whatever the host is running, which the
    /// caller already knows. `None` therefore means "no declaration", not
    /// "unknown architecture" — see [`crate::pick_arch`].
    pub fn declared_machine(&self) -> Option<String> {
        match self {
            Src::Static(img) => Some(img.machine()),
            _ => None,
        }
    }

    /// Pick the decoder architecture for this source, honouring the image
    /// header. An explicit `--arch` wins; otherwise the declared machine
    /// decides, and one this build does not decode is refused; only a source
    /// that declares none falls back to bitness. This is the header-aware path every
    /// file-analyzing command must use — prefer it over the raw
    /// [`crate::resolve_arch`]/[`crate::pick_arch`], which ignore the header and
    /// so decode a non-x64 image as x86-64 whenever `--arch` is omitted.
    ///
    /// **A WebAssembly module is decoded by an architecture built from it**
    /// (`n0xis_wasm_arch::Wasm`): the same bytes decode differently by where they
    /// are in the module, so no architecture picked by name can decode one.
    /// An explicit `--arch` that names another instruction set is refused, not
    /// obeyed: the module declares its machine, and decoding its bytes as x86
    /// is the confident wrong answer IMAGE_FORMATS.md §7 decision 2 rules out
    /// (the lead's DECISIONS item 5).
    ///
    /// The bitness fallback reads [`Self::pointer_size`]: 4 bytes is a 32-bit
    /// source, and every source that reaches the fallback (one that declares
    /// no machine) answers 8.
    pub fn pick_arch(&self, explicit: Option<&str>) -> Result<Box<dyn n0xis_arch::Arch>, String> {
        if let Src::Static(img) = self
            && let n0xis_sources::FormatTables::Wasm(module) = img.tables()
        {
            return match explicit {
                None => Ok(Box::new(n0xis_wasm_arch::Wasm::new(module.shared(), module.identity()))),
                Some(a) if a.eq_ignore_ascii_case("wasm") => Ok(Box::new(n0xis_wasm_arch::Wasm::new(module.shared(), module.identity()))),
                Some(other) => Err(format!(
                    "the image is a WebAssembly module, which declares its own instruction set; `--arch {other}` would decode its \
                     bytes as another one, so it is refused (omit `--arch`, or pass `--arch wasm`)"
                )),
            };
        }
        crate::arch::pick_arch_for(explicit, self.declared_machine().as_deref(), self.pointer_size() == Some(4))
    }
}

/// How a frontend names its target. All fields optional: what is left after
/// parsing flags (CLI) or tool arguments (MCP).
#[derive(Default, Clone, Copy)]
pub struct SourceSpec<'a> {
    pub pid: Option<u32>,
    pub file: Option<&'a str>,
    pub snapshot: Option<&'a str>,
    pub remote_cmd: Option<&'a str>,
    /// Inline hex bytes. Not every frontend offers this (MCP tool calls always
    /// name a real target), which is fine — it is simply left `None`.
    pub bytes: Option<&'a str>,
    /// Address the inline `bytes` region is mapped at. `None` means 0.
    pub bytes_base: Option<Va>,
}

/// A resolved source plus the provenance label that goes into `meta.source`,
/// and (for inline bytes only) the mapped region length.
pub struct ResolvedSource {
    pub src: Src,
    pub label: String,
    pub region_len: Option<usize>,
}

/// Attach to `pid` and hand back the live target behind `trait LiveTarget`.
///
/// **The only place a frontend chooses an OS adapter.** Every caller that used
/// to carry its own `#[cfg(windows)] … #[cfg(not(windows))] return
/// live-unsupported` pair now calls this and handles one `Result`, which is why
/// those paired blocks disappeared from ~20 sites: the "no adapter here" case
/// is a runtime error from one function, not a compile-time fork repeated at
/// every command.
pub fn attach_live(pid: u32) -> Result<Box<dyn LiveTarget>, FrontendError> {
    #[cfg(windows)]
    {
        let live = n0xis_sources::LiveProcess::attach(pid).map_err(|e| err("attach-failed", e.to_string()))?;
        Ok(Box::new(live))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let live = n0xis_sources::LinuxProcess::attach(pid).map_err(|e| err("attach-failed", e.to_string()))?;
        Ok(Box::new(live))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
        Err(err(
            "live-unsupported",
            "live-process analysis has no adapter for this OS yet (Windows and Linux/Android are implemented); \
             drive a remote target with --remote-cmd instead",
        ))
    }
}

/// Enumerate running processes, per OS. Same rationale as [`attach_live`]: one
/// dispatch point, callers stay cfg-free.
pub fn list_processes() -> Result<Vec<n0xis_sources::ProcInfo>, FrontendError> {
    #[cfg(any(windows, target_os = "linux", target_os = "android"))]
    {
        n0xis_sources::list_processes().map_err(|e| err("ps-failed", e.to_string()))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    {
        Err(err("live-unsupported", "process enumeration has no adapter for this OS yet"))
    }
}

pub fn load_snapshot(name: &str) -> Result<Snapshot, String> {
    let content = n0xis_project::dump::show(name, Some("snapshot")).map_err(|e| e.to_string())?;
    serde_json::from_slice(&content.bytes).map_err(|e| format!("parse snapshot '{name}': {e}"))
}

/// Resolve a [`SourceSpec`] into a source, checking `pid` → `file` →
/// `snapshot` → `remote_cmd` → `bytes` in that order.
///
/// When the spec names nothing at all, the `.n0x/session.json` default written
/// by `attach` is used. **That fallback is why this function exists.** The MCP
/// frontend had it, the CLI did not, so `attach` followed by a bare
/// `decomp pseudo` succeeded through an agent and failed at the terminal —
/// with the docs claiming both behaved the same. One resolution path, one
/// answer.
/// A single-slot, mtime-validated cache of the last-loaded static image. In a
/// one-shot CLI call it is harmless (one lock + Arc); in a persistent `serve`
/// process it is the whole point — the 233 MB PE is parsed once and every later
/// command reuses it, turning ~90 ms/call into a few ms.
static LAST_IMAGE: std::sync::Mutex<Option<(std::path::PathBuf, u64, std::sync::Arc<ImageSource>)>> = std::sync::Mutex::new(None);

fn file_mtime(path: &std::path::Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn load_image_cached(path: &std::path::Path) -> Result<std::sync::Arc<ImageSource>, FrontendError> {
    let mtime = file_mtime(path);
    let mut slot = LAST_IMAGE.lock().unwrap_or_else(|e| e.into_inner());
    match slot.as_ref() {
        Some((p, mt, arc)) if p == path && *mt == mtime => return Ok(arc.clone()),
        _ => {} // slot empty or file changed → (re)load below
    }
    let img = std::sync::Arc::new(ImageSource::load(path).map_err(|e| err("load-failed", e.to_string()))?);
    *slot = Some((path.to_path_buf(), mtime, img.clone()));
    Ok(img)
}

pub fn resolve(spec: SourceSpec<'_>) -> Result<ResolvedSource, FrontendError> {
    // A command reads exactly one target, and naming two was neither an error
    // nor a merge — the first one in this function's order won and the rest
    // were dropped without a word. `--bytes "48 89 c8 c3" --file lib.so`
    // disassembled the *file*; `--file x --snapshot nonexistent` succeeded on
    // the file while the snapshot alone fails, which is what proved the second
    // source was accepted and discarded rather than validated. A caller who
    // passes two is asking a question this function cannot answer, and
    // answering a different one is the worst of the three options.
    let named: Vec<&str> = [
        spec.pid.map(|_| "pid"),
        spec.file.map(|_| "file"),
        spec.snapshot.map(|_| "snapshot"),
        spec.remote_cmd.map(|_| "remote-cmd"),
        spec.bytes.map(|_| "bytes"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if named.len() > 1 {
        return Err(err(
            "ambiguous-source",
            format!("{} sources named ({}); a command reads exactly one", named.len(), named.join(", ")),
        ));
    }

    let names_nothing =
        spec.pid.is_none() && spec.file.is_none() && spec.snapshot.is_none() && spec.remote_cmd.is_none() && spec.bytes.is_none();

    // The session default is only consulted when nothing was named — an
    // explicit flag always wins over it.
    let session = if names_nothing { n0xis_project::session::current().ok().flatten() } else { None };
    let (pid, file) = match &session {
        Some(s) => (s.pid, s.file.as_deref()),
        None => (spec.pid, spec.file),
    };

    if let Some(pid) = pid {
        let live = attach_live(pid)?;
        let label = live.label();
        return Ok(ResolvedSource { src: Src::Live(live), label, region_len: None });
    }
    if let Some(file) = file {
        let arc = load_image_cached(std::path::Path::new(file))?;
        let label = arc.label();
        return Ok(ResolvedSource { src: Src::Static(arc), label, region_len: None });
    }
    if let Some(name) = spec.snapshot {
        let snap = load_snapshot(name).map_err(|e| err("snapshot-load-failed", e))?;
        let label = snap.label();
        return Ok(ResolvedSource { src: Src::Snap(snap), label, region_len: None });
    }
    if let Some(cmd) = spec.remote_cmd {
        let argv = split_command_line(cmd).map_err(|e| err("bad-remote-cmd", e))?;
        if argv.is_empty() {
            return Err(err("bad-remote-cmd", "remote-cmd must not be empty"));
        }
        let agent = RemoteAgent::connect(argv).map_err(|e| err("remote-connect-failed", e.to_string()))?;
        let label = agent.label();
        return Ok(ResolvedSource { src: Src::Remote(Box::new(agent)), label, region_len: None });
    }
    if let Some(b) = spec.bytes {
        let parsed = crate::parse::parse_hex_bytes(b).map_err(|e| err("bad-bytes", e))?;
        let len = parsed.len();
        let base = spec.bytes_base.unwrap_or(Va(0));
        let snap = Snapshot::builder().region(base, parsed).label(format!("bytes@{base}")).build();
        let label = snap.label();
        return Ok(ResolvedSource { src: Src::Snap(snap), label, region_len: Some(len) });
    }
    Err(err("missing-source", "provide pid, file, snapshot, remote-cmd or bytes, or attach first"))
}

/// The base an RVA is measured from, honoring an explicit module name.
///
/// The main-module default is wrong for the most common real target there is:
/// in an IL2CPP application the executable is a thin launcher and every interesting
/// address lives in `GameAssembly.dll`. Measured on a live target — an RVA
/// resolved against the 319-function launcher EXE landed on unmapped memory when
/// it belonged to a 96 MB DLL loaded elsewhere. Matching is case-insensitive
/// and accepts a substring, so `gameassembly` is enough.
pub fn base_for_module(src: &Src, name: Option<&str>) -> Result<Va, String> {
    let Some(name) = name else {
        return src.module_base().ok_or_else(|| {
            "no module base in this source (inline bytes, snapshots and remote agents have none); pass a file or pid".to_string()
        });
    };
    let needle = name.to_lowercase();
    let modules = src.modules();
    if modules.is_empty() {
        return Err("a module name needs a source with a module table (pid or file)".to_string());
    }
    match modules.iter().find(|m| m.name.to_lowercase().contains(&needle)) {
        Some(m) => Ok(m.base),
        None => match src {
            // A static PE is one image; naming a different one is a mistake
            // worth reporting rather than silently ignoring.
            Src::Static(_) => Err(format!(
                "this file is `{}`, which does not match module `{name}`",
                modules.first().map(|m| m.name.as_str()).unwrap_or("<unnamed>")
            )),
            _ => Err(format!("no loaded module matches `{name}`; list them with `module list`")),
        },
    }
}

/// Same as [`Src::module_base`], as a free function for call sites that read
/// better that way.
pub fn module_base_of(src: &Src) -> Option<Va> {
    src.module_base()
}

/// The regions a value/AOB scan should cover in a live process.
///
/// With no window it is every committed writable region, the conventional default
/// scan set. With one, it is [`live_window_regions`].
pub fn live_scan_regions(live: &dyn LiveTarget, start: Option<&str>, size: Option<usize>) -> Result<Vec<(Va, usize)>, String> {
    live_scan_scope(live, start, size).map(|(regions, _)| regions)
}

/// What the regions of a scan were chosen as, kept until the sweep is done so its
/// answer can say what it searched ([`ScanScope::searched`]).
#[derive(Clone, Debug)]
pub enum ScanScope {
    /// A window the caller named, of a process or an image.
    Window { start: Va, size: u64 },
    /// Every committed writable mapping, as listed when the scan began: the set
    /// a scan of a process picks when the caller names no window.
    Writable { listed: Vec<(Va, usize)>, rest: n0xis_contracts::NotSearched },
    /// The addresses a saved working set holds.
    Saved,
}

/// The name [`ScanScope::Writable`] goes by in an answer.
pub const WRITABLE_SET: &str = "committed writable mappings";

impl ScanScope {
    /// What a scan over this scope searched, at `stride`. Asked once the sweep
    /// is done: over the writable set, `live` is listed again, and a writable
    /// mapping that is there now and was not when the scan began is named as not
    /// searched. A scan takes seconds, and one measured missed a mapping made
    /// 400 ms into it while calling itself exhaustive.
    pub fn searched(&self, live: Option<&dyn LiveTarget>, stride: u64) -> n0xis_contracts::Searched {
        use n0xis_contracts::{NotSearched, Searched};
        match self {
            ScanScope::Window { start, size } => Searched::window(*start, *size, stride),
            ScanScope::Saved => Searched::saved(),
            ScanScope::Writable { listed, rest } => {
                let searched = Searched::chosen(WRITABLE_SET, stride, rest.clone());
                let Some(live) = live else { return searched };
                // Against the union of what was listed: two listed mappings the
                // kernel has since merged into one were searched, both of them.
                let mut sorted = listed.clone();
                sorted.sort_by_key(|&(b, _)| b.0);
                let covered = |base: Va, size: usize| {
                    let (mut at, end) = (base.0, base.0.saturating_add(size as u64));
                    for &(b, s) in &sorted {
                        if b.0 <= at && b.0.saturating_add(s as u64) > at {
                            at = b.0.saturating_add(s as u64);
                        }
                    }
                    at >= end
                };
                let appeared: Vec<(Va, usize)> = live.default_writable_regions().into_iter().filter(|&(b, s)| !covered(b, s)).collect();
                if appeared.is_empty() {
                    return searched;
                }
                let bytes = appeared.iter().map(|&(_, s)| s as u64).sum();
                searched.left_out(NotSearched::new("writable mappings made or grown while the scan ran").count(appeared.len() as u64).bytes(bytes))
            }
        }
    }
}

/// [`live_scan_regions`] with what they were chosen as.
pub fn live_scan_scope(live: &dyn LiveTarget, start: Option<&str>, size: Option<usize>) -> Result<(Vec<(Va, usize)>, ScanScope), String> {
    // A size with nowhere to start is half a window. It used to be dropped, so
    // `--size 256` scanned every writable region of the process, 348 160 bytes on
    // the target it was measured on, and answered as if asked for that.
    if start.is_none() && size.is_some() {
        return Err("provide start with size".to_string());
    }
    if let Some(s) = start {
        let va = Va::parse(s).map_err(|e| e.to_string())?;
        let sz = size.ok_or("provide size with start")?;
        return Ok((live_window_regions(live, va, sz), ScanScope::Window { start: va, size: sz as u64 }));
    }
    // One listing for both halves, so the set searched and the rest named beside
    // it are the same moment's map.
    let (mut regions, mut rest, mut rest_bytes) = (Vec::new(), 0u64, 0u64);
    for r in live.regions(n0xis_sources::ALL_REGIONS) {
        if n0xis_sources::in_default_scan_set(&r) {
            regions.push((r.base, r.size as usize));
        } else if r.state == "commit" {
            rest += 1;
            rest_bytes += r.size;
        }
    }
    if regions.is_empty() {
        return Err("no committed writable regions found (and no start/size given)".to_string());
    }
    let rest = n0xis_contracts::NotSearched::new("committed mappings without write permission: code, read-only data, guard pages")
        .count(rest)
        .bytes(rest_bytes);
    Ok((regions.clone(), ScanScope::Writable { listed: regions, rest }))
}

/// A window of a live process, cut where the process's map changes: every mapping
/// in it, whatever its protection, and every gap between them, in address order and
/// adding up to the window.
///
/// One read across a boundary stops there, so the window has to be cut. It used to
/// be cut down to the writable mappings, so a window spanning a read-only mapping
/// then a writable one read the second half and said `regions_not_read: 0`, and a
/// pattern in the first was missed in silence. Nothing is left out here on what the
/// map says: a gap or a mapping with no read permission goes in with the rest, its
/// read fails, and the sweep states it as not read, with the read's own reason.
pub fn live_window_regions(live: &dyn LiveTarget, start: Va, size: usize) -> Vec<(Va, usize)> {
    let end = start.0.saturating_add(size as u64);
    if start.0 == end {
        return vec![(start, 0)];
    }
    let mut map = live.regions(n0xis_sources::ALL_REGIONS);
    map.sort_by_key(|r| r.base.0);
    let mut parts = Vec::new();
    let mut at = start.0;
    for r in map {
        let (from, to) = (r.base.0.max(at), r.end.0.min(end));
        if from >= to {
            continue;
        }
        if from > at {
            parts.push((Va(at), (from - at) as usize));
        }
        parts.push((Va(from), (to - from) as usize));
        at = to;
    }
    if at < end {
        parts.push((Va(at), (end - at) as usize));
    }
    parts
}

/// Choose a scan `(start, size)`: explicit values win, else `default`
/// (typically the module's `.text`, or `.rdata` for a string-data window),
/// else the inline region's length. `None` when nothing determines a range.
pub fn scan_range(
    default: Option<(Va, u64)>,
    region_len: Option<usize>,
    explicit_start: Option<Va>,
    explicit_size: Option<usize>,
) -> Option<(Va, usize)> {
    let start = explicit_start.or_else(|| default.map(|d| d.0))?;
    let size = explicit_size.or_else(|| default.map(|d| d.1 as usize)).or(region_len)?;
    if size == 0 { None } else { Some((start, size)) }
}

/// [`scan_range`] with a frontend-supplied fallback start, for commands whose
/// contract is "always produce a range, even a zero-length one".
pub fn scan_range_or(
    default: Option<(Va, u64)>,
    region_len: Option<usize>,
    explicit_start: Option<Va>,
    explicit_size: Option<usize>,
    fallback_start: Va,
) -> (Va, usize) {
    match scan_range(default, region_len, explicit_start, explicit_size) {
        Some(r) => r,
        None => (explicit_start.or_else(|| default.map(|d| d.0)).unwrap_or(fallback_start), explicit_size.unwrap_or(0)),
    }
}

/// Every code window a range-scoped command should cover.
///
/// The plural of [`scan_range_or`], and the reason it exists: `.text` is not
/// "the code" on every image. An IL2CPP build keeps its transpiled C# in a
/// second executable section, so a command that scans one default window covers
/// a tenth of the binary and reports the rest as containing nothing.
///
/// An explicit `--start`/`--size` still wins and still yields exactly **one**
/// window: a caller who named a range asked for that range, and quietly
/// scanning more would be its own kind of wrong.
pub fn scan_ranges_or(
    src_ranges: &[(Va, u64)],
    default: Option<(Va, u64)>,
    region_len: Option<usize>,
    explicit_start: Option<Va>,
    explicit_size: Option<usize>,
    fallback_start: Va,
) -> Vec<(Va, usize)> {
    if explicit_start.is_some() || explicit_size.is_some() || src_ranges.len() < 2 {
        let one = scan_range_or(default, region_len, explicit_start, explicit_size, fallback_start);
        return vec![one];
    }
    src_ranges.iter().filter(|(_, size)| *size > 0).map(|(va, size)| (*va, *size as usize)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Naming two targets is a question this function cannot answer, and it
    /// used to answer a different one: the first branch in `resolve`'s order
    /// won and the rest were dropped silently. `--file x --snapshot <missing>`
    /// succeeded on the file while the snapshot alone fails, which is what
    /// proved the second source was accepted rather than validated.
    #[test]
    fn naming_two_targets_is_refused_rather_than_resolved_by_precedence() {
        let two = SourceSpec {
            pid: None,
            file: Some("/nonexistent"),
            snapshot: Some("also-nonexistent"),
            remote_cmd: None,
            bytes: None,
            bytes_base: None,
        };
        let (code, msg) = resolve(two).err().expect("two sources is an error");
        assert_eq!(code, "ambiguous-source");
        assert!(msg.contains("file") && msg.contains("snapshot"), "{msg}");

        // One source still resolves — the error must be about the *count*, not
        // about naming a source at all.
        let one = SourceSpec {
            pid: None,
            file: None,
            snapshot: None,
            remote_cmd: None,
            bytes: Some("48 89 c8 c3"),
            bytes_base: None,
        };
        let r = resolve(one).expect("inline bytes are a source");
        assert_eq!(r.region_len, Some(4));
    }

    #[test]
    fn several_code_sections_all_get_scanned_unless_one_was_named() {
        let ranges = [(Va(0x1000), 0x200u64), (Va(0x8000), 0x4000)];
        // Nothing named → cover every executable section, not just the first.
        assert_eq!(scan_ranges_or(&ranges, Some((Va(0x1000), 0x200)), None, None, None, Va(0)), vec![(Va(0x1000), 0x200), (Va(0x8000), 0x4000)]);
        // An explicit window is honored exactly, and alone.
        assert_eq!(scan_ranges_or(&ranges, Some((Va(0x1000), 0x200)), None, Some(Va(0x9000)), Some(16), Va(0)), vec![(Va(0x9000), 16)]);
        // A single-code-section image behaves precisely as it did before.
        assert_eq!(scan_ranges_or(&ranges[..1], Some((Va(0x1000), 0x200)), None, None, None, Va(0)), vec![(Va(0x1000), 0x200)]);
        // And a source that cannot report ranges falls back to the default.
        assert_eq!(scan_ranges_or(&[], Some((Va(0x1000), 0x200)), None, None, None, Va(0)), vec![(Va(0x1000), 0x200)]);
    }

    #[test]
    fn explicit_values_beat_the_default_range() {
        let default = Some((Va(0x1000), 0x200));
        assert_eq!(scan_range(default, None, Some(Va(0x4000)), Some(16)), Some((Va(0x4000), 16)));
        assert_eq!(scan_range(default, None, None, None), Some((Va(0x1000), 0x200)));
        assert_eq!(scan_range(None, Some(8), Some(Va(0x10)), None), Some((Va(0x10), 8)));
        assert_eq!(scan_range(None, None, None, None), None, "nothing determines a range");
    }

    #[test]
    fn a_zero_size_range_is_no_range() {
        assert_eq!(scan_range(Some((Va(0x1000), 0)), None, None, None), None);
        // ...but the "always produce one" variant still answers.
        assert_eq!(scan_range_or(None, None, None, None, Va(0x7000)), (Va(0x7000), 0));
    }

    #[test]
    fn an_empty_spec_without_a_session_is_a_missing_source_error() {
        // No `.n0x/` project in the test's cwd → no session default → the
        // error a frontend surfaces as `{ok:false,error:{code:"missing-source"}}`.
        let Err(e) = resolve(SourceSpec::default()) else {
            panic!("an empty spec must not resolve to a source");
        };
        assert_eq!(e.0, "missing-source");
    }

    #[test]
    fn inline_bytes_resolve_to_a_snapshot_at_the_requested_base() {
        let spec = SourceSpec { bytes: Some("48 89 c8 c3"), bytes_base: Some(Va(0x140001000)), ..Default::default() };
        let r = resolve(spec).expect("inline bytes resolve");
        assert_eq!(r.region_len, Some(4));
        assert!(r.label.contains("bytes@"));
        assert_eq!(r.src.as_mem().read(Va(0x140001000), 4).unwrap(), vec![0x48, 0x89, 0xc8, 0xc3]);
    }

    #[test]
    fn a_bad_remote_command_names_its_own_error_code() {
        let spec = SourceSpec { remote_cmd: Some("   "), ..Default::default() };
        let Err(e) = resolve(spec) else { panic!("a blank remote command must not resolve") };
        assert_eq!(e.0, "bad-remote-cmd");
    }

    /// A minimal but goblin-parseable 64-bit little-endian ELF header carrying
    /// `e_machine`. Header-only (no program/section headers) is a valid ELF, and
    /// it is bytes planted on purpose: the machine field is the one fact under
    /// test, so nothing else needs to be real. `ImageSource::machine` reads
    /// `e_machine` at offset 0x12 directly, and `ImageSource::pointer_size`
    /// reads the `ELFCLASS64` planted at `EI_CLASS`, so this exercises the real
    /// `declared_machine()`/`pointer_size()` path that `Src::pick_arch`
    /// delegates through.
    fn elf64_header(e_machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // EI_CLASS = ELFCLASS64
        b[5] = 1; // EI_DATA  = ELFDATA2LSB (little-endian)
        b[6] = 1; // EI_VERSION
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        b[0x12..0x14].copy_from_slice(&e_machine.to_le_bytes()); // e_machine
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b
    }

    /// Wrap a hand-built ELF header as a real static `Src` so the test drives the
    /// same `declared_machine()` -> `pick_arch_for` path the CLI does.
    fn static_src(e_machine: u16) -> Src {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("n0xis_pick_arch_{}_{n}.elf", std::process::id()));
        std::fs::write(&path, elf64_header(e_machine)).expect("write temp elf");
        let img = ImageSource::load(&path).expect("minimal elf header parses");
        let _ = std::fs::remove_file(&path);
        Src::Static(std::sync::Arc::new(img))
    }

    /// `Src::pick_arch` must decode a source with the ISA its header declares —
    /// the B1 defect class: an AArch64 image analysed without `--arch` was
    /// decoded as x86-64 (`jnp`, `div dword ptr` over four-byte ARM), a confident
    /// wrong answer with no error anywhere.
    ///
    /// CALIBRATION: revert `Src::pick_arch`'s body to `resolve_arch(explicit)`
    /// (dropping the declared machine, the pre-fix footgun) and assertion (a)
    /// below fails on its own line — `"arm64"` becomes `"x86-64"`. That is the
    /// exact regression this guards.
    #[test]
    fn src_pick_arch_honours_the_header_the_image_declares() {
        // 0xB7 = EM_AARCH64, which ImageSource::machine reports as "arm64".
        let arm = static_src(0xB7);
        // (a) No --arch: the declared machine decides, NOT the x64 default.
        assert_eq!(arm.pick_arch(None).unwrap().name(), "arm64");
        // (b) An explicit --arch overrides the declared machine.
        assert_eq!(arm.pick_arch(Some("x64")).unwrap().name(), "x86-64");
        // (c) An x64 image (0x3E = EM_X86_64) still decodes as x64.
        let x64 = static_src(0x3E);
        assert_eq!(x64.pick_arch(None).unwrap().name(), "x86-64");
    }

    /// A 52-byte `ELFCLASS32` little-endian header carrying `e_machine`, as
    /// [`elf64_header`] is for 64-bit: header only, planted on purpose.
    fn elf32_header(e_machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 52];
        b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 1; // EI_CLASS = ELFCLASS32
        b[5] = 1; // EI_DATA  = ELFDATA2LSB
        b[6] = 1; // EI_VERSION
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        b[0x12..0x14].copy_from_slice(&e_machine.to_le_bytes()); // e_machine
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[0x28..0x2a].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
        b
    }

    /// An image whose header declares a machine this build does not decode is
    /// refused without `--arch`, not decoded by a bitness guess: a 32-bit MIPS
    /// (`EM_MIPS` = 8) or PowerPC (`EM_PPC` = 0x14) shared object was
    /// disassembled as x86-64 while every ELF reported itself 64-bit, and as
    /// i386 once the ELF class was read — `ok: true` both times. With `--arch`,
    /// the flag is the declaration.
    ///
    /// CALIBRATION: restore the bitness fallback in `pick_arch_for` and the
    /// first assertion fails on its own line, `Ok(x86-32)` where an error is.
    #[test]
    fn a_machine_this_build_does_not_decode_is_refused_not_guessed() {
        for e_machine in [0x8u16, 0x14] {
            let path = std::env::temp_dir().join(format!("n0xis_unmapped_{}_{e_machine}.elf", std::process::id()));
            std::fs::write(&path, elf32_header(e_machine)).expect("write temp elf");
            let img = ImageSource::load(&path).expect("a 32-bit header parses");
            let _ = std::fs::remove_file(&path);
            let src = Src::Static(std::sync::Arc::new(img));
            assert_eq!(src.pointer_size(), Some(4), "the planted header is ELFCLASS32");
            let refused = src.pick_arch(None).map(|a| a.decoder_id().to_string());
            assert!(refused.as_ref().is_err_and(|e| e.contains(&format!("{e_machine:#x}"))), "{e_machine:#x}: {refused:?}");
            assert_eq!(src.pick_arch(Some("x86")).unwrap().decoder_id(), "x86-32", "{e_machine:#x}: --arch is the declaration");
        }
    }

    /// Write one 64-byte ELF section header.
    #[allow(clippy::too_many_arguments)]
    fn put_shdr(b: &mut [u8], sh_base: usize, idx: usize, name: u32, sh_type: u32, flags: u64, addr: u64, offset: u64, size: u64) {
        let o = sh_base + idx * 64;
        b[o..o + 4].copy_from_slice(&name.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&sh_type.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&offset.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
        b[o + 48..o + 56].copy_from_slice(&1u64.to_le_bytes()); // sh_addralign
    }

    /// A minimal but goblin-parseable ELF64 carrying the allocated data
    /// sections `.rodata`, `.data.rel.ro`, `.data` (and a `.text`), named by a
    /// `.shstrtab`. Bytes planted on purpose: [`Src::data_ranges_of`] reads only
    /// each header's name/address/size, so no section *content* is needed and the
    /// addresses are the one fact under test.
    fn elf64_with_sections() -> Vec<u8> {
        // Index 0 is the empty name; each section's `sh_name` indexes into this.
        let shstr: &[u8] = b"\0.text\0.rodata\0.data.rel.ro\0.data\0.shstrtab\0";
        let (n_text, n_rodata, n_relro, n_data, n_shstr) = (1u32, 7u32, 15u32, 28u32, 34u32);
        const SHOFF: usize = 0x80;
        const STROFF: usize = 0x40;
        let mut b = vec![0u8; SHOFF + 6 * 64];
        b[STROFF..STROFF + shstr.len()].copy_from_slice(shstr);

        b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // ELFDATA2LSB
        b[6] = 1; // EI_VERSION
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // e_machine = EM_X86_64
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes()); // e_shoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        b[0x3c..0x3e].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
        b[0x3e..0x40].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx

        // [0] SHT_NULL stays zero.
        put_shdr(&mut b, SHOFF, 1, n_text, 1, 0x2 | 0x4, 0x1000, 0x40, 0x100); // ALLOC|EXECINSTR
        put_shdr(&mut b, SHOFF, 2, n_rodata, 1, 0x2, 0x2000, 0x40, 0x100); // ALLOC
        put_shdr(&mut b, SHOFF, 3, n_relro, 1, 0x2 | 0x1, 0x3000, 0x40, 0x100); // ALLOC|WRITE
        put_shdr(&mut b, SHOFF, 4, n_data, 1, 0x2 | 0x1, 0x4000, 0x40, 0x100); // ALLOC|WRITE
        put_shdr(&mut b, SHOFF, 5, n_shstr, 3, 0, 0, STROFF as u64, shstr.len() as u64); // STRTAB, not allocated
        b
    }

    /// `data_ranges_of` is the single source of "where initialized data lives".
    /// The shipped defect was that it named only the PE section `.rdata` and so
    /// returned *nothing* for an ELF, where string literals sit in `.rodata` —
    /// which is how `xref string` reported `count: 0` for a string plainly
    /// present. It must now enumerate `.rodata` (the ELF's primary read-only
    /// section) first, then the other initialized ranges, and never `.text`.
    ///
    /// CALIBRATION: revert the helper's list to `[".rdata", ".data",
    /// ".data.rel.ro"]` (the shipped version, no `.rodata`) and this equality
    /// fails on its own line — the `.rodata` range vanishes and the order shifts.
    #[test]
    fn data_ranges_of_covers_every_read_only_and_initialized_elf_section() {
        let path = std::env::temp_dir().join(format!("n0xis_data_ranges_{}.elf", std::process::id()));
        std::fs::write(&path, elf64_with_sections()).expect("write temp elf");
        let img = ImageSource::load(&path).expect("synthetic sectioned elf parses");
        let _ = std::fs::remove_file(&path);
        let src = Src::Static(std::sync::Arc::new(img));

        assert_eq!(
            src.data_ranges_of(None),
            vec![(Va(0x2000), 0x100), (Va(0x3000), 0x100), (Va(0x4000), 0x100)],
            ".rodata must lead the ELF data window, followed by .data.rel.ro and .data",
        );
    }

    /// No-regression twin: on a PE the primary read-only section is `.rdata`,
    /// and it must stay first so single-window callers still default to it. The
    /// committed `native_pe.dll` is a real mingw PE with a genuine `.rdata`.
    #[test]
    fn data_ranges_of_still_leads_with_rdata_on_a_pe() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../n0xis-cli/tests/fixtures/native_pe.dll");
        if !fixture.exists() {
            eprintln!("data_ranges: skipping the PE side — fixture {fixture:?} is absent, so nothing was checked");
            return;
        }
        let img = ImageSource::load(&fixture).expect("committed native_pe.dll parses");
        let src = Src::Static(std::sync::Arc::new(img));
        let rdata = src.section_range(".rdata").expect("native_pe.dll has a .rdata section");
        assert_eq!(
            src.data_ranges_of(None).first().copied(),
            Some(rdata),
            "a PE's data window must lead with .rdata",
        );
    }
}
