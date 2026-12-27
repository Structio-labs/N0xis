// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! # n0xis-sources — the source seam
//!
//! Replaces v0's `enum IrSource { Live, Static }` with traits. Whether bytes
//! come from a **live process**, a **static PE**, a cached **snapshot**, or a
//! **remote agent** stops being an `if` in the analysis — it becomes a choice
//! of adapter behind these traits. That is what lets the same SSA→opt→types
//! pipeline run byte-for-byte identically on a running process and a file on disk
//! (CONCEPT §5.1).
//!
//! [`Snapshot`] is a pure in-memory implementation with **no OS dependency** —
//! the test double the whole core is validated against. An image file is
//! served by [`ImageSource`] over whichever [`Image`] reader recognizes it (the
//! PE and ELF ones under the `static-pe` feature), and the live adapters come
//! with `live`; both are gated so this crate stays OS-free by default.

mod regions;
pub use regions::{read_across, window_regions, LiveAnswer, StatedAnswer, MAX_RUN, NOT_READ_SHOWN, NOTHING_READABLE, NothingReadable, RegionCoverage, RegionNotRead, RegionReadShort, Swept};

mod snapshot;

pub use snapshot::{Snapshot, SnapshotBuilder};

// The PE export table, read once for the file loader and for `profile` over a
// mapped module alike — OS-free, so it is compiled without `static-pe`.
mod pe_exports;
pub use pe_exports::{read_export_table, try_read_export_table, ExportDirectory, ExportTarget, PeExport, MAX_EXPORT_SLOTS};

mod linewire;

mod remote;

pub use remote::{RemoteAgent, serve_stdio as remote_serve_stdio, split_command_line};

mod plugin;

pub use plugin::{
    call_once as plugin_call_once, DEADLINE as PLUGIN_DEADLINE, MAX_REPLY_BYTES as PLUGIN_MAX_REPLY_BYTES,
    Pending as PluginPending, PluginError, PluginExit,
};

// The format seam: the `Image` trait every image reader implements, the one
// registry of readers, and the one adapter (`ImageSource`) that serves any
// image through the seams below (docs/design/IMAGE_FORMATS.md §2). The trait
// and the adapter are format-neutral and goblin-free; the PE and ELF readers
// are what `static-pe` adds to the registry.
mod image;
pub use image::{
    formats, recognize, Access, AddressModel, Answer, Binding, ByteOrder, CodeView, DataSegment, DeclaredStart, Export, ExportTo, Extent,
    FileSection, Finding, Format, FormatTables, Image, ImageFormat, ImageSymbol, ImportBinding, ImportName, ImportRef, ImportReference, Imports, Isa,
    ItemKind, Library, LibraryRef, LibrarySource, LinearMemory, LoadedBytes, Machine, MemoryAddress, OpenError, OpenOptions, Opened, Partial,
    pe_section_extent, PastFile, Placement, PointerWidth, Reach, Section, Segment, SegmentPlacement, Segments, StartCoverage, StartReason, SymbolKind, SymbolTable,
    UnlistedSlot, Unread,
};
mod image_source;
pub use image_source::{DeclaredFunction, HeldWord, HeldWords, ImageName, ImageSource};

mod producer;
pub use producer::{RustcEvidence, rustc_evidence};

// What a watchpoint is in the debug registers. Not behind `live`: the journal keeps it.
mod watch_slot;
pub use watch_slot::{SlotCensus, TargetSlots, WatchKind, WatchSlot};
// The WebAssembly reader: OS-free, and over a reader of this workspace's own,
// so it is compiled whatever the features (the registry lists it either way).
#[cfg(feature = "static-wasm")]
mod static_wasm;
#[cfg(feature = "static-wasm")]
pub use static_wasm::{ElementPlaced, ElementPlacement, WasmModule};
// The x64 exception table read as functions: OS-free and over the
// `MemorySource` seam, so the core and every image reader ask the one reader.
mod pdata;
pub use pdata::{pe_isa, read_unwind_table, FunctionPart, UnwindFunction, UnwindTable, MAX_EXCEPTION_TABLE};

#[cfg(feature = "static-pe")]
mod coff_symbols;
#[cfg(feature = "static-pe")]
mod static_pe;
#[cfg(feature = "static-pe")]
mod static_elf;

// The live-target seam itself is OS-free and always compiled: `trait
// LiveTarget` plus the vocabulary its answers are phrased in. Frontends can
// therefore *name* the seam on any platform, and only the implementations come
// and go with the target.
mod host_memory;
pub use host_memory::memory_ceiling;

mod target;
pub use target::{ALL_REGIONS, LiveTarget, MemRegion, ProcInfo, in_default_scan_set, is_default_scan_region};

/// Does this build have a live-process adapter behind [`LiveTarget`]?
///
/// The `live` feature says "the capability was asked for"; this says "a backing
/// implementation exists for this target". They differ on, e.g., macOS, where
/// the feature can be on and nothing implements it (mach_vm_read has no adapter
/// yet) — a frontend must degrade there, not fail to compile.
pub const HAS_LIVE_ADAPTER: bool = cfg!(all(feature = "live", any(windows, target_os = "linux", target_os = "android")));

#[cfg(all(feature = "live", windows))]
mod live;
#[cfg(all(feature = "live", windows))]
pub use live::{LiveProcess, list_processes};

// Linux and Android share the adapter: Android is a Linux kernel, so
// /proc/<pid>/maps and process_vm_readv are the same primitives there.
#[cfg(all(feature = "live", any(target_os = "linux", target_os = "android")))]
mod live_linux;
#[cfg(all(feature = "live", any(target_os = "linux", target_os = "android")))]
pub use live_linux::{LinuxProcess, list_processes};

// Linux register capture (ptrace) — the seed of the Linux debug adapter, and
// the register source that seeds the portable unwinder on Linux.
#[cfg(all(feature = "live", any(target_os = "linux", target_os = "android")))]
mod dbg_linux;
#[cfg(all(feature = "live", any(target_os = "linux", target_os = "android")))]
pub use dbg_linux::{list_thread_ids, StoppedThread};
// The Linux debug adapter's free functions — byte-identical signatures to the
// Win32 ones, so the CLI/MCP call one name on either OS (see the `debug` export).
#[cfg(all(feature = "live", any(target_os = "linux", target_os = "android")))]
pub use dbg_linux::{attach_and_wait, await_breakpoint_hit, await_watchpoint_hit, await_watchpoint_hit_where, clear_watch_slots, read_watch_slots};

// The remaining live modules are still Win32-only. They were gated on the
// `live` feature alone, which was equivalent while `live` *meant* Windows;
// now that the feature means the capability, each needs to say `windows` for
// itself. A Linux debugger (ptrace), window system (X11/Wayland) and input
// injector (uinput) are separate adapters, not variations of these.
// The OS-free hit vocabulary (report + register + condition types, and the x86
// debug-register bit encodings) — shared by the Win32 and Linux debug adapters
// so both emit the identical wire shape. Only the arming/event-loop is per-OS.
#[cfg(feature = "live")]
mod hit;
#[cfg(all(feature = "live", any(windows, target_os = "linux", target_os = "android")))]
mod interrupt;
#[cfg(feature = "live")]
pub use hit::{AwaitHitOutcome, BreakpointHit, Ended, RegCond, Registers};

#[cfg(all(feature = "live", windows))]
mod debug;
#[cfg(all(feature = "live", windows))]
pub use debug::{attach_and_wait, await_breakpoint_hit, await_watchpoint_hit, await_watchpoint_hit_where, clear_watch_slots, read_watch_slots};

// The stack unwinder is pure logic over the `MemReader` seam — it names no OS
// API — so it compiles on every platform under `live`. It carries both format
// backends (PE `.pdata`/`.xdata` and ELF `.eh_frame` DWARF CFI) and dispatches
// per module by header, which also lets it unwind a Wine PE target read through
// `/proc`. Only the *register capture* that seeds it stays per-OS.
#[cfg(feature = "live")]
mod unwind;
#[cfg(feature = "live")]
pub use unwind::{unwind, Frame, MemReader, ModuleRange, UnwindRegs};

#[cfg(all(feature = "live", windows))]
mod input;
#[cfg(all(feature = "live", windows))]
pub use input::{probe_actuation, MethodResult, ProbeReport, DEFAULT_PROBE_VK};

#[cfg(all(feature = "live", windows))]
mod window;
#[cfg(all(feature = "live", windows))]
pub use window::{
    b64_encode, best_window, classify_frame, encode_png, focus, list_windows, screenshot,
    window_pid, CaptureAttempt, CaptureError, CaptureMethod, FocusResult, FrameStats, FrameVerdict,
    Screenshot, WindowInfo,
};

use n0xis_contracts::{DeclaredPrototype, Module, Symbol, Va};

/// A defined data object an image names (an ELF `STT_OBJECT`), with the size
/// its symbol states.
///
/// The size is part of the answer, not decoration: an Itanium `type_info`
/// object's size is the one thing in the image that says which of the three
/// layouts it has — no bases, one, or several — where the bytes after its name
/// cannot (they may be the next object, or a symbolic relocation that reads as
/// zero). `None` where the symbol states none (`st_size` 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSymbol {
    /// Where the object starts.
    pub va: Va,
    /// The symbol's name as stored, version suffix included (`_ZTV…@@V_1`).
    pub name: String,
    /// `st_size`, where it is not zero.
    pub size: Option<u64>,
}

/// The words of an image the **loader writes** — every one a load-time
/// relocation names — as far as the image states them.
///
/// Asked for one thing: whether a word that reads zero in the file can hold
/// something else at run time. Where no relocation names it, it cannot, and a
/// zero is the value. The Itanium RTTI scan took every zero at `_ZTV` + two
/// pointers for a method the loader fills, and a class built without RTTI
/// whose virtual base shares its vptr has zero offsets there that nothing
/// fills: `rtti scan` listed it, and `analyze` persisted its vftable, three
/// pointers before its vptr (`n0xis_core::VtableRefusal::FirstSlotEmpty`).
///
/// This says *that* a word is written, not *what* is written there — what a
/// slot is bound to is [`Image::binding_at`], which answers today only for
/// import slots and self-bound jump slots; when it answers every word the
/// loader writes (the announced change after IMAGE_FORMATS.md §5 step 3), this
/// is the set of words it answers for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelocatedWords {
    /// Every relocation table the image has was read.
    Read {
        /// The address each relocation writes at, sorted, without repeats.
        words: Vec<u64>,
        /// `[start, end)` of each object a copy relocation fills whole.
        copies: Vec<(u64, u64)>,
    },
    /// The image's relocations were not read, so any word may be written.
    NotRead(RelocationsNotRead),
}

/// How a word of an image's data states an address, which is the question
/// [`RelocatedWords`] does not answer: it says that a word is written, and a
/// `RELA` table holds what is written there, with the word itself left zero by
/// some linkers (`Image::address_words`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressWords {
    /// The image runs at the addresses it states (a fixed `ET_EXEC`, a PE at
    /// its preferred base; a PE's base relocations only move it): a word holds
    /// the address it states.
    Stored,
    /// The image may load anywhere, so a word is an address only if a relative
    /// relocation writes it, and a stored number that happens to fall inside
    /// the image is a number.
    Relocated,
    /// Neither can be said: an image with no single address space, or one that
    /// may load anywhere whose relocations were not read.
    NotStated,
}

/// What says that a word of an image's data holds an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldBy {
    /// A `RELATIVE` entry of a `RELA` or `REL` table: base plus a stated address.
    RelativeRelocation,
    /// A word a `RELR` table names, which holds the address itself.
    RelrRelocation,
    /// An `IRELATIVE` entry: the address of a resolver the loader runs.
    IrelativeRelocation,
    /// A symbolic absolute relocation (`R_X86_64_64`, `R_386_32`, `R_AARCH64_ABS64`,
    /// `R_ARM_ABS32`) against a symbol this image defines: how a shared object's
    /// vtable names a method a program could override.
    SymbolRelocation,
    /// A `GLOB_DAT` slot of the GOT, against a symbol this image defines.
    GotSlot,
    /// A `JUMP_SLOT` slot, against a symbol this image defines.
    PltSlot,
    /// An entry of a PE's base relocation table: the word holds the address.
    BaseRelocation,
    /// An entry of a jump's table, where a guard of the jump's index says how
    /// many entries there are.
    JumpTableGuarded,
    /// An entry of a jump's table, where no guard of the index could be read: the
    /// entries were walked until one left the function, so the last may be past
    /// the real end of the table.
    JumpTableWalked,
    /// **Only a matching value.** No table names the word; it holds a number
    /// equal to the address, on an image where a real pointer looks no different
    /// ([`WordRule::StoredValues`]).
    MatchingValue,
}

/// A word a relocation table of an image gives an address to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocatedAddress {
    /// Where the word is.
    pub at: u64,
    /// The address it comes to hold, as the image states it.
    pub holds: u64,
    pub by: HeldBy,
}

/// How an image's data words are told from numbers (`Image::relocated_addresses`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordRule {
    /// The image runs at the addresses it states and no table has to name a
    /// pointer (an `ET_EXEC`, a PE with no base relocations). A word equal to an
    /// address is what a pointer looks like, and what a number can look like.
    StoredValues,
    /// The image may load anywhere and its relocation tables were read: a word
    /// no relocation writes keeps its number wherever the image lands, so it is
    /// no address, whatever it equals.
    Relocated,
    /// The image may load anywhere and its relocations were not read.
    NotRead(RelocationsNotRead),
}

/// Why an image's load-time relocations were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationsNotRead {
    /// Not a static image: a live process, a snapshot or bytes on the command
    /// line, whose words are what they are and say nothing of a loader.
    NoImage,
    /// An ELF that is not an executable or a shared object (`ET_REL`,
    /// `ET_CORE`): an object file's relocations are against its sections,
    /// which are not at their run-time addresses.
    NotLoadable,
    /// An ELF machine whose relocations were not measured here; only `EM_386`,
    /// `EM_X86_64`, `EM_ARM` and `EM_AARCH64` were. (MIPS, for one, relocates
    /// its GOT with no relocation entry at all.)
    MachineNotMeasured,
    /// A packed relocation format this reader does not decode (Android's
    /// `DT_ANDROID_REL`/`RELA`/`RELR`, or their section types).
    PackedFormatNotRead,
    /// A relocation table that does not fit in the file.
    Malformed,
    /// The format's reader does not read its relocations: a PE's base
    /// relocation table.
    FormatNotRead,
}

impl RelocatedWords {
    /// Can the loader write any byte of the `len` bytes at `va`? `true` where
    /// the relocations were not read. A relocation writes at most eight bytes
    /// from its address, so one that starts up to seven bytes before `va`
    /// counts too.
    pub fn may_write(&self, va: Va, len: u64) -> bool {
        match self {
            RelocatedWords::NotRead(_) => true,
            RelocatedWords::Read { words, copies } => {
                let (from, to) = (va.get().saturating_sub(7), va.get().saturating_add(len));
                let first = words.partition_point(|&w| w < from);
                words.get(first).is_some_and(|&w| w < to) || copies.iter().any(|&(s, e)| s < to && va.get() < e)
            }
        }
    }
}

/// What an image is to the loader: a program it starts, or a library that a
/// program — or another library — loads.
///
/// Asked for one thing: whether every class that can derive from a class of
/// this image is in this image. A library's classes are derived from by the
/// programs that load it, which it cannot see: in a shared object where
/// nothing derives from `Plugin`, `Plugin::drive`'s call through `this` was
/// named `Plugin::run`, and the processor ran the client's `My::run`
/// (`n0xis_core::Subclasses::Open`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// A program. An ELF `ET_EXEC`, or an `ET_DYN` that states it is a
    /// position-independent executable — `DF_1_PIE`, or a program
    /// interpreter (`PT_INTERP`) and no `DT_SONAME`. A PE without
    /// `IMAGE_FILE_DLL`.
    Executable,
    /// A library: every other `ET_DYN` — `libc.so.6` has an interpreter and
    /// a `DT_SONAME`, a plugin often neither — and a PE with `IMAGE_FILE_DLL`.
    SharedLibrary,
}

/// Something went wrong reading/writing a source.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("address {0} is not mapped in this source")]
    Unmapped(Va),
    /// The address is mapped and the read still failed: the mapping has no read
    /// permission, or the kernel could not bring the page in (a device mapping
    /// that faults, a mapping past the end of its file, a region freed a moment
    /// ago). `reason` is the system's own. Distinct from [`Unmapped`](Self::Unmapped)
    /// so that nobody is told an address with a mapping has none.
    #[error("address {va} is mapped but could not be read: {reason}")]
    Unreadable { va: Va, reason: String },
    #[error("this source is read-only (write not supported)")]
    ReadOnly,
    #[error("failed to load source: {0}")]
    Load(String),
    #[error("os error: {0}")]
    Os(String),
    /// The target is one this adapter does not handle, said before touching it.
    #[error("{0}")]
    Unsupported(String),
    /// The person who started a debugger command asked it to stop. By the time
    /// anyone reads this, what it had put in the target is out of it again.
    #[error("interrupted: the target was left as it was found, and keeps running")]
    Interrupted,
}

impl SourceError {
    /// Whether this failure is about the address asked for, so that another
    /// address may still read. Every other failure is about the source: the
    /// process exited, reading it is denied. A sweep steps over the first kind
    /// and ends on the second, or a dead target reads as an empty one.
    ///
    /// No wildcard on purpose: a new kind of failure has to answer this.
    pub fn is_about_a_region(&self) -> bool {
        match self {
            SourceError::Unmapped(_) | SourceError::Unreadable { .. } => true,
            SourceError::ReadOnly | SourceError::Load(_) | SourceError::Os(_) | SourceError::Unsupported(_) | SourceError::Interrupted => false,
        }
    }
}

/// Byte-level access to an address space.
///
/// **Read semantics:** [`read`](MemorySource::read) returns *up to* `len` bytes
/// starting at `va`, truncated where the mapped region ends. It errors only
/// when `va` itself is unmapped. This matches how a live `ReadProcessMemory`
/// and a static section both behave at a boundary, and lets a disassembler ask
/// for a generous window without knowing the region size in advance. Callers
/// needing an exact count check the returned length.
pub trait MemorySource {
    fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, SourceError>;

    /// Is `va` backed by this source?
    fn contains(&self, va: Va) -> bool;

    /// Executable code extent `(start, size)`, when the source knows it (a
    /// PE's `.text`, a live module's code section). Lets passes tell code from
    /// data through the seam — e.g. the switch resolver rejects jump-table
    /// entries that don't land in code. Default `None`: unknown, so callers
    /// fall back to [`contains`](MemorySource::contains).
    ///
    /// ⚠️ **One range cannot describe every image.** Prefer
    /// [`code_ranges`](MemorySource::code_ranges) for anything that must cover
    /// *all* the code; this stays for callers that genuinely want the primary
    /// extent.
    fn code_range(&self) -> Option<(Va, u64)> {
        None
    }

    /// **Every** executable range this source knows about, in address order.
    ///
    /// `.text` is not always where the code is. An IL2CPP build puts the
    /// transpiled C# in a section named `il2cpp` with the same
    /// `CODE|EXECUTE|READ` characteristics as `.text` — measured on a real
    /// target: `.text` 7 247 840 bytes, `il2cpp` 61 303 411. Anything that
    /// treats `.text` as "the code" then covers a tenth of the image and
    /// reports the rest as containing nothing, which is a silent false
    /// negative rather than a visible refusal.
    ///
    /// Default: [`code_range`](MemorySource::code_range) as a one-element list,
    /// so a source that knows only one extent behaves exactly as it did.
    fn code_ranges(&self) -> Vec<(Va, u64)> {
        self.code_range().into_iter().collect()
    }

    /// Write bytes at `va`. Default: [`SourceError::ReadOnly`] — only live
    /// sources override this. `ImageSource`/`Snapshot` stay read-only.
    fn write(&self, _va: Va, _bytes: &[u8]) -> Result<(), SourceError> {
        Err(SourceError::ReadOnly)
    }

    /// Provenance label for `meta.source`, e.g. `"snapshot:test"`. For
    /// showing only, never for keying what is kept between requests: two
    /// different files of one name have the same label. Key by
    /// [`identity`](MemorySource::identity).
    fn label(&self) -> String;

    /// The identity of this source's bytes when they cannot change under it:
    /// what anything kept between requests is keyed by. `None`, the default,
    /// for a source whose bytes can change (a live process, a remote agent):
    /// nothing about it may be kept.
    fn identity(&self) -> Option<SourceId> {
        None
    }

    /// The calling-convention ABI this target uses, as a [`CallConv::name`]
    /// selector (`n0xis_arch::CallConv`): `"win64"` (default — PE, Windows) or
    /// `"sysv"` (System V AMD64 — ELF, Linux/macOS). Signature recovery reads
    /// this to pick the right argument registers (`rcx`/`rdx`/… vs
    /// `rdi`/`rsi`/…), so an ELF's parameters come out correct instead of
    /// Win64-shaped. Defaults to `"win64"`; the ELF and Linux-live sources
    /// override it.
    fn abi_name(&self) -> &'static str {
        "win64"
    }

    /// The first address in `[va, end)` where [`read`](MemorySource::read)
    /// gives at least one byte, or `None` when none there does — so a caller
    /// stepping through a range crosses a gap, or a section's zero-fill tail,
    /// without guessing how long it is. A failure that is not about the address
    /// ([`SourceError::is_about_a_region`]) is returned, never stepped over as if
    /// it were a gap.
    ///
    /// Default: asks `read` one address at a time. That is right for every
    /// source by construction and costs one read per byte of gap, so a source
    /// that knows where its readable stretches can start answers through
    /// [`next_readable_at`] instead.
    fn next_readable(&self, va: Va, end: Va) -> Result<Option<Va>, SourceError> {
        first_with_a_byte(self, va.0..end.0)
    }
}

/// The first of `at` where `read` gives a byte. An address that cannot be read
/// and an empty read are "no byte"; a failure that is not about the address ends
/// the search and is returned.
fn first_with_a_byte<S: MemorySource + ?Sized>(src: &S, at: impl IntoIterator<Item = u64>) -> Result<Option<Va>, SourceError> {
    for a in at {
        match src.read(Va(a), 1) {
            Ok(bytes) if !bytes.is_empty() => return Ok(Some(Va(a))),
            Ok(_) => {}
            Err(e) if e.is_about_a_region() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// What a source's bytes are, for keying anything kept between requests: two
/// sources with one id read the same bytes at every address, and carry the
/// same symbols. Made from the content, never from a name. Memos keyed on a
/// source's label (`static:<file name>`) handed one file's answers to another
/// file of the same name in a long-running process: `function discover` on
/// one counted 4 functions where it has 10, after the other had been asked
/// about. Good within one process only: the hash is not stable across builds,
/// so it is never written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceId(u64);

impl SourceId {
    /// The id of whatever `content` feeds into a hasher.
    pub fn of(content: impl std::hash::Hash) -> Self {
        use std::hash::Hasher;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        content.hash(&mut h);
        Self(h.finish())
    }
}

impl std::fmt::Display for SourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// [`MemorySource::next_readable`] for a source whose readable bytes can
/// start only at `va` or at one of `bounds`: between two bounds, what `read`
/// gives is a prefix (a section's file bytes, then its zero-fill tail) or
/// nothing. So the answer is the first of those addresses `read` gives a byte
/// at, and `read` itself decides — the source's map is not restated here.
pub fn next_readable_at<S: MemorySource + ?Sized>(
    src: &S,
    va: Va,
    end: Va,
    bounds: impl IntoIterator<Item = u64>,
) -> Result<Option<Va>, SourceError> {
    let mut at: Vec<u64> = bounds.into_iter().filter(|&b| b > va.0 && b < end.0).collect();
    at.push(va.0);
    at.sort_unstable();
    at.dedup();
    first_with_a_byte(src, at.into_iter().filter(|&a| a < end.0))
}

/// The page boundaries in `(va, end)`. A process maps whole pages, so these
/// are the [`next_readable_at`] bounds of a live source. Four KiB is the
/// smallest page any supported system uses; a larger page is a multiple of it.
pub fn page_bounds(va: Va, end: Va) -> impl Iterator<Item = u64> {
    const PAGE: u64 = 0x1000;
    let first = (va.0 / PAGE).saturating_add(1).saturating_mul(PAGE);
    (0..).map(move |i| first.saturating_add(i * PAGE)).take_while(move |&p| p < end.0 && p > va.0)
}

/// Every readable stretch of `[va, va + len)` in address order, as `(start,
/// bytes)`; stretches that touch are one run. What lies between two runs — an
/// address that cannot be read, or a zero-fill tail — is not filled in. An error
/// that is not about the address ends the read and is returned, so a failure of
/// the source is never shown as a gap.
pub fn read_runs<S: MemorySource + ?Sized>(src: &S, va: Va, len: usize) -> Result<Vec<(Va, Vec<u8>)>, SourceError> {
    let end = va.0.saturating_add(len as u64);
    let mut runs: Vec<(Va, Vec<u8>)> = Vec::new();
    let mut at = va.0;
    while at < end {
        let bytes = match src.read(Va(at), (end - at) as usize) {
            Ok(bytes) => bytes,
            Err(e) if e.is_about_a_region() => Vec::new(),
            Err(e) => return Err(e),
        };
        if bytes.is_empty() {
            match src.next_readable(Va(at + 1), Va(end))? {
                Some(next) => at = next.0,
                None => break,
            }
            continue;
        }
        // A source never gives more than it was asked for; one that did would
        // otherwise run the window past `end`.
        let take = bytes.len().min((end - at) as usize);
        match runs.last_mut() {
            Some((start, run)) if start.0 + run.len() as u64 == at => run.extend_from_slice(&bytes[..take]),
            _ => runs.push((Va(at), bytes[..take].to_vec())),
        }
        at += take as u64;
    }
    Ok(runs)
}

/// What an image on disk states of its own bytes: which of the numbers in it are
/// addresses, and which bytes the loader writes. The questions a decompiler asks before
/// it prints a number as anything but a number; a process, a snapshot or bytes on the
/// command line have no tables to answer them from.
pub trait StatedImage {
    /// [`Image::runs_where_stated`].
    fn runs_where_stated(&self) -> bool;

    /// Whether the loader writes any of the `len` bytes at `va`: a pointer, whatever its
    /// bytes in the file read as. `None` where the image's relocations were not read.
    fn loader_writes(&self, va: Va, len: u64) -> Option<bool>;

    /// The `len` bytes at `va`, where the program can only ever read these: nothing may
    /// write them once the image is loaded, and the loader does not. `None` for bytes
    /// that may change, and for bytes this image does not say it of.
    fn constant_bytes(&self, va: Va, len: usize) -> Option<Vec<u8>>;
}

/// Resolve symbols by address (exports, imports, IAT slots, recovered names).
pub trait SymbolProvider {
    fn symbol_at(&self, va: Va) -> Option<Symbol>;

    /// If `va` is an IAT slot, the imported symbol it resolves to.
    fn iat_slot(&self, _va: Va) -> Option<Symbol> {
        None
    }

    /// If `va` is a **thunk to a function defined in this same image**, that
    /// function's address.
    ///
    /// A shared object calls its own exported functions **through the PLT** —
    /// the linker routes them that way so `LD_PRELOAD` can interpose. So in any
    /// `-fPIC` build, an intra-image call reads as `call <stub>` and the stub is
    /// not a function body: every whole-program pass that keys on the callee's
    /// address sees an edge into nothing and drops it. Measured: on a C++ shared
    /// library the type-propagation pass found **zero** call edges between the
    /// corpus functions, and propagated nothing, for exactly this reason.
    ///
    /// `None` for a real import (the definition is in another module) and for
    /// anything that is not a thunk — so a consumer that ignores this is no
    /// worse off than before, and one that follows it sees the program's own
    /// call graph.
    fn thunk_to(&self, _va: Va) -> Option<Va> {
        None
    }

    /// The address in this image a call through the slot at `va` goes to, when
    /// the image states it and nothing can change it after the loader has run:
    /// the relocated word of a read-only slot, or a slot bound to this image's
    /// own definition. `None` for a slot this does not know, which stays an
    /// indirect call with no callee: a guess here is a call to the wrong
    /// function.
    ///
    /// Required, with no default: [`Self::thunk_to`]'s default is how a wrapper
    /// once answered "not a thunk" for every address on a green build, and the
    /// compiler is what makes each wrapper here say what it does.
    fn slot_target(&self, va: Va) -> Option<Va>;

    /// The prototype the image's own tables declare for the function starting
    /// exactly at `va` — a NativeAOT image's method metadata — when the name
    /// shown for `va` is the one those tables give. `None` everywhere else: a
    /// name from another source (a rename, a PDB) is not the method the table
    /// describes, and an address inside a method is not its start.
    ///
    /// Required, with no default, for the reason [`Self::slot_target`] is: a
    /// wrapper that kept a default would answer "nothing declared" for every
    /// address on a green build.
    fn declared_prototype(&self, va: Va) -> Option<DeclaredPrototype>;

    /// The **authoritative** byte length of the function starting at `va`, when
    /// the format states it rather than leaving it to be inferred.
    ///
    /// ELF is the case that matters: `Elf64_Sym.st_size` is the linker's own
    /// answer, so on a symbolized ELF a function's extent is a *fact*, not the
    /// output of the end-of-function heuristic. PE carries no equivalent (an
    /// export is an address; `.pdata` gives ranges only for functions with
    /// unwind info), so the default is `None` and every consumer must keep
    /// working without it.
    ///
    /// Contract: `Some(n)` means "this function is exactly `n` bytes", `n > 0`.
    /// Never a guess — a provider that is unsure returns `None`.
    fn symbol_size(&self, _va: Va) -> Option<u64> {
        None
    }

    /// A stable token identifying **which names this provider will give**.
    ///
    /// Cached analysis artifacts embed *resolved* names, so a cache key built
    /// only from the bytes serves stale, unnamed artifacts forever after a new
    /// symbol source appears — measured: importing an IL2CPP index changed
    /// nothing on any function already analyzed, until `.n0x/ir-cache/` was
    /// deleted by hand. Providers whose names are derived from the same bytes
    /// the key already covers (a PE's own exports) can leave this empty;
    /// anything loaded from beside the binary must not.
    fn symbol_fingerprint(&self) -> String {
        String::new()
    }
}

/// Two [`SymbolProvider`]s consulted as one — the composition the seam needed
/// once a target could have names from more than one place (a PE's exports
/// *and* an imported IL2CPP index, say).
///
/// **The tighter fit wins, not the first answer.** Both providers report the
/// address of the symbol they matched, so the one whose symbol starts closest
/// at-or-below the query is the more specific answer and is preferred. Taking
/// the primary's answer unconditionally would let a provider that attributes a
/// whole function span swallow an exact hit from the other — e.g. an imported
/// method at `0x1000` claiming a runtime export at `0x1100` simply because it
/// was asked first. Ties go to `primary`.
pub struct ChainedSymbols<'a> {
    primary: &'a dyn SymbolProvider,
    fallback: &'a dyn SymbolProvider,
}

impl<'a> ChainedSymbols<'a> {
    pub fn new(primary: &'a dyn SymbolProvider, fallback: &'a dyn SymbolProvider) -> Self {
        ChainedSymbols { primary, fallback }
    }
}

impl SymbolProvider for ChainedSymbols<'_> {
    fn symbol_at(&self, va: Va) -> Option<Symbol> {
        match (self.primary.symbol_at(va), self.fallback.symbol_at(va)) {
            (Some(a), Some(b)) => Some(if b.va.0 > a.va.0 { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    fn iat_slot(&self, va: Va) -> Option<Symbol> {
        self.primary.iat_slot(va).or_else(|| self.fallback.iat_slot(va))
    }

    /// A recovered-name layer (`LocalNames`) knows names, not extents, so it
    /// answers `None` and the image's own symbol table is what speaks here.
    fn symbol_size(&self, va: Va) -> Option<u64> {
        self.primary.symbol_size(va).or_else(|| self.fallback.symbol_size(va))
    }

    /// Same shape: only the image knows its own relocations, so this forwards
    /// rather than answering. **Forwarding is not optional** — a chained or
    /// wrapped provider that keeps the trait default silently reports "not a
    /// thunk" for every address, and the caller cannot tell that apart from an
    /// image with no thunks. That is how this method's first version reached a
    /// green build while doing nothing.
    fn thunk_to(&self, va: Va) -> Option<Va> {
        self.primary.thunk_to(va).or_else(|| self.fallback.thunk_to(va))
    }

    fn slot_target(&self, va: Va) -> Option<Va> {
        self.primary.slot_target(va).or_else(|| self.fallback.slot_target(va))
    }

    /// Asked of the provider whose name [`Self::symbol_at`] gives, and only
    /// when that name starts at `va`: a prototype belongs to the name shown.
    fn declared_prototype(&self, va: Va) -> Option<DeclaredPrototype> {
        // The same choice `symbol_at` makes: the later start is the tighter fit.
        let (winner, symbol): (&dyn SymbolProvider, Symbol) = match (self.primary.symbol_at(va), self.fallback.symbol_at(va)) {
            (Some(a), Some(b)) if b.va.0 > a.va.0 => (self.fallback, b),
            (Some(a), _) => (self.primary, a),
            (None, Some(b)) => (self.fallback, b),
            (None, None) => return None,
        };
        if symbol.va == va { winner.declared_prototype(va) } else { None }
    }

    fn symbol_fingerprint(&self) -> String {
        let (a, b) = (self.primary.symbol_fingerprint(), self.fallback.symbol_fingerprint());
        if a.is_empty() && b.is_empty() { String::new() } else { format!("{a}+{b}") }
    }
}

/// Enumerate the modules mapped in an address space and locate an owner.
pub trait ModuleProvider {
    fn modules(&self) -> &[Module];

    fn owner_of(&self, va: Va) -> Option<&Module> {
        self.modules().iter().find(|m| m.contains(va))
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use n0xis_contracts::SymKind;

    /// A provider that owns everything from `at` upwards, like an index that
    /// attributes a whole function span to its start.
    struct Spanning {
        at: u64,
        name: &'static str,
    }
    impl SymbolProvider for Spanning {
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }

        fn symbol_at(&self, va: Va) -> Option<Symbol> {
            (va.0 >= self.at).then(|| Symbol { va: Va(self.at), module: "m".into(), name: self.name.into(), kind: SymKind::Function })
        }
    }

    /// A provider that answers only on an exact address, like an export table.
    struct Exact {
        at: u64,
        name: &'static str,
    }
    impl SymbolProvider for Exact {
        fn slot_target(&self, _va: Va) -> Option<Va> {
            None
        }

        fn declared_prototype(&self, _va: Va) -> Option<n0xis_contracts::DeclaredPrototype> {
            None
        }

        fn symbol_at(&self, va: Va) -> Option<Symbol> {
            (va.0 == self.at).then(|| Symbol { va: Va(self.at), module: "m".into(), name: self.name.into(), kind: SymKind::Export })
        }
    }

    #[test]
    fn the_tighter_fit_wins_even_when_it_is_the_fallback() {
        let index = Spanning { at: 0x1000, name: "Managed$$Method" };
        let exports = Exact { at: 0x1100, name: "il2cpp_runtime_thing" };
        let chain = ChainedSymbols::new(&index, &exports);

        // Inside the span and nothing more specific: the index answers.
        assert_eq!(chain.symbol_at(Va(0x1050)).unwrap().name, "Managed$$Method");
        // Exactly on the export: the closer symbol wins despite being second,
        // which is the whole reason this is not a plain `or_else`.
        assert_eq!(chain.symbol_at(Va(0x1100)).unwrap().name, "il2cpp_runtime_thing");
    }

    #[test]
    fn either_side_alone_still_answers_and_neither_means_none() {
        let index = Spanning { at: 0x1000, name: "A" };
        let empty = Exact { at: 0x9999, name: "unused" };
        let chain = ChainedSymbols::new(&index, &empty);
        assert_eq!(chain.symbol_at(Va(0x1000)).unwrap().name, "A");
        assert!(chain.symbol_at(Va(0x0fff)).is_none());

        let chain = ChainedSymbols::new(&empty, &index);
        assert_eq!(chain.symbol_at(Va(0x1000)).unwrap().name, "A", "order must not decide whether an answer exists");
    }

    #[test]
    fn a_tie_goes_to_the_primary() {
        let a = Exact { at: 0x2000, name: "primary" };
        let b = Exact { at: 0x2000, name: "fallback" };
        assert_eq!(ChainedSymbols::new(&a, &b).symbol_at(Va(0x2000)).unwrap().name, "primary");
    }
}
