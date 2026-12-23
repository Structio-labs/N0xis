// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Switch / jump-table *dispatch* description — the ISA-specific recognition of
//! an indirect branch that implements a `switch`. Detection lives in the arch
//! ([`Arch::detect_switch`](crate::Arch::detect_switch)); it yields this
//! neutral shape. The memory-side *resolution* of the actual case targets is a
//! `n0xis-core` concern (it reads the table through the `MemorySource` seam),
//! because the arch is forbidden from touching memory. That split is the whole
//! trick behind resolving jump tables from a *live* process — the edge static
//! tools lack (CONCEPT §5.1).

use n0xis_contracts::Va;

/// Which jump-table idiom an indirect branch matches. The two forms differ in
/// what the table *holds*, which is what the resolver needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchKind {
    /// `jmp [rip+disp + idx*scale]` — the table holds **absolute pointers**
    /// (one native pointer per case). Common in gnu/clang output.
    MemIndexed,
    /// MSVC idiom: `lea base,[rip+disp]; movsxd r,[base + idx*4]; add r,base;
    /// jmp r` — the table holds **signed 32-bit offsets** relative to the table
    /// base; each case target is `base + rel32`.
    RegRel32,
}

impl SwitchKind {
    /// Stable wire tag.
    pub fn as_str(self) -> &'static str {
        match self {
            SwitchKind::MemIndexed => "mem-indexed",
            SwitchKind::RegRel32 => "reg-rel32",
        }
    }

    /// Size in bytes of one table entry for this idiom. `MemIndexed` entries are
    /// native pointers (hence `pointer_size`); `RegRel32` entries are always
    /// 4-byte signed offsets regardless of pointer width.
    pub fn entry_size(self, pointer_size: u8) -> u32 {
        match self {
            SwitchKind::MemIndexed => pointer_size as u32,
            SwitchKind::RegRel32 => REL32_ENTRY_SIZE,
        }
    }
}

/// A recognized jump-table dispatch, *before* its cases are resolved from
/// memory. Produced by the arch; consumed by the core's memory-side resolver.
#[derive(Clone, Debug)]
pub struct SwitchDispatch {
    /// Address of the dispatching indirect `jmp`.
    pub at: Va,
    pub kind: SwitchKind,
    /// Resolved table base (absolute VA). `None` when the base could not be
    /// recovered from the surrounding instructions.
    pub table: Option<Va>,
    /// Full-width name of the index register, when recovered.
    pub index_reg: Option<String>,
    /// What the index is multiplied by to reach its entry (1 / 4 / 8). Where that is
    /// not an entry's size, `index_reg` holds an offset in bytes and no index: a guard
    /// of it counts bytes, and no entry's number is a value it ever holds.
    pub scale: u32,
    /// The instruction before the read that multiplies the index, where the read does
    /// not: `lea rdx,[rax*4]; ...; mov eax,[rdx+rax*1]`, as gcc writes every `switch`
    /// at `-O0`. `index_reg` is what this one reads, and holds the index before it.
    pub scaled_at: Option<Va>,
    /// Upper bound on the index from a preceding `cmp`/`sub idx, imm`, when
    /// found. `Some(n)` means the case count is bounded (`n + 1` targets).
    pub bound: Option<u64>,
    /// Full-width name of the register holding the **table base**, when the
    /// dispatch reads the table through one.
    ///
    /// It exists because a compiler hoists the `lea table(%rip), %rsi` out of a
    /// loop whenever the dispatch is inside one — which is most of the time —
    /// and a scan that only looks inside the dispatching block then finds no
    /// table at all. Knowing *which register* holds it is what lets the search
    /// continue backwards precisely, instead of widening the scan and risking
    /// an unrelated `lea`.
    pub base_reg: Option<String>,
    /// Where the jump adds an address other than the table's to the entry it
    /// read: the entries of a [`SwitchKind::RegRel32`] table are then offsets
    /// from that label, not from the table. `None` on every other dispatch.
    ///
    /// The shape a JIT emits: `lea rdx,[rip+table]; mov edx,[rdx+rax*4];
    /// lea r10,[rip+label]; add rdx,r10; jmp rdx`, with the table in data and
    /// the label in code (the function's own start, often). Read as the table's
    /// own offsets, the entries named addresses in data, and 7 756 tables of one
    /// image were left unread.
    ///
    /// The label may also be the register the table is read through, the table
    /// a displacement past it. MSVC writes every x64 table so, with the image's
    /// own base in the register and the table in the code after its function:
    /// `lea rdx,[image base]; mov ecx,[rdx+rbx*4+table_rva]; add rcx,rdx; jmp
    /// rcx`. Its entries are image offsets. Read as the table's own offsets
    /// they were read out of the image's header, and none of the 3 027 tables
    /// of one image was.
    pub label: Option<Label>,
    /// The table of small indexes the code reads first, where it reads one: its
    /// entry, not [`Self::index_reg`], is what picks the entry of [`Self::table`],
    /// and `index_reg` is the register this table is read with.
    pub through: Option<IndexTable>,
}

/// The first of the two tables of a sparse `switch` ([`SwitchDispatch::through`]):
/// one byte (or a 16-bit word, past 256 targets) per case value, naming the entry
/// of the second that holds the case's target.
///
/// ```text
/// movzx eax, byte [rdx+rbx+bytes_rva]
/// mov   ecx, [rdx+rax*4+table_rva]
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexTable {
    /// The instruction that reads it: the guard of the index is before this one,
    /// and what the register it writes holds has no guard of its own.
    pub at: Va,
    pub table: Va,
    /// Bytes per entry, 1 or 2.
    pub entry_size: u8,
}

/// The address the entries of a label-relative table are offsets from
/// ([`SwitchDispatch::label`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    /// Full-width name of the register the jump adds to the entry.
    pub reg: String,
    /// The address a `lea` puts into `reg`, where that `lea` is the most
    /// recent writer of `reg` before the jump adds it. `None` where it is not:
    /// the label is then not known, and neither is any case.
    pub at: Option<Va>,
    /// How the 32-bit entry was widened to the register the label is added to:
    /// `movsxd` keeps its sign, `mov` into a 32-bit register clears the upper
    /// half. The same word is a different target each way, and the processor
    /// goes where the instruction that loaded it says.
    pub widened: Widened,
}

/// How a 32-bit table entry becomes the 64-bit value a jump adds a label to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Widened {
    /// `movsxd`: a negative entry is an offset back from the label.
    Signed,
    /// `mov r32, dword`: the upper half is cleared.
    Unsigned,
}

/// What an instruction leaves in a register ([`Arch::leaves_in`](crate::Arch::leaves_in)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaves {
    /// What was there: it writes no part of it.
    AsItWas,
    /// The address it states: `lea r13, [rip+d]`.
    Address(Va),
    /// Something else, or something not known.
    Other,
}

/// The largest index a dispatch's table can be read with, and what says so
/// ([`Arch::index_guard`](crate::Arch::index_guard)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndexBound {
    /// A guard of the index lets through at most this: a compare and a jump past
    /// the dispatch above it, or a mask.
    Guard(u64),
    /// No guard of the index was read, but the index was widened from a narrower
    /// value with zeros, and cannot exceed it: 255 for a `movzx` of a byte. It is
    /// what the index *can* be, not what the compiler emitted entries for.
    Width(u64),
}

impl IndexBound {
    /// The largest index, whatever says so.
    pub fn largest(self) -> u64 {
        match self {
            IndexBound::Guard(n) | IndexBound::Width(n) => n,
        }
    }

    /// The guard's bound, where a guard says it.
    pub fn guard(self) -> Option<u64> {
        match self {
            IndexBound::Guard(n) => Some(n),
            IndexBound::Width(_) => None,
        }
    }
}

/// Table-entry size for the MSVC rel32 idiom.
const REL32_ENTRY_SIZE: u32 = 4;
