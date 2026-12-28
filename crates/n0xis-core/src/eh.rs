// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **Exception edges** — recovering the control flow an unwinder takes, which no
//! instruction in the function encodes (ROADMAP Phase 10, priority 0: the last
//! open item of the CFG-fidelity debt).
//!
//! A `try`/`catch` produces code with **no incoming branch**: the landing pad is
//! entered by the personality routine during unwinding, never by a `jmp` or a
//! fall-through. To a CFG built purely from decoded instructions such a block is
//! unreachable, and to the end-of-function heuristic it is invisible — which is
//! exactly the shape measured on `libQt6Core.so.6`: 29 functions whose reported
//! extent fell 12–17 bytes short, every one of them ending in
//! `call __stack_chk_fail; endbr64; …; jmp <cleanup>`.
//!
//! This module reads the tables that *do* encode it. On ELF that is DWARF CFI:
//! `.eh_frame` holds one **FDE** per function, whose augmentation may carry a
//! pointer to an **LSDA** (`.gcc_except_table`) — a call-site table mapping each
//! protected byte range to the landing pad an exception in it transfers to.
//!
//! Scope, deliberately: this recovers **where** control can go, not **what** is
//! caught. Type tables (`ttype`) and action records are located and skipped —
//! naming the caught C++ types is a readability follow-on, while the edges are
//! the correctness item. Sound over complete throughout: anything unparsable
//! yields no region rather than a guessed one, and the CFG is then exactly what
//! it was before.
//!
//! PE/MSVC (`.xdata` scope tables for `__C_specific_handler`, `FuncInfo` for
//! `__CxxFrameHandler`) is the sibling follow-on; the artifact shape here is
//! format-neutral so it can carry both.

use n0xis_contracts::Va;
use n0xis_sources::{ByteOrder, Isa, MemorySource};

/// One protected range and the landing pad it unwinds to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EhRegion {
    /// First byte covered by this call-site entry.
    pub try_start: Va,
    /// Exclusive end of the covered range.
    pub try_end: Va,
    /// Where the personality routine transfers control. Never 0 — an entry with
    /// no landing pad ("this range cannot be caught here") is dropped rather
    /// than reported as an edge to address zero.
    pub landing_pad: Va,
    /// Somewhere in the range the table says arguments are on the stack
    /// (`DW_CFA_GNU_args_size`), which the unwinder takes off before it enters the
    /// pad: the stack pointer there is not the one of the call.
    pub pushed_arguments: bool,
    pub entered: PadEntry,
}

/// What a landing pad is entered with. The convention says in which registers
/// ([`n0xis_arch::LandingPad`]), and the table by whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadEntry {
    /// By a personality routine of the Itanium C++ ABI, GCC's on Windows among them: the
    /// exception object and the selector.
    WithTheException,
    /// The block of an `__except`: the exception's code, which `__C_specific_handler` gives
    /// `RtlUnwindEx` for the result's register and which `GetExceptionCode()` reads there.
    WithTheCode,
    /// Called as a function with a frame of its own: a `catch` of MSVC's, a `__finally`.
    AsAFunction,
}

/// One function's exception information, as recovered from its FDE + LSDA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EhFunction {
    pub start: Va,
    /// Exclusive end, from the FDE's `pc_range` — an authoritative extent, like
    /// ELF `st_size` and unlike the end-of-function heuristic.
    pub end: Va,
    /// Code of this function that does not continue `[start, end)`: an x64
    /// unwind continuation placed elsewhere ([`n0xis_sources::UnwindFunction::detached`]).
    /// An FDE states none.
    pub detached: Vec<n0xis_sources::FunctionPart>,
    /// The table states a frame at the first instruction, before it has made one: no
    /// function begins so. The entry is a part of a function, placed apart from it and
    /// entered by a jump with that function's frame (GCC's `.cold`).
    pub begins_in_a_frame: bool,
    pub regions: Vec<EhRegion>,
}

/// `DW_EH_PE_omit` — the field is absent.
const DW_EH_PE_OMIT: u8 = 0xff;

/// The largest `.eh_frame` this will read in one go. A parsed length is never
/// used to size an allocation (see the machine's OOM rule); this bounds the one
/// deliberate whole-section read.
const MAX_EH_FRAME: usize = 64 * 1024 * 1024;
/// Bound on records walked, so a corrupt or adversarial section cannot spin.
const MAX_RECORDS: usize = 2_000_000;
/// Bound on call-site entries per function — a real one has a handful.
const MAX_CALLSITES: usize = 100_000;

/// The byte order of every PE table read here (`.pdata`, `.xdata`, a scope
/// table, a `FuncInfo`): PE/COFF is little-endian by its specification, so
/// the format states it and no image can say otherwise.
const PE_ORDER: ByteOrder = ByteOrder::Little;

/// An unsigned integer of up to eight bytes, in `order`. The one place this
/// module turns bytes into a number, so no field can be read in an order the
/// caller did not state.
fn word(b: &[u8], order: ByteOrder) -> u64 {
    match order {
        ByteOrder::Little => b.iter().rev().fold(0, |v, &x| (v << 8) | x as u64),
        ByteOrder::Big => b.iter().fold(0, |v, &x| (v << 8) | x as u64),
    }
}

/// A bounds-checked cursor over a byte slice, reading multi-byte fields in the
/// byte order it was built with. Every read returns `None` past the end, so a
/// truncated table stops rather than panics.
///
/// The order is a constructor argument with no default on purpose. This was a
/// little-endian cursor, and on a big-endian image every `.eh_frame` length
/// read as a byte-swapped number past the section's end: the walk stopped at
/// the first record and the image answered "no FDEs" — `ok: true`, empty —
/// exactly as a binary with no unwind table would.
#[derive(Clone)]
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
    order: ByteOrder,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8], order: ByteOrder) -> Self {
        Cur { b, p: 0, order }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    /// An unsigned `N`-byte field in the cursor's byte order.
    fn uint<const N: usize>(&mut self) -> Option<u64> {
        let b: [u8; N] = self.take(N)?.try_into().ok()?;
        Some(word(&b, self.order))
    }
    fn u16(&mut self) -> Option<u64> {
        self.uint::<2>()
    }
    fn u32(&mut self) -> Option<u64> {
        self.uint::<4>()
    }
    fn u64v(&mut self) -> Option<u64> {
        self.uint::<8>()
    }
    fn uleb(&mut self) -> Option<u64> {
        let (mut out, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                out |= ((b & 0x7f) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                return Some(out);
            }
            if shift > 70 {
                return None; // malformed
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let (mut out, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                out |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    out |= -1i64 << shift;
                }
                return Some(out);
            }
            if shift > 70 {
                return None;
            }
        }
    }

    /// Read a DWARF-encoded pointer. `here` is the runtime address of the field
    /// being read, which is what `DW_EH_PE_pcrel` is relative to.
    ///
    /// Returns `None` for an encoding this does not model rather than guessing a
    /// value — an unknown application (`datarel`, `aligned`, `indirect`) would
    /// otherwise produce a plausible-looking wrong address.
    fn encoded(&mut self, enc: u8, here: u64) -> Option<u64> {
        if enc == DW_EH_PE_OMIT {
            return None;
        }
        let raw: i64 = match enc & 0x0f {
            0x00 => self.u64v()? as i64, // absptr (64-bit)
            0x01 => self.uleb()? as i64,
            0x02 => self.u16()? as i64,
            0x03 => self.u32()? as i64,
            0x04 => self.u64v()? as i64,
            0x09 => self.sleb()?,
            0x0a => self.u16()? as i16 as i64,
            0x0b => self.u32()? as i32 as i64,
            0x0c => self.u64v()? as i64,
            _ => return None,
        };
        match enc & 0x70 {
            0x00 => Some(raw as u64),                    // absolute
            0x10 => Some(here.wrapping_add(raw as u64)), // pcrel
            _ => None,                                   // datarel/textrel/funcrel/aligned: not modeled
        }
    }
}

/// What a CIE tells its FDEs: how their `pc_begin` and LSDA pointers are encoded, and
/// the unit of their programs' steps.
#[derive(Clone, Copy)]
struct Cie {
    fde_enc: u8,
    lsda_enc: u8,
    has_z: bool,
    /// What an advance of the location is counted in.
    code_align: u64,
    /// Its functions are what a signal's handler returns to, in the frame the kernel made
    /// (augmentation `S`).
    signal: bool,
    /// The frame's address at the entry of every function ([`Row::cfa`]).
    cfa: Option<(u64, u64)>,
}

/// Parse a CIE. Only the fields that matter here are kept; the data alignment and where
/// its program says registers are kept are the unwinder's business.
fn parse_cie(content: &[u8], order: ByteOrder) -> Option<Cie> {
    let mut c = Cur::new(content, order);
    if c.u32()? != 0 {
        return None; // CIE id must be 0
    }
    let version = c.u8()?;
    if version != 1 && version != 3 && version != 4 {
        return None;
    }
    let mut aug = Vec::new();
    loop {
        let ch = c.u8()?;
        if ch == 0 {
            break;
        }
        aug.push(ch);
    }
    if version == 4 {
        let _address_size = c.u8()?;
        let _segment_size = c.u8()?;
    }
    let code_align = c.uleb()?;
    let _data_align = c.sleb()?;
    let _ra_reg = if version == 1 { c.u8()? as u64 } else { c.uleb()? };

    let has_z = aug.first() == Some(&b'z');
    let (mut fde_enc, mut lsda_enc) = (0x00u8, DW_EH_PE_OMIT);
    if has_z {
        let aug_len = c.uleb()? as usize;
        let aug_start = c.p;
        for &ch in &aug[1..] {
            match ch {
                b'R' => fde_enc = c.u8()?,
                b'L' => lsda_enc = c.u8()?,
                b'P' => {
                    let enc = c.u8()?;
                    // The personality pointer's value is irrelevant here, but it
                    // must be *consumed* or every following field misparses.
                    c.encoded(enc, 0)?;
                }
                _ => {}
            }
        }
        // Validate that the augmentation block is well-formed and inside the
        // record; the program begins after it.
        c.p = aug_start.checked_add(aug_len).filter(|e| *e <= content.len())?;
    }
    let cfa = row_at(&mut c, Row::default()).and_then(|row| row.cfa);
    Some(Cie { fde_enc, lsda_enc, has_z, code_align, signal: aug.contains(&b'S'), cfa })
}

/// The `[from, to)` ranges of a function where its unwind program, `c` at its first
/// byte, says arguments are on the stack for a call to take (`DW_CFA_GNU_args_size`).
/// The rest of the program is walked for its operands only. `None` where it does not
/// read to its end, and then nothing is known of any call's.
fn pushed_arguments(mut c: Cur, cie: Cie, start: u64, end: u64, field: impl Fn(usize) -> u64) -> Option<Vec<(u64, u64)>> {
    let (mut at, mut since, mut out) = (start, None, Vec::new());
    while c.p < c.b.len() {
        let op = c.u8()?;
        match (op >> 6, op) {
            (1, _) => at = at.wrapping_add(u64::from(op & 0x3f).wrapping_mul(cie.code_align)),
            (2, _) => _ = c.uleb()?,
            (3, _) => {}
            (_, 0x01) => at = c.encoded(cie.fde_enc, field(c.p))?,
            (_, 0x02) => at = at.wrapping_add(u64::from(c.u8()?).wrapping_mul(cie.code_align)),
            (_, 0x03) => at = at.wrapping_add(c.u16()?.wrapping_mul(cie.code_align)),
            (_, 0x04) => at = at.wrapping_add(c.u32()?.wrapping_mul(cie.code_align)),
            // A signed operand has the bytes of an unsigned one.
            (_, 0x05 | 0x09 | 0x0c | 0x11 | 0x12 | 0x14 | 0x15 | 0x2f) => _ = (c.uleb()?, c.uleb()?),
            (_, 0x06 | 0x07 | 0x08 | 0x0d | 0x0e | 0x13) => _ = c.uleb()?,
            (_, 0x0f) => _ = c.uleb().and_then(|n| c.take(n as usize))?,
            (_, 0x10 | 0x16) => _ = c.uleb().and_then(|_| c.uleb()).and_then(|n| c.take(n as usize))?,
            // `nop`, `remember_state`, `restore_state`, and the one of `0x2d` with no
            // operand on every target that has it.
            (_, 0x00 | 0x0a | 0x0b | 0x2d) => {}
            (_, 0x2e) => {
                let pushed = c.uleb()? != 0;
                match since {
                    Some(from) if !pushed => {
                        out.push((from, at));
                        since = None;
                    }
                    None if pushed => since = Some(at),
                    _ => {}
                }
            }
            _ => return None,
        }
    }
    out.extend(since.map(|from| (from, end)));
    Some(out)
}

/// What an unwind program states at one address, as far as a frame shows in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Row {
    /// The frame's address, as a register and an offset; `None` where an expression gives it.
    cfa: Option<(u64, u64)>,
    /// A register's value is in the frame.
    saves: bool,
}

/// `row` after the instructions, `c` at the first of them, that apply to one address: all
/// before one that goes on to a later address, which `c` is left at. `None` where one of
/// them is not known.
fn row_at(c: &mut Cur, mut row: Row) -> Option<Row> {
    while let Some(&op) = c.b.get(c.p) {
        if op >> 6 == 1 || matches!(op, 0x01..=0x04) {
            break;
        }
        c.p += 1;
        match (op >> 6, op) {
            (2, _) => (row.saves, _) = (true, c.uleb()?),
            (_, 0x05 | 0x11 | 0x14 | 0x15 | 0x2f) => (row.saves, _) = (true, (c.uleb()?, c.uleb()?)),
            (_, 0x10 | 0x16) => (row.saves, _) = (true, c.uleb().and_then(|_| c.uleb()).and_then(|n| c.take(n as usize))?),
            (_, 0x0c) => row.cfa = Some((c.uleb()?, c.uleb()?)),
            (_, 0x0d) => row.cfa = Some((c.uleb()?, row.cfa.unwrap_or_default().1)),
            (_, 0x0e) => row.cfa = Some((row.cfa.unwrap_or_default().0, c.uleb()?)),
            (_, 0x0f) => (row.cfa, _) = (None, c.uleb().and_then(|n| c.take(n as usize))?),
            (_, 0x06..=0x08 | 0x2e) => _ = c.uleb()?,
            (_, 0x09) => _ = (c.uleb()?, c.uleb()?),
            (3, _) | (_, 0x00 | 0x0a | 0x0b | 0x2d) => {}
            _ => return None,
        }
    }
    Some(row)
}

/// Whether an unwind program, `c` at its first byte, states a frame at the function's first
/// address already ([`EhFunction::begins_in_a_frame`]). GCC puts a `nop` before a part that
/// begins with a landing pad, for a pad at the very start would read as none, and states the
/// frame after it: `starts_with_nop` is asked where the program goes on by one byte.
fn begins_in_a_frame(mut c: Cur, cie: Cie, starts_with_nop: impl Fn() -> bool) -> bool {
    if cie.signal {
        return false;
    }
    let entry = Row { cfa: cie.cfa, saves: false };
    match row_at(&mut c, entry) {
        Some(row) if row == entry => {}
        row => return row.is_some(),
    }
    // `advance_loc` by one.
    if cie.code_align != 1 || c.u8() != Some(0x41) {
        return false;
    }
    row_at(&mut c, entry).is_some_and(|row| row != entry) && starts_with_nop()
}

/// One line of an LSDA's call-site table: a range of code, and where an exception out of it
/// goes, if anywhere.
struct CallSite {
    from: u64,
    to: u64,
    pad: Option<u64>,
}

/// The landing-pad regions of the GCC LSDA (`.gcc_except_table`) at `lsda_addr`, for a
/// function starting at `func_start`. A zero landing pad means "no handler here", not an
/// edge to address 0.
fn parse_lsda(src: &dyn MemorySource, lsda_addr: u64, func_start: u64, order: ByteOrder) -> Vec<EhRegion> {
    regions_of(&read_call_sites(src, lsda_addr, func_start, order).0)
}

fn regions_of(sites: &[CallSite]) -> Vec<EhRegion> {
    let region = |s: &CallSite| Some(EhRegion { try_start: Va(s.from), try_end: Va(s.to), landing_pad: Va(s.pad?), pushed_arguments: false, entered: PadEntry::WithTheException });
    sites.iter().filter_map(region).collect()
}

/// The call-site table of the LSDA at `lsda_addr`, and whether all of it was read. `order`
/// is the image's: the LSDA's fixed-size fields (a `udata4` call-site table, an absolute
/// `lpstart`) are in the same byte order as the FDE that points here.
fn read_call_sites(src: &dyn MemorySource, lsda_addr: u64, func_start: u64, order: ByteOrder) -> (Vec<CallSite>, bool) {
    // A generous fixed read: the call-site table of a real function is small,
    // and the size is NOT taken from the parsed header (OOM rule).
    let Ok(buf) = src.read(Va(lsda_addr), 64 * 1024) else { return (Vec::new(), false) };
    let mut c = Cur::new(&buf, order);
    let mut out = Vec::new();

    let Some(lp_enc) = c.u8() else { return (out, false) };
    // `DW_EH_PE_omit` means "landing pads are relative to the function start",
    // which is the overwhelmingly common case gcc/clang emit.
    let lp_start = if lp_enc == DW_EH_PE_OMIT {
        func_start
    } else {
        match c.encoded(lp_enc, lsda_addr + c.p as u64) {
            Some(v) => v,
            None => return (out, false),
        }
    };
    let Some(ttype_enc) = c.u8() else { return (out, false) };
    if ttype_enc != DW_EH_PE_OMIT && c.uleb().is_none() {
        return (out, false); // ttype table offset — located and skipped, see the module doc
    }
    let Some(cs_enc) = c.u8() else { return (out, false) };
    let Some(cs_len) = c.uleb() else { return (out, false) };

    let table_start = c.p;
    let Some(table_end) = table_start.checked_add(cs_len as usize) else { return (out, false) };
    if table_end > buf.len() {
        return (out, false); // truncated read: report nothing rather than half a table
    }
    let mut seen = 0usize;
    while c.p < table_end && seen < MAX_CALLSITES {
        seen += 1;
        let here = lsda_addr + c.p as u64;
        let Some(cs_start) = c.encoded(cs_enc, here) else { break };
        let Some(cs_range) = c.encoded(cs_enc, lsda_addr + c.p as u64) else { break };
        let Some(cs_lp) = c.encoded(cs_enc, lsda_addr + c.p as u64) else { break };
        let Some(_action) = c.uleb() else { break };
        let from = func_start.checked_add(cs_start);
        let pad = if cs_lp == 0 { Some(None) } else { lp_start.checked_add(cs_lp).map(Some) };
        let (Some(from), Some(to), Some(pad)) = (from, from.and_then(|s| s.checked_add(cs_range)), pad) else { break };
        out.push(CallSite { from, to, pad });
    }
    let whole = c.p == table_end;
    (out, whole)
}

/// Walk `.eh_frame` linearly and return every function that carries exception
/// information, with its protected ranges and landing pads.
///
/// `eh_frame` is `(section start VA, size)`. Linear rather than a binary search
/// through `.eh_frame_hdr` on purpose: one pass builds the whole-image map that
/// `analyze` wants, and it does not depend on `.eh_frame_hdr` being present.
///
/// Functions with an FDE but no LSDA are still returned (with no regions),
/// because the FDE's `pc_range` is itself an authoritative function extent —
/// useful on a stripped binary, where `st_size` is gone but `.eh_frame` remains.
///
/// `order` is the byte order the image states for its data
/// ([`n0xis_sources::ImageSource::byte_order`]): DWARF CFI is written in the
/// target's order, every length, CIE pointer and `sdata4` included. It is a
/// required argument rather than a default so no caller can leave it
/// unanswered — read in the wrong order, a big-endian `.eh_frame` yields no
/// records at all, and an empty list is indistinguishable from an image that
/// has none.
pub fn scan_eh_frame(src: &dyn MemorySource, eh_frame: (Va, u64), order: ByteOrder) -> Vec<EhFunction> {
    let (base, size) = (eh_frame.0.get(), eh_frame.1.min(MAX_EH_FRAME as u64) as usize);
    let Ok(sec) = src.read(Va(base), size) else { return Vec::new() };
    let mut out: Vec<EhFunction> = Vec::new();
    // CIEs are shared by many FDEs and are re-read by section offset.
    let mut cies: std::collections::HashMap<usize, Cie> = std::collections::HashMap::new();

    let mut off = 0usize;
    let mut records = 0usize;
    while off + 4 <= sec.len() && records < MAX_RECORDS {
        records += 1;
        let len32 = word(&sec[off..off + 4], order);
        if len32 == 0 {
            break; // terminator
        }
        // 64-bit DWARF length is not emitted by any toolchain we target; stop
        // rather than misparse the rest of the section as records.
        if len32 == 0xffff_ffff {
            break;
        }
        let content_start = off + 4;
        let Some(content_end) = content_start.checked_add(len32 as usize) else { break };
        if content_end > sec.len() {
            break;
        }
        let content = &sec[content_start..content_end];
        if content.len() < 4 {
            off = content_end;
            continue;
        }
        let id = word(&content[0..4], order);
        if id == 0 {
            if let Some(cie) = parse_cie(content, order) {
                cies.insert(off, cie);
            }
        } else if let Some(cie) = (content_start).checked_sub(id as usize).and_then(|o| cies.get(&o).copied()) {
            let mut c = Cur::new(content, order);
            let _ = c.u32();
            let pc_begin_field = base + (content_start + c.p) as u64;
            if let Some(pc_begin) = c.encoded(cie.fde_enc, pc_begin_field) {
                // `pc_range` is a length: the pcrel base never applies to it, so
                // read it with the encoding's *format* and an absolute base.
                if let Some(pc_range) = c.encoded(cie.fde_enc & 0x0f, 0) {
                    let mut lsda = None;
                    if cie.has_z && let Some(aug_len) = c.uleb() {
                        let aug_start = c.p;
                        if cie.lsda_enc != DW_EH_PE_OMIT {
                            lsda = c.encoded(cie.lsda_enc, base + (content_start + c.p) as u64);
                        }
                        c.p = aug_start.saturating_add(aug_len as usize);
                    }
                    let starts_with_nop = || src.read(Va(pc_begin), 1).is_ok_and(|b| b == [0x90]);
                    let begins_in_a_frame = begins_in_a_frame(c.clone(), cie, starts_with_nop);
                    let mut regions = lsda.map(|l| parse_lsda(src, l, pc_begin, order)).unwrap_or_default();
                    if !regions.is_empty() {
                        let pushed = pushed_arguments(c, cie, pc_begin, pc_begin.saturating_add(pc_range), |at| base + (content_start + at) as u64);
                        for r in &mut regions {
                            r.pushed_arguments = pushed.as_ref().is_none_or(|p| p.iter().any(|&(from, to)| r.try_start.0 < to && from < r.try_end.0));
                        }
                    }
                    out.push(EhFunction {
                        start: Va(pc_begin),
                        end: Va(pc_begin.saturating_add(pc_range)),
                        detached: Vec::new(),
                        begins_in_a_frame,
                        regions,
                    });
                }
            }
        }
        off = content_end;
    }
    out.sort_by_key(|f| f.start.get());
    out
}

/// Every landing-pad address in `functions`, as a flat sorted set — the shape
/// the CFG builder wants when it needs to know "is this block an EH entry?".
/// `UNW_FLAG_EHANDLER` — the unwind info is followed by an exception handler.
const UNW_FLAG_EHANDLER: u8 = 0x1;
/// `UNW_FLAG_UHANDLER` — …a termination handler. Either one means handler data
/// follows the unwind codes.
const UNW_FLAG_UHANDLER: u8 = 0x2;
/// `UNW_FLAG_CHAININFO` — the "handler" slot is another `RUNTIME_FUNCTION`
/// instead, so this entry carries no handler data of its own.
const UNW_FLAG_CHAININFO: u8 = 0x4;
/// Bound on `SCOPE_TABLE.Count`. A real `__try` nest is a handful; anything
/// larger is the surest sign this handler's data is not a scope table at all.
const MAX_SCOPES: u64 = 512;

/// **PE exception edges** — `.pdata` (`RUNTIME_FUNCTION`) + `.xdata`
/// (`UNWIND_INFO`), the Windows sibling of [`scan_eh_frame`].
///
/// Two things come out of it, and the first is worth having on its own: every
/// entry gives an **authoritative `[begin, end)`** for a function, the same kind
/// of ground truth ELF `st_size` and a DWARF FDE's `pc_range` give and the
/// end-of-function heuristic does not.
///
/// The second is the `__try`/`__except`/`__finally` edges. When `UNWIND_INFO`
/// carries a handler, the bytes after the unwind codes are handler-specific, and
/// **nothing in the format says which handler they belong to** — the handler
/// field is an RVA into a statically-linked CRT with no symbol on it. So the
/// data is not trusted on the strength of a name; it is *parsed as* a
/// `__C_specific_handler` `SCOPE_TABLE` and accepted only if **every** entry
/// validates: a sane count, `begin < end`, and each of the addresses either
/// zero, the reserved `1`, or inside an executable section. One bad entry
/// rejects the whole table. That is the same sound-over-complete rule the DWARF
/// side follows, applied where the format itself gives no discriminator.
///
/// SEH semantics decide which address is the edge: a `__try`/`__except` records
/// its filter in `HandlerAddress` and the `__except` body in `JumpTarget`, while
/// a `__finally` has no jump target and its routine *is* `HandlerAddress`.
///
/// **Not covered, and it is the larger half of a modern C++ image.** MSVC's
/// `__CxxFrameHandler4` stores a *compressed*, undocumented blob rather than the
/// classic `FuncInfo`; on a 371 250-function C++ target 89 790 handler payloads
/// are that format and are refused here rather than guessed at. The classic
/// `FuncInfo` (magic `0x19930520`–`0x19930522`) is recognized so it is never
/// mistaken for a scope table — its try-block map is a follow-on.
pub fn scan_pdata(src: &dyn MemorySource, image_base: Va, pdata: (Va, u64)) -> Vec<EhFunction> {
    let size = pdata.1.min(MAX_EH_FRAME as u64) as usize;
    let code = src.code_ranges();
    let is_code = |va: u64| code.iter().any(|(s, n)| va >= s.get() && va < s.get().saturating_add(*n));
    let isa = n0xis_sources::pe_isa(src, image_base);
    // One function per root entry, its continuations as parts
    // ([`n0xis_sources::read_unwind_table`]): a continuation carries no handler
    // data of its own, and it is no function.
    let Ok(table) = n0xis_sources::read_unwind_table(src, image_base, pdata.0, size, isa) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in table.functions.into_iter().take(MAX_RECORDS) {
        let (start, end, detached) = (f.start(), f.contiguous_end(), f.detached());
        let handler = pe_handler(src, image_base, u64::from(f.unwind_rva()));
        let mut regions = handler.map(|data| pe_regions(src, image_base, data, &is_code)).unwrap_or_default();
        // Attribute a protected range to the function whose bytes it covers.
        // MSVC compiles each `catch` into a **funclet** with its own `.pdata`
        // entry, and every one of them points at the *parent's* `FuncInfo` — so
        // without this filter the parent's try ranges are reported again under
        // each funclet, where they do not lie. Measured on a neutral C++ runtime
        // DLL: 199 of 360 ranges were outside the entry that named them. The
        // function's bytes are all of its parts, not its first entry's.
        let within = |lo: Va, hi: Va| (lo >= start && hi <= end) || detached.iter().any(|p| lo >= p.start && hi <= p.end);
        regions.retain(|r| within(r.try_start, r.try_end));
        if let Some(data) = handler.filter(|_| regions.is_empty()) {
            regions = gcc_regions(src, Va(image_base.get().saturating_add(data)), start, &within, &is_code);
        }
        let begins_in_a_frame = isa == Isa::X64 && pe_frame_from_the_first(src, image_base, u64::from(f.unwind_rva()));
        out.push(EhFunction { start, end, detached, begins_in_a_frame, regions });
    }
    out
}

/// Whether the `UNWIND_INFO` at `unwind_rva` states a frame and no instructions that make it:
/// a prologue of no bytes, and codes for it. (`UWOP_PUSH_MACHFRAME` first is what the
/// processor pushed for an interrupt's handler, which is a function.)
pub(crate) fn pe_frame_from_the_first(src: &dyn MemorySource, image_base: Va, unwind_rva: u64) -> bool {
    const PUSH_MACHFRAME: u8 = 10;
    let Ok(head) = src.read(Va(image_base.get().saturating_add(unwind_rva)), 6) else { return false };
    let &[ver_flags, prolog, count, _frame, _at, op] = head.as_slice() else { return false };
    matches!(ver_flags & 7, 1 | 2) && (ver_flags >> 3) & UNW_FLAG_CHAININFO == 0 && prolog == 0 && count > 0 && op & 0xf != PUSH_MACHFRAME
}

/// Where the private data of an `UNWIND_INFO`'s handler begins, as an RVA, if it has one.
fn pe_handler(src: &dyn MemorySource, image_base: Va, unwind_rva: u64) -> Option<u64> {
    let head = src.read(Va(image_base.get().saturating_add(unwind_rva)), 4).ok()?;
    let mut h = Cur::new(&head, PE_ORDER);
    let (ver_flags, _prolog, count, _frame) = (h.u8()?, h.u8()?, h.u8()?, h.u8()?);
    // Version 1 and 2 share this layout; anything else is not a shape we know.
    if !matches!(ver_flags & 7, 1 | 2) {
        return None;
    }
    let flags = ver_flags >> 3;
    if flags & UNW_FLAG_CHAININFO != 0 || flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0 {
        return None;
    }
    // Unwind codes are 2 bytes each and padded to an even count; the handler
    // RVA and then its private data follow.
    let codes = 2 * ((count as u64 + 1) & !1);
    unwind_rva.checked_add(4 + codes + 4)
}

/// The protected ranges of a function whose handler is GCC's (`__gxx_personality_seh0`, and
/// those of the other languages MinGW compiles, Rust among them): its data is an LSDA, in
/// place, the same table an ELF keeps in `.gcc_except_table`.
///
/// Nothing in it says what it is, so it is taken by evidence, as the scope table is: it is
/// read to its end, its ranges follow one another and lie in the function, and what they
/// lead to is code. A table with one entry that does not fit is none.
fn gcc_regions(src: &dyn MemorySource, lsda: Va, start: Va, within: &impl Fn(Va, Va) -> bool, is_code: &impl Fn(u64) -> bool) -> Vec<EhRegion> {
    let (sites, whole) = read_call_sites(src, lsda.get(), start.get(), PE_ORDER);
    let in_order = sites.windows(2).all(|w| w[0].to <= w[1].from);
    let fits = |s: &CallSite| s.from < s.to && within(Va(s.from), Va(s.to)) && s.pad.is_none_or(is_code);
    if whole && in_order && sites.iter().all(fits) { regions_of(&sites) } else { Vec::new() }
}

/// The protected ranges the handler's data at `data_rva` describes, where it is one of
/// MSVC's, or none.
fn pe_regions(src: &dyn MemorySource, image_base: Va, data_rva: u64, is_code: &impl Fn(u64) -> bool) -> Vec<EhRegion> {
    let va = |rva: u64| image_base.get().saturating_add(rva);
    let Ok(head) = src.read(Va(va(data_rva)), 4) else { return Vec::new() };
    let Some(first) = Cur::new(&head, PE_ORDER).u32() else { return Vec::new() };
    // For MSVC C++ EH the dword is not data — it is an **RVA to a `FuncInfo`**,
    // and reading it in place is how this first concluded the format was absent
    // from binaries full of it. Dereference before deciding.
    if let Ok(head) = src.read(Va(va(first)), 4)
        && head.len() == 4
        && matches!(word(&head[..4], PE_ORDER), 0x1993_0520..=0x1993_0522)
    {
        return cxx_regions(src, image_base, first, is_code);
    }
    if first == 0 || first > MAX_SCOPES {
        return Vec::new();
    }
    let n = first as usize;
    let Ok(body) = src.read(Va(va(data_rva.saturating_add(4))), n * 16) else { return Vec::new() };
    if body.len() < n * 16 {
        return Vec::new();
    }
    let mut c = Cur::new(&body, PE_ORDER);
    let mut regions = Vec::with_capacity(n.min(MAX_CALLSITES));
    for _ in 0..n {
        let (Some(b), Some(e), Some(handler), Some(jump)) = (c.u32(), c.u32(), c.u32(), c.u32()) else {
            return Vec::new();
        };
        if b >= e || !is_code(va(b)) || !is_code(va(e).saturating_sub(1)) {
            return Vec::new();
        }
        // `HandlerAddress` is a filter RVA, or the reserved 0/1 (`__finally`
        // and "continue search"); `JumpTarget` is 0 for a `__finally`.
        if handler > 1 && !is_code(va(handler)) {
            return Vec::new();
        }
        if jump != 0 && !is_code(va(jump)) {
            return Vec::new();
        }
        // The edge: the `__except` body, or the `__finally` routine.
        let (pad, entered) = if jump != 0 {
            (jump, PadEntry::WithTheCode)
        } else if handler > 1 {
            (handler, PadEntry::AsAFunction)
        } else {
            continue;
        };
        regions.push(EhRegion { try_start: Va(va(b)), try_end: Va(va(e)), landing_pad: Va(va(pad)), pushed_arguments: false, entered });
    }
    regions
}

/// Bounds on a `FuncInfo`'s tables. A real function has a handful of try
/// blocks; the IP-to-state map is one entry per state transition.
const MAX_TRY_BLOCKS: u64 = 4096;
const MAX_CATCHES: u64 = 1024;
const MAX_IP_STATES: u64 = 200_000;

/// The `try` ranges and `catch` entry points of an MSVC **C++** frame, from the
/// classic `FuncInfo` (magic `0x19930520`–`0x19930522`).
///
/// Unlike the SEH scope table, this format identifies itself: the magic is the
/// discriminator, so nothing here rests on guessing which handler the data
/// belongs to.
///
/// The shape is indirect in a way the SEH one is not. A `TryBlockMapEntry` does
/// not carry addresses — it carries a **state range** (`tryLow..=tryHigh`), and
/// the bytes those states cover are in a separate IP-to-state map. So the
/// protected range is reconstructed: walk the map in address order, keep the
/// runs whose state falls inside the try block, and pair each run with every
/// catch handler that block declares. Every address is required to be inside an
/// executable section, and any table that does not validate yields nothing.
fn cxx_regions(src: &dyn MemorySource, image_base: Va, info_rva: u64, is_code: &impl Fn(u64) -> bool) -> Vec<EhRegion> {
    let va = |rva: u64| image_base.get().saturating_add(rva);
    let Ok(head) = src.read(Va(va(info_rva)), 28) else { return Vec::new() };
    if head.len() < 28 {
        return Vec::new();
    }
    let mut h = Cur::new(&head, PE_ORDER);
    // magic, maxState, pUnwindMap, nTryBlocks, pTryBlockMap, nIPMapEntries,
    // pIPtoStateMap — the prefix is the same for all three magics; the fields
    // that differ between them come after and are not read.
    let (Some(_magic), Some(_max_state), Some(_unwind), Some(n_try), Some(try_map), Some(n_ip), Some(ip_map)) =
        (h.u32(), h.u32(), h.u32(), h.u32(), h.u32(), h.u32(), h.u32())
    else {
        return Vec::new();
    };
    if n_try == 0 || n_try > MAX_TRY_BLOCKS || n_ip == 0 || n_ip > MAX_IP_STATES {
        return Vec::new();
    }

    // The IP-to-state map, in address order: entry `i` covers `[ip_i, ip_i+1)`.
    let Ok(ips) = src.read(Va(va(ip_map)), (n_ip as usize) * 8) else { return Vec::new() };
    if ips.len() < (n_ip as usize) * 8 {
        return Vec::new();
    }
    let mut c = Cur::new(&ips, PE_ORDER);
    let mut states: Vec<(u64, i32)> = Vec::with_capacity(n_ip as usize);
    for _ in 0..n_ip {
        let (Some(ip), Some(st)) = (c.u32(), c.u32()) else { return Vec::new() };
        if !is_code(va(ip)) {
            return Vec::new();
        }
        states.push((ip, st as i32));
    }
    states.sort_by_key(|(ip, _)| *ip);

    let Ok(blocks) = src.read(Va(va(try_map)), (n_try as usize) * 20) else { return Vec::new() };
    if blocks.len() < (n_try as usize) * 20 {
        return Vec::new();
    }
    let mut t = Cur::new(&blocks, PE_ORDER);
    let mut out = Vec::new();
    for _ in 0..n_try {
        let (Some(low), Some(high), Some(_catch_high), Some(n_catch), Some(handlers)) =
            (t.u32(), t.u32(), t.u32(), t.u32(), t.u32())
        else {
            return Vec::new();
        };
        let (low, high) = (low as i32, high as i32);
        if low > high || n_catch == 0 || n_catch > MAX_CATCHES {
            return Vec::new();
        }
        // The catch entry points this block declares.
        let Ok(hs) = src.read(Va(va(handlers)), (n_catch as usize) * 20) else { return Vec::new() };
        if hs.len() < (n_catch as usize) * 20 {
            return Vec::new();
        }
        let mut hc = Cur::new(&hs, PE_ORDER);
        let mut pads = Vec::new();
        for _ in 0..n_catch {
            let (Some(_adj), Some(_ty), Some(_disp), Some(addr), Some(_frame)) = (hc.u32(), hc.u32(), hc.u32(), hc.u32(), hc.u32())
            else {
                return Vec::new();
            };
            if addr == 0 || !is_code(va(addr)) {
                return Vec::new();
            }
            pads.push(addr);
        }
        // The bytes those states cover, merged into contiguous runs.
        for (start, end) in state_runs(&states, low, high) {
            for &pad in &pads {
                out.push(EhRegion { try_start: Va(va(start)), try_end: Va(va(end)), landing_pad: Va(va(pad)), pushed_arguments: false, entered: PadEntry::AsAFunction });
            }
        }
    }
    out
}

/// The contiguous address runs whose IP-to-state entry falls inside
/// `low..=high`. `states` is sorted by address; entry `i` covers up to entry
/// `i+1`, and the last one is dropped rather than extended to a guessed end.
fn state_runs(states: &[(u64, i32)], low: i32, high: i32) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for w in states.windows(2) {
        let ((ip, st), (next, _)) = (w[0], w[1]);
        if st < low || st > high || next <= ip {
            continue;
        }
        match runs.last_mut() {
            Some(last) if last.1 == ip => last.1 = next,
            _ => runs.push((ip, next)),
        }
    }
    runs
}

pub fn landing_pads(functions: &[EhFunction]) -> std::collections::BTreeSet<u64> {
    functions.iter().flat_map(|f| f.regions.iter()).map(|r| r.landing_pad.get()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `MemorySource` over one flat buffer mapped at a base address.
    struct Flat {
        base: u64,
        bytes: Vec<u8>,
    }
    impl MemorySource for Flat {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, n0xis_sources::SourceError> {
            let off = va.get().checked_sub(self.base).ok_or(n0xis_sources::SourceError::Unmapped(va))? as usize;
            if off > self.bytes.len() {
                return Err(n0xis_sources::SourceError::Unmapped(va));
            }
            Ok(self.bytes[off..(off + len).min(self.bytes.len())].to_vec())
        }
        fn contains(&self, va: Va) -> bool {
            va.get() >= self.base && va.get() < self.base + self.bytes.len() as u64
        }
        fn label(&self) -> String {
            "flat".into()
        }
    }

    /// A `Flat` that also answers `code_ranges`, which the PE scan needs: every
    /// address a scope table names must land in executable memory, and that test
    /// is the only thing standing between a scope table and a lookalike.
    struct FlatCode {
        base: u64,
        bytes: Vec<u8>,
        code: (u64, u64),
    }
    impl MemorySource for FlatCode {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, n0xis_sources::SourceError> {
            let off = va.get().checked_sub(self.base).ok_or(n0xis_sources::SourceError::Unmapped(va))? as usize;
            if off > self.bytes.len() {
                return Err(n0xis_sources::SourceError::Unmapped(va));
            }
            Ok(self.bytes[off..(off + len).min(self.bytes.len())].to_vec())
        }
        fn contains(&self, va: Va) -> bool {
            va.get() >= self.base && va.get() < self.base + self.bytes.len() as u64
        }
        fn code_ranges(&self) -> Vec<(Va, u64)> {
            vec![(Va(self.code.0), self.code.1)]
        }
        fn label(&self) -> String {
            "flat-code".into()
        }
    }

    /// Lay out a PE-shaped image at base `0x1000`: `.text` at +0x100, a
    /// `.pdata` entry at +0x00 and an `UNWIND_INFO` at +0x40.
    ///
    /// `handler_first` is the first `u32` of the handler's private data — a
    /// scope count for `__C_specific_handler`, or a `FuncInfo` magic.
    fn pe_image(handler_first: u32, scopes: &[(u32, u32, u32, u32)]) -> FlatCode {
        const BASE: u64 = 0x1000;
        let mut b = vec![0u8; 0x400];
        let put = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        // RUNTIME_FUNCTION { begin, end, unwind } — all RVAs.
        put(&mut b, 0x00, 0x100);
        put(&mut b, 0x04, 0x180);
        put(&mut b, 0x08, 0x40);
        // UNWIND_INFO: version 1, UNW_FLAG_EHANDLER, 2 unwind codes.
        b[0x40] = 1 | (UNW_FLAG_EHANDLER << 3);
        b[0x41] = 0x08;
        b[0x42] = 2;
        b[0x43] = 0;
        // …4 bytes of codes, then the handler RVA and its private data.
        put(&mut b, 0x48, 0x300);
        put(&mut b, 0x4c, handler_first);
        for (i, (sb, se, h, j)) in scopes.iter().enumerate() {
            let o = 0x50 + 16 * i;
            put(&mut b, o, *sb);
            put(&mut b, o + 4, *se);
            put(&mut b, o + 8, *h);
            put(&mut b, o + 12, *j);
        }
        FlatCode { base: BASE, bytes: b, code: (BASE + 0x100, 0x300) }
    }

    #[test]
    fn a_pe_scope_table_becomes_protected_ranges_and_their_pads() {
        // One `__try`/`__except` (a filter plus a jump target) and one
        // `__finally` (no jump target — the routine itself is the pad).
        let img = pe_image(2, &[(0x110, 0x140, 0x200, 0x150), (0x150, 0x160, 0x220, 0)]);
        let fns = scan_pdata(&img, Va(0x1000), (Va(0x1000), 12));
        assert_eq!(fns.len(), 1);
        assert_eq!((fns[0].start, fns[0].end), (Va(0x1100), Va(0x1180)), "`.pdata` gives an authoritative extent");
        assert_eq!(
            fns[0].regions,
            vec![
                EhRegion { try_start: Va(0x1110), try_end: Va(0x1140), landing_pad: Va(0x1150), pushed_arguments: false, entered: PadEntry::WithTheCode },
                EhRegion { try_start: Va(0x1150), try_end: Va(0x1160), landing_pad: Va(0x1220), pushed_arguments: false, entered: PadEntry::AsAFunction },
            ]
        );
    }

    /// A PE-shaped image whose one function carries an MSVC C++ `FuncInfo`:
    /// handler data at +0x4c is an **RVA** to the `FuncInfo` at +0x100, one try
    /// block over states 0..=1 with one catch handler.
    fn pe_cxx_image() -> FlatCode {
        const BASE: u64 = 0x1000;
        let mut b = vec![0u8; 0x400];
        let put = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 0x00, 0x200); // RUNTIME_FUNCTION.begin
        put(&mut b, 0x04, 0x280); // .end
        put(&mut b, 0x08, 0x40); // .unwind
        b[0x40] = 1 | (UNW_FLAG_EHANDLER << 3);
        b[0x42] = 2; // two unwind codes
        put(&mut b, 0x48, 0x300); // handler RVA
        put(&mut b, 0x4c, 0x100); // handler data: an RVA to the FuncInfo
        // FuncInfo @0x100: magic, maxState, pUnwindMap, nTryBlocks,
        // pTryBlockMap, nIPMapEntries, pIPtoStateMap.
        put(&mut b, 0x100, 0x1993_0522);
        put(&mut b, 0x104, 2);
        put(&mut b, 0x108, 0);
        put(&mut b, 0x10c, 1);
        put(&mut b, 0x110, 0x140); // pTryBlockMap
        put(&mut b, 0x114, 3);
        put(&mut b, 0x118, 0x180); // pIPtoStateMap
        // TryBlockMapEntry @0x140: tryLow 0, tryHigh 1, catchHigh 2, 1 catch.
        put(&mut b, 0x140, 0);
        put(&mut b, 0x144, 1);
        put(&mut b, 0x148, 2);
        put(&mut b, 0x14c, 1);
        put(&mut b, 0x150, 0x160); // pHandlerArray
        // HandlerType @0x160: adjectives, pType, dispCatchObj, handler, dispFrame.
        put(&mut b, 0x160, 0);
        put(&mut b, 0x164, 0);
        put(&mut b, 0x168, 0);
        put(&mut b, 0x16c, 0x260); // the catch entry point
        put(&mut b, 0x170, 0);
        // IPtoStateMap @0x180: 0x210→state 0, 0x230→state 1, 0x250→state -1.
        put(&mut b, 0x180, 0x210);
        put(&mut b, 0x184, 0);
        put(&mut b, 0x188, 0x230);
        put(&mut b, 0x18c, 1);
        put(&mut b, 0x190, 0x250);
        put(&mut b, 0x194, u32::MAX); // state -1 — outside the try block
        FlatCode { base: BASE, bytes: b, code: (BASE + 0x200, 0x100) }
    }

    #[test]
    fn an_msvc_cxx_funcinfo_yields_the_try_range_and_its_catch_entry() {
        let fns = scan_pdata(&pe_cxx_image(), Va(0x1000), (Va(0x1000), 12));
        assert_eq!(fns.len(), 1);
        // States 0 and 1 are adjacent and both inside the block, so they merge
        // into one run [0x210, 0x250); state -1 ends it.
        assert_eq!(
            fns[0].regions,
            vec![EhRegion { try_start: Va(0x1210), try_end: Va(0x1250), landing_pad: Va(0x1260), pushed_arguments: false, entered: PadEntry::AsAFunction }],
            "the protected bytes come from the IP-to-state map, not from the try block itself"
        );
    }

    #[test]
    fn handler_data_that_is_not_a_scope_table_yields_nothing() {
        // The classic C++ `FuncInfo` magic sits exactly where a scope count
        // would: reading it as one would invent 0x19930520 regions.
        let img = pe_image(0x1993_0520, &[]);
        assert!(scan_pdata(&img, Va(0x1000), (Va(0x1000), 12))[0].regions.is_empty());

        // One entry pointing outside executable memory rejects the whole table,
        // rather than reporting the entries that happened to look right.
        let img = pe_image(2, &[(0x110, 0x140, 0x200, 0x150), (0x150, 0x160, 0x220, 0xdead)]);
        assert!(scan_pdata(&img, Va(0x1000), (Va(0x1000), 12))[0].regions.is_empty());

        // A count no real `__try` nest reaches is refused before it is walked.
        let img = pe_image(9999, &[]);
        assert!(scan_pdata(&img, Va(0x1000), (Va(0x1000), 12))[0].regions.is_empty());
    }

    fn uleb(v: u64) -> Vec<u8> {
        let (mut v, mut out) = (v, Vec::new());
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    /// Build a minimal but *real-shaped* `.eh_frame`: one CIE with the `zLR`
    /// augmentation gcc emits, one FDE pointing at an LSDA with two call-site
    /// entries — one with a landing pad, one without.
    fn fixture() -> (Flat, u64) {
        fixture_in(ByteOrder::Little)
    }

    /// [`fixture`], with every fixed-size field written in `order`.
    fn fixture_in(order: ByteOrder) -> (Flat, u64) {
        const BASE: u64 = 0x1000;
        const FUNC: u64 = 0x4000;
        let u32b = |v: u32| match order {
            ByteOrder::Little => v.to_le_bytes(),
            ByteOrder::Big => v.to_be_bytes(),
        };
        let u64b = |v: u64| match order {
            ByteOrder::Little => v.to_le_bytes(),
            ByteOrder::Big => v.to_be_bytes(),
        };
        let mut b: Vec<u8> = Vec::new();

        // --- CIE at offset 0 ---
        let mut cie = Vec::new();
        cie.extend_from_slice(&u32b(0)); // CIE id
        cie.push(1); // version
        cie.extend_from_slice(b"zLR\0"); // augmentation
        cie.extend(uleb(1)); // code align
        cie.push(0x78); // data align (sleb -8)
        cie.push(16); // ra reg
        // augmentation data: L enc, R enc
        let aug = vec![0x00u8 /* lsda: absptr */, 0x00u8 /* fde: absptr */];
        cie.extend(uleb(aug.len() as u64));
        cie.extend_from_slice(&aug);
        while cie.len() % 8 != 0 {
            cie.push(0); // DW_CFA_nop padding
        }
        b.extend_from_slice(&u32b(cie.len() as u32));
        b.extend_from_slice(&cie);

        // --- FDE at offset `fde_off` ---
        let fde_off = b.len();
        let lsda_addr = 0x8000u64;
        let mut fde = Vec::new();
        fde.extend_from_slice(&u32b((fde_off + 4) as u32)); // CIE ptr (backward distance)
        fde.extend_from_slice(&u64b(FUNC)); // pc_begin (absptr)
        fde.extend_from_slice(&u64b(0x100)); // pc_range
        let aug = u64b(lsda_addr);
        fde.extend(uleb(aug.len() as u64));
        fde.extend_from_slice(&aug);
        while fde.len() % 8 != 0 {
            fde.push(0);
        }
        b.extend_from_slice(&u32b(fde.len() as u32));
        b.extend_from_slice(&fde);
        b.extend_from_slice(&u32b(0)); // terminator
        let eh_len = b.len() as u64;

        // --- LSDA at 0x8000 (pad the buffer out to it) ---
        b.resize((lsda_addr - BASE) as usize, 0);
        let mut cs = Vec::new();
        // entry 1: [0x10, 0x20) -> pad at func+0xd0
        cs.extend(uleb(0x10));
        cs.extend(uleb(0x20));
        cs.extend(uleb(0xd0));
        cs.extend(uleb(0));
        // entry 2: [0x40, 0x10) -> NO landing pad
        cs.extend(uleb(0x40));
        cs.extend(uleb(0x10));
        cs.extend(uleb(0));
        cs.extend(uleb(0));
        let mut lsda = Vec::new();
        lsda.push(DW_EH_PE_OMIT); // lpstart omitted -> relative to func start
        lsda.push(DW_EH_PE_OMIT); // ttype omitted
        lsda.push(0x01); // call-site encoding: uleb128
        lsda.extend(uleb(cs.len() as u64));
        lsda.extend_from_slice(&cs);
        b.extend_from_slice(&lsda);

        (Flat { base: BASE, bytes: b }, eh_len)
    }

    #[test]
    fn recovers_the_landing_pad_and_skips_the_entry_without_one() {
        let (mem, eh_len) = fixture();
        let fns = scan_eh_frame(&mem, (Va(0x1000), eh_len), ByteOrder::Little);
        assert_eq!(fns.len(), 1, "one FDE, one function: {fns:?}");
        let f = &fns[0];
        assert_eq!(f.start, Va(0x4000));
        assert_eq!(f.end, Va(0x4100), "pc_range is an authoritative extent");
        assert_eq!(
            f.regions,
            vec![EhRegion { try_start: Va(0x4010), try_end: Va(0x4030), landing_pad: Va(0x40d0), pushed_arguments: false, entered: PadEntry::WithTheException }],
            "the cs_lp == 0 entry is not an edge to address zero"
        );
        assert_eq!(landing_pads(&fns).into_iter().collect::<Vec<_>>(), vec![0x40d0]);
    }

    /// Under a CIE that says `rsp + 8`, as every x86-64 function begins. A part placed apart
    /// begins with its function's frame: at its first byte, or past the `nop` gcc puts before
    /// a landing pad. A `push` is one byte long too, and makes the frame it is said to.
    #[test]
    fn a_frame_at_the_first_instruction_is_no_functions() {
        let cie = Cie { fde_enc: 0, lsda_enc: 0, has_z: true, code_align: 1, signal: false, cfa: Some((7, 8)) };
        let read = |program: &[u8], nop| begins_in_a_frame(Cur::new(program, ByteOrder::Little), cie, || nop);
        assert!(read(&[0x0e, 0x50, 0x83, 0x07, 0x41, 0x0e, 0x08], false), "def_cfa_offset 80; offset rbx");
        assert!(read(&[0x0c, 0x06, 0x10], false), "def_cfa rbp, 16");
        assert!(read(&[0x41, 0x0e, 0xf0, 0x06, 0x83, 0x07], true), "nop, and the frame");
        assert!(!read(&[0x41, 0x0e, 0x10, 0x86, 0x02], false), "push rbp");
        assert!(!read(&[0x44, 0x0e, 0x50], true), "sub rsp, 72");
        assert!(!read(&[0x0c, 0x07, 0x08, 0x44, 0x0e, 0x50], false), "the entry's own, said again");
        assert!(!read(&[], false));
        let of_the_kernel = Cie { signal: true, ..cie };
        assert!(!begins_in_a_frame(Cur::new(&[0x0e, 0x50], ByteOrder::Little), of_the_kernel, || false), "`__restore_rt`");
    }

    /// Where arguments are on the stack for a call: from the instruction the program says
    /// so at to the one where it says there are none. Written as gcc writes it (an advance
    /// of one byte, of a word, `args_size`, `def_cfa_offset`, `offset`).
    #[test]
    fn the_unwind_program_says_where_arguments_are_pushed() {
        let cie = Cie { fde_enc: 0, lsda_enc: 0, has_z: true, code_align: 1, signal: false, cfa: None };
        let read = |program: &[u8]| pushed_arguments(Cur::new(program, ByteOrder::Little), cie, 0x1000, 0x1100, |_| 0);
        assert_eq!(read(&[0x41, 0x0e, 0x10, 0x86, 0x02, 0x02, 0x20, 0x2e, 0x10, 0x48, 0x2e, 0x00, 0x00]), Some(vec![(0x1021, 0x1029)]));
        assert_eq!(read(&[0x44, 0x2e, 0x08, 0x44, 0x2e, 0x10]), Some(vec![(0x1004, 0x1100)]), "to the end of the function");
        assert_eq!(read(&[0x41, 0x0e, 0x10, 0x03, 0x00, 0x01, 0x0a, 0xc3, 0x0b]), Some(vec![]));
        assert_eq!(read(&[0x41, 0x3f, 0x2e, 0x00]), None, "an operation of no known length");
    }

    /// A truncated section must stop, not panic and not invent records.
    #[test]
    fn a_truncated_section_yields_what_it_can() {
        let (mem, eh_len) = fixture();
        for cut in [1u64, 4, 7, 12, 20, eh_len / 2] {
            let _ = scan_eh_frame(&mem, (Va(0x1000), cut), ByteOrder::Little);
        }
        // And a section that is entirely absent is simply no information.
        assert!(scan_eh_frame(&mem, (Va(0x1000), 0), ByteOrder::Little).is_empty());
    }

    /// A big-endian `.eh_frame` is read in the order the image states, and
    /// answers exactly what the same table written little-endian answers.
    ///
    /// The defect this pins: every field was read little-endian, so on a
    /// big-endian image the first length came out byte-swapped, past the
    /// section's end, and the scan returned no functions at all.
    #[test]
    fn a_big_endian_table_is_read_in_its_own_order() {
        let (le, le_len) = fixture_in(ByteOrder::Little);
        let (be, be_len) = fixture_in(ByteOrder::Big);
        let want = scan_eh_frame(&le, (Va(0x1000), le_len), ByteOrder::Little);
        assert_eq!(want.len(), 1, "the little-endian twin is the reference: {want:?}");
        assert_eq!(scan_eh_frame(&be, (Va(0x1000), be_len), ByteOrder::Big), want);
        // The fixture is not order-neutral, or the assertion above proves
        // nothing: read in the other order it yields no record.
        assert!(scan_eh_frame(&be, (Va(0x1000), be_len), ByteOrder::Little).is_empty());
    }

    /// An unmodeled pointer application (`datarel`) must yield nothing rather
    /// than a plausible-looking wrong address.
    #[test]
    fn an_unmodeled_encoding_is_refused_not_guessed() {
        let mut c = Cur::new(&[0x11, 0x22, 0x33, 0x44], ByteOrder::Little);
        assert_eq!(c.encoded(0x30 | 0x03, 0x1000), None, "datarel is not modeled");
        let mut c = Cur::new(&[0x11, 0x22, 0x33, 0x44], ByteOrder::Little);
        assert_eq!(c.encoded(0x10 | 0x0b, 0x1000), Some(0x1000 + 0x4433_2211));
        let mut c = Cur::new(&[0x11, 0x22, 0x33, 0x44], ByteOrder::Big);
        assert_eq!(c.encoded(0x10 | 0x0b, 0x1000), Some(0x1000 + 0x1122_3344), "sdata4 in the cursor's order");
    }

    /// `UNWIND_INFO` of a prologue of no bytes that has made a frame, and the ones that are
    /// a function's: a prologue with bytes, no codes, and what the processor pushed.
    #[test]
    fn a_prologue_of_no_bytes_makes_no_frame() {
        let read = |info: [u8; 6]| {
            let source = n0xis_sources::Snapshot::builder().region(Va(0x1000), info.to_vec()).build();
            pe_frame_from_the_first(&source, Va(0), 0x1000)
        };
        assert!(read([1, 0, 2, 0, 0, 0x62]), "UWOP_ALLOC_SMALL at 0");
        assert!(!read([1, 4, 1, 0, 4, 0x62]), "a prologue of four bytes");
        assert!(!read([1, 0, 0, 0, 0, 0]), "no frame");
        assert!(!read([1, 0, 1, 0, 0, 0x0a]), "UWOP_PUSH_MACHFRAME");
        assert!(!read([0x21, 0, 2, 0, 0, 0x62]), "a continuation of another entry");
    }
}
