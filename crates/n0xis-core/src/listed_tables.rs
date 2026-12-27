// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! A listing that knows the jump tables in the code it goes through.
//!
//! MSVC writes the table of a `switch` after its function's last instruction, in the
//! code section, and a linear listing read it as instructions: `add [rcx],al`, a branch
//! into the middle of a case, and then the head of the next function in the wrong step.
//! One image of 29 MB of code has 897 such tables, 63 282 bytes of them. The listing
//! prints a table the engine has read as what it is, one row an entry.
//!
//! What is printed so is held to what is known. A row is data where its table was read
//! and a guard of the index says how many entries there are; a table the engine refused
//! keeps its bytes as [`DecodePass`] prints them, with a remark where it begins.

use std::collections::BTreeMap;

use n0xis_arch::{DecodedInsn, IndexBound, ser_hex_bytes};
use n0xis_contracts::Va;
use serde::Serialize;

use crate::decode::listing;
use crate::switch::{Entries, TableBases, TableEnd};
use crate::xref::{IndexedDispatch, XrefIndex, decode_stretches, read_dispatch, with_words_after};
use crate::{CoreError, Ctx, DecodeInput, DecodePass, Pass, Shortfall};

/// How far before a listing a table that reaches into it can begin, and how far past it
/// the next one can: over the most a guarded read takes, 4096 entries of 8 bytes, or of 4
/// and as many 16-bit indexes.
const TABLE_REACH: u64 = 0x1_0000;

/// How many bytes of a table of indexes a row holds.
const INDEXES_A_ROW: u64 = 16;

/// A listing with the jump tables in it (`n0xis.decode.v1`, as [`DecodeOutput`] is: a
/// listing with no table in it is the same JSON).
///
/// [`DecodeOutput`]: crate::DecodeOutput
#[derive(Clone, Debug, Serialize)]
pub struct Listing {
    pub start: Va,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<u32>,
    /// The instructions among `insns`; the rows of data are not counted.
    pub count: usize,
    /// Of every row, the data's too.
    pub bytes_consumed: usize,
    /// In address order with nothing between two rows: instructions, and the rows whose
    /// `kind` is `data`.
    pub insns: Vec<ListingRow>,
    /// As [`DecodeOutput::short`](crate::DecodeOutput::short); a listing that is full of
    /// rows is not short of them, and says how many are data by `count`.
    #[serde(skip)]
    pub short: Option<Shortfall>,
}

/// One row, and what there is to say at its place.
#[derive(Clone, Debug, Serialize)]
pub struct ListingRow {
    #[serde(flatten)]
    pub is: ListedAs,
    /// Of a table that begins in this row and was refused, or whose read ended before it:
    /// which, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum ListedAs {
    Insn(DecodedInsn),
    Data(DataRow),
}

impl ListingRow {
    fn of(is: ListedAs) -> Self {
        ListingRow { is, note: None }
    }

    pub fn va(&self) -> Va {
        match &self.is {
            ListedAs::Insn(i) => i.va,
            ListedAs::Data(d) => d.va,
        }
    }

    pub fn len(&self) -> u32 {
        match &self.is {
            ListedAs::Insn(i) => i.len,
            ListedAs::Data(d) => d.len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_data(&self) -> bool {
        matches!(self.is, ListedAs::Data(_))
    }
}

/// Bytes that are no instruction, in the fields an instruction has, so that a reader who
/// prints `text` prints something true.
#[derive(Clone, Debug, Serialize)]
pub struct DataRow {
    pub va: Va,
    pub len: u32,
    #[serde(serialize_with = "ser_hex_bytes")]
    pub bytes: Vec<u8>,
    /// `db`, `dw`, `dd` or `dq`.
    pub mnemonic: &'static str,
    /// `dd 0x018303a5`: the word, little-endian as the processor reads it.
    pub text: String,
    kind: DataKind,
    /// Where the entry leads: on a whole entry some value of the index picks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<Va>,
    /// The table the bytes are of. Absent on the bytes before one that begin an
    /// instruction the table's start cuts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<TableOf>,
}

/// The `kind` of a [`DataRow`]: the one value no instruction has.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum DataKind {
    Data,
}

/// Which table a row is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TableOf {
    /// The jump that reads it; of several, the one whose guard lets the most through.
    pub jump: Va,
    /// The least value of the index the row is for: the one that picks the entry, or the
    /// one the row's first index is read with. Absent where no value reads the row (a word
    /// past what the guard lets through) and where the row is a part of an entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_value: Option<u64>,
}

/// The words of a stretch of one table.
#[derive(Clone, Debug)]
enum Words {
    /// Each names a target, with the least value of the index that picks it. `None`: a word
    /// of the table that no value does.
    Targets(Vec<Option<(u64, Va)>>),
    /// So many, each naming one of the targets for the value it is at.
    Indexes(u64),
}

/// Bytes one table takes.
#[derive(Clone, Debug)]
struct Span {
    jump: Va,
    start: u64,
    /// Bytes per word.
    unit: u64,
    words: Words,
}

impl Span {
    fn end(&self) -> u64 {
        let words = match &self.words {
            Words::Targets(t) => t.len() as u64,
            Words::Indexes(n) => *n,
        };
        self.start + words * self.unit
    }

    /// How many of its words the guard lets through.
    fn let_through(&self) -> usize {
        match &self.words {
            Words::Targets(t) => t.iter().flatten().count(),
            Words::Indexes(n) => *n as usize,
        }
    }

    /// The row at `at`, of the bytes from there on. `None` where they end inside it.
    fn row(&self, at: u64, bytes: &[u8]) -> Option<DataRow> {
        let into = at - self.start;
        let part = into % self.unit;
        let word = into / self.unit;
        let (len, first_value, target) = if part != 0 {
            (self.unit - part, None, None)
        } else {
            match &self.words {
                Words::Targets(t) => {
                    let picked = t.get(word as usize).copied().flatten();
                    (self.unit, picked.map(|p| p.0), picked.map(|p| p.1))
                }
                // Rows begin at the same addresses wherever a listing does.
                Words::Indexes(_) => ((INDEXES_A_ROW - into % INDEXES_A_ROW).min(self.end() - at), Some(word), None),
            }
        };
        let unit = if part != 0 { 1 } else { self.unit };
        let table = Some(TableOf { jump: self.jump, first_value });
        Some(DataRow { target, table, ..data_row(Va(at), bytes.get(..len as usize)?, unit) })
    }
}

/// `bytes` as a row of words of `unit` bytes.
fn data_row(va: Va, bytes: &[u8], unit: u64) -> DataRow {
    let mnemonic = match unit {
        2 => "dw",
        4 => "dd",
        8 => "dq",
        _ => "db",
    };
    let words: Vec<String> = bytes
        .chunks(unit as usize)
        .map(|w| format!("0x{:0width$x}", w.iter().rev().fold(0u64, |v, b| v << 8 | u64::from(*b)), width = 2 * w.len()))
        .collect();
    DataRow {
        va,
        len: bytes.len() as u32,
        bytes: bytes.to_vec(),
        mnemonic,
        text: format!("{mnemonic} {}", words.join(", ")),
        kind: DataKind::Data,
        target: None,
        table: None,
    }
}

/// What to say at a place of the listing.
#[derive(Clone, Debug)]
struct Remark {
    /// The bytes it is about, `[from, to)`, as far as they are known.
    from: u64,
    to: u64,
    text: String,
    /// Of a table refused: not said where another jump's read of it is what is printed.
    refused: bool,
}

/// The jump tables a listing goes by.
#[derive(Clone, Debug, Default)]
pub struct CodeTables {
    /// In address order, none in another.
    spans: Vec<Span>,
    remarks: Vec<Remark>,
}

/// Where [`CodeTables::of_function_near`] looked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearFunction {
    /// The function that holds the address, or the nearest that begins before it.
    pub start: Va,
    looked_in: Vec<(u64, u64)>,
}

impl NearFunction {
    /// Whether a jump table at `at` would have been found: `at` is in the function, in one
    /// of its tables, or between it and the next.
    pub fn covers(&self, at: Va) -> bool {
        self.looked_in.iter().any(|&(from, to)| (from..to).contains(&at.0))
    }
}

/// Whether a table at `table` can have bytes in `[from, to)`.
fn reaches(table: u64, from: Va, to: Va) -> bool {
    table < to.0 && table >= from.0.saturating_sub(TABLE_REACH)
}

impl CodeTables {
    /// Whether `idx` has a table that can have bytes in `[from, to)`: where it has not,
    /// [`Self::of_index`] has nothing to read, and the functions it checks a table against
    /// need not be asked for.
    pub fn any_near(idx: &XrefIndex, from: Va, to: Va) -> bool {
        idx.jumps.iter().filter_map(|j| j.dispatch.as_ref()?.table).any(|t| reaches(t, from, to))
    }

    /// The tables of the whole image that can have bytes in `[from, to)`, read against the
    /// functions `ctx` states and every table's base `idx` has, as the graph reads them.
    pub fn of_index(ctx: &Ctx, idx: &XrefIndex, from: Va, to: Va) -> Self {
        let near = from.0.saturating_sub(TABLE_REACH)..to.0.saturating_add(2 * TABLE_REACH);
        let tables = idx.jumps.iter().filter_map(|j| j.dispatch.as_ref()?.table).filter(|t| near.contains(t));
        let bases = TableBases::new(idx.edges.targets_in(near.clone()).iter().copied(), tables);
        Self::read(
            ctx,
            idx.jumps.iter().filter_map(|j| Some((Va(j.at), j.dispatch?))).filter(|(_, d)| d.table.is_some_and(|t| reaches(t, from, to))),
            &bases,
        )
    }

    /// The tables of the function that holds `at`, or of the nearest before it and the code
    /// between that and the next: for a listing where no index of the image is kept. `None`
    /// where the image states no such function.
    ///
    /// A table ends where this code names the next; the index would have every other base.
    pub fn of_function_near(ctx: &Ctx, at: Va) -> Option<(Self, NearFunction)> {
        let (start, stretches, gap) = match ctx.function_holding(at) {
            Some(f) => (f.start, f.stretches(), None),
            None => {
                let extents = ctx.functions?.extents;
                let before = extents[..extents.partition_point(|s| s.start.0 <= at.0)].iter().rev().find(|f| f.end.0 > f.start.0)?;
                // Further than a table of it can reach lies another module, or none.
                if at.0.saturating_sub(before.end.0) > TABLE_REACH && ctx.between_functions(at).is_none() {
                    return None;
                }
                (before.start, before.stretches(), ctx.between_functions(at))
            }
        };
        let mut looked_in: Vec<(u64, u64)> = Vec::new();
        let mut tables = CodeTables::default();
        let mut look = |tables: &mut CodeTables, stretches: &[(Va, Va)]| {
            looked_in.extend(stretches.iter().map(|&(s, e)| (s.0, e.0.min(s.0.saturating_add(crate::xref::FUNCTION_LOOKBACK)))));
            let code = decode_stretches(ctx, stretches).unwrap_or_default();
            // The code without its tables' bytes first, as the image's index has it: read as
            // code a word of a table names an address inside it (`jge` to 3 bytes past its
            // start), and the table is refused for reaching past the base of another.
            let crate::ir::Tabled { instrs, dispatches, .. } = crate::ir::read_tables(ctx, &code, Some(&TableBases::default()));
            let bases = TableBases::of_code(ctx, &instrs, dispatches.values().map(|d| &d.disp));
            let found = Self::read(ctx, dispatches.into_iter().map(|(at, d)| (Va(at), d.into())), &bases);
            looked_in.extend(found.spans.iter().map(|s| (s.start, s.end())));
            tables.remarks.extend(found.remarks);
            tables.take(found.spans);
        };
        look(&mut tables, &stretches);
        if let Some((from, to)) = gap {
            // From where the function's tables end, so that the code after them is in step.
            let after = tables.spans.iter().filter(|s| (from.0..to.0).contains(&s.start)).map(Span::end).max();
            look(&mut tables, &[(Va(after.unwrap_or(from.0)), to)]);
        }
        Some((tables, NearFunction { start, looked_in }))
    }

    /// Read the tables of `dispatches`, each with the jump it is of.
    fn read(ctx: &Ctx, dispatches: impl Iterator<Item = (Va, IndexedDispatch)>, bases: &TableBases) -> Self {
        let mut out = CodeTables::default();
        let mut spans = Vec::new();
        let starts = crate::switch::Starts::default();
        for (jump, dispatch) in dispatches {
            let Some(table) = dispatch.table else { continue };
            match spans_of(ctx, jump, &dispatch, bases, &starts) {
                Ok((read, stopped)) => {
                    out.remarks.extend(stopped);
                    spans.extend(read);
                }
                Err(why) => {
                    let to = with_words_after(ctx, &dispatch, jump, None).map_or(table + 1, |w| w.1);
                    let text = format!("the table of the jump at {jump} begins at {} and is not read: {why}", Va(table));
                    out.remarks.push(Remark { from: table, to, text, refused: true });
                }
            }
        }
        out.take(spans);
        out
    }

    /// Add `spans`, so that a byte stays in one: of two that begin at one address the one
    /// more of whose words are let through is kept (a dispatch the compiler wrote twice
    /// reads one table), and of two that only overlap the first, which is said at the second.
    fn take(&mut self, spans: Vec<Span>) {
        let mut by_start: BTreeMap<u64, Span> = BTreeMap::new();
        for span in self.spans.drain(..).chain(spans) {
            match by_start.get(&span.start) {
                Some(kept) if kept.let_through() >= span.let_through() => {}
                _ => {
                    by_start.insert(span.start, span);
                }
            }
        }
        for span in by_start.into_values() {
            // Words past a guard's count are a table's for want of anything else there.
            if let Some(before) = self.spans.last_mut()
                && before.let_through() == 0
                && let Words::Targets(words) = &mut before.words
            {
                words.truncate(((span.start - before.start) / before.unit) as usize);
            }
            match self.spans.last() {
                Some(before) if before.end() > span.start && span.let_through() == 0 => {}
                Some(before) if before.end() > span.start => {
                    let text = format!("the table of the jump at {} begins at {}, inside the table of the jump at {}", span.jump, Va(span.start), before.jump);
                    self.remarks.push(Remark { from: span.start, to: span.start + 1, text, refused: false });
                }
                _ => self.spans.push(span),
            }
        }
    }

    /// Put what there is to say on the rows it is about: at the first byte listed of what
    /// it is about.
    fn say_on(&self, rows: &mut [ListingRow]) {
        for remark in &self.remarks {
            if remark.refused && self.spans.iter().any(|s| (s.start..s.end()).contains(&remark.from)) {
                continue;
            }
            let Some(first) = rows.first().map(|r| r.va().0) else { return };
            let at = remark.from.max(first);
            if at >= remark.to {
                continue;
            }
            if let Some(row) = rows.iter_mut().find(|r| (r.va().0..r.va().0 + u64::from(r.len())).contains(&at)) {
                row.note = Some(match row.note.take() {
                    Some(said) => format!("{said}; {}", remark.text),
                    None => remark.text.clone(),
                });
            }
        }
    }
}

/// The bytes of one dispatch's table, and what to say after them where the read ended before
/// the guard's count. `Err`: why they are not said to be a table's.
fn spans_of(ctx: &Ctx, jump: Va, dispatch: &IndexedDispatch, bases: &TableBases, starts: &crate::switch::Starts) -> Result<(Vec<Span>, Option<Remark>), String> {
    let read = read_dispatch(ctx, jump, dispatch, bases, starts)?;
    let Some(IndexBound::Guard(largest)) = read.bound else {
        return Err(format!("no guard of the index says how many entries it has ({} read, {})", read.entries.len(), read.end.words()));
    };
    let first = read.entries.first().map_or(0, |e| e.0.0);
    let mut picked: Vec<Option<(u64, Va)>> = read.entries.iter().enumerate().map(|(i, e)| read.picks.is_none().then_some((i as u64, e.1))).collect();
    for (value, &entry) in read.picks.iter().flatten().enumerate() {
        if let Some(slot @ None) = picked.get_mut(entry) {
            *slot = Some((value as u64, read.entries[entry].1));
        }
    }
    let mut spans = vec![Span { jump, start: first, unit: read.entry_size, words: Words::Targets(picked) }];
    if let (Some(picks), Some(Entries::FromLabel { through: Some(indexes), .. })) = (&read.picks, dispatch.entries) {
        spans.push(Span { jump, start: indexes.table.0, unit: u64::from(indexes.entry_size), words: Words::Indexes(picks.len() as u64) });
    }
    let end = spans.iter().map(Span::end).max().unwrap_or(first);
    if read.end != TableEnd::Guard {
        let text = format!(
            "the table of the jump at {jump}, which begins at {}, ends here by its read, {} of the {} entries the guard lets through: {}",
            Va(first),
            read.entries.len(),
            u128::from(largest) + 1,
            read.end.words()
        );
        return Ok((spans, Some(Remark { from: end, to: end + 1, text, refused: false })));
    }
    // Words the compiler wrote past the guard's count, up to where another table begins.
    let to = with_words_after(ctx, dispatch, jump, Some((first, end))).map_or(end, |w| w.1).min(bases.after(end - 1).unwrap_or(u64::MAX));
    let past = to.saturating_sub(end) / read.entry_size;
    if past > 0 {
        spans.push(Span { jump, start: end, unit: read.entry_size, words: Words::Targets(vec![None; past as usize]) });
    }
    Ok((spans, None))
}

/// [`DecodePass`]'s listing with `tables` printed as the data they are.
///
/// `input.max_insns` bounds the rows, the data's among them: a table may have thousands of
/// entries, and the answer to "20 from here" is of the size asked. An instruction listed
/// outside the tables is the one [`DecodePass`] lists from the end of the table before it.
pub fn list_with_tables(ctx: &Ctx, input: DecodeInput, tables: &CodeTables) -> Result<Listing, CoreError> {
    let from = input.start.0;
    let to = from.saturating_add(input.max_bytes as u64);
    let within: Vec<&Span> = tables.spans.iter().filter(|s| s.end() > from && s.start < to).collect();
    let mut out = if within.is_empty() {
        let crate::DecodeOutput { start, function, count, bytes_consumed, insns, short } = DecodePass.run(ctx, input)?;
        let insns = insns.into_iter().map(|i| ListingRow::of(ListedAs::Insn(i))).collect();
        Listing { start, function, count, bytes_consumed, insns, short }
    } else {
        let bytes = ctx.source.read(input.start, input.max_bytes)?;
        let (rows, short) = rows_between(ctx, input, &bytes, &within);
        Listing {
            start: input.start,
            function: None,
            count: rows.iter().filter(|r| !r.is_data()).count(),
            bytes_consumed: rows.iter().map(|r| r.len() as usize).sum(),
            insns: rows,
            short,
        }
    };
    tables.say_on(&mut out.insns);
    Ok(out)
}

fn rows_between(ctx: &Ctx, input: DecodeInput, bytes: &[u8], spans: &[&Span]) -> (Vec<ListingRow>, Option<Shortfall>) {
    let max = input.max_insns;
    let mut rows: Vec<ListingRow> = Vec::new();
    let mut at = 0usize;
    // The instructions of `[at, to)`, as far as there is room for them.
    let code = |rows: &mut Vec<ListingRow>, at: &mut usize, to: usize, window: usize| {
        let stretch = DecodeInput { start: Va(input.start.0 + *at as u64), max_bytes: window, max_insns: max - rows.len() };
        let (insns, short) = listing(ctx, &bytes[*at..to], stretch, None, window);
        *at += insns.iter().map(|i| i.len as usize).sum::<usize>();
        rows.extend(insns.into_iter().map(|i| ListingRow::of(ListedAs::Insn(i))));
        short
    };
    for span in spans {
        let begins = span.start.saturating_sub(input.start.0) as usize;
        if begins >= bytes.len() {
            break;
        }
        if begins > at {
            let window = begins - at;
            code(&mut rows, &mut at, begins, window);
        }
        if rows.len() >= max {
            return (rows, None);
        }
        if begins > at {
            // An instruction read from here would run into the table.
            rows.push(ListingRow::of(ListedAs::Data(data_row(Va(input.start.0 + at as u64), &bytes[at..begins], 1))));
            at = begins;
        }
        while rows.len() < max && input.start.0 + (at as u64) < span.end() {
            let va = input.start.0 + at as u64;
            let Some(row) = span.row(va, &bytes[at..]) else { return (rows, Some(Shortfall::BytesEnd { at: Va(va) })) };
            at += row.len as usize;
            rows.push(ListingRow::of(ListedAs::Data(row)));
        }
    }
    if rows.len() >= max {
        return (rows, None);
    }
    let window = input.max_bytes - at;
    let short = code(&mut rows, &mut at, bytes.len(), window);
    (rows, short)
}

#[cfg(test)]
mod tests {
    use n0xis_arch::X64;
    use n0xis_sources::{Snapshot, StartCoverage};

    use super::*;
    use crate::StatedFunction;
    use crate::switch::planted_in_code::{image, stated};

    /// Where the three functions of [`image`] are, their tables with them.
    const FUNCTIONS: [(u64, u64); 3] = [(0x1000, 0x103c), (0x1040, 0x1085), (0x10c0, 0x10f8)];

    fn with<R>(snap: &Snapshot, functions: &[StatedFunction], work: impl FnOnce(&Ctx) -> R) -> R {
        let arch = X64::new();
        work(&Ctx::new(snap, &arch).with_stated_functions(functions, StartCoverage::Some))
    }

    fn by_index(snap: &Snapshot, from: u64, count: usize) -> Listing {
        with(snap, &stated(&FUNCTIONS), |ctx| {
            let input = DecodeInput::count(Va(from), count);
            let idx = crate::build_xref_index(ctx, &[(Va(0x1000), 0x100)]);
            let to = Va(from + input.max_bytes as u64);
            assert!(CodeTables::any_near(&idx, Va(from), to));
            list_with_tables(ctx, input, &CodeTables::of_index(ctx, &idx, Va(from), to)).unwrap()
        })
    }

    /// `(address, text, target, least value)` of the rows of data, all of one jump.
    fn data(listing: &Listing, jump: u64) -> Vec<(u64, String, Option<u64>, Option<u64>)> {
        let mut out = Vec::new();
        for row in &listing.insns {
            if let ListedAs::Data(d) = &row.is
                && d.table.is_some_and(|t| t.jump == Va(jump))
            {
                out.push((d.va.0, d.text.clone(), d.target.map(|t| t.0), d.table.and_then(|t| t.first_value)));
            }
        }
        out
    }

    fn entry(at: u64, text: &str, target: u64, value: u64) -> (u64, String, Option<u64>, Option<u64>) {
        (at, text.to_string(), Some(target), Some(value))
    }

    /// The tables as `planted_in_code` wrote them, and every byte of the image in one row:
    /// the instructions after each table are those `objdump` lists from its end.
    #[test]
    fn a_table_in_the_code_is_rows_of_data() {
        let all = by_index(&image(&[]), 0x1000, 400);
        assert_eq!(
            data(&all, 0x1018),
            [entry(0x102c, "dd 0x00000c1a", 0x101a, 0), entry(0x1030, "dd 0x00000c26", 0x1026, 1), entry(0x1034, "dd 0x00000c20", 0x1020, 2)]
        );
        // The bytes are 1, 2, 0, 2, 1: value 2 picks the first entry, 0 the second, 1 the third.
        assert_eq!(
            data(&all, 0x1062),
            [
                entry(0x1074, "dd 0x00000c64", 0x1064, 2),
                entry(0x1078, "dd 0x00000c6a", 0x106a, 0),
                entry(0x107c, "dd 0x00000c70", 0x1070, 1),
                (0x1080, "db 0x01, 0x02, 0x00, 0x02, 0x01".to_string(), None, Some(0)),
            ]
        );
        assert_eq!(data(&all, 0x10dd), [entry(0x10f0, "dd 0x00000cdf", 0x10df, 0), entry(0x10f4, "dd 0x00000ce6", 0x10e6, 1)]);
        let mut at = 0x1000;
        for row in &all.insns {
            assert_eq!((row.va().0, row.note.clone()), (at, None));
            at += u64::from(row.len());
        }
        assert_eq!((at, all.bytes_consumed), (0x1100, 0x100));
        assert_eq!(all.count, all.insns.len() - 9, "the rows of data are not counted");
        let text = |at: u64| all.insns.iter().find_map(|r| matches!(&r.is, ListedAs::Insn(i) if i.va.0 == at).then(|| serde_json::to_value(r).unwrap()["text"].clone()));
        assert_eq!(text(0x1038).unwrap(), "lea eax,[rsi+rsi*2]");
        assert_eq!(text(0x1085).unwrap(), "int3");
    }

    /// A reader of the JSON tells the two by `kind`, and an instruction's row is what it was.
    #[test]
    fn the_rows_say_which_they_are() {
        let rows = serde_json::to_value(by_index(&image(&[]), 0x102b, 2)).unwrap()["insns"].clone();
        assert_eq!(
            rows,
            serde_json::json!([
                { "va": "0x102b", "len": 1, "bytes": "c3", "mnemonic": "ret", "text": "ret", "kind": "ret" },
                { "va": "0x102c", "len": 4, "bytes": "1a 0c 00 00", "mnemonic": "dd", "text": "dd 0x00000c1a", "kind": "data",
                  "target": "0x101a", "table": { "jump": "0x1018", "first_value": 0 } },
            ])
        );
    }

    /// Asked from inside a word, its rest is a row of bytes that leads nowhere, and the
    /// rows after it are the table's.
    #[test]
    fn a_listing_that_starts_inside_an_entry_is_in_step_with_the_table() {
        let from = by_index(&image(&[]), 0x102e, 3);
        let rest = (0x102e, "db 0x00, 0x00".to_string(), None, None);
        assert_eq!(data(&from, 0x1018), [rest, entry(0x1030, "dd 0x00000c26", 0x1026, 1), entry(0x1034, "dd 0x00000c20", 0x1020, 2)]);
        assert_eq!((from.count, from.insns.len(), from.short), (0, 3, None), "the rows are held to what was asked");
    }

    /// A row of indexes ends at the same place wherever the listing begins.
    #[test]
    fn a_table_of_indexes_is_rows_of_sixteen() {
        let bytes: Vec<u8> = (0..40).collect();
        let span = |unit, words| Span { jump: Va(1), start: 0x2003, unit, words: Words::Indexes(words) };
        let rows = |span: &Span, from: u64| {
            let mut at = from;
            let mut out = Vec::new();
            while at < span.end() {
                let row = span.row(at, &bytes[(at - span.start) as usize..]).unwrap();
                out.push((at - span.start, row.len, row.mnemonic, row.table.unwrap().first_value));
                at += u64::from(row.len);
            }
            out
        };
        assert_eq!(rows(&span(1, 40), 0x2003), [(0, 16, "db", Some(0)), (16, 16, "db", Some(16)), (32, 8, "db", Some(32))]);
        assert_eq!(rows(&span(1, 40), 0x2008), [(5, 11, "db", Some(5)), (16, 16, "db", Some(16)), (32, 8, "db", Some(32))]);
        assert_eq!(rows(&span(2, 20), 0x2004), [(1, 1, "db", None), (2, 14, "dw", Some(1)), (16, 16, "dw", Some(8)), (32, 8, "dw", Some(16))]);
        assert_eq!(span(2, 20).row(0x2005, &[2, 3, 4, 5]).map(|r| r.text), None, "bytes that end inside the row");
    }

    /// With no guard the table is refused: the listing is the one there was, and says so
    /// at the table's first byte.
    #[test]
    fn a_refused_table_keeps_its_bytes_and_says_why() {
        let snap = image(&[(0x1003, &[0x90, 0x90])]);
        let got = by_index(&snap, 0x1000, 30);
        let plain = with(&snap, &[], |ctx| DecodePass.run(ctx, DecodeInput::count(Va(0x1000), 30)).unwrap());
        assert_eq!(got.count, plain.count);
        let noted: Vec<(u64, u64, &str)> = got.insns.iter().filter_map(|r| Some((r.va().0, r.va().0 + u64::from(r.len()), r.note.as_deref()?))).collect();
        let [(from, to, note)] = noted[..] else { panic!("one row says it: {noted:?}") };
        assert!((from..to).contains(&0x102c), "{from:#x}..{to:#x}");
        assert_eq!(
            note,
            "the table of the jump at 0x1018 begins at 0x102c and is not read: the entries are offsets from a label, and no guard of the index says how many there are"
        );
        for (row, was) in got.insns.iter().zip(&plain.insns) {
            let mut row = serde_json::to_value(row).unwrap();
            row.as_object_mut().unwrap().remove("note");
            assert_eq!(row, serde_json::to_value(was).unwrap());
        }
    }

    /// A word the compiler wrote past what the guard lets through (MSVC does) is the
    /// table's, and no value of the index leads by it.
    #[test]
    fn a_word_past_the_guard_leads_nowhere() {
        let got = by_index(&image(&[(0x1002, &[0x01])]), 0x102c, 4);
        let past = (0x1034, "dd 0x00000c20".to_string(), None, None);
        assert_eq!(data(&got, 0x1018), [entry(0x102c, "dd 0x00000c1a", 0x101a, 0), entry(0x1030, "dd 0x00000c26", 0x1026, 1), past]);
        assert_eq!(got.count, 1);
    }

    /// Bytes before a table that begin an instruction it would end are bytes: neither an
    /// instruction with the table's first word in it, nor any table's.
    #[test]
    fn an_instruction_does_not_run_into_a_table() {
        let got = by_index(&image(&[(0x1073, &[0x48])]), 0x1072, 3);
        let rows = serde_json::to_value(&got).unwrap()["insns"].clone();
        assert_eq!((&rows[0]["text"], &rows[2]["text"]), (&"ret".into(), &"dd 0x00000c64".into()));
        assert_eq!(rows[1], serde_json::json!({ "va": "0x1073", "len": 1, "bytes": "48", "mnemonic": "db", "text": "db 0x48", "kind": "data" }));
    }

    /// Without an index: the tables of the function that holds the address, or of the one
    /// before it, are the same rows, and what lies further on is not said to be looked at.
    #[test]
    fn the_function_near_the_address_is_asked_without_an_index() {
        let snap = image(&[]);
        // The unwind entry ends before the table: the address is in no function.
        let functions = stated(&[(0x1000, 0x102c), (0x1040, 0x1074), (0x10c0, 0x10f8)]);
        with(&snap, &functions, |ctx| {
            let input = DecodeInput::count(Va(0x102c), 5);
            let (tables, near) = CodeTables::of_function_near(ctx, input.start).unwrap();
            let got = list_with_tables(ctx, input, &tables).unwrap();
            assert_eq!(data(&got, 0x1018).len(), 3);
            assert_eq!(near.start, Va(0x1000));
            assert!(near.covers(Va(0x1000)) && near.covers(Va(0x103f)) && !near.covers(Va(0x1040)));
            assert!(CodeTables::of_function_near(ctx, Va(0xfff)).is_none());
        });
    }

    /// The first word of the table, read as code, is `jge` to its fourth byte: no other
    /// table's base for that. Its label is 0xe9d here, so the words begin 0x17d.
    #[test]
    fn a_table_is_not_refused_by_its_own_bytes() {
        let words = [0x7d, 1, 0, 0, 0x89, 1, 0, 0, 0x83, 1, 0, 0];
        let snap = image(&[(0x100a, &[0x8f, 0xfe, 0xff, 0xff]), (0x1011, &[0x8f, 1, 0, 0]), (0x102c, &words)]);
        with(&snap, &stated(&FUNCTIONS), |ctx| {
            let input = DecodeInput::count(Va(0x102c), 3);
            let got = list_with_tables(ctx, input, &CodeTables::of_function_near(ctx, input.start).unwrap().0).unwrap();
            assert_eq!(
                data(&got, 0x1018),
                [entry(0x102c, "dd 0x0000017d", 0x101a, 0), entry(0x1030, "dd 0x00000189", 0x1026, 1), entry(0x1034, "dd 0x00000183", 0x1020, 2)],
                "the table by the function alone"
            );
        });
    }

    /// Two dispatches of one table, as a compiler that copies a dispatch writes: the bytes
    /// are in one row, of the jump more values go through.
    #[test]
    fn one_table_of_two_jumps_is_listed_once() {
        let span = |jump, words: usize| Span { jump: Va(jump), start: 0x2000, unit: 4, words: Words::Targets((0..words).map(|i| Some((i as u64, Va(0x10)))).collect()) };
        let past = Span { start: 0x2008, words: Words::Targets(vec![None; 2]), ..span(1, 0) };
        let mut tables = CodeTables::default();
        tables.take(vec![span(1, 2), past, span(2, 3), Span { start: 0x2008, ..span(3, 4) }]);
        assert_eq!(tables.spans.iter().map(|s| (s.jump.0, s.start, s.end())).collect::<Vec<_>>(), [(2, 0x2000, 0x200c)]);
        assert_eq!(tables.remarks.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["the table of the jump at 0x3 begins at 0x2008, inside the table of the jump at 0x2"]);
    }
}
