// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Memory-side jump-table resolution — the edge static tools lack.
//!
//! The arch recognizes the *shape* of a switch dispatch ([`SwitchDispatch`])
//! but never reads memory. Here the core reads the jump table through the
//! [`MemorySource`](n0xis_sources::MemorySource) seam and turns it into
//! concrete case targets. Because the seam is source-agnostic, this resolves
//! tables from a **running process** exactly as from a file on disk — so an
//! indirect `switch` in a live process gets its edges filled in, which a
//! file-only disassembler cannot do (CONCEPT §5.1).

use n0xis_arch::{DecodedInsn, IndexBound, InsnKind, IndexTable, Label, Leaves, SwitchDispatch, SwitchKind, Widened};
use n0xis_contracts::Va;
use serde::{Deserialize, Serialize};

use crate::Ctx;
use crate::ir::ends_block;

/// Hard cap on resolved cases, even when a larger bound is recovered — a guard
/// against a misread bound blowing up into a huge table read.
const MAX_SWITCH_CASES: usize = 4096;
/// How many entries to probe when no upper bound was recovered; the walk also
/// stops early at the first entry that doesn't land in the address space.
const UNBOUNDED_PROBE_LIMIT: usize = 256;
/// Confidence attached to a memory-resolved switch-case edge — high, but below
/// the `1.0` of a directly-encoded branch, since a table read is best-effort.
pub const SWITCH_CASE_CONFIDENCE: f32 = 0.9;

/// A switch dispatch with its cases resolved from memory (`cases` empty when
/// the table base was unknown or unreadable). Embedded in the CFG artifact.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedSwitch {
    pub at: Va,
    /// `"mem-indexed"` or `"reg-rel32"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<Va>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_reg: Option<String>,
    pub scale: u32,
    /// The label the entries are offsets from, where that is not the table
    /// ([`SwitchDispatch::label`]); absent where they are pointers, or offsets
    /// from the table itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<Va>,
    /// The table of small indexes the code reads first ([`SwitchDispatch::through`]):
    /// `index_reg` and the guard are of the index it is read with, and so is a case's
    /// position in `cases`. Absent where the index picks the entry itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<IndexTable>,
    /// What held the read: the guard of the index, else the index's width, as
    /// [`n0xis_arch::Arch::index_guard`] read them; `None` where neither was read.
    /// One value, so a switch cannot carry a guard and a width at once. The JSON keeps
    /// the two keys it has always had a reader for: `bound`, the guard's, and `width`
    /// ([`index_keys`]).
    #[serde(flatten, with = "index_keys")]
    pub index: Option<IndexBound>,
    /// Bytes per table entry (pointer width for mem-indexed, 4 for rel32).
    pub entry_size: u32,
    /// Whether `cases` were actually read from memory.
    pub resolved: bool,
    /// Resolved case targets, one per value of the index: in table order, and in the
    /// order of the table of indexes where the dispatch reads one first.
    pub cases: Vec<Va>,
    /// Why the read of the table stopped where it did. `None` where nothing was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<TableEnd>,
    /// Why no case was read, in the words `xref from` answers the same jump with. `None`
    /// where they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// [`ResolvedSwitch::index`] as the JSON keys `bound` (a guard's) and `width`.
mod index_keys {
    use n0xis_arch::IndexBound;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Keys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u64>,
    }

    pub fn serialize<S: Serializer>(index: &Option<IndexBound>, s: S) -> Result<S::Ok, S::Error> {
        let keys = match *index {
            Some(IndexBound::Guard(n)) => Keys { bound: Some(n), width: None },
            Some(IndexBound::Width(n)) => Keys { bound: None, width: Some(n) },
            None => Keys { bound: None, width: None },
        };
        keys.serialize(s)
    }

    /// Both keys at once is no switch this writes, and is refused rather than one of
    /// them picked.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<IndexBound>, D::Error> {
        match Keys::deserialize(d)? {
            Keys { bound: Some(_), width: Some(_) } => Err(serde::de::Error::custom("a switch with both a guard's bound and a width")),
            Keys { bound: Some(n), width: None } => Ok(Some(IndexBound::Guard(n))),
            Keys { bound: None, width: Some(n) } => Ok(Some(IndexBound::Width(n))),
            Keys { bound: None, width: None } => Ok(None),
        }
    }
}

impl ResolvedSwitch {
    /// The largest index the guard of the index lets through, where one was read.
    pub fn bound(&self) -> Option<u64> {
        self.index.and_then(IndexBound::guard)
    }

    /// Whether [`Self::index_reg`] holds the number of an entry where the table is read.
    /// Where the read steps by anything but an entry's size it holds an offset in bytes,
    /// and what the code multiplied to get it was not found: the entries are known by
    /// their numbers, and no register is known to hold one.
    pub fn read_by_an_index(&self) -> bool {
        self.scale == self.entry_size
    }

    /// The bytes of this switch's table, `[start, end)`, the table of its indexes with
    /// it: data, wherever they lie.
    /// MSVC puts them in the code, after the function's last instruction and mostly
    /// inside the extent its unwind entry states.
    ///
    /// Only of a table read by its label, which is read whole or not at all: as many
    /// entries as a guard says, each checked to be an instruction of the function. A
    /// table walked to where something stopped it is not known well enough to say of
    /// the bytes under it that they are no code.
    pub fn table_bytes(&self) -> Option<(u64, u64)> {
        let (true, Some(table), Some(_)) = (self.resolved, self.table, self.label) else { return None };
        let end = match &self.through {
            // The two are one object, and `read_from_label` checked that they meet.
            Some(first) => first.table.0 + self.cases.len() as u64 * u64::from(first.entry_size),
            None => table.0 + self.cases.len() as u64 * u64::from(self.entry_size),
        };
        Some((table.0, end))
    }

    /// Where a guard was read and the read stopped before as many entries as it lets
    /// through: the guard's count and why the read stopped. The guard and the table
    /// disagree (an index masked to 8 values over a table of 7), and the read keeps
    /// the earlier stop. In the JSON: a `bound` with an `end` other than `guard`.
    pub fn short_of_its_guard(&self) -> Option<(u64, TableEnd)> {
        let guard = self.bound()?;
        let end = self.end?;
        (end != TableEnd::Guard && end != TableEnd::Limit && (self.cases.len() as u64) <= guard).then_some((guard.saturating_add(1), end))
    }

    /// What a body says above a switch whose cases no guard of the index bounds:
    /// the bound the read was held to and why it stopped. `None` for a guarded
    /// table, and for one not read, which says so in its own words.
    pub fn unguarded_note(&self) -> Option<String> {
        let end = self.end?;
        let held = match self.index {
            Some(IndexBound::Guard(_)) => return None,
            Some(IndexBound::Width(w)) => format!("the index's width ({} entries)", u128::from(w) + 1),
            None => format!("no bound but the read's own ({UNBOUNDED_PROBE_LIMIT} entries)"),
        };
        Some(format!("{UNGUARDED_TABLE}: held to {held}, {} read, {}", self.cases.len(), end.words()))
    }
}

/// What the label of one edge out of a switch dispatch says: the table indexes whose
/// entry leads there. The one reading of a table into case labels, for every style
/// that prints one: the `goto` style printed `case -> goto block_5;` with no value
/// beside the structured style's `case 0x0:` over the same table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseLabels {
    /// The table was not read (or no dispatch was matched to the jump): there are no
    /// values to say, and every edge would otherwise read as out of range.
    NotRead,
    /// No entry of the table leads to this edge's target: the out-of-range edge.
    Default,
    /// The indexes, in table order, whose entry is this edge's target. Several where
    /// cases share a body.
    Indexes(Vec<usize>),
}

/// The [`CaseLabels`] of the edge to `target` out of the dispatch `switch` resolved.
pub fn case_labels(switch: Option<&ResolvedSwitch>, target: Va) -> CaseLabels {
    let Some(w) = switch.filter(|w| w.resolved && !w.cases.is_empty()) else { return CaseLabels::NotRead };
    let indexes: Vec<usize> = w.cases.iter().enumerate().filter(|(_, va)| **va == target).map(|(i, _)| i).collect();
    if indexes.is_empty() { CaseLabels::Default } else { CaseLabels::Indexes(indexes) }
}

/// How a body's note on a table with no guard of its index begins
/// ([`ResolvedSwitch::unguarded_note`]); the count of marks in `quality` looks for it.
pub const UNGUARDED_TABLE: &str = "// no guard of the switch's index was read";

/// Why the read of a jump table stopped. The read stops at whichever comes first,
/// in this order: the guard's bound, else the index's width; the function's stated
/// end; the next table's base; the first entry that is not code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TableEnd {
    /// As many entries as the guard of the index lets through.
    Guard,
    /// As many as the index's width allows.
    Width,
    /// The read's own limit, with neither a guard nor a width to hold it
    /// ([`UNBOUNDED_PROBE_LIMIT`], or [`MAX_SWITCH_CASES`] above a larger bound).
    Limit,
    /// The next entry leads out of the function the image states the jump is in,
    /// its parts apart included.
    FunctionEnd,
    /// The next entry is where code takes another address, where another table
    /// may begin.
    NextTable,
    /// The next entry is not code.
    NotCode,
    /// The words end before the next entry: the image holds no more of them.
    Unreadable,
}

impl TableEnd {
    /// The reason, in the words a body's note says it.
    pub fn words(self) -> &'static str {
        match self {
            TableEnd::Guard => "as many as the guard lets through",
            TableEnd::Width => "as many as the width allows",
            TableEnd::Limit => "stopped at the read's own limit",
            TableEnd::FunctionEnd => "stopped where an entry leaves the function",
            TableEnd::NextTable => "stopped where the next table begins",
            TableEnd::NotCode => "stopped where an entry is not code",
            TableEnd::Unreadable => "stopped where the words end",
        }
    }
}

/// Every address code takes that a table may start at: where a table ends is
/// where the next begins. **One list per image**, the one `xref` builds from its
/// index of the whole image's code ([`TableBases::of_index`]); a graph takes it
/// through [`Ctx::table_bases`](crate::Ctx::table_bases). Taken from the function's
/// own code instead, a graph missed a table the next function names, and read on
/// into it: 15 tables on the five images read one or two entries past where `xref`
/// stopped, fd's ELF 19 for 18, rg's PE 11 for 9 with two into the middle of a `ud2`.
#[derive(Debug, Default)]
pub struct TableBases {
    sorted: Vec<u64>,
}

impl TableBases {
    /// From the addresses code names ([`crate::xref::addresses_named`]) and the
    /// tables of its dispatches, which a fixed image's `jmp [table+rax*8]` names in
    /// no other way.
    pub fn new(named: impl IntoIterator<Item = u64>, tables: impl IntoIterator<Item = u64>) -> Self {
        let mut sorted: Vec<u64> = named.into_iter().chain(tables).collect();
        sorted.sort_unstable();
        sorted.dedup();
        Self { sorted }
    }

    /// The image's: every address its index recorded code taking, and each jump's
    /// own table.
    pub(crate) fn of_index(idx: &crate::xref::XrefIndex) -> Self {
        let named = idx.edges.targets();
        let mut tables: Vec<u64> = idx.jumps.iter().filter_map(|j| j.dispatch.as_ref()?.table).collect();
        tables.sort_unstable();
        tables.dedup();
        // The addresses named are in order already, and are all but a few of the bases:
        // each table goes in between them, where none of them is it.
        let mut sorted = Vec::with_capacity(named.len() + tables.len());
        let mut rest = named;
        for table in tables {
            let (before, from) = rest.split_at(rest.partition_point(|&at| at < table));
            sorted.extend_from_slice(before);
            if from.first() != Some(&table) {
                sorted.push(table);
            }
            rest = from;
        }
        sorted.extend_from_slice(rest);
        Self { sorted }
    }

    /// The table bases one stretch of code states: what its instructions name, by
    /// the rule the xref index records them by, and the tables of `dispatches`. What
    /// a graph falls back to where no image's list is attached (a live process, a
    /// context built bare); it misses a table only other code names.
    pub fn of_code<'a>(ctx: &Ctx, insns: &[DecodedInsn], dispatches: impl IntoIterator<Item = &'a SwitchDispatch>) -> Self {
        let refs = crate::xref::CodeReferences::default();
        let mut scan = crate::xref::CodeScan::new(&refs);
        let named: Vec<u64> = insns.iter().flat_map(|ins| crate::xref::addresses_named(ctx, &mut scan, &ins.bare())).map(|v| v.0).collect();
        Self::new(named, dispatches.into_iter().filter_map(|d| d.table).map(|t| t.0))
    }

    /// The bases a graph reads its tables against: the image's where `ctx` has them,
    /// else those of its own code.
    pub fn for_graph<'a>(ctx: &Ctx, insns: &[DecodedInsn], dispatches: impl IntoIterator<Item = &'a SwitchDispatch>) -> std::sync::Arc<Self> {
        ctx.table_bases.and_then(|t| t.bases()).unwrap_or_else(|| std::sync::Arc::new(Self::of_code(ctx, insns, dispatches)))
    }

    pub fn after(&self, table: u64) -> Option<u64> {
        self.sorted.get(self.sorted.partition_point(|&b| b <= table)).copied()
    }
}

/// Where a context gets the image's [`TableBases`], built when a graph first meets
/// a table: the frontend's, from the `xref` index it keeps for the image.
pub trait TableBasesSource {
    /// `None` where the image's list cannot be had; a graph then takes its own code's.
    fn bases(&self) -> Option<std::sync::Arc<TableBases>>;
}

/// Read the jump table for `disp` through the source seam and resolve cases.
///
/// `insns` end at the dispatching jump. The bound is the guard of the index that
/// reaches the table, read from them ([`n0xis_arch::Arch::index_guard`]), and it is
/// the one bound: `ir build`'s, the `switch` a body prints and `ir explain`'s. It was
/// [`SwitchDispatch::bound`], the nearest comparison against any constant: on a
/// loop's dispatch that is a step limit of 99999 above a guard that compares memory,
/// and the graph read on past the table by it, two case edges to code no index
/// reaches. Where no guard is read the read stops as [`read_table`] says, and the
/// switch keeps why ([`ResolvedSwitch::end`]).
pub fn resolve_switch(ctx: &Ctx, insns: &[DecodedInsn], disp: &SwitchDispatch, bases: &TableBases) -> ResolvedSwitch {
    resolve(ctx, disp, ctx.arch.index_guard(insns, disp), bases, &Starts::default())
}

/// A dispatch as the code states it: what the architecture recognizes, and what holds
/// its index.
#[derive(Clone)]
pub(crate) struct Dispatch {
    pub disp: SwitchDispatch,
    pub index: Option<IndexBound>,
}

impl Dispatch {
    /// The dispatch of the indirect jump that `insns` end at. **The one recogniser**,
    /// the graph's and `xref`'s. `by_the_ways` is the same jump's among those of all its
    /// function's code ([`by_the_ways`]): asked for only where the code before the jump,
    /// as it lies, does not say every fact of a dispatch by a label.
    pub fn at(ctx: &Ctx, insns: &[DecodedInsn], block_start: usize, by_the_ways: impl FnOnce() -> Option<Self>) -> Option<Self> {
        let as_it_lies = Self::read(ctx, insns, block_start)?;
        if as_it_lies.disp.label.is_none() || as_it_lies.says_all() {
            return Some(as_it_lies);
        }
        Some(by_the_ways().unwrap_or(as_it_lies))
    }

    fn read(ctx: &Ctx, insns: &[DecodedInsn], block_start: usize) -> Option<Self> {
        let disp = ctx.arch.detect_switch_with_context(insns, block_start)?;
        let index = ctx.arch.index_guard(insns, &disp);
        Some(Dispatch { disp, index })
    }

    /// Whether the table, the label and a guard of the index are all known.
    fn says_all(&self) -> bool {
        self.disp.table.is_some() && self.disp.label.as_ref().is_some_and(|l| l.at.is_some()) && matches!(self.index, Some(IndexBound::Guard(_)))
    }

    /// Whether both say the same of the table: where it is, where the table of its
    /// indexes is, what its words are, and how many there are.
    fn agrees_with(&self, other: &Self) -> bool {
        let label = |d: &Self| d.disp.label.as_ref().and_then(|l| l.at);
        (self.disp.table, self.disp.through, label(self), self.index) == (other.disp.table, other.disp.through, label(other), other.index)
    }

    pub fn resolve(&self, ctx: &Ctx, bases: &TableBases, starts: &Starts) -> ResolvedSwitch {
        resolve(ctx, &self.disp, self.index, bases, starts)
    }
}

/// The dispatches of a function's code, all of it, by the address of the jump, with no
/// other table's base known: what [`Dispatch::at`] asks for one of.
pub(crate) fn by_the_ways(ctx: &Ctx, code: &[DecodedInsn]) -> std::collections::BTreeMap<u64, Dispatch> {
    crate::ir::read_tables(ctx, code, Some(&TableBases::default())).dispatches
}

/// Every dispatch of a function's code, by the address of its jump, and its table read
/// against `bases`, or the bases a graph reads with where there are none to give.
///
/// Most are read from the code before the jump as it lies. Two things a compiler does
/// leave a dispatch by a label without its facts there. One that lays blocks out by
/// how often they run puts the dispatch apart from its guard, `cmp eax, 57; jbe
/// dispatch`, behind blocks that have nothing to do with it: the `pop r14` of an
/// earlier exit is then the last instruction before the table to write the register
/// its base is in. And one that takes the image's base once, at the top of the
/// function, for everything the function reads by it, leaves a dispatch inside a loop
/// with nothing on the only way to it that sets the register.
///
/// Both are read by the ways through the function ([`Ways`]), and that has a circle in
/// it: where a table is not read, its cases are blocks nothing is known to go to, and
/// the way to the next dispatch may lead through one. In a loop around a `switch` it
/// leads through its own. So the tables are supposed first, each as the ways there are
/// say, and then the supposition is tested with every edge it makes: a register holds
/// an address at a jump only where **every** way back meets the `lea` of that address
/// first, and a way that ends elsewhere, at the function's start, at a block nothing is
/// known to go to (where an unwinder may come in), ends the claim. What fails is given
/// up, and the rest tested again without its edges, until all that is left holds by the
/// edges of what is left. No run of the function can then be the first to reach a
/// dispatch some other way, since all it passed before went by these edges.
///
/// Two things it takes as given, as the graph does: a jump through a register that has
/// not the shape of a dispatch leaves the function, and a call comes back with the
/// registers the convention keeps. A dispatch that stays unread may go anywhere in the
/// function, and the register must hold the same there.
pub(crate) fn dispatches_of(ctx: &Ctx, insns: &[DecodedInsn], bases: Option<&TableBases>) -> std::collections::BTreeMap<u64, (Dispatch, ResolvedSwitch)> {
    let mut found: Vec<(usize, Dispatch)> = Vec::new();
    let mut block_start = 0usize;
    for (idx, ins) in insns.iter().enumerate() {
        if ins.kind == InsnKind::Jump
            && ins.target.is_none()
            && let Some(d) = Dispatch::read(ctx, &insns[..=idx], block_start)
        {
            found.push((idx, d));
        }
        // A terminator ends the block, so the next instruction starts one —
        // the same rule `compute_leaders` follows.
        if ends_block(ins.kind) {
            block_start = idx + 1;
        }
    }
    if found.is_empty() {
        return std::collections::BTreeMap::new();
    }
    // Where each table ends is where another begins. The image's are the same whatever is
    // read here; the code's own, where there are no others, have its dispatches' in them.
    let images = if bases.is_none() { ctx.table_bases.and_then(|t| t.bases()) } else { None };
    let given = bases.or(images.as_deref());
    let starts = Starts::default();
    // Each dispatch's table, as last read: with `given`, only the `changed` again.
    let read = |found: &[(usize, Dispatch)], switches: &mut Vec<ResolvedSwitch>, changed: &[usize]| match given {
        Some(bases) if !switches.is_empty() => changed.iter().for_each(|&n| switches[n] = found[n].1.resolve(ctx, bases, &starts)),
        _ => {
            let own = given.is_none().then(|| TableBases::of_code(ctx, insns, found.iter().map(|(_, d)| &d.disp)));
            let bases = given.or(own.as_ref()).expect("one of the two");
            *switches = found.iter().map(|(_, d)| d.resolve(ctx, bases, &starts)).collect();
        }
    };
    let mut switches = Vec::new();
    read(&found, &mut switches, &[]);
    let mut supposed: Vec<(usize, Dispatch)> = Vec::new();
    // Again for as long as there is more to suppose: a dispatch is often in a case of
    // another, and until that one's table is read nothing is known to go to it.
    loop {
        let open: Vec<usize> = (0..found.len()).filter(|&n| found[n].1.disp.label.is_some() && !found[n].1.says_all()).collect();
        if open.is_empty() {
            break;
        }
        let ways = Ways::new(ctx, insns, found.iter().map(|f| f.0).zip(&switches));
        let more: Vec<(usize, Dispatch)> = open.into_iter().filter_map(|n| Some((n, ways.dispatch(found[n].0, false)?))).collect();
        if more.is_empty() {
            break;
        }
        let changed: Vec<usize> = more.iter().map(|m| m.0).collect();
        for (n, by_the_ways) in more {
            supposed.push((n, std::mem::replace(&mut found[n].1, by_the_ways)));
        }
        read(&found, &mut switches, &changed);
    }
    while !supposed.is_empty() {
        let ways = Ways::new(ctx, insns, found.iter().map(|f| f.0).zip(&switches));
        let before = supposed.len();
        let (holds, fails): (Vec<_>, Vec<_>) =
            supposed.into_iter().partition(|(n, _)| switches[*n].resolved && ways.dispatch(found[*n].0, true).is_some_and(|d| d.agrees_with(&found[*n].1)));
        supposed = holds;
        if supposed.len() == before {
            break;
        }
        let changed: Vec<usize> = fails.iter().map(|f| f.0).collect();
        for (n, as_it_lies) in fails {
            found[n].1 = as_it_lies;
        }
        read(&found, &mut switches, &changed);
    }
    found.into_iter().zip(switches).map(|((idx, d), s)| (insns[idx].va.0, (d, s))).collect()
}

/// The ways control takes through a function's code, back from where it arrives.
struct Ways<'a> {
    ctx: &'a Ctx<'a>,
    /// The whole function, since a way in it does not hold is not seen.
    insns: &'a [DecodedInsn],
    /// By where they go: the jumps, and the dispatches whose tables are read.
    from: std::collections::HashMap<Va, Vec<usize>>,
    /// The dispatches whose tables are not.
    unread: Vec<usize>,
    /// The bytes of the tables that are: what is decoded there goes nowhere.
    tables: Vec<(u64, u64)>,
}

impl<'a> Ways<'a> {
    /// `switches` are the dispatches of the code, by where their jumps are in it.
    fn new<'s>(ctx: &'a Ctx<'a>, insns: &'a [DecodedInsn], switches: impl Iterator<Item = (usize, &'s ResolvedSwitch)>) -> Self {
        let mut ways = Ways { ctx, insns, from: std::collections::HashMap::new(), unread: Vec::new(), tables: Vec::new() };
        let (mut read, mut unread) = (Vec::new(), Vec::new());
        for (jump, switch) in switches {
            ways.tables.extend(switch.table_bytes());
            if switch.resolved { read.push((jump, switch)) } else { unread.push(jump) }
        }
        ways.unread = unread.into_iter().filter(|&j| !ways.in_a_table(j)).collect();
        for (i, ins) in insns.iter().enumerate() {
            if let (InsnKind::Jump | InsnKind::CondJump, Some(t)) = (ins.kind, ins.target)
                && !ways.in_a_table(i)
            {
                ways.from.entry(t).or_default().push(i);
            }
        }
        for (jump, switch) in read {
            for case in &switch.cases {
                let into = ways.from.entry(*case).or_default();
                if into.last() != Some(&jump) {
                    into.push(jump);
                }
            }
        }
        ways
    }

    fn in_a_table(&self, i: usize) -> bool {
        let (from, to) = (self.insns[i].va.0, self.insns[i].va.0 + u64::from(self.insns[i].len));
        self.tables.iter().any(|t| from < t.1 && to > t.0)
    }

    /// The instructions control comes to `insns[i]` from.
    fn into(&self, i: usize) -> impl Iterator<Item = usize> {
        let falls = i.checked_sub(1).filter(|&p| {
            let before = &self.insns[p];
            before.va.0 + u64::from(before.len) == self.insns[i].va.0 && !matches!(before.kind, InsnKind::Jump | InsnKind::Ret | InsnKind::Int | InsnKind::Invalid) && !self.in_a_table(p)
        });
        falls.into_iter().chain(self.from.get(&self.insns[i].va).into_iter().flatten().copied())
    }

    /// The dispatch of the jump `insns[jump]`, where every fact of it is known: by the
    /// only way to it, and by what its registers hold where that way begins
    /// ([`Self::holds`], which `every` is for).
    fn dispatch(&self, jump: usize, every: bool) -> Option<Dispatch> {
        let (mut way, mut block_start) = self.only_way_to(jump);
        let head = *way.first()?;
        // A dispatch on the way went to the case the way goes on in: it is passed as any
        // jump is, and leaves the registers and what a guard before it said of them. The
        // way holds the jumps of read tables alone, so this is no jump out of the function.
        // MSVC writes a `switch` in a case of another over the same value with no guard of
        // its own.
        let mut i = 0;
        while i + 1 < way.len() {
            if self.insns[way[i]].kind == InsnKind::Jump && self.insns[way[i]].target.is_none() {
                way.remove(i);
                block_start -= usize::from(i < block_start);
            } else {
                i += 1;
            }
        }
        let mut way: Vec<DecodedInsn> = way.into_iter().map(|i| self.insns[i].clone()).collect();
        let found = Dispatch::read(self.ctx, &way, block_start)?;
        if found.says_all() {
            return Some(found);
        }
        let mut held = std::collections::BTreeSet::new();
        for reg in found.disp.base_reg.iter().chain(found.disp.label.as_ref().filter(|l| l.at.is_none()).map(|l| &l.reg)) {
            held.insert(self.holds(reg, head, every)?);
        }
        // As though the way began with the instructions that set them.
        let set_before = held.len();
        way.splice(0..0, held.into_iter().map(|i| self.insns[i].clone()));
        Dispatch::read(self.ctx, &way, block_start + set_before).filter(Dispatch::says_all)
    }

    /// The instructions control passes to reach `insns[jump]`, back from it for as long
    /// as there is one way in: a block nothing but one jump goes to, or nothing but the
    /// code before it. Ends at the jump; the second is where its own block begins in it.
    ///
    /// It stops at the first block with two ways in, so whatever it holds is passed
    /// every time, and the last to write a register on it is what the register holds.
    fn only_way_to(&self, jump: usize) -> (Vec<usize>, usize) {
        let mut way: Vec<usize> = vec![jump];
        let mut passed: std::collections::HashSet<usize> = std::iter::once(jump).collect();
        let mut block = None;
        let mut at = jump;
        // The first instruction of the function is entered from outside it.
        while at != 0 {
            let mut into = self.into(at);
            let (Some(previous), None) = (into.next(), into.next()) else { break };
            if ends_block(self.insns[previous].kind) && block.is_none() {
                block = Some(way.len());
            }
            if !passed.insert(previous) {
                break;
            }
            way.push(previous);
            at = previous;
        }
        way.reverse();
        let block_start = block.map_or(0, |after| way.len() - after);
        (way, block_start)
    }

    /// The instruction that puts into `reg` the address it holds wherever control
    /// comes to `insns[head]`: on each way back the first to write it puts that same
    /// address there. `None` where one does not, or a way leads back to the function's
    /// start with none.
    ///
    /// `every`: a block nothing is known to go to is come to from somewhere unknown, and
    /// a dispatch whose table is not read may go to any block. Without it both are left
    /// out, for a supposition that is tested after ([`dispatches_of`]).
    fn holds(&self, reg: &str, head: usize, every: bool) -> Option<usize> {
        let kept_by_a_call = self.ctx.arch.calling_convention(self.ctx.source.abi_name()).zip(self.ctx.arch.regs().by_name(reg)).is_some_and(|(c, r)| !c.volatile.contains(&r));
        let mut back = vec![head];
        if every {
            back.extend(&self.unread);
        }
        // `head` itself is not passed yet, nor is an unread jump: only what is before.
        let mut passed = vec![false; self.insns.len()];
        let mut set: Option<(usize, Va)> = None;
        while let Some(at) = back.pop() {
            if at == 0 {
                return None;
            }
            let mut into = self.into(at).peekable();
            if every && into.peek().is_none() {
                return None;
            }
            for i in into {
                if std::mem::replace(&mut passed[i], true) {
                    continue;
                }
                let insn = &self.insns[i];
                match self.ctx.arch.leaves_in(insn, reg) {
                    _ if insn.kind == InsnKind::Call && !kept_by_a_call => return None,
                    Leaves::AsItWas => back.push(i),
                    Leaves::Address(a) if set.is_none_or(|(_, was)| was == a) => set = set.or(Some((i, a))),
                    Leaves::Address(_) | Leaves::Other => return None,
                }
            }
        }
        set.map(|(i, _)| i)
    }
}

fn resolve(ctx: &Ctx, disp: &SwitchDispatch, index: Option<IndexBound>, bases: &TableBases, starts: &Starts) -> ResolvedSwitch {
    let mut out = ResolvedSwitch {
        at: disp.at,
        kind: disp.kind.as_str().to_string(),
        table: disp.table,
        index_reg: disp.index_reg.clone(),
        scale: disp.scale,
        label: disp.label.as_ref().and_then(|l| l.at),
        through: disp.through,
        index,
        // An architecture with no native pointer width (a WebAssembly module's)
        // recognizes no jump table — `detect_switch` is how it would, and it
        // lifts nothing — so it does not get here. Were it to, a table of
        // pointers has no width to be read with, and nothing is read: the switch
        // stays unresolved, with no entry size.
        entry_size: ctx.arch.pointer_size().map_or(0, |p| disp.kind.entry_size(p)),
        resolved: false,
        cases: Vec::new(),
        end: None,
        why: None,
    };
    // A base in a register is a runtime value: nothing to read statically.
    let read = disp.table.ok_or(NO_TABLE).and_then(|table| read_table(ctx, Entries::of(disp)?, table, disp.at, index, bases, starts));
    match read {
        Ok(read) => {
            out.cases = read.cases();
            out.resolved = true;
            out.end = Some(read.end);
        }
        Err(why) => out.why = Some(why.to_string()),
    }
    out
}

/// What the words of a jump's table are, and so how one becomes a target: one
/// answer for the graph's read and `xref`'s ([`read_table`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Entries {
    /// Native pointers: `jmp [table + rax*8]`.
    Pointers,
    /// Signed 32-bit offsets from the table's own address.
    FromTable,
    /// 32-bit offsets from a label apart from the table, widened as the load
    /// that read them widens ([`SwitchDispatch::label`]). `through`: the table of
    /// indexes that says which of them an index is ([`SwitchDispatch::through`]).
    FromLabel {
        label: Va,
        widened: Widened,
        #[serde(default)]
        through: Option<IndexTable>,
    },
}

/// Why a table is not read where its address is not known.
pub const NO_TABLE: &str = "the dispatch reads its table through a register no instruction before it sets to an address";
/// Why a label-relative dispatch has no entries to read: [`Entries::of`]'s refusal.
pub const NO_LABEL: &str = "the entries are offsets from a label, and the register added to them is not set by a `lea` before the jump";

impl Entries {
    /// What `disp`'s entries are. `Err` where they are offsets from a label no
    /// `lea` was read setting, which leaves no case known.
    pub fn of(disp: &SwitchDispatch) -> Result<Self, &'static str> {
        match (disp.kind, &disp.label) {
            (SwitchKind::MemIndexed, _) => Ok(Entries::Pointers),
            (SwitchKind::RegRel32, None) => Ok(Entries::FromTable),
            (SwitchKind::RegRel32, Some(Label { at: Some(label), widened, .. })) => Ok(Entries::FromLabel { label: *label, widened: *widened, through: disp.through }),
            (SwitchKind::RegRel32, Some(Label { at: None, .. })) => Err(NO_LABEL),
        }
    }

    /// Bytes per entry.
    fn size(self, pointer_size: u8) -> u64 {
        match self {
            Entries::Pointers => u64::from(SwitchKind::MemIndexed.entry_size(pointer_size)),
            Entries::FromTable | Entries::FromLabel { .. } => u64::from(SwitchKind::RegRel32.entry_size(pointer_size)),
        }
    }

    /// The address an entry is relative to, where it is relative.
    fn relative_to(self, table: Va) -> Option<Va> {
        match self {
            Entries::Pointers => None,
            Entries::FromTable => Some(table),
            Entries::FromLabel { label, .. } => Some(label),
        }
    }

    /// The target one entry names.
    fn target(self, table: Va, bytes: &[u8]) -> Option<Va> {
        match self {
            Entries::Pointers => {
                // Little-endian native pointer (entry_size == pointer width).
                let mut v: u64 = 0;
                for (i, b) in bytes.iter().enumerate() {
                    v |= (*b as u64) << (8 * i);
                }
                (v != 0).then_some(Va(v))
            }
            // Signed 32-bit offset from the table base.
            Entries::FromTable => Some(Va(table.0.wrapping_add(i64::from(i32::from_le_bytes(bytes.try_into().ok()?)) as u64))),
            Entries::FromLabel { label, widened, .. } => {
                let word: [u8; 4] = bytes.try_into().ok()?;
                let offset = match widened {
                    Widened::Signed => i64::from(i32::from_le_bytes(word)) as u64,
                    Widened::Unsigned => u64::from(u32::from_le_bytes(word)),
                };
                Some(Va(label.0.wrapping_add(offset)))
            }
        }
    }
}

/// A jump's table as read: its entries, each with the word it is in.
#[derive(Clone, Debug)]
pub struct TableRead {
    /// `(slot, target)` in table order.
    pub entries: Vec<(Va, Va)>,
    /// Where a table of indexes is read first: for each value of the index, which of
    /// `entries` it leads to.
    pub picks: Option<Vec<usize>>,
    /// What held the read, where anything did ([`Arch::index_guard`](n0xis_arch::Arch::index_guard)).
    pub bound: Option<IndexBound>,
    /// Why the read stopped.
    pub end: TableEnd,
    /// The address an entry is relative to.
    pub relative_to: Option<Va>,
    /// Bytes per entry.
    pub entry_size: u64,
}

impl TableRead {
    /// The target of each value of the index, from 0.
    pub fn cases(&self) -> Vec<Va> {
        match &self.picks {
            None => self.entries.iter().map(|e| e.1).collect(),
            // `read_from_label` read as many entries as the largest pick names.
            Some(picks) => picks.iter().filter_map(|&p| self.entries.get(p)).map(|e| e.1).collect(),
        }
    }

    /// Whether a guard of the index says how many entries there are.
    pub fn guarded(&self) -> bool {
        self.bound.and_then(IndexBound::guard).is_some()
    }
}

/// Why [`read_table`] read nothing where the first entry already stops it.
pub const FIRST_ENTRY_NOT_READ: &str = "the table's first entry is not code, or cannot be read";

/// Read the table at `table` of the jump at `at`. **The one reader**: the graph's
/// cases and `xref`'s are read by it. The read stops at whichever comes first:
///
/// 1. the guard's bound, when one is read;
/// 2. else the index's width (a byte widened with zeros: 256 entries);
/// 3. the end of the function the image states the jump is in, its parts apart
///    included: an entry that leads out of it ends the table;
/// 4. the next table's base (`bases`): the words after a table are often the next
///    table, whose entries are code too, and an index may be masked to more values
///    than its table has;
/// 5. the first entry that is not code;
///
/// and where none of them does, where the words the image holds end.
///
/// With neither 1 nor 2 the count is not known, and the walk is held to
/// [`UNBOUNDED_PROBE_LIMIT`] besides. `Err` where the first entry already stops it,
/// or the words cannot be read.
///
/// A table of offsets from a label is read whole or not at all
/// ([`read_from_label`]).
pub fn read_table(ctx: &Ctx, entries: Entries, table: Va, at: Va, bound: Option<IndexBound>, bases: &TableBases, starts: &Starts) -> Result<TableRead, &'static str> {
    if let Entries::FromLabel { .. } = entries {
        return read_from_label(ctx, entries, table, at, bound, bases, starts);
    }
    let pointer_size = ctx.arch.pointer_size().ok_or(FIRST_ENTRY_NOT_READ)?;
    let step = entries.size(pointer_size);
    let (held, by) = match bound {
        Some(b) if b.largest() < MAX_SWITCH_CASES as u64 => (b.largest() as usize + 1, if b.guard().is_some() { TableEnd::Guard } else { TableEnd::Width }),
        Some(_) => (MAX_SWITCH_CASES, TableEnd::Limit),
        None => (UNBOUNDED_PROBE_LIMIT, TableEnd::Limit),
    };
    let (count, mut end) = match bases.after(table.0).map(|next| (next.saturating_sub(table.0) / step) as usize) {
        Some(before_next) if before_next < held => (before_next, TableEnd::NextTable),
        _ => (held, by),
    };
    // A guard read from the bytes says more than a stated end: gcc moves a default
    // case into a `.cold` part, which a stripped ELF's unwind data states as a
    // function of its own, and Lua's guarded tables of 34 were cut to 4 there, a case
    // of the function itself among those lost. The next table and what is not code
    // stop a guarded read too; where one stops it short of its guard, the switch
    // says so ([`ResolvedSwitch::short_of_its_guard`]).
    let function = crate::xref::stated_function(ctx, at).filter(|_| !matches!(bound, Some(IndexBound::Guard(_))));
    let mut targets = Vec::new();
    let read = read_entries(ctx, entries, table, count).ok_or(FIRST_ENTRY_NOT_READ)?;
    if read.len() < count && read.last().is_none_or(Option::is_some) {
        end = TableEnd::Unreadable;
    }
    for target in read {
        let Some(target) = target else {
            end = TableEnd::NotCode;
            break;
        };
        if function.is_some_and(|f| !f.holds(target)) {
            end = TableEnd::FunctionEnd;
            break;
        }
        targets.push(target);
    }
    if targets.is_empty() {
        return Err(FIRST_ENTRY_NOT_READ);
    }
    let entries_read = targets.into_iter().enumerate().map(|(i, t)| (Va(table.0 + i as u64 * step), t)).collect();
    Ok(TableRead { entries: entries_read, picks: None, bound, end, relative_to: entries.relative_to(table), entry_size: step })
}

/// [`read_table`] for a table of offsets from a label ([`Entries::FromLabel`]):
/// as many entries as the guard of the index lets through, every one of them
/// where an instruction of the function the image states the jump is in starts,
/// or none.
///
/// Stricter than the table's own offsets are read, because the label is a second
/// address recovered from the code: an entry is only a case where both addresses
/// are right, and the one check that says so is outside them both, the extent the
/// image states and the instructions it holds. A table of the table's own offsets
/// is walked to where it stops; this one has no stop to walk to that is not a
/// guess, so the guard's count is the count, and an entry that is not a case
/// refuses the table rather than ending it.
fn read_from_label(ctx: &Ctx, entries: Entries, table: Va, at: Va, bound: Option<IndexBound>, bases: &TableBases, starts: &Starts) -> Result<TableRead, &'static str> {
    let Some(IndexBound::Guard(largest)) = bound else {
        return Err("the entries are offsets from a label, and no guard of the index says how many there are");
    };
    let indexes = usize::try_from(largest).ok().and_then(|n| n.checked_add(1)).filter(|&n| n <= MAX_SWITCH_CASES).ok_or("the guard of the index lets through more entries than a table is read for")?;
    let step = entries.size(ctx.arch.pointer_size().ok_or(FIRST_ENTRY_NOT_READ)?);
    let words = |at: Va, count: usize, size: u64| -> Result<Vec<u8>, &'static str> {
        if bases.after(at.0).is_some_and(|next| next.saturating_sub(at.0) / size < count as u64) {
            return Err("the guard of the index lets through more entries than there are before the next table");
        }
        let len = count * size as usize;
        ctx.source.read(at, len).ok().filter(|r| r.len() == len).ok_or("the words of the table cannot be read")
    };
    // With a table of indexes the guard says how many of those there are, and the
    // largest of them how many entries the table itself has.
    let picks = match entries {
        Entries::FromLabel { through: Some(first), .. } => {
            let raw = words(first.table, indexes, u64::from(first.entry_size))?;
            let picks: Vec<usize> = raw.chunks_exact(usize::from(first.entry_size)).map(|w| w.iter().rev().fold(0, |v, b| v << 8 | usize::from(*b))).collect();
            // The two tables are one object: the table ends where its indexes begin.
            // It holds on every one of the 573 pairs of one image whose guard a script of
            // its own read from another disassembler's text, and a guard read
            // wrong, which would take the bytes after the indexes for more of them,
            // breaks it.
            let entries = picks.iter().max().map_or(0, |m| m + 1) as u64;
            if table.0.checked_add(entries * step) != Some(first.table.0) {
                return Err("the table's entries do not end where the table of its indexes begins");
            }
            Some(picks)
        }
        _ => None,
    };
    let count = picks.as_ref().map_or(indexes, |p| p.iter().max().map_or(0, |m| m + 1));
    let function = CodeOf::jump(ctx, at).ok_or("the entries are offsets from a label, and no function the image states holds the jump to check them against")?;
    let raw = words(table, count, step)?;
    let targets: Vec<Va> = raw.chunks_exact(step as usize).map(|w| entries.target(table, w)).collect::<Option<_>>().ok_or(FIRST_ENTRY_NOT_READ)?;
    if targets.iter().any(|&t| !function.holds(t)) {
        return Err("an entry leads out of the function the image states the jump is in");
    }
    if !targets.iter().all(|&t| function.stretch_holding(t).is_some_and(|stretch| starts.has(ctx, stretch, t))) {
        return Err("an entry is not where an instruction of its function starts");
    }
    let entries_read = targets.into_iter().enumerate().map(|(i, t)| (Va(table.0 + i as u64 * step), t)).collect();
    Ok(TableRead { entries: entries_read, picks, bound, end: TableEnd::Guard, relative_to: entries.relative_to(table), entry_size: step })
}

/// The code a jump's cases must be in.
pub(crate) enum CodeOf<'a> {
    /// The function the image states the jump is in, its parts apart included.
    Function(&'a crate::StatedFunction),
    /// The code between two functions the image states, which holds the jump: a
    /// function that calls nothing and saves nothing has no unwind entry on x64, and
    /// an image states no more of it than what lies around it. `at` is the jump.
    Between { from: Va, at: Va, to: Va },
}

impl<'a> CodeOf<'a> {
    pub(crate) fn jump(ctx: &Ctx<'a>, at: Va) -> Option<Self> {
        match crate::xref::stated_function(ctx, at) {
            Some(f) => Some(CodeOf::Function(f)),
            None => ctx.between_functions(at).map(|(from, to)| CodeOf::Between { from, at, to }),
        }
    }

    pub(crate) fn holds(&self, va: Va) -> bool {
        match self {
            CodeOf::Function(f) => f.holds(va),
            CodeOf::Between { from, to, .. } => (*from..*to).contains(&va),
        }
    }

    /// The stretch of it that holds `va`, from an address an instruction is known to
    /// start at. Between functions one is known at the jump, and what lies before the
    /// jump may be another function and its table: read from the end of the function
    /// before, that is in step again long before the jump, or the case is refused.
    fn stretch_holding(&self, va: Va) -> Option<(Va, Va)> {
        match *self {
            CodeOf::Function(f) => f.range_holding(va),
            CodeOf::Between { from, at, to } if (from..to).contains(&va) => Some(if va >= at { (at, to) } else { (from, at) }),
            CodeOf::Between { .. } => None,
        }
    }
}

/// Where the instructions of the code last asked about start. Every entry of a table of
/// offsets from a label has to be one ([`read_from_label`]), and a parser or a message
/// handler has such tables by the hundred: with a decode of the function for each of them,
/// what the tables of one function cost grew with the square of its length.
///
/// For the tables of **one image**, whose code does not change while they are read.
#[derive(Default)]
pub struct Starts(std::cell::RefCell<std::collections::BTreeMap<(Va, Va), Vec<u64>>>);

impl Starts {
    /// Stretches kept. The readers go function by function, in address order, and few
    /// functions have more parts than this.
    const KEPT: usize = 8;

    /// Whether an instruction starts at `va`, decoding `stretch`, which holds it, from its start.
    fn has(&self, ctx: &Ctx, stretch: (Va, Va), va: Va) -> bool {
        let mut kept = self.0.borrow_mut();
        if kept.len() >= Self::KEPT && !kept.contains_key(&stretch) {
            kept.clear();
        }
        let starts = kept.entry(stretch).or_insert_with(|| {
            let (start, end) = stretch;
            let mut starts = Vec::new();
            if let Ok(bytes) = ctx.source.read(start, end.0.saturating_sub(start.0) as usize) {
                ctx.arch.visit_range(&bytes, start, &mut |i| {
                    starts.push(i.va.0);
                    std::ops::ControlFlow::Continue(())
                });
            }
            starts
        });
        starts.binary_search(&va.0).is_ok()
    }
}

/// The entries of a table, in order, up to `count`: each its target where that is
/// code, `None` from the first that is not, after which nothing is read. Fewer
/// than `count`, all code, where the words end first. `None` where none can be read.
fn read_entries(ctx: &Ctx, entries: Entries, table: Va, count: usize) -> Option<Vec<Option<Va>>> {
    let step = entries.size(ctx.arch.pointer_size()?) as usize;
    let raw = ctx.source.read(table, count.saturating_mul(step)).ok()?;
    // Prefer the executable ranges as the "is this code?" gate; fall back to
    // mere mapped-ness when the source can't report a code extent.
    //
    // **All** of them, not just `.text`: an IL2CPP image keeps its
    // transpiled C# in a second executable section, so gating on `.text` alone
    // rejected every jump table in 89% of the binary — switch recovery quietly
    // giving up on the bulk of the code, reported as "unresolved".
    let code = ctx.source.code_ranges();
    let mut out = Vec::new();
    for chunk in raw.chunks_exact(step) {
        let target = entries.target(table, chunk).filter(|&t| is_code(ctx, &code, t));
        out.push(target);
        if target.is_none() {
            break;
        }
    }
    Some(out)
}

/// Does `target` land in executable code? Uses the source's code extent when
/// known (rejects data addresses like the table itself), else falls back to
/// plain mapped-ness.
fn is_code(ctx: &Ctx, code: &[(Va, u64)], target: Va) -> bool {
    if code.is_empty() {
        return ctx.source.contains(target);
    }
    code.iter().any(|(base, size)| target.0 >= base.0 && target.0 < base.0.saturating_add(*size))
}

/// Three functions with their jump tables in the code after them, as MSVC lays them
/// out, for the tests of every reader of a table. The base their entries are offsets
/// from is 0x400, where nothing is mapped: it is added, never read. Assembled with
/// `as`, and listed as `objdump -d -M intel` reads the bytes.
#[cfg(test)]
pub(crate) mod planted_in_code {
    use n0xis_contracts::Va;
    use n0xis_sources::Snapshot;

    use crate::StatedFunction;
    use crate::origin::StatedBy;

    /// One table, and code of the function after it. The jump is at 0x1018.
    pub const ONE: [u8; 0x3c] = [
        0x83, 0xf9, 0x02, // 1000: cmp ecx,0x2
        0x77, 0x33, // 1003: ja 1038
        0x89, 0xc8, // 1005: mov eax,ecx
        0x48, 0x8d, 0x15, 0xf2, 0xf3, 0xff, 0xff, // 1007: lea rdx,[rip+..]  # 0x400
        0x8b, 0x8c, 0x82, 0x2c, 0x0c, 0x00, 0x00, // 100e: mov ecx,DWORD PTR [rdx+rax*4+0xc2c]
        0x48, 0x01, 0xd1, // 1015: add rcx,rdx
        0xff, 0xe1, // 1018: jmp rcx
        0xb8, 0x01, 0x00, 0x00, 0x00, // 101a: mov eax,0x1
        0xc3, // 101f: ret
        0xb8, 0x02, 0x00, 0x00, 0x00, // 1020: mov eax,0x2
        0xc3, // 1025: ret
        0xb8, 0x03, 0x00, 0x00, 0x00, // 1026: mov eax,0x3
        0xc3, // 102b: ret
        // 102c: the table, of offsets from 0x400: 0x101a, 0x1026, 0x1020
        0x1a, 0x0c, 0x00, 0x00, 0x26, 0x0c, 0x00, 0x00, 0x20, 0x0c, 0x00, 0x00,
        0x8d, 0x04, 0x76, // 1038: lea eax,[rsi+rsi*2]
        0xc3, // 103b: ret
    ];
    /// Through a table of bytes, whose index is in the register each byte is read
    /// into. The jump is at 0x1062.
    pub const TWO: [u8; 0x45] = [
        0x83, 0xf8, 0x04, // 1040: cmp eax,0x4
        0x77, 0x2b, // 1043: ja 1070
        0x48, 0x98, // 1045: cdqe
        0x4c, 0x8d, 0x05, 0xb2, 0xf3, 0xff, 0xff, // 1047: lea r8,[0x400], rip-relative
        0x42, 0x0f, 0xb6, 0x84, 0x00, 0x80, 0x0c, 0x00, 0x00, // 104e: movzx eax,BYTE PTR [rax+r8*1+0xc80]
        0x41, 0x8b, 0x8c, 0x80, 0x74, 0x0c, 0x00, 0x00, // 1057: mov ecx,DWORD PTR [r8+rax*4+0xc74]
        0x4c, 0x01, 0xc1, // 105f: add rcx,r8
        0xff, 0xe1, // 1062: jmp rcx
        0xb8, 0x01, 0x00, 0x00, 0x00, // 1064: mov eax,0x1
        0xc3, // 1069: ret
        0xb8, 0x02, 0x00, 0x00, 0x00, // 106a: mov eax,0x2
        0xc3, // 106f: ret
        0x31, 0xc0, // 1070: xor eax,eax
        0xc3, // 1072: ret
        0x90, // 1073: nop
        // 1074: the table: 0x1064, 0x106a, 0x1070
        0x64, 0x0c, 0x00, 0x00, 0x6a, 0x0c, 0x00, 0x00, 0x70, 0x0c, 0x00, 0x00,
        // 1080: a byte for each value
        0x01, 0x02, 0x00, 0x02, 0x01,
    ];
    /// The dispatch behind an exit that takes the base's register back off the stack:
    /// the guard goes to it, `jbe 10d1`. The jump is at 0x10dd.
    pub const THREE: [u8; 0x38] = [
        0x53, // 10c0: push rbx
        0x48, 0x8d, 0x1d, 0x38, 0xf3, 0xff, 0xff, // 10c1: lea rbx,[0x400], rip-relative
        0x83, 0xf9, 0x01, // 10c8: cmp ecx,0x1
        0x76, 0x04, // 10cb: jbe 10d1
        0x31, 0xc0, // 10cd: xor eax,eax
        0x5b, // 10cf: pop rbx
        0xc3, // 10d0: ret
        0x89, 0xc8, // 10d1: mov eax,ecx
        0x8b, 0x8c, 0x83, 0xf0, 0x0c, 0x00, 0x00, // 10d3: mov ecx,DWORD PTR [rbx+rax*4+0xcf0]
        0x48, 0x01, 0xd9, // 10da: add rcx,rbx
        0xff, 0xe1, // 10dd: jmp rcx
        0xb8, 0x01, 0x00, 0x00, 0x00, // 10df: mov eax,0x1
        0x5b, // 10e4: pop rbx
        0xc3, // 10e5: ret
        0xb8, 0x02, 0x00, 0x00, 0x00, // 10e6: mov eax,0x2
        0x5b, // 10eb: pop rbx
        0xc3, // 10ec: ret
        0x0f, 0x1f, 0x00, // 10ed: nop DWORD PTR [rax]
        // 10f0: the table: 0x10df, 0x10e6
        0xdf, 0x0c, 0x00, 0x00, 0xe6, 0x0c, 0x00, 0x00,
    ];

    /// A loop around two dispatches, 0x1026 and 0x1042, the second in a case of the
    /// first, with the base taken once above them and an exit that gives its register
    /// back in between. The guard compares `edi - 1`, which is worked out again past it.
    pub const LOOP: [u8; 0x60] = [
        0x53, // 1000: push rbx
        0x48, 0x8d, 0x1d, 0xf8, 0xf3, 0xff, 0xff, // 1001: lea rbx,[0x400], rip-relative
        0x85, 0xf6, // 1008: test esi,esi
        0x75, 0x02, // 100a: jne 0x100e
        0x5b, // 100c: pop rbx
        0xc3, // 100d: ret
        0x8d, 0x57, 0xff, // 100e: lea edx,[rdi-0x1] <- the head of the loop
        0x83, 0xfa, 0x01, // 1011: cmp edx,0x1
        0x77, 0x36, // 1014: ja 0x104c
        0x8d, 0x57, 0xff, // 1016: lea edx,[rdi-0x1]
        0x48, 0x63, 0xd2, // 1019: movsxd rdx,edx
        0x8b, 0x84, 0x93, 0x50, 0x0c, 0x00, 0x00, // 101c: mov eax,DWORD PTR [rbx+rdx*4+0xc50]
        0x48, 0x01, 0xd8, // 1023: add rax,rbx
        0xff, 0xe0, // 1026: jmp rax
        0xe8, 0xd3, 0xff, 0xff, 0xff, // 1028: call 0x1000 <- the first table's cases
        0xff, 0xcf, // 102d: dec edi
        0xeb, 0xdd, // 102f: jmp 0x100e
        0x83, 0xfe, 0x01, // 1031: cmp esi,0x1
        0x77, 0x16, // 1034: ja 0x104c
        0x89, 0xf0, // 1036: mov eax,esi
        0x8b, 0x84, 0x83, 0x58, 0x0c, 0x00, 0x00, // 1038: mov eax,DWORD PTR [rbx+rax*4+0xc58]
        0x48, 0x01, 0xd8, // 103f: add rax,rbx
        0xff, 0xe0, // 1042: jmp rax
        0xff, 0xcf, // 1044: dec edi <- the second's
        0xeb, 0xc6, // 1046: jmp 0x100e
        0xff, 0xce, // 1048: dec esi
        0xeb, 0xc2, // 104a: jmp 0x100e
        0x5b, // 104c: pop rbx
        0xc3, // 104d: ret
        0x66, 0x90, // 104e: xchg ax,ax
        // 1050: the first table: 0x1028, 0x1031
        0x28, 0x0c, 0x00, 0x00, 0x31, 0x0c, 0x00, 0x00,
        // 1058: the second: 0x1044, 0x1048
        0x44, 0x0c, 0x00, 0x00, 0x48, 0x0c, 0x00, 0x00,
    ];

    /// [`LOOP`] at 0x1000, with `patches` made.
    pub fn looped(patches: &[(u64, &[u8])]) -> Snapshot {
        let mut code = LOOP.to_vec();
        for (at, bytes) in patches {
            let at = (at - 0x1000) as usize;
            code[at..at + bytes.len()].copy_from_slice(bytes);
        }
        Snapshot::builder().region(Va(0x1000), code).build()
    }

    /// The three at 0x1000, 0x1040 and 0x10c0, `cc` between them, with `patches` made:
    /// `(address, bytes)`.
    pub fn image(patches: &[(u64, &[u8])]) -> Snapshot {
        let mut code = vec![0xcc; 0x100];
        for (at, f) in [(0, &ONE[..]), (0x40, &TWO[..]), (0xc0, &THREE[..])] {
            code[at..at + f.len()].copy_from_slice(f);
        }
        for (at, bytes) in patches {
            let at = (at - 0x1000) as usize;
            code[at..at + bytes.len()].copy_from_slice(bytes);
        }
        Snapshot::builder().region(Va(0x1000), code).build()
    }

    /// [`ONE`] and [`THREE`] in turn, `pairs` of them, 0x40 bytes apart from 0x1000 on: a
    /// function with many tables, where stated to be one. Their jumps are at 0x18 and 0x1d
    /// of each, and each says its table by the same base.
    pub fn many(pairs: u64) -> Vec<u8> {
        let mut code = Vec::new();
        for _ in 0..pairs {
            // Where the block was planted; the displacements to add how far it moved to, and one to take it from.
            for (block, was, moved, base) in [(&ONE[..], 0x1000, &[0x11, 0x2c, 0x30, 0x34][..], 0xa), (&THREE[..], 0x10c0, &[0x16, 0x30, 0x34][..], 0x4)] {
                let by = (0x1000 + code.len() as u32).wrapping_sub(was);
                let mut block = block.to_vec();
                for (at, by) in moved.iter().map(|&at| (at, by)).chain([(base, by.wrapping_neg())]) {
                    let word = u32::from_le_bytes(block[at..at + 4].try_into().expect("four bytes"));
                    block[at..at + 4].copy_from_slice(&word.wrapping_add(by).to_le_bytes());
                }
                block.resize(0x40, 0xcc);
                code.extend(block);
            }
        }
        code
    }

    /// `count` of [`ONE`], 0x30 bytes apart from 0x1000 on, and their tables in one row after
    /// the last of them, as MSVC lays out a function with several.
    pub fn tables_in_a_row(count: u64) -> Vec<u8> {
        let mut code = Vec::new();
        let mut tables = Vec::new();
        for n in 0..count as u32 {
            let by = n * 0x30;
            let mut block = [&ONE[..0x2c], &ONE[0x38..]].concat();
            block[4] -= 0xc; // the guard's jump, over a table that is not there
            let mut add = |at: usize, by: u32| {
                let word = u32::from_le_bytes(block[at..at + 4].try_into().expect("four bytes"));
                block[at..at + 4].copy_from_slice(&word.wrapping_add(by).to_le_bytes());
            };
            add(0xa, by.wrapping_neg());
            add(0x11, count as u32 * 0x30 + n * 0xc - 0x2c);
            code.extend(block);
            tables.extend(ONE[0x2c..0x38].as_chunks::<4>().0.iter().flat_map(|w| (u32::from_le_bytes(*w) + by).to_le_bytes()));
        }
        code.extend(tables);
        code
    }

    /// An image that counts the bytes read of it.
    pub struct Counted(pub Snapshot, pub std::cell::Cell<usize>);
    impl n0xis_sources::MemorySource for Counted {
        fn read(&self, va: Va, len: usize) -> Result<Vec<u8>, n0xis_sources::SourceError> {
            let bytes = self.0.read(va, len)?;
            self.1.set(self.1.get() + bytes.len());
            Ok(bytes)
        }
        fn contains(&self, va: Va) -> bool {
            self.0.contains(va)
        }
        fn label(&self) -> String {
            self.0.label()
        }
    }

    impl Counted {
        pub fn of(code: Vec<u8>) -> Self {
            Counted(Snapshot::builder().region(Va(0x1000), code).build(), Default::default())
        }
    }

    /// `(start, end)` of each, stated as an unwind entry states them.
    pub fn stated(functions: &[(u64, u64)]) -> Vec<StatedFunction> {
        functions.iter().map(|&(s, e)| StatedFunction::new(Va(s), Va(e), StatedBy::EhFrame)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::{Arch, X64};
    use n0xis_sources::{MemorySource, Snapshot};

    /// The gate must accept a target in **any** executable range, not only the
    /// first. On an IL2CPP image the second one holds 89% of the code, so
    /// a first-range-only check rejected every jump table there and reported
    /// the switch as unresolved.
    #[test]
    fn a_target_in_a_second_code_range_is_still_code() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0u8; 16]).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let ranges = [(Va(0x1000), 0x200u64), (Va(0x8000), 0x4000)];

        assert!(is_code(&ctx, &ranges, Va(0x1100)), "first range");
        assert!(is_code(&ctx, &ranges, Va(0x9000)), "second range — the case that used to fail");
        assert!(!is_code(&ctx, &ranges, Va(0x5000)), "between the ranges is not code");
        assert!(!is_code(&ctx, &ranges, Va(0xC000)), "past the last range is not code");
    }

    /// The dispatch the tests below read, at 0x1017, through a table of 32-bit offsets
    /// at 0x2000. As `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0x1000`
    /// reads the bytes (each optional part replaced by as many `nop`s when absent):
    ///
    /// ```text
    /// 1000: 83 ff 02              cmp    edi,0x2          (guard; or 83 fe 02: cmp esi,0x2,
    /// 1003: 77 2b                 ja     0x1030            which guards another register)
    /// 1005: 40 0f b6 c7           movzx  eax,dil          (widen; else 89 f8 90 90: mov eax,edi)
    /// 1009: 48 8d 15 f0 0f 00 00  lea    rdx,[rip+0xff0]  # 0x2000
    /// 1010: 48 63 04 82           movsxd rax,DWORD PTR [rdx+rax*4]
    /// 1014: 48 01 d0              add    rax,rdx
    /// 1017: ff e0                 jmp    rax
    /// 1019: 48 8d 0d f0 0f 00 00  lea    rcx,[rip+0xff0]  # 0x2010 (second table)
    /// 1020: c3                    ret, and a `ret` at every byte to 0x1200
    /// ```
    ///
    /// The table's entries are planted: `targets`, each as its offset from 0x2000.
    struct Planted {
        guard: bool,
        /// `cmp esi,2; ja` in the guard's place: the same instructions, no guard of the index.
        compares_another: bool,
        widen: bool,
        second_table: bool,
        targets: Vec<u64>,
    }

    impl Planted {
        fn new(targets: impl IntoIterator<Item = u64>) -> Self {
            Planted { guard: false, compares_another: false, widen: false, second_table: false, targets: targets.into_iter().collect() }
        }

        fn image(&self) -> Snapshot {
            let mut code = Vec::new();
            code.extend_from_slice(match (self.guard, self.compares_another) {
                (true, _) => &[0x83, 0xff, 0x02, 0x77, 0x2b],
                (false, true) => &[0x83, 0xfe, 0x02, 0x77, 0x2b],
                (false, false) => &[0x90; 5],
            });
            code.extend_from_slice(if self.widen { &[0x40, 0x0f, 0xb6, 0xc7] } else { &[0x89, 0xf8, 0x90, 0x90] });
            code.extend_from_slice(&[0x48, 0x8d, 0x15, 0xf0, 0x0f, 0x00, 0x00, 0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
            code.extend_from_slice(if self.second_table { &[0x48, 0x8d, 0x0d, 0xf0, 0x0f, 0x00, 0x00] } else { &[0x90; 7] });
            code.resize(0x200, 0xc3);
            let table: Vec<u8> = self.targets.iter().flat_map(|t| ((*t as i64 - 0x2000) as i32).to_le_bytes()).collect();
            Snapshot::builder().region(Va(0x1000), code).region(Va(0x2000), table).build()
        }

        /// The switch as the graph resolves it: the bases from the whole function's
        /// code, as `ir build` takes them.
        fn resolve(&self, functions: Option<&[crate::StatedFunction]>) -> ResolvedSwitch {
            let snap = self.image();
            let arch = X64::new();
            let mut ctx = Ctx::new(&snap, &arch);
            if let Some(f) = functions {
                ctx = ctx.with_stated_functions(f, n0xis_sources::StartCoverage::Some);
            }
            let code = snap.read(Va(0x1000), 0x30).expect("code");
            let insns = arch.decode_range(&code, Va(0x1000), code.len());
            let jump = insns.iter().position(|i| i.va == Va(0x1017)).expect("the jump decodes");
            let disp = arch.detect_switch_with_context(&insns[..=jump], 0).expect("a dispatch");
            let bases = TableBases::of_code(&ctx, &insns, [&disp]);
            resolve_switch(&ctx, &insns[..=jump], &disp, &bases)
        }
    }

    fn cases(from: u64, n: u64) -> impl Iterator<Item = u64> {
        (0..n).map(move |i| from + i)
    }

    /// A guard of the index: `cmp edi,2; ja` lets three through, and three are read
    /// of eight that are code.
    #[test]
    fn a_guarded_table_is_read_to_its_guard() {
        let sw = Planted { guard: true, widen: true, ..Planted::new(cases(0x1020, 8)) }.resolve(None);
        assert_eq!((sw.index, sw.end), (Some(IndexBound::Guard(2)), Some(TableEnd::Guard)));
        assert_eq!(sw.cases, vec![Va(0x1020), Va(0x1021), Va(0x1022)]);
        assert_eq!(sw.unguarded_note(), None, "a guarded table needs no word");
    }

    /// No guard, but the index is a byte widened with zeros: no index past 255
    /// reaches the table, so 256 of 300 entries that are code are read, and the
    /// body says the width held them.
    #[test]
    fn an_index_widened_from_a_byte_holds_the_read_to_256() {
        let sw = Planted { widen: true, ..Planted::new((0..300).map(|i| 0x1020 + i % 0x1e0)) }.resolve(None);
        assert_eq!((sw.index, sw.end), (Some(IndexBound::Width(0xff)), Some(TableEnd::Width)));
        assert_eq!(sw.cases.len(), 256);
        let note = sw.unguarded_note().expect("an unguarded table is said");
        assert!(note.starts_with(UNGUARDED_TABLE) && note.contains("width (256 entries)"), "{note}");
    }

    /// No guard and no width: the read stops at the first entry that leads out of
    /// the function the image states, `[0x1000, 0x1030)`: 16 of them are its.
    #[test]
    fn an_unguarded_read_stops_at_the_functions_stated_end() {
        let functions = crate::origin::fdes(&[(Va(0x1000), Va(0x1030))]);
        let sw = Planted::new(cases(0x1020, 40)).resolve(Some(&functions));
        assert_eq!((sw.index, sw.end), (None, Some(TableEnd::FunctionEnd)));
        assert_eq!(sw.cases.len(), 16);
        assert!(sw.unguarded_note().expect("said").contains("leaves the function"));
    }

    /// The function's parts apart are the function: entries into its detached part
    /// at 0x1100 are read, and the read stops at the first one past both.
    #[test]
    fn a_part_of_the_function_apart_is_inside_it() {
        let f = crate::EhFunction {
            start: Va(0x1000),
            end: Va(0x1030),
            detached: vec![n0xis_sources::FunctionPart { start: Va(0x1100), end: Va(0x1110) }],
            begins_in_a_frame: false,
            regions: Vec::new(),
        };
        let functions = vec![crate::StatedFunction::of_unwind(&f, crate::origin::StatedBy::EhFrame)];
        let sw = Planted::new(cases(0x1020, 16).chain(cases(0x1100, 8)).chain([0x1180])).resolve(Some(&functions));
        assert_eq!(sw.end, Some(TableEnd::FunctionEnd));
        assert_eq!(sw.cases.len(), 24, "16 in [start, end) and 8 in the part apart");
    }

    /// The function takes 0x2010 too, four entries on: the table ends where it
    /// begins, though the words after are code of the function.
    #[test]
    fn an_unguarded_read_stops_at_the_next_table() {
        let functions = crate::origin::fdes(&[(Va(0x1000), Va(0x1200))]);
        let sw = Planted { second_table: true, ..Planted::new(cases(0x1020, 40)) }.resolve(Some(&functions));
        assert_eq!((sw.index, sw.end), (None, Some(TableEnd::NextTable)));
        assert_eq!(sw.cases.len(), 4);
    }

    /// With nothing else to hold it, the read stops at the first entry that is not
    /// code: the sixth leads to 0x9000, which nothing maps.
    #[test]
    fn an_unguarded_read_stops_at_an_entry_that_is_not_code() {
        let sw = Planted::new(cases(0x1020, 5).chain([0x9000]).chain(cases(0x1030, 5))).resolve(None);
        assert_eq!((sw.index, sw.end), (None, Some(TableEnd::NotCode)));
        assert_eq!(sw.cases.len(), 5);
    }

    /// With nothing to hold it, not even the image's code, the read stops at its own
    /// limit: 256 of 300 entries that are all code.
    #[test]
    fn an_unheld_read_stops_at_its_own_limit() {
        let sw = Planted::new((0..300).map(|i| 0x1020 + i % 0x1e0)).resolve(None);
        assert_eq!((sw.index, sw.end), (None, Some(TableEnd::Limit)));
        assert_eq!(sw.cases.len(), UNBOUNDED_PROBE_LIMIT);
    }

    /// The image holds six words of the table and no more: six are read, and the
    /// read says it was the words that ended, not a bound.
    #[test]
    fn a_read_past_the_words_the_image_holds_says_so() {
        let sw = Planted::new(cases(0x1020, 6)).resolve(None);
        assert_eq!((sw.cases.len(), sw.end), (6, Some(TableEnd::Unreadable)));
    }

    /// The graph takes the next table's base from its function's own code, as
    /// `xref` takes it from its index: `ir build`'s switch has four cases, and says
    /// why.
    #[test]
    fn the_graph_stops_a_table_where_its_function_takes_the_next() {
        let planted = Planted { second_table: true, ..Planted::new(cases(0x1020, 40)) };
        let snap = planted.image();
        let arch = X64::new();
        let functions = crate::origin::fdes(&[(Va(0x1000), Va(0x1200))]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&functions, n0xis_sources::StartCoverage::Some);
        let art = crate::Pass::run(&crate::ir::CfgPass, &ctx, crate::ir::CfgInput::new(Va(0x1000), 0x200)).expect("cfg builds");
        let sw = art.switches.first().expect("one switch");
        assert_eq!((sw.cases.len(), sw.end), (4, Some(TableEnd::NextTable)), "{sw:?}");
    }

    /// A body says a switch's cases are only what the read found, in every style,
    /// and that is a mark in `quality`: the same instructions with a guard of the
    /// index (`cmp edi,2` for `cmp esi,2`) say nothing of it, and score higher.
    #[test]
    fn a_body_says_no_guard_held_its_switch() {
        let decompile = |planted: Planted, style| {
            let snap = planted.image();
            let arch = X64::new();
            let functions = crate::origin::fdes(&[(Va(0x1000), Va(0x1200))]);
            let ctx = Ctx::new(&snap, &arch).with_stated_functions(&functions, n0xis_sources::StartCoverage::Some);
            let cfg = crate::Pass::run(&crate::ir::CfgPass, &ctx, crate::ir::CfgInput::new(Va(0x1000), 0x200)).expect("cfg builds");
            let input = crate::DecompInput { cfg, style, explain: false, strip_block_labels: false, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
            crate::Pass::run(&crate::DecompPass, &ctx, input).expect("decomp")
        };
        for style in [crate::DecompStyle::Ssa, crate::DecompStyle::Goto] {
            let open = decompile(Planted { compares_another: true, widen: true, second_table: true, ..Planted::new(cases(0x1020, 40)) }, style);
            let guarded = decompile(Planted { guard: true, widen: true, second_table: true, ..Planted::new(cases(0x1020, 40)) }, style);
            let body = open.pseudo.join("\n");
            let note = body.lines().find(|l| l.trim_start().starts_with(UNGUARDED_TABLE)).unwrap_or_else(|| panic!("{style:?}: {body}"));
            assert!(note.contains("width (256 entries)") && note.contains("4 read") && note.contains("next table"), "{note}");
            assert!(!guarded.pseudo.iter().any(|l| l.contains(UNGUARDED_TABLE)), "{style:?}: {:?}", guarded.pseudo);
            assert!(open.quality < guarded.quality, "{style:?}: {} against {}", open.quality, guarded.quality);
        }
    }

    /// The switch at `jump` in `code` at 0x1000 (padded with `ret` to 0x1100), over
    /// a table of 32-bit offsets from 0x2000 to `targets`.
    fn resolve_code(code: &[u8], jump: u64, targets: &[u64], bases: Option<&dyn TableBasesSource>) -> ResolvedSwitch {
        let mut bytes = code.to_vec();
        bytes.resize(0x100, 0xc3);
        let table: Vec<u8> = targets.iter().flat_map(|t| ((*t as i64 - 0x2000) as i32).to_le_bytes()).collect();
        let snap = Snapshot::builder().region(Va(0x1000), bytes).region(Va(0x2000), table).build();
        let arch = X64::new();
        let mut ctx = Ctx::new(&snap, &arch);
        if let Some(b) = bases {
            ctx = ctx.with_table_bases(b);
        }
        let insns = arch.decode_range(code, Va(0x1000), code.len());
        let at = insns.iter().position(|i| i.va == Va(jump)).expect("the jump decodes");
        let disp = arch.detect_switch_with_context(&insns[..=at], 0).expect("a dispatch");
        let bases = TableBases::for_graph(&ctx, &insns, [&disp]);
        resolve_switch(&ctx, &insns[..=at], &disp, &bases)
    }

    /// The guard of the register the index was copied from, read after the copy: as
    /// objdump reads it,
    ///
    /// ```text
    /// 1000: 41 80 f9 0f        cmp    r9b,0xf
    /// 1004: 77 3a              ja     0x1040
    /// 1006: 45 89 cb           mov    r11d,r9d
    /// 1009: 44 89 c8           mov    eax,r9d      (or 41 ff c1: inc r9d)
    /// 100c: 41 83 f9 0c        cmp    r9d,0xc
    /// 1010: 77 2e              ja     0x1040
    /// 1012: 48 8d 0d e7 0f 00 00  lea rcx,[rip+0xfe7]  # 0x2000
    /// 1019: 4a 63 04 99        movsxd rax,DWORD PTR [rcx+r11*4]
    /// 101d: 48 01 c8           add    rax,rcx
    /// 1020: ff e0              jmp    rax
    /// ```
    ///
    /// `cmp r9d,0xc; ja` lets 13 through, and `r9` is what `r11` was copied from: 13 of
    /// 20 entries that are code. The walk went past the copy to `cmp r9b,0xf` and read
    /// 16 (fd's ELF, 0x2d4431, a table of 13). With `r9` written after the copy, the
    /// compare is of another value, and the guard is the earlier one.
    #[test]
    fn a_guard_of_the_register_the_index_was_copied_from_is_the_index_guard() {
        let code = |mid: [u8; 3]| -> Vec<u8> {
            let mut c = vec![0x41, 0x80, 0xf9, 0x0f, 0x77, 0x3a, 0x45, 0x89, 0xcb];
            c.extend(mid);
            c.extend([0x41, 0x83, 0xf9, 0x0c, 0x77, 0x2e, 0x48, 0x8d, 0x0d, 0xe7, 0x0f, 0x00, 0x00, 0x4a, 0x63, 0x04, 0x99, 0x48, 0x01, 0xc8, 0xff, 0xe0]);
            c
        };
        let targets: Vec<u64> = cases(0x1030, 20).collect();
        let sw = resolve_code(&code([0x44, 0x89, 0xc8]), 0x1020, &targets, None);
        assert_eq!((sw.index, sw.cases.len(), sw.end), (Some(IndexBound::Guard(12)), 13, Some(TableEnd::Guard)));
        let sw = resolve_code(&code([0x41, 0xff, 0xc1]), 0x1020, &targets, None);
        assert_eq!((sw.index, sw.cases.len()), (Some(IndexBound::Guard(15)), 16), "r9 written after the copy");
    }

    /// A guard read from the bytes says more than the function's stated end: an entry
    /// to code outside `[0x1000, 0x1030)`, as gcc's `.cold` part of the function is
    /// to a stripped ELF's unwind data, does not end a guarded read. Lua's tables of
    /// 34 were cut to 4 there, a case of the function itself among those lost.
    #[test]
    fn a_guarded_read_goes_past_the_functions_stated_end() {
        let functions = crate::origin::fdes(&[(Va(0x1000), Va(0x1030))]);
        let sw = Planted { guard: true, ..Planted::new([0x1020, 0x1100, 0x1021]) }.resolve(Some(&functions));
        assert_eq!((sw.cases.len(), sw.end), (3, Some(TableEnd::Guard)));
        assert_eq!(sw.short_of_its_guard(), None);
    }

    /// The next table and what is not code stop a guarded read too, and the switch
    /// says it stopped short of its guard, which `ir explain` shows.
    #[test]
    fn a_guarded_read_stopped_early_says_it_is_short_of_its_guard() {
        let sw = Planted { guard: true, ..Planted::new([0x1020, 0x9000, 0x1021]) }.resolve(None);
        assert_eq!((sw.cases.len(), sw.end), (1, Some(TableEnd::NotCode)));
        assert_eq!(sw.short_of_its_guard(), Some((3, TableEnd::NotCode)));
    }

    struct Bases(Vec<u64>);
    impl TableBasesSource for Bases {
        fn bases(&self) -> Option<std::sync::Arc<TableBases>> {
            Some(std::sync::Arc::new(TableBases::new(self.0.iter().copied(), [])))
        }
    }

    /// Where the image's table bases are attached, the graph reads against them: a
    /// table 0x2014 starts, named only by code elsewhere, ends this one at 5 entries,
    /// which the function's own code would have read on past.
    #[test]
    fn the_images_table_bases_end_a_table_its_own_code_does_not_name() {
        let code = Planted::new([]).image().read(Va(0x1000), 0x30).expect("code");
        let targets: Vec<u64> = cases(0x1020, 12).collect();
        let own = resolve_code(&code[..0x19], 0x1017, &targets, None);
        assert_eq!(own.cases.len(), 12, "the function's own code names no second table");
        let image = Bases(vec![0x2014]);
        let sw = resolve_code(&code[..0x19], 0x1017, &targets, Some(&image));
        assert_eq!((sw.cases.len(), sw.end), (5, Some(TableEnd::NextTable)));
    }

    /// The JSON a switch has always had: `bound` is the guard's, and only the
    /// guard's; a width is its own key; and a switch with both is refused, not read
    /// as one of them.
    #[test]
    fn a_switch_says_its_guard_and_its_width_under_their_own_keys() {
        let widened = Planted { widen: true, ..Planted::new((0..300).map(|i| 0x1020 + i % 0x1e0)) }.resolve(None);
        let json = serde_json::to_value(&widened).expect("serializes");
        assert_eq!((json.get("bound"), json.get("width")), (None, Some(&serde_json::json!(255))), "{json}");
        let guarded = Planted { guard: true, ..Planted::new(cases(0x1020, 8)) }.resolve(None);
        let json = serde_json::to_value(&guarded).expect("serializes");
        assert_eq!((json.get("bound"), json.get("width")), (Some(&serde_json::json!(2)), None), "{json}");
        let back: ResolvedSwitch = serde_json::from_value(json.clone()).expect("reads back");
        assert_eq!((back.index, back.cases.len(), back.end), (Some(IndexBound::Guard(2)), 3, Some(TableEnd::Guard)));
        let mut both = json;
        both["width"] = serde_json::json!(255);
        assert!(serde_json::from_value::<ResolvedSwitch>(both).is_err(), "a guard and a width at once");
    }

    /// `oracle/label_switch.S`'s first function, moved to 0x1000 with its table at
    /// 0x2000, as objdump reads it:
    ///
    /// ```text
    /// 1000: 89 f9                 mov    ecx,edi
    /// 1002: 31 f1                 xor    ecx,esi
    /// 1004: 83 e1 07              and    ecx,0x7
    /// 1007: 83 f9 03              cmp    ecx,0x3
    /// 100a: 77 30                 ja     0x103c
    /// 100c: 89 c8                 mov    eax,ecx
    /// 100e: 48 8d 15 eb 0f 00 00  lea    rdx,[rip+0xfeb]   # 0x2000
    /// 1015: 8b 14 82              mov    edx,DWORD PTR [rdx+rax*4]
    /// 1018: 4c 8d 15 e1 ff ff ff  lea    r10,[rip-0x1f]    # 0x1000
    /// 101f: 4c 01 d2              add    rdx,r10
    /// 1022: ff e2                 jmp    rdx
    /// 1024: b8 00 11 00 00        mov    eax,0x1100   ; and a `ret`, for each case
    /// ```
    ///
    /// The cases are at 0x1024, 0x102a, 0x1030 and 0x1036, the default at 0x103c,
    /// and the function ends at 0x1042. `guard: false` puts `nop`s where `and` and
    /// `ja` are.
    struct LabelRelative {
        guard: bool,
        entries: [u32; 4],
        stated: Option<(u64, u64)>,
    }

    impl LabelRelative {
        const CASES: [u64; 4] = [0x1024, 0x102a, 0x1030, 0x1036];

        fn new(entries: [u32; 4]) -> Self {
            LabelRelative { guard: true, entries, stated: Some((0x1000, 0x1042)) }
        }

        /// The switch as the graph resolves it, and the table as `xref` reads it.
        fn read(&self) -> (ResolvedSwitch, Result<TableRead, &'static str>) {
            // A mask bounds the index as a compare does, so no guard is neither.
            let mut code: Vec<u8> = vec![0x89, 0xf9, 0x31, 0xf1];
            code.extend_from_slice(if self.guard { &[0x83, 0xe1, 0x07] } else { &[0x90; 3] });
            code.extend_from_slice(&[0x83, 0xf9, 0x03]);
            code.extend_from_slice(if self.guard { &[0x77, 0x30] } else { &[0x90, 0x90] });
            code.extend_from_slice(&[0x89, 0xc8, 0x48, 0x8d, 0x15, 0xeb, 0x0f, 0x00, 0x00]);
            code.extend_from_slice(&[0x8b, 0x14, 0x82, 0x4c, 0x8d, 0x15, 0xe1, 0xff, 0xff, 0xff, 0x4c, 0x01, 0xd2, 0xff, 0xe2]);
            let jump = Va(0x1022);
            for (i, k) in [0x00u8, 0x01, 0x02, 0x03, 0xff].into_iter().enumerate() {
                // Each case where the first form has it: `mov eax, 0x11kk; ret`.
                code.resize(0x24 + 6 * i, 0x90);
                code.extend_from_slice(&[0xb8, k, 0x11, 0x00, 0x00, 0xc3]);
            }
            code.resize(0x100, 0xcc);
            let table: Vec<u8> = self.entries.iter().flat_map(|e| e.to_le_bytes()).collect();
            let snap = Snapshot::builder().region(Va(0x1000), code.clone()).region(Va(0x2000), table).build();
            let arch = X64::new();
            let functions = self.stated.map(|(s, e)| crate::origin::fdes(&[(Va(s), Va(e))])).unwrap_or_default();
            let ctx = Ctx::new(&snap, &arch).with_stated_functions(&functions, n0xis_sources::StartCoverage::Some);
            let insns = arch.decode_range(&code[..0x24], Va(0x1000), 0x24);
            let at = insns.iter().position(|i| i.va == jump).expect("the jump decodes");
            let disp = arch.detect_switch_with_context(&insns[..=at], 0).expect("a dispatch");
            assert_eq!((disp.table, disp.label.as_ref().and_then(|l| l.at)), (Some(Va(0x2000)), Some(Va(0x1000))), "the table and the label, each from its own `lea`");
            let bases = TableBases::of_code(&ctx, &insns, [&disp]);
            let sw = resolve_switch(&ctx, &insns[..=at], &disp, &bases);
            let read = read_table(&ctx, Entries::of(&disp).expect("the label is known"), Va(0x2000), jump, sw.index, &bases, &Starts::default());
            (sw, read)
        }
    }

    /// Every entry an instruction start of the function: the four cases, from the
    /// label, and not from the table the nearest `lea` names.
    #[test]
    fn a_table_of_offsets_from_a_label_is_read_from_the_label() {
        let (sw, read) = LabelRelative::new([0x24, 0x2a, 0x30, 0x36]).read();
        assert!(sw.resolved, "{sw:?}");
        assert_eq!(sw.cases, LabelRelative::CASES.map(Va).to_vec());
        assert_eq!((sw.index, sw.end, sw.label), (Some(IndexBound::Guard(3)), Some(TableEnd::Guard), Some(Va(0x1000))));
        let read = read.expect("xref reads it");
        assert_eq!(read.relative_to, Some(Va(0x1000)), "an entry is relative to the label");
        assert_eq!(read.entries.iter().map(|e| e.1).collect::<Vec<_>>(), sw.cases, "one reader, one answer");
    }

    /// One entry is not a case and the whole table is refused, each with its reason:
    /// into the middle of `mov eax, 0x1101`, past the function's stated end, and with
    /// no stated function to check against at all. A table of the table's own offsets
    /// would keep the entries before the bad one; this one has nothing but the guard
    /// to say how many there are, so a bad entry says the reading is wrong.
    #[test]
    fn a_label_relative_table_with_an_entry_that_is_not_a_case_is_refused() {
        let refused = |t: LabelRelative, why: &str| {
            let (sw, read) = t.read();
            assert!(!sw.resolved && sw.cases.is_empty(), "{sw:?}");
            assert_eq!(read.err(), Some(why));
        };
        refused(LabelRelative::new([0x24, 0x2b, 0x30, 0x36]), "an entry is not where an instruction of its function starts");
        refused(LabelRelative::new([0x24, 0x2a, 0x30, 0x48]), "an entry leads out of the function the image states the jump is in");
        refused(LabelRelative { stated: None, ..LabelRelative::new([0x24, 0x2a, 0x30, 0x36]) }, "the entries are offsets from a label, and no function the image states holds the jump to check them against");
        refused(LabelRelative { guard: false, ..LabelRelative::new([0x24, 0x2a, 0x30, 0x36]) }, "the entries are offsets from a label, and no guard of the index says how many there are");
    }

    /// The same word is a different target by the instruction that loaded it:
    /// `0xfffffff0` is 16 bytes back from the label after `movsxd`, and 4 GiB on
    /// after `mov edx`, which clears the upper half. `oracle/label_switch.S` runs
    /// a `movsxd` table with entries back from its label on the processor.
    #[test]
    fn a_label_relative_entry_is_widened_as_its_load_widens_it() {
        let word = 0xffff_fff0u32.to_le_bytes();
        let at = |widened| Entries::FromLabel { label: Va(0x1_0000), widened, through: None }.target(Va(0x2000), &word);
        assert_eq!(at(Widened::Signed), Some(Va(0xfff0)));
        assert_eq!(at(Widened::Unsigned), Some(Va(0x1_0000_fff0)));
    }

    /// With no ranges at all the gate falls back to plain mapped-ness, exactly
    /// as it did when the source could not report a code extent.
    #[test]
    fn no_known_ranges_falls_back_to_mapped_ness() {
        let snap = Snapshot::builder().region(Va(0x1000), vec![0u8; 16]).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        assert!(is_code(&ctx, &[], Va(0x1000)));
        assert!(!is_code(&ctx, &[], Va(0x9999)));
    }

    /// The table bytes of the three planted functions, `[start, end)`.
    const IN_CODE: [(u64, u64); 3] = [(0x102c, 0x1038), (0x1074, 0x1085), (0x10f0, 0x10f8)];

    /// The dispatch at `jump` of the function `planted_in_code` puts around it, and its
    /// table read, by the way `xref` and a graph both take: the recogniser, then the
    /// reader.
    fn read_in_code(patches: &[(u64, &[u8])], functions: &[(u64, u64)], jump: u64) -> Result<(ResolvedSwitch, Vec<Va>), &'static str> {
        let (snap, arch) = (planted_in_code::image(patches), X64::new());
        let stated = planted_in_code::stated(functions);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        // Where nothing states the function, the code there is as a window has it.
        let code = crate::xref::function_code(&ctx, Va(jump)).unwrap_or_else(|| arch.decode_range(&snap.read(Va(0x1000), 0x100).expect("the region"), Va(0x1000), 0x100).into());
        let at = code.iter().position(|i| i.va == Va(jump)).expect("the jump decodes");
        let dispatch = Dispatch::at(&ctx, &code[..=at], 0, || by_the_ways(&ctx, &code).remove(&jump)).expect("a dispatch");
        let table = dispatch.disp.table.ok_or("no table")?;
        let read = read_table(&ctx, Entries::of(&dispatch.disp)?, table, Va(jump), dispatch.index, &TableBases::default(), &Starts::default())?;
        Ok((dispatch.resolve(&ctx, &TableBases::default(), &Starts::default()), read.cases()))
    }

    fn vas(of: &[u64]) -> Vec<Va> {
        of.iter().map(|&v| Va(v)).collect()
    }

    /// The table a displacement past the register its entries are offsets from: read at
    /// the displacement, from the register. As the register's own table it is read at
    /// 0x400, where there is nothing.
    #[test]
    fn a_table_past_the_base_it_is_read_through_is_read_from_the_base() {
        let (switch, cases) = read_in_code(&[], &[(0x1000, 0x103c)], 0x1018).expect("read");
        assert_eq!(cases, vas(&[0x101a, 0x1026, 0x1020]));
        assert_eq!((switch.table, switch.label, switch.bound()), (Some(Va(0x102c)), Some(Va(0x400)), Some(2)));
        assert_eq!(switch.table_bytes(), Some(IN_CODE[0]), "the table's own bytes");
    }

    /// Each refusal of such a table, with its reason, on the one image that reads.
    #[test]
    fn a_table_past_its_base_is_refused_where_a_fact_is_missing() {
        let function = [(0x1000, 0x103c)];
        let why = |patches: &[(u64, &[u8])], functions: &[(u64, u64)]| read_in_code(patches, functions, 0x1018).map(|(_, cases)| cases).expect_err("refused");
        // `nop` over the guard.
        assert_eq!(why(&[(0x1000, &[0x90; 5])], &function), "the entries are offsets from a label, and no guard of the index says how many there are");
        // The second entry 0xd000 for 0x1026, and then 0x1021, inside a `mov`.
        assert_eq!(why(&[(0x1031, &[0xcc])], &function), "an entry leads out of the function the image states the jump is in");
        assert_eq!(why(&[(0x1030, &[0x21])], &function), "an entry is not where an instruction of its function starts");
        // The register written since: `mov rdx, rsp` and `nop`s over its `lea`.
        assert_eq!(why(&[(0x1007, &[0x48, 0x89, 0xe2, 0x90, 0x90, 0x90, 0x90])], &function), "no table");
        // Nothing stated after the jump's code, and nothing before it.
        for functions in [&[(0xf00, 0x1000)][..], &[(0x1040, 0x1085)], &[]] {
            assert_eq!(why(&[], functions), "the entries are offsets from a label, and no function the image states holds the jump to check them against");
        }
    }

    /// A function with no unwind entry lies between two that have one, and its cases
    /// are checked against the code there.
    #[test]
    fn a_table_of_a_function_no_entry_states_is_checked_against_the_code_between_its_neighbours() {
        let (_, cases) = read_in_code(&[], &[(0xf00, 0x1000), (0x1040, 0x1085)], 0x1018).expect("read");
        assert_eq!(cases, vas(&[0x101a, 0x1026, 0x1020]));
        // An entry into the neighbour is none of its cases.
        let into_the_next = read_in_code(&[(0x1030, &[0x40])], &[(0xf00, 0x1000), (0x1040, 0x1085)], 0x1018);
        assert_eq!(into_the_next.map(|r| r.1), Err("an entry leads out of the function the image states the jump is in"));
    }

    /// Two tables: a case is what the byte of its value picks, five values over three
    /// entries, and the guard is of the bytes' index, in the register each is read into.
    #[test]
    fn a_table_of_bytes_says_which_entry_each_value_takes() {
        let function = [(0x1040, 0x1085)];
        let (switch, cases) = read_in_code(&[], &function, 0x1062).expect("read");
        assert_eq!(cases, vas(&[0x106a, 0x1070, 0x1064, 0x1070, 0x106a]));
        assert_eq!((switch.table, switch.bound(), switch.index_reg.as_deref()), (Some(Va(0x1074)), Some(4), Some("rax")));
        assert_eq!(switch.table_bytes(), Some(IN_CODE[1]), "both tables");
        // The largest byte, 1 for 2, no longer names the last entry; and a guard of one
        // value more takes the filler after the bytes for one.
        for patch in [&[(0x1081, &[0x01, 0x00, 0x01][..])][..], &[(0x1042, &[0x05])]] {
            let refused = read_in_code(patch, &function, 0x1062);
            assert_eq!(refused.map(|r| r.1), Err("the table's entries do not end where the table of its indexes begins"), "the two tables do not adjoin");
        }
    }

    /// The dispatch apart from its guard: what control passed on its only way there says
    /// the base and the guard, where the code that lies before it is an exit that takes
    /// the base's register back. With a second way in, neither is known.
    #[test]
    fn a_dispatch_moved_from_its_guard_is_read_by_the_only_way_to_it() {
        let function = [(0x10c0, 0x10f8)];
        let (switch, cases) = read_in_code(&[], &function, 0x10dd).expect("read");
        assert_eq!((cases, switch.bound()), (vas(&[0x10df, 0x10e6]), Some(1)));
        // `pop rbx; ret` made `jmp 10d1`: the exit goes to the dispatch too, and nothing
        // that lies before it writes the base. Only the guard is then not known.
        let no_guard = Err("the entries are offsets from a label, and no guard of the index says how many there are");
        assert_eq!(read_in_code(&[(0x10cf, &[0xeb, 0x00])], &function, 0x10dd).map(|r| r.1), no_guard);
        // `jbe` made `ja`: the way there says the index is above 1, which bounds nothing.
        assert_eq!(read_in_code(&[(0x10cb, &[0x77])], &function, 0x10dd).map(|r| r.1), Err("no table"));
    }

    /// A `switch` in a case of another over the same value: `cmp edi,2; ja; mov eax,edi`,
    /// the dispatch, and in the case of the values 0 and 2 a second one over `eax` with
    /// nothing before it but the first. The first's guard holds there too, so both are read,
    /// the second as long as the first. The guard gone, neither is.
    #[test]
    fn a_switch_in_a_case_of_another_is_held_by_the_others_guard() {
        let mut code: Vec<u8> = vec![
            0x83, 0xff, 0x02, 0x77, 0x26, 0x89, 0xf8, 0x48, 0x8d, 0x15, 0xf2, 0xff, 0xff, 0xff, 0x8b, 0x8c, 0x82, 0x2c, 0x00, 0x00,
            0x00, 0x48, 0x01, 0xd1, 0xff, 0xe1, 0x01, 0xf6, 0x8b, 0x8c, 0x82, 0x38, 0x00, 0x00, 0x00, 0x48, 0x01, 0xd1, 0xff, 0xe1,
            0xc3, 0xc3, 0xc3, 0xc3,
        ];
        // The two tables, at 0x102c and 0x1038.
        code.extend([0x1au32, 0x28, 0x1a, 0x29, 0x28, 0x2a].iter().flat_map(|w| w.to_le_bytes()));
        let read = |code: &[u8]| -> Vec<(u64, Vec<Va>)> {
            let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
            let arch = X64::new();
            let stated = planted_in_code::stated(&[(0x1000, 0x102c)]);
            let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
            let graph = crate::Pass::run(&crate::ir::CfgPass, &ctx, crate::ir::CfgInput::new(Va(0x1000), 0x2c)).expect("a graph");
            graph.switches.iter().map(|s| (s.at.0, s.cases.clone())).collect()
        };
        assert_eq!(read(&code), [(0x1018, vas(&[0x101a, 0x1028, 0x101a])), (0x1026, vas(&[0x1029, 0x1028, 0x102a]))], "the switch and the one in its case");
        code[3..5].copy_from_slice(&[0x90, 0x90]);
        assert!(read(&code).iter().all(|(_, cases)| cases.is_empty()), "nothing holds the index: {:x?}", read(&code));
    }

    /// What a graph and `xref` both make of the dispatches of [`planted_in_code::LOOP`],
    /// 0x1026 and 0x1042: the cases of each, or none.
    fn read_in_loop(patches: &[(u64, &[u8])]) -> [Vec<Va>; 2] {
        let (snap, arch) = (planted_in_code::looped(patches), X64::new());
        let stated = planted_in_code::stated(&[(0x1000, 0x1060)]);
        let ctx = Ctx::new(&snap, &arch).with_stated_functions(&stated, n0xis_sources::StartCoverage::Some);
        let graph = crate::Pass::run(&crate::ir::CfgPass, &ctx, crate::ir::CfgInput::new(Va(0x1000), 0x60)).expect("a graph");
        [0x1026, 0x1042].map(|jump| {
            let in_graph = graph.switches.iter().find(|s| s.at == Va(jump)).map_or(Vec::new(), |s| s.cases.clone());
            let code = crate::xref::function_code(&ctx, Va(jump)).expect("the function");
            let at = code.iter().position(|i| i.va == Va(jump)).expect("the jump decodes");
            let alone = Dispatch::at(&ctx, &code[..=at], 0, || by_the_ways(&ctx, &code).remove(&jump)).expect("a dispatch");
            assert_eq!(alone.resolve(&ctx, &TableBases::default(), &Starts::default()).cases, in_graph, "asked of the jump alone");
            in_graph
        })
    }

    /// The image's base taken once, above a loop, and read by the dispatches in it: the
    /// register holds it on every way to them, the loop's own ways through their cases
    /// and past a call included.
    #[test]
    fn a_base_taken_above_a_loop_is_read_by_every_way_to_the_dispatch() {
        assert_eq!(read_in_loop(&[]), [vas(&[0x1028, 0x1031]), vas(&[0x1044, 0x1048])], "the two dispatches in the loop");
    }

    /// One way back to the dispatch on which the register is something else, and the base
    /// is not known: a case that writes it, one that calls with the base in a register a
    /// call does not keep, and one that nothing known goes to, where an unwinder may come
    /// in with anything in it.
    #[test]
    fn a_base_lost_on_one_way_to_the_dispatch_is_not_read() {
        let none = [vec![], vec![]];
        // The second table's last case, `dec esi`, made `pop rbx; nop`.
        assert_eq!(read_in_loop(&[(0x1048, &[0x5b, 0x90])]), none, "a case writes the register");
        // The base in `rcx` for `rbx`, everywhere: `call` is in the first table's first case.
        let in_rcx: [(u64, &[u8]); 8] = [
            (0x1000, &[0x51]),
            (0x1003, &[0x0d]),
            (0x100c, &[0x59]),
            (0x101e, &[0x91]),
            (0x1025, &[0xc8]),
            (0x103a, &[0x81]),
            (0x1041, &[0xc8]),
            (0x104c, &[0x59]),
        ];
        assert_eq!(read_in_loop(&in_rcx), none, "a call does not keep the register");
        // The same without the call, five `nop`s for it, is read.
        let no_call: Vec<(u64, &[u8])> = in_rcx.into_iter().chain([(0x1028, &[0x90; 5][..])]).collect();
        assert_eq!(read_in_loop(&no_call), [vas(&[0x1028, 0x1031]), vas(&[0x1044, 0x1048])]);
        // The second table's first word names its last case: nothing goes to 0x1044.
        assert_eq!(read_in_loop(&[(0x1058, &[0x48])]), none, "nothing known goes to 0x1044");
    }

    /// The guard of an index worked out twice, `lea edx, [rdi-1]` for the `cmp` and again
    /// past it, is the index's: not where the second is another sum, and not where the
    /// `cmp` is of another register.
    #[test]
    fn a_guard_of_the_same_sum_is_the_guard_of_the_index() {
        let first = |patches: &[(u64, &[u8])]| read_in_loop(patches)[0].len();
        assert_eq!(first(&[]), 2, "the guard of the same sum");
        assert_eq!(first(&[(0x1018, &[0xfe])]), 0, "`lea edx, [rdi-2]`");
        assert_eq!(first(&[(0x1012, &[0xf9])]), 0, "`cmp ecx, 1`");
    }

    /// gcc's `switch` at `-O0`: the offset into the table is worked out before the read,
    /// and either register of the read may be the table's.
    ///
    /// ```text
    /// 1000: 83 7d fc 02              cmp  dword [rbp-0x4],2
    /// 1004: 77 23                    ja   0x1029
    /// 1006: 8b 45 fc                 mov  eax,[rbp-0x4]
    /// 1009: 48 8d 14 85 00 00 00 00  lea  rdx,[rax*4]
    /// 1011: 48 8d 05 e8 0f 00 00     lea  rax,[rip+..]      # 0x2000
    /// 1018: 8b 04 02                 mov  eax,[rdx+rax]
    /// 101b: 48 98                    cdqe
    /// 101d: 48 8d 15 dc 0f 00 00     lea  rdx,[rip+..]      # 0x2000
    /// 1024: 48 01 d0                 add  rax,rdx
    /// 1027: ff e0                    jmp  rax
    /// ```
    const OFFSET_FIRST: [u8; 0x29] = [
        0x83, 0x7d, 0xfc, 0x02, 0x77, 0x23, 0x8b, 0x45, 0xfc, 0x48, 0x8d, 0x14, 0x85, 0, 0, 0, 0, 0x48, 0x8d, 0x05, 0xe8, 0x0f, 0, 0, 0x8b, 0x04, 0x02, 0x48, 0x98, 0x48, 0x8d, 0x15, 0xdc, 0x0f, 0, 0,
        0x48, 0x01, 0xd0, 0xff, 0xe0,
    ];

    #[test]
    fn a_table_read_at_an_offset_worked_out_first_is_read_by_its_index() {
        let targets: Vec<u64> = cases(0x1030, 6).collect();
        let read = |code: &[u8]| {
            let s = resolve_code(code, 0x1027, &targets, None);
            (s.index_reg.clone(), s.read_by_an_index(), s.bound(), s.cases.len())
        };
        assert_eq!(read(&OFFSET_FIRST), (Some("rax".into()), true, Some(2), 3), "the index is what was multiplied");
        // The same read with its registers the other way round: `[rax+rdx]`.
        let mut swapped = OFFSET_FIRST;
        swapped[0x1a] = 0x10;
        assert_eq!(read(&swapped), (Some("rax".into()), true, Some(2), 3), "either register may hold the table");
        // `[rax*8]`: no index of these entries, and what the guard counts is none of them.
        let mut eights = OFFSET_FIRST;
        eights[0x0c] = 0xc5;
        assert_eq!(read(&eights), (Some("rax".into()), false, None, 6), "an offset by another step is not an index");
        // `cmp eax,8; ja; lea rdx,[0x2000]; movsxd rax,[rdx+rax]; add rax,rdx; jmp rax`: the
        // guard is of the offset, and counts bytes.
        const GUARDED_OFFSET: [u8; 0x15] = [0x83, 0xf8, 0x08, 0x77, 0x2b, 0x48, 0x8d, 0x15, 0xf4, 0x0f, 0, 0, 0x48, 0x63, 0x04, 0x02, 0x48, 0x01, 0xd0, 0xff, 0xe0];
        let guarded = resolve_code(&GUARDED_OFFSET, 0x1013, &targets, None);
        assert_eq!((guarded.table, guarded.read_by_an_index(), guarded.bound()), (Some(Va(0x2000)), false, None), "a guard of an offset counts no entries");
    }

    /// clang's guard at `-O0`: the index is put in the frame, and what is left in the
    /// register is taken down and compared in one.
    ///
    /// ```text
    /// 1000: 48 8b 45 f8              mov    rax,[rbp-0x8]
    /// 1004: 48 89 45 f0              mov    [rbp-0x10],rax
    /// 1008: 48 83 e8 02              sub    rax,2
    /// 100c: 77 22                    ja     0x1030
    /// 100e: 48 8b 45 f0              mov    rax,[rbp-0x10]
    /// 1012: 48 8d 0d e7 0f 00 00     lea    rcx,[rip+..]    # 0x2000
    /// 1019: 48 63 04 81              movsxd rax,[rcx+rax*4]
    /// 101d: 48 01 c8                 add    rax,rcx
    /// 1020: ff e0                    jmp    rax
    /// ```
    #[test]
    fn a_guard_that_subtracts_is_of_the_index_kept_in_the_frame() {
        const KEPT: [u8; 0x22] = [
            0x48, 0x8b, 0x45, 0xf8, 0x48, 0x89, 0x45, 0xf0, 0x48, 0x83, 0xe8, 0x02, 0x77, 0x22, 0x48, 0x8b, 0x45, 0xf0, 0x48, 0x8d, 0x0d, 0xe7, 0x0f, 0, 0, 0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8, 0xff,
            0xe0,
        ];
        let targets: Vec<u64> = cases(0x1030, 6).collect();
        let bound = |code: &[u8]| resolve_code(code, 0x1020, &targets, None).bound();
        assert_eq!(bound(&KEPT), Some(2), "the guard of what was put in the frame");
        // Another place in the frame, and what is left after the `sub`: neither was compared.
        let mut elsewhere = KEPT;
        elsewhere[0x07] = 0xe0;
        assert_eq!(bound(&elsewhere), None, "stored elsewhere");
        let mut after = KEPT;
        after[0x0e..0x12].copy_from_slice(&[0x90; 4]);
        assert_eq!(bound(&after), None, "the index is what the `sub` left");
    }
}
