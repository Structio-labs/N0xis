// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The jump tables a listing (`decode`) prints as data, and what it says where it did not
//! look for them.
//!
//! The image's `xref` index has every table's address. A listing takes it where it is
//! built already, in the process or under `.n0x/xref-index/`, and never builds it: 20
//! instructions are not worth a decode of the whole image. Where there is none the
//! function around the address is asked, and a listing that leaves it says so.

use std::sync::{Arc, Mutex};

use n0xis_arch::Arch;
use n0xis_core::{CodeTables, Ctx, DecodeInput, Listing, NearFunction, StatedFunction, XrefIndex};
use n0xis_pipeline::XrefPlace;
use n0xis_sources::{MemorySource, SourceId};

use crate::pdb_syms::PdbLookup;
use crate::registry::stated_functions;
use crate::source::Src;

/// What was found, and where nothing was looked for.
pub struct ListedTables {
    pub tables: CodeTables,
    looked: Looked,
}

enum Looked {
    /// Everywhere, or nowhere: a source this does not look in says nothing of it, and
    /// `docs/CLI_COMMANDS.md` says which they are.
    AsStated,
    Near(NearFunction),
    /// No index, and no function stated at or before the address.
    Nowhere,
}

impl ListedTables {
    pub fn of(src: &Src, arch: &dyn Arch, label: &str, input: DecodeInput) -> Self {
        let none = |looked| ListedTables { tables: CodeTables::default(), looked };
        // A process's code is asked of the function around the address, as its bytes may
        // change under an index. Of a snapshot and of raw bytes no function is stated, and a
        // remote agent would send its whole unwind table over the wire for one listing.
        if !arch.recognizes_jump_tables() || matches!(src, Src::Snap(_) | Src::Remote(_)) {
            return none(Looked::AsStated);
        }
        let to = n0xis_contracts::Va(input.start.0.saturating_add(input.max_bytes as u64));
        let index = kept_index(src, arch, label);
        if index.as_ref().is_some_and(|idx| !CodeTables::any_near(idx, input.start, to)) {
            return none(Looked::AsStated);
        }
        let stated = stated(src);
        let ctx = Ctx::new(src.as_mem(), arch).with_stated_functions(&stated, crate::registry::stated_coverage(src));
        if let Some(idx) = index {
            return ListedTables { tables: CodeTables::of_index(&ctx, &idx, input.start, to), looked: Looked::AsStated };
        }
        match CodeTables::of_function_near(&ctx, input.start) {
            Some((tables, near)) => ListedTables { tables, looked: Looked::Near(near) },
            None => none(Looked::Nowhere),
        }
    }

    /// The remark on a listing with rows of code no table was looked for in: none, where
    /// every row is of a place that was.
    pub fn note(&self, src: &Src, listing: &Listing) -> Option<String> {
        let mut rows = listing.insns.iter().map(|r| r.va());
        let (from, read) = match &self.looked {
            Looked::AsStated => return None,
            Looked::Near(near) => (rows.find(|&va| !near.covers(va))?, format!("only the function at {} was read for them", near.start)),
            Looked::Nowhere => (rows.next()?, "no function is stated at or before it to read for them".to_string()),
        };
        let index = match src {
            Src::Static(_) => "the image's `xref` index, which has every table, is not built (`xref to` builds it)",
            Src::Live(_) | Src::Snap(_) | Src::Remote(_) => "a process, whose code can change, has no index of its tables",
        };
        Some(format!("from {from} on a jump table in the code would be listed as instructions: {read}, and {index}"))
    }
}

/// Where the index of an image is kept, by the image and the decoder: worked out from all
/// of its code and relocations, which a session's listings need not read again.
static PLACE_MEMO: Mutex<Option<(SourceId, String, Arc<XrefPlace>)>> = Mutex::new(None);

/// The image's index, where it is built already.
fn kept_index(src: &Src, arch: &dyn Arch, label: &str) -> Option<Arc<XrefIndex>> {
    let Src::Static(image) = src else { return None };
    let decoder = arch.decoder_id().to_string();
    let id = image.identity()?;
    let known = PLACE_MEMO.lock().ok().and_then(|memo| memo.as_ref().filter(|(of, by, _)| *of == id && *by == decoder).map(|(_, _, place)| place.clone()));
    let place = match known {
        Some(place) => place,
        None => {
            let ranges = src.code_ranges_of(None);
            if ranges.is_empty() {
                return None;
            }
            let place = Arc::new(XrefPlace::of(&Ctx::new(image.as_ref(), arch), &ranges, label, &src.code_references()));
            if let Ok(mut memo) = PLACE_MEMO.lock() {
                *memo = Some((id, decoder, place.clone()));
            }
            place
        }
    };
    place.kept()
}

/// An image's functions, and the PDB some of them are from: another PDB found for it (`symbols
/// add`) is another list.
type StatedMemo = Option<(SourceId, Arc<PdbLookup>, Arc<Vec<StatedFunction>>)>;
static STATED_MEMO: Mutex<StatedMemo> = Mutex::new(None);

/// [`stated_functions`], made once for an image: a session lists code by the screen, and
/// on an image of 170 MB the list takes longer than the rest of the answer.
fn stated(src: &Src) -> Arc<Vec<StatedFunction>> {
    let Src::Static(image) = src else { return Arc::new(stated_functions(src)) };
    let Some(id) = image.identity() else { return Arc::new(stated_functions(src)) };
    let pdb = crate::pdb_syms::lookup(image);
    if let Ok(memo) = STATED_MEMO.lock()
        && let Some((of, by, list)) = memo.as_ref()
        && *of == id
        && Arc::ptr_eq(by, &pdb)
    {
        return list.clone();
    }
    let list = Arc::new(stated_functions(src));
    if let Ok(mut memo) = STATED_MEMO.lock() {
        *memo = Some((id, pdb, list.clone()));
    }
    list
}
