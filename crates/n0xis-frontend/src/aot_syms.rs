// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`AotNames`] — the managed method names a .NET NativeAOT image carries in
//! its own metadata, as a source of names beside every other.
//!
//! `aot symbols` read these on request and nothing else saw them: a decompiled
//! body of a NativeAOT image printed `sub_…` for itself and for every call
//! while the names sat in the image. They are a **managed** layer of
//! [`crate::static_names::StaticNames`], the place an IL2CPP index already
//! occupies, so the rules are that layer's: the project's own names (a rename)
//! and a matching PDB win over them, and they win over the image's export
//! table and over signature guesses.
//!
//! **Exact starts only.** The metadata states where a method begins and not
//! where it ends, so an address inside a method is not given the method's name
//! here: the closest preceding named start could as well be a different,
//! unnamed function, and a wrong name is worse than none.
//!
//! **The body behind an unboxing stub.** A method on a value type is reached
//! through a stub, `add rcx, 8; jmp T`, that the metadata names; the body `T`
//! usually has no name of its own. `T` is given the stub's name when nothing in
//! the metadata names `T` and every stub that jumps to `T` agrees on the name,
//! and the answer says so ([`AotName::BehindStub`], `n0x why`).
//!
//! **Cost.** Reading the metadata of a large image takes seconds. The table is
//! kept per process (one memo, keyed by the image's digest) and between
//! processes in `.n0x/aot-names/`, keyed by the same digest and by
//! [`GENERATION`]; an image without NativeAOT metadata keeps that answer too,
//! so a PE that is not one pays the scan once.

use std::sync::{Arc, Mutex};

use n0xis_contracts::{SymKind, Symbol, Va};
use n0xis_project::annotate::Scope;
use n0xis_sources::{ImageFormat, ImageSource, MemorySource, SymbolProvider};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::source::Src;

/// Bumped whenever what is kept changes — the reader of the metadata, the
/// stub rule, this layout — so a table kept by an older build is read again
/// instead of served.
const GENERATION: &str = "aot1";

/// How a name of this layer was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AotName {
    /// The metadata names this start.
    Method,
    /// Nothing in the metadata names this start; the unboxing stub at the
    /// address carried does, and jumps here.
    BehindStub(Va),
}

/// One image's names, sorted by RVA. Names are slices of one string, so a
/// table of 170 000 names is three arrays and a buffer rather than 170 000
/// allocations — which is what keeps a reload from the store cheap.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Table {
    rvas: Vec<u32>,
    /// 0 for a start the metadata names; otherwise the RVA of the stub whose
    /// name it carries. A stub at RVA 0 cannot exist (that is the header).
    behind: Vec<u32>,
    /// Byte length of each name in `blob`, in the order of `rvas`.
    lens: Vec<u32>,
    blob: String,
    /// Byte offset of each name in `blob`; derived on load, not kept.
    #[serde(skip)]
    starts: Vec<u32>,
}

impl Table {
    fn index(mut self) -> Option<Self> {
        let n = self.rvas.len();
        if self.behind.len() != n || self.lens.len() != n {
            return None;
        }
        let mut at = 0u32;
        self.starts = Vec::with_capacity(n);
        for &len in &self.lens {
            self.starts.push(at);
            at = at.checked_add(len)?;
        }
        (at as usize == self.blob.len() && self.rvas.windows(2).all(|w| w[0] < w[1])).then_some(self)
    }

    fn name(&self, i: usize) -> Option<&str> {
        let start = *self.starts.get(i)? as usize;
        self.blob.get(start..start + *self.lens.get(i)? as usize)
    }
}

/// What the store keeps for one image: its names, or that it has none.
#[derive(Serialize, Deserialize)]
enum Kept {
    Names(Table),
    /// Why there are none — the reader's own refusal, kept so it is not paid
    /// again.
    None(String),
}

/// A NativeAOT image's method names, bound at its preferred base.
pub struct AotNames {
    table: Arc<Table>,
    base: u64,
    fingerprint: String,
}

/// The last image's table in this process: `(digest, table or none)`.
type Memo = Option<(String, Option<Arc<Table>>)>;
static MEMO: Mutex<Memo> = Mutex::new(None);

impl AotNames {
    /// The names of a static PE that is a NativeAOT image; `None` for any other
    /// target, and for one whose file cannot be identified (nothing to key the
    /// kept table by, and a table read for an unnamed image could be served for
    /// another).
    pub fn for_target(src: &Src, scope: &Scope) -> Option<Self> {
        let Src::Static(img) = src else { return None };
        if img.format() != ImageFormat::Pe {
            return None;
        }
        let Scope::Image(digest) = scope else { return None };
        let table = table_for(img, digest)?;
        let fingerprint = format!("aot:{digest}:{}:{GENERATION}", table.rvas.len());
        Some(AotNames { table, base: img.image_base().0, fingerprint })
    }

    /// The name this layer gives exactly `va`, and how it was given.
    pub fn name_at(&self, va: Va) -> Option<(&str, AotName)> {
        let rva = u32::try_from(va.0.checked_sub(self.base)?).ok()?;
        let i = self.table.rvas.binary_search(&rva).ok()?;
        let how = match self.table.behind[i] {
            0 => AotName::Method,
            stub => AotName::BehindStub(Va(self.base + u64::from(stub))),
        };
        Some((self.table.name(i)?, how))
    }
}

impl SymbolProvider for AotNames {
    fn symbol_at(&self, va: Va) -> Option<Symbol> {
        let (name, _) = self.name_at(va)?;
        Some(Symbol { va, module: String::new(), name: name.to_string(), kind: SymKind::Function })
    }

    /// Method names, not relocations.
    fn slot_target(&self, _va: Va) -> Option<Va> {
        None
    }

    /// An artifact cached before these names were read must not be served
    /// after: the digest names the image, the count and generation what was
    /// read from it.
    fn symbol_fingerprint(&self) -> String {
        self.fingerprint.clone()
    }
}

/// The table for the image of `digest`: from this process's memo, else from
/// the store, else read from the image and kept in both.
fn table_for(img: &ImageSource, digest: &str) -> Option<Arc<Table>> {
    {
        let guard = MEMO.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((d, table)) = guard.as_ref()
            && d == digest
        {
            return table.clone();
        }
    }
    let key = store_key(digest);
    let kept = key
        .as_deref()
        .and_then(|k| n0xis_project::store::AOT_NAMES.get(k).ok().flatten())
        .and_then(|raw| serde_json::from_str::<Kept>(&raw).ok());
    let table = match kept {
        Some(Kept::Names(t)) => t.index(),
        Some(Kept::None(_)) => None,
        None => {
            let kept = match read_table(img, img.image_base().0) {
                Ok(t) => Kept::Names(t),
                Err(why) => Kept::None(why),
            };
            // A store that cannot be written costs a read next time.
            if let Some(k) = key.as_deref()
                && let Ok(json) = serde_json::to_string(&kept)
            {
                let _ = n0xis_project::store::AOT_NAMES.put(k, &json);
            }
            match kept {
                Kept::Names(t) => t.index(),
                Kept::None(_) => None,
            }
        }
    }
    .map(Arc::new);
    let mut guard = MEMO.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((digest.to_string(), table.clone()));
    table
}

/// `fnv1a64:0123…` → `aot1-0123…`: the store refuses `:` in a key.
fn store_key(digest: &str) -> Option<String> {
    let hex = digest.rsplit(':').next()?;
    (!hex.is_empty() && hex.chars().all(|c| c.is_ascii_alphanumeric())).then(|| format!("{GENERATION}-{hex}"))
}

/// `add rcx, 8` — the stub's whole adjustment of `this` past the method table
/// pointer of a boxed value.
const ADD_RCX_8: [u8; 4] = [0x48, 0x83, 0xC1, 0x08];

/// Where an unboxing stub at `rva` jumps: `add rcx, 8` followed by a `jmp`
/// with a 32- or 8-bit displacement. `None` for anything else.
fn stub_target(src: &dyn MemorySource, base: u64, rva: u32) -> Option<u32> {
    let bytes = src.read(Va(base + u64::from(rva)), 9).ok()?;
    if bytes.get(..4)? != ADD_RCX_8 {
        return None;
    }
    let next = |len: u32| rva.checked_add(4 + len);
    let target = match bytes.get(4)? {
        0xE9 => i64::from(next(5)?) + i64::from(i32::from_le_bytes(bytes.get(5..9)?.try_into().ok()?)),
        0xEB => i64::from(next(2)?) + i64::from(*bytes.get(5)? as i8),
        _ => return None,
    };
    u32::try_from(target).ok().filter(|&t| t != 0)
}

/// Read an image's names from its metadata, and name the bodies behind its
/// unboxing stubs. `Err` carries the reader's reason when it has none. Not yet
/// indexed: [`Table::index`] checks it, as it checks one read from the store.
fn read_table(src: &dyn MemorySource, base: u64) -> Result<Table, String> {
    let art = n0xis_core::parse_aot(src, Va(base)).map_err(|e| e.to_string())?;
    table_from(art.symbols.into_iter().map(|s| (s.rva, s.name)), src, base)
}

/// The table of the metadata's `(rva, name)` pairs, with the bodies behind
/// unboxing stubs named.
fn table_from(names: impl IntoIterator<Item = (u32, String)>, src: &dyn MemorySource, base: u64) -> Result<Table, String> {
    // One name a start. The reader keeps the first of a start's names; a
    // second one at the same start is not a second method, so it is dropped
    // rather than allowed to overwrite.
    let mut named: std::collections::BTreeMap<u32, (String, u32)> = std::collections::BTreeMap::new();
    for (rva, name) in names {
        named.entry(rva).or_insert((name, 0));
    }
    // The bodies behind stubs: a body is named after its stub only where the
    // metadata names it nothing and every stub jumping to it agrees.
    let mut behind: std::collections::BTreeMap<u32, Option<(String, u32)>> = std::collections::BTreeMap::new();
    for (&rva, (name, _)) in &named {
        let Some(target) = stub_target(src, base, rva) else { continue };
        if named.contains_key(&target) {
            continue;
        }
        behind
            .entry(target)
            .and_modify(|seen| {
                if seen.as_ref().is_some_and(|(n, _)| n != name) {
                    *seen = None;
                }
            })
            .or_insert_with(|| Some((name.clone(), rva)));
    }
    for (target, agreed) in behind {
        if let Some(entry) = agreed {
            named.insert(target, entry);
        }
    }
    let mut table = Table::default();
    for (rva, (name, stub)) in named {
        table.rvas.push(rva);
        table.behind.push(stub);
        table.lens.push(u32::try_from(name.len()).map_err(|_| "a name longer than 4 GiB".to_string())?);
        table.blob.push_str(&name);
    }
    Ok(table)
}

/// Every managed name a target has: the project's IL2CPP index where one fits
/// it, else the NativeAOT image's own metadata. One door for every command
/// that names functions, so a function list and a decompile cannot disagree
/// about whether an image's managed names are shown.
///
/// The two never both describe one image — an IL2CPP binary carries no
/// ReadyToRun header — so the index, which the user imported for this very
/// image, is asked first and the image's metadata only when it is not attached.
pub struct ManagedNames {
    index: crate::il2cpp_caps::IndexAttach,
    aot: Option<AotNames>,
}

impl ManagedNames {
    pub fn for_target(args: &Value, src: &Src) -> Self {
        let index = crate::il2cpp_caps::attach_for(args, src);
        let aot = match index.symbols() {
            Some(_) => None,
            None => AotNames::for_target(src, &crate::annotation_syms::scope_of(src)),
        };
        ManagedNames { index, aot }
    }

    /// The managed layer of the composition, if this target has one.
    pub fn layer(&self) -> Option<crate::static_names::Managed<'_>> {
        match (self.index.symbols(), &self.aot) {
            (Some(index), _) => Some(crate::static_names::Managed::Index(index)),
            (None, Some(aot)) => Some(crate::static_names::Managed::NativeAot(aot)),
            (None, None) => None,
        }
    }

    /// The index's note, where it has one; the image's own metadata needs none
    /// — `n0x why` names it as each name's source.
    pub fn annotate(&self, resp: n0xis_contracts::Response<Value>) -> n0xis_contracts::Response<Value> {
        self.index.annotate(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::static_names::{Managed, NameLayer, StaticNames};
    use n0xis_core::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, Pass};
    use n0xis_sources::Snapshot;

    const BASE: u64 = 0x1000_0000;

    /// At RVA 0x1000 a method that calls the unboxing stub at 0x1100 and the
    /// method at 0x1200; the stub (`add rcx, 8; jmp 0x1180`) leads to an
    /// unnamed body. A second stub at 0x1300 with another name jumps to the
    /// body at 0x1380, as does a third at 0x1400 with a third name.
    fn image() -> Snapshot {
        let caller = vec![
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0xE8, 0xF7, 0x00, 0x00, 0x00, // call 0x1100
            0xE8, 0xF2, 0x01, 0x00, 0x00, // call 0x1200
            0x48, 0x83, 0xC4, 0x28, // add rsp, 0x28
            0xC3,
        ];
        // `add rcx, 8; jmp rel32`, the displacement from the stub's end.
        let stub = |rel: i32| [&[0x48, 0x83, 0xC1, 0x08, 0xE9][..], &rel.to_le_bytes()].concat();
        Snapshot::builder()
            .region(Va(BASE + 0x1000), caller)
            .region(Va(BASE + 0x1100), stub(0x1180 - 0x1109))
            .region(Va(BASE + 0x1180), vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])
            .region(Va(BASE + 0x1200), vec![0x31, 0xC0, 0xC3])
            .region(Va(BASE + 0x1300), stub(0x1380 - 0x1309))
            .region(Va(BASE + 0x1380), vec![0xC3])
            .region(Va(BASE + 0x1400), stub(0x1380 - 0x1409))
            .build()
    }

    fn names(img: &Snapshot) -> AotNames {
        let metadata = [(0x1000, "App.Caller.Run"), (0x1100, "App.Point.Length"), (0x1200, "App.Util.Zero"), (0x1300, "App.A.F"), (0x1400, "App.B.G")];
        let table = table_from(metadata.map(|(rva, n)| (rva, n.to_string())), img, BASE).unwrap().index().unwrap();
        AotNames { table: Arc::new(table), base: BASE, fingerprint: "aot:test".into() }
    }

    fn pseudo(img: &Snapshot, names: &dyn SymbolProvider) -> (String, String) {
        let arch = n0xis_arch::X64::new();
        let ctx = Ctx::new(img, &arch).with_symbols(names);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(BASE + 0x1000), 64)).unwrap();
        let input = DecompInput { cfg, style: DecompStyle::Structured, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        let f = DecompPass.run(&ctx, input).unwrap();
        (f.signature, f.pseudo.join("\n"))
    }

    /// The body and its calls are named by the metadata — and, on the same
    /// bytes with no such layer, are not: the fixture is not one that names
    /// itself.
    #[test]
    fn a_body_and_its_calls_carry_the_metadatas_names() {
        let img = image();
        let local = crate::annotation_syms::LocalNames::none();
        let aot = names(&img);
        let with = StaticNames::without_image(&local, Some(Managed::NativeAot(&aot)));
        let (signature, body) = pseudo(&img, &with);
        assert!(signature.contains("App_Caller_Run"), "{signature}");
        assert!(body.contains("App_Point_Length(") && body.contains("App_Util_Zero("), "{body}");

        let without = StaticNames::without_image(&local, None);
        let (signature, body) = pseudo(&img, &without);
        assert!(signature.contains("sub_10001000") && body.contains("sub_10001100(") && body.contains("sub_10001200("), "{signature}\n{body}");
    }

    /// The body behind a stub carries the stub's name, and says it is behind
    /// it; a body two stubs disagree about is named by neither.
    #[test]
    fn the_body_behind_an_unboxing_stub_is_named_and_marked() {
        let img = image();
        let aot = names(&img);
        assert_eq!(aot.name_at(Va(BASE + 0x1180)), Some(("App.Point.Length", AotName::BehindStub(Va(BASE + 0x1100)))));
        assert_eq!(aot.name_at(Va(BASE + 0x1100)), Some(("App.Point.Length", AotName::Method)));
        assert_eq!(aot.name_at(Va(BASE + 0x1380)), None, "two stubs name it differently");
        let local = crate::annotation_syms::LocalNames::none();
        let all = StaticNames::without_image(&local, Some(Managed::NativeAot(&aot)));
        let layers: Vec<NameLayer> = all.names_at(Va(BASE + 0x1180)).into_iter().map(|n| n.layer).collect();
        assert_eq!(layers, vec![NameLayer::NativeAot(AotName::BehindStub(Va(BASE + 0x1100)))]);
        assert_eq!(aot.name_at(Va(BASE + 0x1181)), None, "an address inside a method is not named by its start");
    }

    #[test]
    fn a_table_with_lengths_that_do_not_cover_its_names_is_refused() {
        let t = Table { rvas: vec![0x10, 0x20], behind: vec![0, 0], lens: vec![1, 1], blob: "abc".into(), starts: Vec::new() };
        assert!(t.index().is_none());
        let t = Table { rvas: vec![0x20, 0x10], behind: vec![0, 0], lens: vec![1, 2], blob: "abc".into(), starts: Vec::new() };
        assert!(t.index().is_none(), "unsorted starts would break the lookup");
        let t = Table { rvas: vec![0x10, 0x20], behind: vec![0, 0x99], lens: vec![1, 2], blob: "abc".into(), starts: Vec::new() }.index().unwrap();
        assert_eq!((t.name(0), t.name(1)), (Some("a"), Some("bc")));
    }

    #[test]
    fn a_digest_becomes_a_key_the_store_accepts() {
        assert_eq!(store_key("fnv1a64:00ff").as_deref(), Some("aot1-00ff"));
        assert_eq!(store_key("fnv1a64:"), None);
    }
}
