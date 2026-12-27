// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! # n0xis-pipeline — wiring the core to concrete inputs
//!
//! Binds a [`MemorySource`](n0xis_sources::MemorySource) and an
//! [`Arch`](n0xis_arch::Arch) into a [`Ctx`](n0xis_core::Ctx) and runs
//! [`Pass`](n0xis_core::Pass)es over it. This is the single place the frontends
//! (`n0xis-cli`, `n0xis-mcp`) call into — they never touch analysis internals,
//! only this façade and the contracts.
//!
//! Phase 1 is deliberately thin: run a pass, get its artifact. **Phase 6**
//! adds [`cfg_cached`] — content-addressed artifact caching so a repeated
//! `ir build`/`decomp pseudo` call over unchanged bytes doesn't re-run
//! decode→CFG→def-use from scratch; see its docs for the invalidation story.

pub use n0xis_arch as arch;
pub use n0xis_contracts as contracts;
pub use n0xis_core as core;
pub use n0xis_project as project;
pub use n0xis_sources as sources;

mod xref_file;

use std::hash::{Hash, Hasher};

use n0xis_arch::Arch;
use n0xis_contracts::Va;
use n0xis_core::{CfgArtifact, CfgInput, CfgPass, Ctx, CoreError, DecodeInput, DecodeOutput, DecodePass, DecompInput, DecompPass, DecompStyle, Pass};
use n0xis_sources::MemorySource;

/// A ready-to-run analysis context over one source + arch.
pub struct Pipeline<'a> {
    ctx: Ctx<'a>,
}

impl<'a> Pipeline<'a> {
    pub fn new(source: &'a dyn MemorySource, arch: &'a dyn Arch) -> Self {
        Pipeline {
            ctx: Ctx::new(source, arch),
        }
    }

    /// Build from a pre-configured context (e.g. one carrying symbols/modules).
    pub fn from_ctx(ctx: Ctx<'a>) -> Self {
        Pipeline { ctx }
    }

    /// The source's provenance label, for `meta.source`.
    pub fn source_label(&self) -> String {
        self.ctx.source.label()
    }

    /// Run any pass against this pipeline's context.
    pub fn run<P: Pass>(&self, pass: &P, input: P::In) -> Result<P::Out, CoreError> {
        pass.run(&self.ctx, input)
    }

    /// Convenience: linear disassembly of ~`count` instructions from `start`.
    pub fn disassemble(&self, start: Va, count: usize) -> Result<DecodeOutput, CoreError> {
        self.run(&DecodePass, DecodeInput::count(start, count))
    }
}

/// Content-addressed key: a hash of everything that determines `CfgPass`'s
/// output — the source's provenance label (two sources can have identical
/// bytes at the same address but resolve call-target names differently, e.g.
/// a live process vs. a static file), the input, and **the actual bytes**
/// `CfgPass` would decode, read once up front so the key is bytes-derived
/// rather than address-derived. That last part is what makes the cache safe
/// to use against a live process: if the target's code changed since the
/// last call (self-modifying code, a hot-patched function, a redeployed
/// DLL...), the hash changes and the cache misses — it never hands back an
/// artifact for bytes that aren't there anymore.
fn cfg_cache_key(source_label: &str, input: CfgInput, probe: &[u8]) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    "cfg".hash(&mut h);
    source_label.hash(&mut h);
    input.start.0.hash(&mut h);
    input.max_bytes.hash(&mut h);
    input.auto_end.hash(&mut h);
    probe.hash(&mut h);
    format!("{}{:016x}", cfg_cache_generation(), h.finish())
}

/// What the whole image holds, for the scope of a cache key: a CFG reads jump
/// tables and a decompile reads vtables and strings from outside the function,
/// so keyed on the function's own bytes alone, a file changed in place with
/// the function unchanged was answered from the old file's entry. Measured: a
/// position-independent executable relinked so that its vtable slots hold
/// their methods in the file kept `Plugin::drive`'s call unresolved, as it had
/// been while the slots read zero, until `.n0x/decomp-cache/` was deleted by
/// hand. A source whose bytes can change (a live process, a remote agent) has
/// no identity, and its entries stay keyed on the bytes read.
fn image_identity(ctx: &Ctx) -> String {
    ctx.source.identity().map(|id| format!("|{id}")).unwrap_or_default()
}

/// Key prefix shared by every entry this build may read: `cfg-<fingerprint>-`.
/// Carried *in the key* rather than mixed into the hash so the store can sweep
/// other generations by name (see [`n0xis_project::ir_cache::retain_prefix`]) —
/// a content-addressed cache has no expiry of its own, and a per-build
/// fingerprint without a sweep would just pile up unreachable generations.
fn cfg_cache_generation() -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    analysis_fingerprint().hash(&mut h);
    format!("cfg-{:08x}-", h.finish() as u32)
}

/// Identity of the **analyzer**, not the target — the other half of a sound
/// cache key. Identical bytes analyzed by a *different build* can legitimately
/// produce a different `CfgArtifact` (a new terminator class, a tail call the
/// old build called an indirect branch, a noreturn callee it didn't know), so
/// a key made only of target facts hands back pre-upgrade artifacts forever.
/// That is exactly the stale-data failure CONCEPT §3 rule 6 forbids, and it
/// bites hardest during development, where the analysis changes hourly.
///
/// The fingerprint is the crate version plus the running executable's own
/// mtime: stable for a released binary (so the cache still works across runs),
/// and automatically different after every rebuild (so a changed pass can
/// never be masked by its own cache). Best-effort — if the exe can't be
/// stat'ed, the version alone still separates releases.
fn analysis_fingerprint() -> String {
    let build = std::env::current_exe()
        .and_then(|p| p.metadata())
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}+{build}", env!("CARGO_PKG_VERSION"))
}

/// What a context chose that makes its graph another graph for the same bytes, as a
/// key's part: one place for the CFG cache and the decomp cache. A graph that asked
/// its callees whether they return; one whose tables were read against the image's
/// table bases rather than its own code's.
fn graph_choices(ctx: &Ctx) -> String {
    format!(
        "{}{}",
        if ctx.noreturn_on_demand { "|noreturn-asked" } else { "" },
        if ctx.table_bases.is_some() { "|image-table-bases" } else { "" },
    )
}

/// Drop cache entries left by *other* builds — once per process, on the first
/// cached run. Best-effort: a failed sweep (no project, read-only dir, a file
/// held open) is not a reason to fail an analysis.
fn sweep_stale_generations_once() {
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = n0xis_project::ir_cache::retain_prefix(&cfg_cache_generation());
    });
}

/// Run [`CfgPass`] through the disk-backed `.n0x/ir-cache/` cache (ROADMAP
/// Phase 6). Returns `(artifact, true)` on a cache hit, `(artifact, false)`
/// on a miss (freshly computed and stored). A cache-read/parse failure is
/// always treated as a miss — the cache is a fast path only, never a
/// correctness dependency (CONCEPT §3 rule 6: never silently give stale
/// data). Requires a resolvable `.n0x/` project; falls back to an uncached
/// run when none exists (e.g. an inline `--bytes` one-off with no project).
pub fn cfg_cached(ctx: &Ctx, input: CfgInput) -> Result<(CfgArtifact, bool), CoreError> {
    let probe = ctx.source.read(input.start, input.max_bytes).unwrap_or_default();
    // The symbol provider is part of the key, not just the bytes: a CFG
    // artifact embeds *resolved* call names, so keying on bytes alone made an
    // imported IL2CPP index invisible on every function already analyzed
    // (measured — the fix needed deleting `.n0x/ir-cache/` by hand). Providers
    // whose names derive from the same bytes return an empty fingerprint, so
    // this leaves existing keys untouched.
    let fingerprint = ctx.symbols.map(|s| s.symbol_fingerprint()).unwrap_or_default();
    // The decoder is part of the identity of the answer, not a rendering
    // choice: the same bytes read as x86-64 and as AArch64 are two different
    // programs. Without it the cache returned whichever architecture was asked
    // for first — an ARM64 image analysed as x64 and then, correctly, as arm64
    // got the x64 garbage both times, with no error and no way to tell.
    let scope = format!(
        "{}|{}{}{}{}",
        ctx.source.label(),
        ctx.arch.decoder_id(),
        image_identity(ctx),
        if fingerprint.is_empty() { String::new() } else { format!("|{fingerprint}") },
        graph_choices(ctx),
    );
    let key = cfg_cache_key(&scope, input, &probe);
    sweep_stale_generations_once();

    if let Ok(Some(json)) = n0xis_project::ir_cache::get(&key)
        && let Ok(art) = serde_json::from_str::<CfgArtifact>(&json)
    {
        return Ok((art, true));
    }
    let art = CfgPass.run(ctx, input)?;
    if let Ok(json) = serde_json::to_string(&art) {
        let _ = n0xis_project::ir_cache::put(&key, &json);
    }
    Ok((art, false))
}

/// Key prefix shared by every decomp-cache entry this build may read. Its own
/// generation (separate directory, separate sweep) so upgrading the renderer
/// invalidates decomp results without touching the CFG cache and vice-versa.
fn decomp_cache_generation() -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    analysis_fingerprint().hash(&mut h);
    format!("decomp-{:08x}-", h.finish() as u32)
}

fn sweep_stale_decomp_once() {
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = n0xis_project::decomp_cache::retain_prefix(&decomp_cache_generation());
    });
}

/// The cache key for a decompiled function: the same content basis as
/// [`cfg_cache_key`] (source scope incl. symbol fingerprint, input, the actual
/// probed bytes) plus the render `style` and the user variable renames — the
/// three things beyond the CFG that change the pseudo-C. Renames are folded in
/// directly (not only via the symbol fingerprint) so the key is correct even for
/// a source that carries no fingerprint.
fn hash_map_sorted(h: &mut std::collections::hash_map::DefaultHasher, map: &std::collections::HashMap<String, String>) {
    let mut pairs: Vec<(&String, &String)> = map.iter().collect();
    pairs.sort();
    for (k, v) in pairs {
        k.hash(h);
        v.hash(h);
    }
}

fn decomp_cache_key(
    scope: &str,
    input: CfgInput,
    probe: &[u8],
    style: DecompStyle,
    var_names: &std::collections::HashMap<String, String>,
    var_types: &std::collections::HashMap<String, String>,
    struct_defs: &std::collections::HashMap<String, std::collections::BTreeMap<i64, String>>,
) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    "decomp".hash(&mut h);
    scope.hash(&mut h);
    input.start.0.hash(&mut h);
    input.max_bytes.hash(&mut h);
    input.auto_end.hash(&mut h);
    probe.hash(&mut h);
    let style_tag: u8 = match style {
        DecompStyle::Goto => 0,
        DecompStyle::Structured => 1,
        DecompStyle::Ssa => 2,
    };
    style_tag.hash(&mut h);
    hash_map_sorted(&mut h, var_names);
    "types".hash(&mut h); // separator so {a:b}+{} differs from {}+{a:b}
    hash_map_sorted(&mut h, var_types);
    "structs".hash(&mut h);
    let mut sd: Vec<(&String, &std::collections::BTreeMap<i64, String>)> = struct_defs.iter().collect();
    sd.sort_by(|a, b| a.0.cmp(b.0));
    for (name, fields) in sd {
        name.hash(&mut h);
        for (off, fname) in fields {
            off.hash(&mut h);
            fname.hash(&mut h);
        }
    }
    format!("{}{:016x}", decomp_cache_generation(), h.finish())
}

/// Decompile the function at `input.start` through the disk-backed
/// `.n0x/decomp-cache/` — the display-shaped result (`explain=false`,
/// `strip_block_labels=true`), returned as its JSON envelope-`data`. `(v, true)`
/// on a cache hit, `(v, false)` on a miss (built via [`cfg_cached`] +
/// [`DecompPass`], stored). Returns the artifact as a [`serde_json::Value`]
/// because [`PseudoFunction`] holds `&'static str` fields it cannot deserialize
/// into — and the caller only needs to read/adjust the JSON (e.g. prepend a
/// comment header) before emitting it. Read/parse failure is a miss, never stale;
/// no project → an uncached run. The `explain=true` delta path is intentionally
/// not cached (rare, and its payload dwarfs the pseudo-C) — call the pass directly.
pub fn decomp_cached(
    ctx: &Ctx,
    input: CfgInput,
    style: DecompStyle,
    var_names: &std::collections::HashMap<String, String>,
    var_types: &std::collections::HashMap<String, String>,
    struct_defs: &std::collections::HashMap<String, std::collections::BTreeMap<i64, String>>,
) -> Result<(serde_json::Value, bool), CoreError> {
    let probe = ctx.source.read(input.start, input.max_bytes).unwrap_or_default();
    let mut fingerprint = ctx.symbols.map(|s| s.symbol_fingerprint()).unwrap_or_default();
    // Whole-program types change the *rendering*, not the CFG, so only this
    // cache needs to know about them — but it definitely does: a decompile
    // cached before `analyze --typeflow` embeds the untyped signature.
    let flow = ctx.type_flow.map(|f| f.type_flow_fingerprint()).unwrap_or_default();
    if !flow.is_empty() {
        fingerprint.push('+');
        fingerprint.push_str(&flow);
    }
    // Class layouts change the rendering the same way, and for a sharper reason:
    // a decompile cached before `analyze --layout` embeds the *unresolved*
    // `(*rax->field_0x30)(…)` that the layout would now devirtualize.
    let layout = ctx.layout.map(|l| l.layout_fingerprint()).unwrap_or_default();
    if !layout.is_empty() {
        fingerprint.push('+');
        fingerprint.push_str(&layout);
    }
    // The decoder is part of the identity of the answer, not a rendering
    // choice: the same bytes read as x86-64 and as AArch64 are two different
    // programs. Without it the cache returned whichever architecture was asked
    // for first — an ARM64 image analysed as x64 and then, correctly, as arm64
    // got the x64 garbage both times, with no error and no way to tell.
    let scope = format!(
        "{}|{}{}{}{}",
        ctx.source.label(),
        ctx.arch.decoder_id(),
        image_identity(ctx),
        if fingerprint.is_empty() { String::new() } else { format!("|{fingerprint}") },
        graph_choices(ctx),
    );
    let key = decomp_cache_key(&scope, input, &probe, style, var_names, var_types, struct_defs);
    sweep_stale_decomp_once();

    if let Ok(Some(json)) = n0xis_project::decomp_cache::get(&key)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&json)
    {
        return Ok((v, true));
    }
    let pf = with_kept_answers(ctx, || {
        let (cfg, _) = cfg_cached(ctx, input)?;
        DecompPass.run(ctx, DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: var_names.clone(), var_types: var_types.clone(), struct_defs: struct_defs.clone() })
    })?;
    let json = serde_json::to_string(&pf).map_err(|e| CoreError::Other(e.to_string()))?;
    let _ = n0xis_project::decomp_cache::put(&key, &json);
    let v = serde_json::from_str(&json).map_err(|e| CoreError::Other(e.to_string()))?;
    Ok((v, false))
}

/// Key prefix of the answers kept about an image's functions: the analyzer's
/// generation, as for every kept answer, and the format of what is kept, on its
/// own for the reason [`discover_cache_generation`] gives.
fn answers_cache_generation() -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    analysis_fingerprint().hash(&mut h);
    format!("answers{ANSWERS_FORMAT}-{:08x}-", h.finish() as u32)
}

/// The format of a kept [`n0xis_core::KeptAnswers`].
const ANSWERS_FORMAT: u32 = 2;

/// The project's `.n0x/answers-cache/`, one entry an image, keyed by the
/// analyzer's generation and what the answers are about (the image, its names,
/// the decoder). A read or parse failure is no entry.
struct ProjectAnswers;

impl ProjectAnswers {
    fn key(identity: &str) -> String {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        "answers".hash(&mut h);
        identity.hash(&mut h);
        format!("{}{:016x}", answers_cache_generation(), h.finish())
    }
}

impl n0xis_core::AnswerStore for ProjectAnswers {
    fn load(&self, identity: &str) -> Option<n0xis_core::KeptAnswers> {
        static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        SWEPT.get_or_init(|| {
            let _ = n0xis_project::store::KEPT_ANSWERS.retain_prefix(&answers_cache_generation());
        });
        let json = n0xis_project::store::KEPT_ANSWERS.get(&Self::key(identity)).ok()??;
        serde_json::from_str(&json).ok()
    }

    fn store(&self, identity: &str, answers: &n0xis_core::KeptAnswers) {
        if let Ok(json) = serde_json::to_string(answers) {
            let _ = n0xis_project::store::KEPT_ANSWERS.put(&Self::key(identity), &json);
        }
    }
}

/// Run `f`, a decompile or anything else that asks callees what they take, give
/// back and whether they come back, with the answers an earlier process kept for
/// this image, and keep what it adds. A command line runs one process a function,
/// and each asked every callee again: `decomp pseudo` took twice as long for it.
pub fn with_kept_answers<R>(ctx: &Ctx, f: impl FnOnce() -> R) -> R {
    n0xis_core::with_kept_answers(ctx, &ProjectAnswers, f)
}

/// Generation prefix for the reverse-xref index — the analyzer fingerprint, so a
/// rebuilt decoder never reads a previous build's index (same discipline as
/// [`cfg_cache_generation`]). Carried in the key so [`retain_prefix`] can sweep
/// stale generations by name.
fn xref_cache_generation() -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    analysis_fingerprint().hash(&mut h);
    format!("xref-{:08x}-", h.finish() as u32)
}

fn sweep_stale_xref_once() {
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = n0xis_project::xref_index::retain_prefix(&xref_cache_generation());
    });
}

/// Generation prefix for kept function discovery, for the same reason as
/// [`xref_cache_generation`]: a rebuilt scanner never reads a previous build's
/// answer.
///
/// It also names the **format** of what is kept ([`DISCOVERED_FORMAT`]), on
/// its own and not only through the build's fingerprint: a kept list written
/// in another format must miss, never be read as this one, even by a build the
/// fingerprint cannot tell apart (one whose mtime was carried over). Every
/// generation but this one is swept by name.
fn discover_cache_generation() -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    analysis_fingerprint().hash(&mut h);
    format!("disc{DISCOVERED_FORMAT}-{:08x}-", h.finish() as u32)
}

/// The format of a kept [`n0xis_core::Discovered`]: 4 since a stated end
/// carries the function's parts apart (an x64 unwind table's continuations); 3
/// since a start an ELF
/// symbol declares carries the symbol's table; 2 since each start carries its
/// sources (`n0xis why`); 1 was bare `(start, end)` pairs, under the prefix
/// `disc-`.
const DISCOVERED_FORMAT: u32 = 4;

/// Function discovery over `[start, start + size)` of an image that cannot
/// change, kept on disk under `.n0x/discover-cache/`. The key hashes the
/// analyzer generation, the label, the range, the decoder, the declared
/// functions and **the code bytes themselves**, so a changed image misses and
/// never reads a stale answer. Names are not stored: they are attached per page.
/// A read or parse failure is a miss; no project means no cache.
pub fn discovered_cached(ctx: &Ctx, start: Va, size: usize, label: &str) -> Result<n0xis_core::Discovered, CoreError> {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    "discover".hash(&mut h);
    label.hash(&mut h);
    start.0.hash(&mut h);
    size.hash(&mut h);
    ctx.arch.decoder_id().hash(&mut h);
    if let Some(declared) = ctx.functions {
        // What states each function is part of the answer now, so it is part
        // of the key: the same extents stated by other tables are another list.
        for f in declared.extents {
            f.start.0.hash(&mut h);
            f.end.0.hash(&mut h);
            for by in f.stated_by.iter() {
                by.hash(&mut h);
            }
            // Hashed only where there are any, as the coverage below is.
            for p in f.detached() {
                p.hash(&mut h);
            }
        }
        // Hashed only where it is not the default, so every native image keeps
        // the key it had before the coverage was stated.
        if declared.coverage == n0xis_sources::StartCoverage::Every {
            "every function declared".hash(&mut h);
        }
    }
    if let Ok(bytes) = ctx.source.read(start, size) {
        bytes.hash(&mut h);
    }
    let key = format!("{}{:016x}", discover_cache_generation(), h.finish());
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = n0xis_project::store::DISCOVERED.retain_prefix(&discover_cache_generation());
    });
    if let Ok(Some(json)) = n0xis_project::store::DISCOVERED.get(&key)
        && let Ok(found) = serde_json::from_str::<n0xis_core::Discovered>(&json)
    {
        return Ok(found);
    }
    let found = n0xis_core::discover_entries(ctx, start, size)?;
    if let Ok(json) = serde_json::to_string(&found) {
        let _ = n0xis_project::store::DISCOVERED.put(&key, &json);
    }
    Ok(found)
}

/// Generation prefix of kept literal references, for the same reason as
/// [`xref_cache_generation`], and the format of what is kept, for the reason
/// [`discover_cache_generation`] gives.
fn literal_refs_generation(fingerprint: &str) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    fingerprint.hash(&mut h);
    format!("literals{LITERAL_REFS_FORMAT}-{:08x}-", h.finish() as u32)
}

/// The format of a kept [`KeptLiteralRefs`].
const LITERAL_REFS_FORMAT: u32 = 1;

/// Literal references as they are kept. `check` is over the key and the rows: a
/// row is four plain values, so a file damaged inside a number still parses, and
/// a length read from it would print a literal cut in the wrong place.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeptLiteralRefs {
    check: u64,
    refs: Vec<n0xis_core::LiteralRefRow>,
}

impl KeptLiteralRefs {
    fn new(key: &str, refs: Vec<n0xis_core::LiteralRefRow>) -> Self {
        Self { check: Self::check_of(key, &refs), refs }
    }

    fn check_of(key: &str, refs: &[n0xis_core::LiteralRefRow]) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        refs.hash(&mut h);
        h.finish()
    }

    /// The references, where they are what was kept under `key`.
    fn into_refs(self, key: &str) -> Option<n0xis_core::LiteralRefs> {
        (Self::check_of(key, &self.refs) == self.check).then(|| self.refs.into_iter().collect())
    }
}

/// The references the whole of an image states into its text
/// ([`n0xis_core::LiteralRefs`]), kept under `.n0x/literal-refs/`: `read` is
/// asked only where none are kept. It decodes all the image's code, and the
/// command line runs one process a function: every new function whose decompile
/// asked for a length paid it, 9 s to 14 s on a 60 MB program, 2026-12-23.
///
/// `read` must be the one question of the whole image, since the key is the
/// image's identity and the analyzer's generation and no more; `None` from it is
/// an image with nothing to keep. A source with no identity (a live process) is
/// read each time. A file that does not read, does not parse, or whose rows are
/// not the ones kept is a fresh read.
pub fn literal_refs_kept(source: &dyn MemorySource, read: impl FnOnce() -> Option<n0xis_core::LiteralRefs>) -> Option<n0xis_core::LiteralRefs> {
    let Some(id) = source.identity() else { return read() };
    let generation = literal_refs_generation(&analysis_fingerprint());
    let mut h = std::collections::hash_map::DefaultHasher::new();
    "literal-refs".hash(&mut h);
    id.hash(&mut h);
    let key = format!("{generation}{:016x}", h.finish());
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = n0xis_project::store::LITERAL_REFS.retain_prefix(&generation);
    });
    if let Ok(Some(json)) = n0xis_project::store::LITERAL_REFS.get(&key)
        && let Ok(kept) = serde_json::from_str::<KeptLiteralRefs>(&json)
        && let Some(refs) = kept.into_refs(&key)
    {
        return Some(refs);
    }
    let refs = read()?;
    if let Ok(json) = serde_json::to_string(&KeptLiteralRefs::new(&key, refs.rows().collect())) {
        let _ = n0xis_project::store::LITERAL_REFS.put(&key, &json);
    }
    Some(refs)
}

/// Process-wide memo of the last built or loaded index, under the source's
/// identity, the decoder and the ranges, so a re-query skips re-hashing the
/// code. A source with no identity (a live process) is not kept: its code can
/// change. This was keyed by the source's label, which names only the file, and
/// a second file of the same name in one process was answered from the first
/// one's index.
static XREF_MEMO: std::sync::Mutex<Option<(String, std::sync::Arc<n0xis_core::XrefIndex>)>> = std::sync::Mutex::new(None);

/// The reverse-xref index over `ranges`, memoized in-process and cached on disk
/// under `.n0x/xref-index/`. The first call for a target builds it (one decode
/// pass over all code — the cost `xref to` used to pay *every* time); every later
/// call this session, and future sessions on unchanged bytes, is a map lookup.
///
/// Soundness follows the IR cache: the disk key hashes the analyzer generation
/// **and the actual code bytes**, so changed bytes miss (never a stale hit), and
/// the in-process memo is keyed by the source's identity.
pub fn xref_index_for(ctx: &Ctx, ranges: &[(Va, u64)], label: &str, refs: &n0xis_core::CodeReferences) -> std::sync::Arc<n0xis_core::XrefIndex> {
    let memo_key = xref_memo_key(ctx, ranges, refs);
    if let Some(idx) = memoized_xref_index(&memo_key) {
        return idx;
    }
    let place = XrefPlace::hashed(ctx, ranges, label, refs, memo_key);
    sweep_stale_xref_once();
    place.on_disk().unwrap_or_else(|| {
        let built = n0xis_core::build_xref_index_with(ctx, ranges, refs);
        if let Ok(file) = xref_file::written(&place.key, &built) {
            let _ = n0xis_project::xref_index::put(&place.key, &file);
        }
        place.remember(built)
    })
}

/// Where [`xref_index_for`] keeps the index of one image: for a command that is better
/// with it and whose answer is not worth a decode of the whole image (`disasm`). It is the
/// image's for as long as the image is, so a session makes it once.
pub struct XrefPlace {
    memo_key: Option<String>,
    /// On disk.
    key: String,
}

impl XrefPlace {
    pub fn of(ctx: &Ctx, ranges: &[(Va, u64)], label: &str, refs: &n0xis_core::CodeReferences) -> Self {
        Self::hashed(ctx, ranges, label, refs, xref_memo_key(ctx, ranges, refs))
    }

    /// The index, where it is built: in this process or on disk. Never builds it.
    pub fn kept(&self) -> Option<std::sync::Arc<n0xis_core::XrefIndex>> {
        memoized_xref_index(&self.memo_key).or_else(|| self.on_disk())
    }

    /// Sound key: analyzer generation + label + range shape + a hash of the actual
    /// code bytes (read once). Hashing the section is far cheaper than the decode
    /// pass a scan would do, and it's paid at most once per session (memo above).
    fn hashed(ctx: &Ctx, ranges: &[(Va, u64)], label: &str, refs: &n0xis_core::CodeReferences, memo_key: Option<String>) -> Self {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        "xref".hash(&mut h);
        label.hash(&mut h);
        // What code is read for besides branches comes from the image's relocations,
        // which are not the code's bytes.
        refs.hash(&mut h);
        for (start, size) in ranges {
            start.0.hash(&mut h);
            size.hash(&mut h);
            if let Ok(bytes) = ctx.source.read(*start, *size as usize) {
                bytes.hash(&mut h);
            }
        }
        XrefPlace { memo_key, key: format!("{}{:016x}", xref_cache_generation(), h.finish()) }
    }

    fn on_disk(&self) -> Option<std::sync::Arc<n0xis_core::XrefIndex>> {
        let file = n0xis_project::xref_index::get(&self.key).ok()??;
        Some(self.remember(xref_file::read(&self.key, &file)?))
    }

    fn remember(&self, idx: n0xis_core::XrefIndex) -> std::sync::Arc<n0xis_core::XrefIndex> {
        let arc = std::sync::Arc::new(idx);
        if let Some(memo_key) = &self.memo_key
            && let Ok(mut memo) = XREF_MEMO.lock()
        {
            *memo = Some((memo_key.clone(), arc.clone()));
        }
        arc
    }
}

fn xref_memo_key(ctx: &Ctx, ranges: &[(Va, u64)], refs: &n0xis_core::CodeReferences) -> Option<String> {
    ctx.source.identity().map(|id| format!("{id}|{}|{ranges:?}|{refs:?}", ctx.arch.decoder_id()))
}

fn memoized_xref_index(wanted: &Option<String>) -> Option<std::sync::Arc<n0xis_core::XrefIndex>> {
    let memo = XREF_MEMO.lock().ok()?;
    let (kept, idx) = memo.as_ref()?;
    (Some(kept) == wanted.as_ref()).then(|| idx.clone())
}

/// One registered plugin's response to an artifact, or why it didn't produce
/// one. Fail-open-but-visible (`docs/COMMUNITY_ROADMAP.md`'s "Plugin
/// system"): a crashing or timed-out plugin never blocks the underlying
/// analysis — it just shows up here with `error` set instead of `findings`.
#[derive(Debug, serde::Serialize)]
pub struct PluginFinding {
    pub plugin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Why [`run_plugins_for`] could run no plugin at all — a failure that belongs
/// to no single plugin, so it has no [`PluginFinding`] to live in.
#[derive(Debug)]
pub enum PluginHostError {
    /// The registry (`.n0x/plugins.json`) exists but could not be read or
    /// parsed, or the project holding it could not be resolved. Which plugins
    /// should have run is unknown, so "none ran" would be a claim, not a fact.
    Registry(n0xis_project::plugins::RegistryUnreadable),
    /// The artifact could not be turned into the JSON every plugin is sent.
    Artifact(String),
}

impl std::fmt::Display for PluginHostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Its own message, the one every door answers with.
            PluginHostError::Registry(e) => std::fmt::Display::fmt(e, f),
            PluginHostError::Artifact(why) => write!(f, "the artifact could not be sent to plugins: {why}"),
        }
    }
}

impl std::error::Error for PluginHostError {}

/// Run every plugin registered (in `.n0x/plugins.json`) for `kind`
/// (`"cfg"`/`"pseudo"`/`"discover"`) against `artifact`.
///
/// Two levels of failure, two shapes. One plugin's failure — a bad `command`
/// string, a crash, a timeout, a reply that is not JSON — is that plugin's
/// entry with `error` set, beside the others' findings. A failure before any
/// plugin can be chosen is the `Err`: a registry that exists but cannot be
/// read or parsed, or an artifact that cannot be serialized. A registry that
/// does not exist is `Ok` and empty — no plugins is the true answer there.
///
/// The registry failure used to return `Vec::new()`, though this comment
/// promised an entry: an unreadable registry and an empty one gave the same
/// answer. An entry was not the fix — [`PluginFinding::plugin`] names a
/// plugin, and this failure has none, so it would need a made-up name; the
/// error type keeps that state unrepresentable and makes the caller say what
/// it does with it.
///
/// Either way the pass that already ran is untouched: callers (CLI/MCP) layer
/// the result under a `plugins` key, additive to the existing response schema
/// — never authoritative over the core artifact (CONCEPT §3 rule 6).
pub fn run_plugins_for<T: serde::Serialize>(
    kind: &str,
    artifact: &T,
) -> Result<Vec<PluginFinding>, PluginHostError> {
    let plugins = n0xis_project::plugins::for_kind(kind).map_err(PluginHostError::Registry)?;
    if plugins.is_empty() {
        // Nothing to send to: an artifact that would not serialize is not this
        // call's failure, and the common case skips serializing it at all.
        return Ok(Vec::new());
    }
    let artifact_json = serde_json::to_value(artifact).map_err(|e| PluginHostError::Artifact(e.to_string()))?;
    let request = serde_json::json!({ "kind": kind, "artifact": artifact_json });

    Ok(plugins
        .into_iter()
        .map(|p| match n0xis_sources::split_command_line(&p.command) {
            Ok(argv) => match n0xis_sources::plugin_call_once(&argv, &request, n0xis_sources::PLUGIN_DEADLINE) {
                Ok(resp) => PluginFinding { plugin: p.name, findings: Some(resp), error: None },
                Err(e) => PluginFinding { plugin: p.name, findings: None, error: Some(e.to_string()) },
            },
            Err(e) => PluginFinding { plugin: p.name, findings: None, error: Some(e) },
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;
    use std::sync::Mutex;

    // Serializes every test in THIS file that changes cwd (n0xis_project's
    // resolve() walks up from the process cwd) — a sibling lock to
    // n0xis-project's own CWD_TEST_LOCK, needed here too since cargo runs a
    // crate's tests as one multi-threaded binary.
    static CWD_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn in_temp_project<T>(f: impl FnOnce() -> T) -> T {
        let _guard = CWD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "n0xis-pluginhost-test-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(tmp.join(".n0x")).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        let result = f();
        std::env::set_current_dir(prev).unwrap();
        std::fs::remove_dir_all(&tmp).ok();
        result
    }

    /// The project has a `.n0x/` and no `plugins.json` in it: no plugins is
    /// the true answer, so `Ok` and empty.
    #[test]
    fn no_registered_plugins_yields_an_empty_vec_not_an_error() {
        in_temp_project(|| {
            let findings = run_plugins_for("cfg", &serde_json::json!({"blocks": []})).unwrap();
            assert!(findings.is_empty());
        });
    }

    /// A registry that exists and does not parse is not "no plugins": which
    /// plugins should have run is unknown. This returned `Vec::new()`, the
    /// same answer as no registry at all.
    #[test]
    fn a_registry_that_does_not_parse_is_an_error_not_an_empty_answer() {
        in_temp_project(|| {
            std::fs::write(".n0x/plugins.json", "{ this is not json").unwrap();
            let answer = run_plugins_for("cfg", &serde_json::json!({"blocks": []}));
            assert!(
                matches!(answer, Err(PluginHostError::Registry(ref e)) if e.to_string().contains("parse plugins.json")),
                "an unparseable registry must be a registry error, got {answer:?}"
            );
        });
    }

    /// A registry the user cannot read. Unix only: the mode bits are how the
    /// state is planted. Root reads a mode-000 file anyway, so the test checks
    /// that it planted what it meant to rather than passing on a readable file.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_registry_is_an_error_not_an_empty_answer() {
        use std::os::unix::fs::PermissionsExt;
        in_temp_project(|| {
            n0xis_project::plugins::add("p", "some-plugin", vec!["cfg".to_string()]).unwrap();
            let path = std::path::Path::new(".n0x/plugins.json");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let planted = std::fs::read(path).is_err();
            let answer = run_plugins_for("cfg", &serde_json::json!({"blocks": []}));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(planted, "precondition: a mode-000 file was still readable (running as root?)");
            assert!(
                matches!(answer, Err(PluginHostError::Registry(ref e)) if e.to_string().contains("plugins.json")),
                "an unreadable registry must be a registry error, got {answer:?}"
            );
        });
    }

    /// The directory holding the registry cannot be searched, so whether the
    /// file exists cannot be known. `Path::exists` answers `false` there (it
    /// is `metadata().is_ok()`), which read as "no registry" and so as no
    /// plugins. Unix only, for the same reason as the test above.
    #[cfg(unix)]
    #[test]
    fn a_registry_behind_an_unsearchable_directory_is_an_error_not_an_empty_answer() {
        use std::os::unix::fs::PermissionsExt;
        in_temp_project(|| {
            n0xis_project::plugins::add("p", "some-plugin", vec!["cfg".to_string()]).unwrap();
            let dir = std::path::Path::new(".n0x");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let planted = std::fs::metadata(dir.join("plugins.json")).is_err();
            let answer = run_plugins_for("cfg", &serde_json::json!({"blocks": []}));
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(planted, "precondition: a mode-000 directory was still searchable (running as root?)");
            assert!(
                matches!(answer, Err(PluginHostError::Registry(ref e)) if e.to_string().contains("plugins.json")),
                "a registry that cannot be reached must be a registry error, got {answer:?}"
            );
        });
    }

    #[test]
    fn a_real_plugin_process_returns_findings_under_the_registered_kind_only() {
        let Ok(_) = std::process::Command::new("python3").arg("--version").output() else {
            eprintln!("skipping: no python3 on PATH");
            return;
        };
        in_temp_project(|| {
            let script = "import sys,json; req=json.loads(sys.stdin.readline()); \
                           print(json.dumps({'saw_kind': req['kind']}))";
            let command = format!("python3 -c \"{}\"", script.replace('"', "\\\""));
            n0xis_project::plugins::add("echo-plugin", &command, vec!["cfg".to_string()]).unwrap();

            let cfg_findings = run_plugins_for("cfg", &serde_json::json!({"blocks": []})).unwrap();
            assert_eq!(cfg_findings.len(), 1);
            assert_eq!(cfg_findings[0].plugin, "echo-plugin");
            assert_eq!(cfg_findings[0].findings.as_ref().unwrap()["saw_kind"], "cfg");

            // Not registered for "pseudo" — must not fire.
            let pseudo_findings = run_plugins_for("pseudo", &serde_json::json!({})).unwrap();
            assert!(pseudo_findings.is_empty());
        });
    }

    #[test]
    fn a_nonexistent_plugin_binary_is_reported_as_an_error_finding_not_a_panic() {
        in_temp_project(|| {
            n0xis_project::plugins::add(
                "broken",
                "n0xis-this-binary-does-not-exist",
                vec!["cfg".to_string()],
            )
            .unwrap();
            let findings = run_plugins_for("cfg", &serde_json::json!({})).unwrap();
            assert_eq!(findings.len(), 1);
            assert!(findings[0].findings.is_none());
            assert!(findings[0].error.is_some());
        });
    }

    fn image(byte: u8) -> Snapshot {
        Snapshot::builder().region(Va(0x1000), vec![byte; 16]).build()
    }

    fn planted_refs() -> n0xis_core::LiteralRefs {
        use n0xis_core::CutKind::{CodePair, DataPair};
        [(0x2000, 7, CodePair, 0x1000), (0x2007, 5, DataPair, 0x3008), (0x2007, 9, CodePair, 0x1010)].into_iter().collect()
    }

    /// The one file under `.n0x/literal-refs/` whose name `is` takes.
    fn kept_file(is: impl Fn(&str) -> bool) -> std::path::PathBuf {
        let all: Vec<_> = std::fs::read_dir(".n0x/literal-refs").unwrap().map(|e| e.unwrap().path()).collect();
        let mut found = all.iter().filter(|p| is(p.file_name().unwrap().to_str().unwrap()));
        let one = found.next().unwrap_or_else(|| panic!("no such entry in {all:?}")).clone();
        assert!(found.next().is_none(), "one entry an image: {all:?}");
        one
    }

    /// The references kept are the ones read, evidence included, and the image's
    /// code is not read for them again; another image is not answered from them.
    #[test]
    fn kept_literal_references_are_the_fresh_ones_and_one_images() {
        in_temp_project(|| {
            let fresh = literal_refs_kept(&image(1), || Some(planted_refs()));
            assert_eq!(fresh, Some(planted_refs()));
            let kept = literal_refs_kept(&image(1), || panic!("the image's references were read again, though they are kept"));
            assert_eq!(kept, Some(planted_refs()), "a kept copy equals a fresh read");
            let mut read = false;
            let other = literal_refs_kept(&image(2), || {
                read = true;
                Some(n0xis_core::LiteralRefs::default())
            });
            assert!(read && other == Some(n0xis_core::LiteralRefs::default()), "another image was answered from this one's references: {other:?}");
            assert_eq!(literal_refs_kept(&image(3), || None), None, "nothing to keep is nothing kept");
            assert_eq!(std::fs::read_dir(".n0x/literal-refs").unwrap().count(), 2);
        });
    }

    /// An entry another build or another format wrote is not read, even where the
    /// rest of its name is this image's.
    #[test]
    fn a_stale_literal_references_key_is_ignored() {
        in_temp_project(|| {
            literal_refs_kept(&image(1), || Some(planted_refs()));
            let ours = kept_file(|_| true);
            let name = ours.file_name().unwrap().to_str().unwrap().to_string();
            let generation = literal_refs_generation(&analysis_fingerprint());
            let hash = name.strip_prefix(&generation).expect("the entry is named by its generation");
            // As another build of this version named it, and another version's build.
            for stale in [format!("{}+1", env!("CARGO_PKG_VERSION")), "0.0.1+1".to_string()].map(|f| literal_refs_generation(&f)) {
                std::fs::rename(kept_file(|_| true), ours.with_file_name(format!("{stale}{hash}"))).unwrap();
                let mut read = false;
                literal_refs_kept(&image(1), || {
                    read = true;
                    Some(planted_refs())
                });
                assert!(read, "an entry of generation {stale} answered for this one");
                std::fs::remove_file(ours.with_file_name(format!("{stale}{hash}"))).unwrap();
            }
            // The same bytes under this image's name, copied from another's entry.
            literal_refs_kept(&image(2), || Some(n0xis_core::LiteralRefs::default()));
            let other = kept_file(|n| n != name);
            std::fs::copy(&other, &ours).unwrap();
            let refs = literal_refs_kept(&image(1), || Some(planted_refs()));
            assert_eq!(refs, Some(planted_refs()), "another image's entry under this one's name was believed");
        });
    }

    /// An index kept on the disk is the one built; one that is damaged is not there for
    /// `disasm`, which only asks, and is built and written again for the rest.
    #[test]
    fn a_damaged_reference_index_is_built_anew() {
        in_temp_project(|| {
            // 0x1000: call 0x1008, and a `ret` there.
            let image = Snapshot::builder().region(Va(0x1000), vec![0xe8, 0x03, 0, 0, 0, 0x90, 0x90, 0x90, 0xc3]).build();
            let arch = X64::new();
            let ctx = Ctx::new(&image, &arch);
            let (ranges, refs) = ([(Va(0x1000), 9)], n0xis_core::CodeReferences::default());
            let place = XrefPlace::of(&ctx, &ranges, "planted", &refs);
            assert!(place.on_disk().is_none() && !std::path::Path::new(".n0x/xref-index").exists(), "asking leaves nothing behind");
            // As a later process asks: with nothing in memory.
            let asked = || {
                *XREF_MEMO.lock().unwrap() = None;
                xref_index_for(&ctx, &ranges, "planted", &refs).to(Va(0x1008))
            };
            assert_eq!(asked(), [Va(0x1000)]);
            let files: Vec<_> = std::fs::read_dir(".n0x/xref-index").unwrap().map(|e| e.unwrap().path()).collect();
            let [file] = &files[..] else { panic!("one file an index: {files:?}") };
            let whole = std::fs::read(file).unwrap();
            assert_eq!(place.on_disk().expect("kept").to(Va(0x1008)), [Va(0x1000)]);
            for damaged in [&[][..], &whole[..whole.len() / 2], br#"{"edges":{"4104":[4097]},"insns":5}"#] {
                std::fs::write(file, damaged).unwrap();
                assert!(place.on_disk().is_none(), "a damaged index was an answer");
                assert_eq!(asked(), [Va(0x1000)]);
                assert_eq!(std::fs::read(file).unwrap(), whole, "the index is written again");
            }
        });
    }

    /// A damaged entry is a fresh read, never an answer: cut short, not text, and
    /// (the damage that still parses) any one digit changed. The entry written
    /// after it is whole again.
    #[test]
    fn damaged_literal_references_are_read_afresh() {
        in_temp_project(|| {
            literal_refs_kept(&image(1), || Some(planted_refs()));
            let file = kept_file(|_| true);
            let whole = std::fs::read(&file).unwrap();
            let mut damaged: Vec<Vec<u8>> = vec![Vec::new(), whole[..whole.len() / 2].to_vec(), vec![0xff; 32]];
            damaged.extend(whole.iter().enumerate().filter(|(_, b)| b.is_ascii_digit()).map(|(i, b)| {
                let mut d = whole.clone();
                d[i] = if *b == b'1' { b'2' } else { b'1' };
                d
            }));
            assert!(damaged.len() > 20, "the entry holds its numbers as digits");
            for d in damaged {
                std::fs::write(&file, &d).unwrap();
                let mut read = false;
                let refs = literal_refs_kept(&image(1), || {
                    read = true;
                    Some(planted_refs())
                });
                assert!(read && refs == Some(planted_refs()), "a damaged entry was an answer: {}", String::from_utf8_lossy(&d));
                assert_eq!(std::fs::read(&file).unwrap(), whole, "the entry is written again");
            }
        });
    }

    /// The cache must not answer one decoder's question with another's answer.
    ///
    /// The key was the source label, the input and the probed bytes — nothing
    /// about the instruction set. So the same image analysed as x86-64 and then
    /// as AArch64 got whichever was asked for **first**, both times, with no
    /// error: an ARM64 library came back full of `jnp` and `div dword ptr`, and
    /// passing `--arch arm64` changed nothing because the answer was already
    /// cached. Two decoders reading the same bytes are two different programs.
    #[test]
    fn the_cache_key_tells_two_decoders_apart() {
        use n0xis_arch::Arch;
        // `A9BF7BFD` is `stp x29, x30, [sp, #-16]!` to AArch64 and a perfectly
        // decodable — and entirely different — x86 sequence.
        let bytes = vec![0xfd, 0x7b, 0xbf, 0xa9, 0xc0, 0x03, 0x5f, 0xd6];
        let snap = Snapshot::builder().region(Va(0x1000), bytes).label("snapshot:arch").build();
        let x64 = X64::new();
        let arm = n0xis_arch::Arm64::new();
        assert_ne!(
            x64.decoder_id(),
            arm.decoder_id(),
            "two decoders that share an id cannot be told apart by any cache"
        );
        // The 32-bit and 64-bit x86 decoders are the same type and share
        // `name()`; only the id separates them.
        assert_ne!(X64::new().decoder_id(), X64::x86().decoder_id());

        let input = CfgInput { start: Va(0x1000), max_bytes: 8, auto_end: true };
        let a = cfg_cached(&Ctx::new(&snap, &x64), input).unwrap().0;
        let b = cfg_cached(&Ctx::new(&snap, &arm), input).unwrap().0;
        let text = |art: &CfgArtifact| -> Vec<String> {
            art.blocks.iter().flat_map(|bl| bl.insns.iter().map(|i| i.text.clone())).collect()
        };
        assert_ne!(
            text(&a),
            text(&b),
            "the same bytes decoded by two instruction sets must not share a cache entry"
        );
    }

    #[test]
    fn pipeline_disassembles_through_the_facade() {
        let snap = Snapshot::builder()
            .region(Va(0x1000), vec![0x90u8, 0x90, 0xC3]) // nop; nop; ret
            .label("snapshot:pipe")
            .build();
        let arch = X64::new();
        let pipe = Pipeline::new(&snap, &arch);
        let out = pipe.disassemble(Va(0x1000), 8).unwrap();
        assert_eq!(out.count, 3);
        assert_eq!(pipe.source_label(), "snapshot:pipe");
    }
}
