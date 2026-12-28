// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The capability registry — one contract for built-in and external
//! functionality alike.
//!
//! The problem it solves: adding a capability used to mean surgery inside
//! `n0xis-cli`'s 6000-line `main.rs` (a new `clap` variant plus a new arm in a
//! 767-arm `match`), and *separately* a new `#[tool]` method in `n0xis-mcp`.
//! Meanwhile an external plugin — the thing a third party actually writes —
//! reached the system through a completely different door (a JSON process
//! spawned through `capability run plugin.<name>`). Two mechanisms, and the
//! built-in one privileged.
//!
//! Here there is one: a [`Capability`] is a name, a description, and a handler
//! from JSON arguments to the standard envelope. A [`Plugin`] registers
//! capabilities into a [`Registry`]. Built-in analysis and a third-party
//! process register through the identical trait, which is why
//! [`build_registry`] — the single composition point — reads as a list of
//! registration calls and nothing else:
//!
//! ```no_run
//! # use n0xis_frontend::registry::{build_registry};
//! let reg = build_registry();
//! let resp = reg.dispatch("decode", &serde_json::json!({
//!     "file": "app.exe", "addr": "0x140001000", "count": 8
//! }));
//! ```
//!
//! Adding a capability is "add another registration call" — never surgery in
//! a frontend. Frontends stay what they are: `n0xis-cli` maps flags to JSON,
//! `n0xis-mcp` maps tool arguments to JSON, both then ask the registry.

use std::collections::BTreeMap;

use n0xis_contracts::{NumberLiteral, Response, Va};
use serde_json::{Value, json};

use crate::kept::Kept;
use crate::source::{SourceSpec, Src, resolve};

/// A handler: JSON arguments in, the standard `{ok,data,meta}` envelope out.
/// Deliberately the same shape a process plugin speaks over stdio, so the two
/// are interchangeable at the call site.
pub type Handler = Box<dyn Fn(&Value) -> Response<Value> + Send + Sync>;

/// A handler whose answer may be too large to build as JSON values: every row of a
/// million-row answer as a map of its own came to about a kilobyte a row, measured on a
/// 20 MB image. Its answer serializes to exactly the JSON the value form would.
pub type AnswerHandler = Box<dyn Fn(&Value) -> Response<Answer> + Send + Sync>;

/// A capability's `data`, on its way out. Writing it builds nothing:
/// [`Registry::dispatch_answer`] is for a door that only writes what it gets, and
/// [`Registry::dispatch`] for one that looks inside.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum Answer {
    Json(Value),
    Strings(crate::strings_caps::StringsPage),
}

impl Answer {
    /// The value form, the whole answer built.
    pub fn into_value(self) -> Value {
        match self {
            Answer::Json(value) => value,
            Answer::Strings(page) => serde_json::to_value(&page).unwrap_or(Value::Null),
        }
    }
}

enum Run {
    Json(Handler),
    Answer(AnswerHandler),
}

/// Where a capability came from. Agents care: a built-in has been tested with
/// the release, a plugin is whatever the user registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    Builtin,
    /// An external process speaking the plugin protocol, spawned from `argv`.
    Plugin { command: String },
}

/// One capability: what it is called, what it does, and how to run it.
pub struct Capability {
    pub name: String,
    pub summary: String,
    /// The `n0xis.*.vN` schema its `data` payload carries, when it has a
    /// stable one.
    pub schema: Option<String>,
    pub origin: Origin,
    run: Run,
}

impl Capability {
    pub fn new(name: impl Into<String>, summary: impl Into<String>, schema: Option<&str>, origin: Origin, handler: Handler) -> Self {
        Capability { name: name.into(), summary: summary.into(), schema: schema.map(str::to_string), origin, run: Run::Json(handler) }
    }

    /// A built-in whose answer is written without being built ([`AnswerHandler`]).
    pub fn with_answer(name: impl Into<String>, summary: impl Into<String>, schema: Option<&str>, handler: AnswerHandler) -> Self {
        Capability { name: name.into(), summary: summary.into(), schema: schema.map(str::to_string), origin: Origin::Builtin, run: Run::Answer(handler) }
    }

    pub fn run(&self, args: &Value) -> Response<Value> {
        self.answer(args).map_data(Answer::into_value)
    }

    pub fn answer(&self, args: &Value) -> Response<Answer> {
        match &self.run {
            Run::Json(handler) => handler(args).map_data(Answer::Json),
            Run::Answer(handler) => handler(args),
        }
    }
}

/// Anything that contributes capabilities. Built-in analysis implements it;
/// so does the loader for user-registered process plugins. There is no
/// second, privileged path.
pub trait Plugin {
    fn name(&self) -> &str;
    fn register(&self, reg: &mut Registry);
}

/// A contributor's report that it could not register what it should have —
/// so that a capability's absence from the catalog is not read as a fact
/// about what exists.
///
/// [`Plugin::register`] returns nothing, and the process-plugin loader used
/// to drop an unreadable `.n0x/plugins.json` there: `capability list` showed
/// no plugin and `capability run plugin.<name>` answered
/// `unknown-capability`, the same answers as a project with no plugins. A
/// diagnostic is how the failure reaches both: [`Registry::describe`] lists
/// it, and [`Registry::dispatch`] answers its error for an unregistered name
/// under its [`covers`](Self::covers) prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// The [`Plugin::name`] of the contributor reporting it.
    pub source: String,
    /// The capability-name prefix whose contents are unknown because of this
    /// (`"plugin."`). A name under it that is not registered may still exist,
    /// so it is answered with this error and not `unknown-capability`. Never
    /// empty: an empty prefix would answer every unknown name with this
    /// error.
    pub covers: String,
    /// The error code that answer carries.
    pub code: String,
    /// The cause, whole.
    pub message: String,
}

#[derive(Default)]
pub struct Registry {
    caps: BTreeMap<String, Capability>,
    diagnostics: Vec<Diagnostic>,
}

impl Registry {
    pub fn new() -> Self {
        Registry::default()
    }

    /// Register a capability. A later registration with the same name wins,
    /// which is what lets a user plugin deliberately shadow a built-in — and
    /// is why [`list`](Self::list) reports `origin`.
    pub fn add(&mut self, cap: Capability) -> &mut Self {
        self.caps.insert(cap.name.clone(), cap);
        self
    }

    pub fn add_plugin(&mut self, plugin: &dyn Plugin) -> &mut Self {
        plugin.register(self);
        self
    }

    /// Record that a contributor could not register what it should have
    /// (see [`Diagnostic`]).
    pub fn diagnose(&mut self, d: Diagnostic) -> &mut Self {
        self.diagnostics.push(d);
        self
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn get(&self, name: &str) -> Option<&Capability> {
        self.caps.get(name)
    }

    pub fn list(&self) -> impl Iterator<Item = &Capability> {
        self.caps.values()
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }

    /// Run a capability by name, or return the standard not-found envelope.
    /// Run capability `name` on `args`.
    ///
    /// When the project's annotation store cannot be read, every answer says
    /// so first. The analysis commands read it for the user's names, comments
    /// and variable annotations, and render without them rather than fail;
    /// before this, each read swallowed the error, so a store this build cannot
    /// read (a record of a newer version, a damaged file) showed every function
    /// unrenamed, with no word. One place covers every consumer behind the
    /// registry, including the ones that only look a name up.
    pub fn dispatch(&self, name: &str, args: &Value) -> Response<Value> {
        self.dispatch_answer(name, args).map_data(Answer::into_value)
    }

    /// [`dispatch`](Self::dispatch), for a door that writes the answer and does not look
    /// inside: the bytes are the same, and a large one is not built first.
    pub fn dispatch_answer(&self, name: &str, args: &Value) -> Response<Answer> {
        let resp = match self.get(name) {
            Some(c) => c.answer(args),
            // Not registered, and whether it exists is unknown: a contributor
            // that should have said could not. Its error, not "no such name".
            None => match self.diagnostics.iter().find(|d| !d.covers.is_empty() && name.starts_with(&d.covers)) {
                Some(d) => Response::error(&d.code, &d.message),
                None => Response::error(
                    "unknown-capability",
                    format!("no capability named '{name}'; list them with `capability list`"),
                ),
            },
        };
        add_note(resp, crate::annotation_syms::unreadable_store_note())
    }

    /// The machine-readable catalog: what exists, where it came from, what it
    /// emits. This is what an agent should read instead of guessing.
    ///
    /// `diagnostics` is always present, empty when every contributor
    /// registered what it meant to: an absent key would read the same as an
    /// older build that never looked. Each entry is a [`Diagnostic`] —
    /// `{source, covers, code, message}` — and means the capabilities under
    /// `covers` that are listed are not known to be all there are.
    pub fn describe(&self) -> Value {
        let items: Vec<Value> = self
            .list()
            .map(|c| {
                json!({
                    "name": c.name,
                    "summary": c.summary,
                    "schema": c.schema,
                    "origin": match &c.origin {
                        Origin::Builtin => json!({ "kind": "builtin" }),
                        Origin::Plugin { command } => json!({ "kind": "plugin", "command": command }),
                    },
                })
            })
            .collect();
        let diagnostics: Vec<Value> = self
            .diagnostics
            .iter()
            .map(|d| json!({ "source": d.source, "covers": d.covers, "code": d.code, "message": d.message }))
            .collect();
        json!({ "count": items.len(), "capabilities": items, "diagnostics": diagnostics })
    }
}

// ---------------------------------------------------------------------------
// Shared argument handling for capabilities that analyze a target.
// ---------------------------------------------------------------------------

/// A pid from a request. One past `u32` is none: it used to be cut down to one that
/// fits, which is some other process.
pub(crate) fn pid_arg(args: &Value, key: &str) -> Option<u32> {
    args.get(key).and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok())
}

/// Pull the standard target arguments out of a capability's JSON. Every
/// analysis capability takes the same five, by the same names the CLI flags
/// and MCP tool arguments already use.
pub(crate) fn spec_of(args: &Value) -> SourceSpec<'_> {
    SourceSpec {
        pid: pid_arg(args, "pid"),
        file: args.get("file").and_then(|v| v.as_str()),
        snapshot: args.get("snapshot").and_then(|v| v.as_str()),
        remote_cmd: args.get("remote_cmd").and_then(|v| v.as_str()),
        bytes: args.get("bytes").and_then(|v| v.as_str()),
        bytes_base: args.get("bytes_base").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok()),
    }
}

/// Attach the user's per-address comments (`.n0x/annotations.json`) to the rows
/// that carry one.
///
/// It lived in the CLI's own copy of this command, so a comment showed in the
/// terminal listing and in nothing else — the MCP server and `serve` reach the
/// same command through the registry and saw none of them. One command with two
/// implementations is one command with two answers.
///
/// Silent (never an error) when there is no project or nothing is commented, so
/// a `--bytes` source or a directory outside a project simply carries none. A
/// store that cannot be read carries none too, and `Registry::dispatch` puts
/// the reason on the answer.
///
/// The comments are the target's own ([`crate::annotation_syms::scope_of`]): a
/// module's offsets are not a native image's addresses.
fn attach_comments(val: &mut Value, scope: &n0xis_project::annotate::Scope) {
    let Ok(records) = n0xis_project::annotate::list(scope) else { return };
    let comments: std::collections::BTreeMap<u64, String> = records
        .into_iter()
        .filter_map(|r| r.comment.filter(|c| !c.trim().is_empty()).map(|c| (r.va.0, c)))
        .collect();
    if comments.is_empty() {
        return;
    }
    let Some(insns) = val.get_mut("insns").and_then(|v| v.as_array_mut()) else { return };
    for insn in insns {
        let va = insn.get("va").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok());
        if let Some(va) = va
            && let Some(text) = comments.get(&va.0)
            && let Some(obj) = insn.as_object_mut()
        {
            obj.insert("comment".into(), json!(text));
        }
    }
}

/// [`spec_of`], with the base inline `bytes` are mapped at defaulted to the
/// address being asked about.
///
/// Inline bytes have no image and so no base of their own, which leaves exactly
/// one sensible answer: they start where the caller says to look.
/// [`with_cfg_ctx`] did that and the hand-written `decode` did not, so
/// `disasm --bytes "48 89 c8 c3" --addr 0x1000` decoded two instructions from
/// the CLI and answered `decode-failed` through MCP — one command, two
/// implementations, two answers.
fn spec_at(args: &Value, start: Va) -> SourceSpec<'_> {
    let mut spec = spec_of(args);
    if spec.bytes_base.is_none() {
        spec.bytes_base = Some(start);
    }
    spec
}

/// Refuse an address the source cannot hold, with the reason the *kind* of
/// source makes true: a static image has sections, a live process has committed
/// regions. Reading past either is not a decode failure, and reporting it as
/// one loses the only thing the caller can act on.
fn refuse_unreadable(src: &Src, addr: Va) -> Option<Response<Value>> {
    if src.as_mem().contains(addr) {
        return None;
    }
    Some(match src {
        Src::Live(_) => Response::error("addr-not-committed", format!("{addr} is not a committed, readable region in this process"))
            .with_hint("use a runtime VA (respecting ASLR); `n0xis process ps` finds the pid"),
        _ => {
            let hint = match src.module_base() {
                Some(base) => format!("pass a VA at the preferred image base {base} (ASLR'd modules need --pid)"),
                None => "the address lies outside every mapped region of this source".to_string(),
            };
            Response::error("addr-out-of-image", format!("{addr} is outside any section of the image")).with_hint(hint)
        }
    })
}

/// `(code, message)` on failure — the same pair shape [`FrontendError`] uses,
/// rather than a whole `Response` (a 200-byte `Err` variant on every call).
///
/// [`FrontendError`]: crate::source::FrontendError
fn required_addr(args: &Value, key: &str) -> Result<Va, (&'static str, String)> {
    let raw = args.get(key).and_then(|v| v.as_str()).ok_or(("missing-arg", format!("'{key}' is required")))?;
    Va::parse(raw).map_err(|e| ("bad-addr", e.to_string()))
}

fn usize_arg(args: &Value, key: &str, default: usize) -> usize {
    args.get(key).and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(default)
}

fn bool_arg(args: &Value, key: &str) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Everything a function-scoped analysis needs: the target resolved, the ISA
/// picked, `addr` turned into a real VA (honoring `addr_rva`/`addr_module`),
/// and a `Ctx` wired with symbols/modules when the source has them.
///
/// This is the JSON twin of `n0xis-cli`'s `run_ir` — and the reason the CLI's
/// copy is now four lines that call `dispatch`. `Ctx` borrows the source, so
/// this hands it to a closure rather than returning it.
/// The recovered vtable-address → class-name map for a target, or an empty map
/// when RTTI does not apply (no image base, no `.rdata`, or a non-MSVC/non-PE
/// source). Keyed by the vtable's first-slot VA — the value an MSVC constructor
/// stores into `*this`, so a pass can name that constant `&Class::vtable`
/// (ROADMAP Phase 10 item 7). One `.rdata` scan; see [`n0xis_core::scan_msvc_rtti`].
/// Process memo of the last built vtable map: `(source identity, map)`. The
/// `.rdata` scan is ~0.8 s on a target with tens of thousands of classes, and
/// [`with_cfg_ctx`] rebuilt it on **every** decompile — the real cost behind a
/// slow re-view, dwarfing the decompile itself. Kept only for a source with an
/// identity (an image on disk, a snapshot): its bytes cannot change under it.
/// It was keyed by the source's label, which names only the file, so a second
/// file of the same name in one process got the first one's map.
type VtableMemo = Option<(n0xis_sources::SourceId, std::sync::Arc<std::collections::HashMap<u64, String>>)>;
static VTABLE_MEMO: std::sync::Mutex<VtableMemo> = std::sync::Mutex::new(None);

type SubclassMemo = Option<(n0xis_sources::SourceId, std::sync::Arc<n0xis_core::Subclasses>)>;
static SUBCLASS_MEMO: std::sync::Mutex<SubclassMemo> = std::sync::Mutex::new(None);

/// Classes that have at least one **subclass in this image**.
///
/// A dispatch through a field's declared type is sound as a *type* and unsound
/// as a *vtable*: what is stored there may be a derived class, whose slot holds
/// a different method. Knowing which classes are subclassed at all is what lets
/// [`n0xis_core::devirtualize`] refuse exactly those and keep the rest.
///
/// Built from the same RTTI scan that recovers the vtables — MSVC's hierarchy
/// descriptors, or the Itanium `type_info` chain — by the one rule
/// [`n0xis_core::Subclasses::of`] states: where any class's bases are unknown,
/// every class may have a subclass. Memoised per image the way the vtable map
/// is: the scan is the expensive half and must not run per decompile.
///
/// Asked only where the vtable map was read ([`rtti_vtable_map`]), so a
/// refused image never gets here with an answer to give.
fn subclassed_classes(src: &Src) -> std::sync::Arc<n0xis_core::Subclasses> {
    let id = src.as_mem().identity();
    if let Some(id) = id
        && let Ok(memo) = SUBCLASS_MEMO.lock()
        && let Some((l, m)) = memo.as_ref()
        && *l == id
    {
        return m.clone();
    }
    let subclasses = match (src.module_base(), src.section_range(".rdata"), src.pointer_size()) {
        (Some(base), Some(_), Some(pointer_size)) => n0xis_core::Subclasses::of(
            &n0xis_core::scan_msvc_rtti(src.as_mem(), base, &src.data_ranges_of(None), src.text_range(), pointer_size),
            0,
            src.linkage(),
        ),
        _ => match src.itanium_vtables() {
            Ok(Some(scan)) => n0xis_core::Subclasses::of(&scan.vtables, scan.refused.len(), src.linkage()),
            // No Itanium RTTI to read (a live process, a snapshot, a PE with no
            // `.rdata`): no class is derived from here because no class is
            // known here — the vtable map is empty too, and nothing is asked.
            Ok(None) => n0xis_core::Subclasses::Known(std::collections::HashSet::new()),
            // Not reached through `with_*_ctx`, which do not ask for this once
            // the vtable map is refused; were it reached, nothing is known.
            Err(_) => n0xis_core::Subclasses::Unknown { classes: 0 },
        },
    };
    let arc = std::sync::Arc::new(subclasses);
    if let Some(id) = id
        && let Ok(mut memo) = SUBCLASS_MEMO.lock()
    {
        *memo = Some((id, arc.clone()));
    }
    arc
}

/// The vtable map the decompiler is handed, or why the image's RTTI is not
/// read ([`Src::rtti_refusal`]) — asked first, so a map an `analyze` persisted
/// cannot stand in for a refused image either.
fn rtti_vtable_map(src: &Src) -> Result<std::sync::Arc<std::collections::HashMap<u64, String>>, n0xis_core::RttiRefusal> {
    if let Some(refused) = src.rtti_refusal() {
        return Err(refused);
    }
    let id = src.as_mem().identity();
    if let Some(id) = id
        && let Ok(memo) = VTABLE_MEMO.lock()
        && let Some((l, m)) = memo.as_ref()
        && *l == id
    {
        return Ok(m.clone());
    }
    // Prefer the vtables `analyze` already persisted: the same pairs, already
    // memoised as `Class::vftable` symbols, so no `.rdata` rescan. That scan is
    // ~2.6 s on a 57k-class target and dwarfs the ~40 ms decompile it precedes.
    // Falling back to the scan keeps behaviour identical before an `analyze`.
    let persisted = crate::annotation_syms::persisted_vtable_map();
    let map: std::collections::HashMap<u64, String> = if !persisted.is_empty() {
        persisted
    } else {
        match (src.module_base(), src.section_range(".rdata"), src.pointer_size()) {
            (Some(base), Some(_), Some(pointer_size)) => n0xis_core::scan_msvc_rtti(src.as_mem(), base, &src.data_ranges_of(None), src.text_range(), pointer_size)
                .into_iter()
                .map(|v| (v.vtable.get(), v.name))
                .collect(),
            // No `.rdata` means no MSVC RTTI, which used to mean no vtable map
            // at all — so devirtualization never ran on an ELF. It does not
            // need MSVC RTTI: the Itanium ABI names every vtable outright.
            _ => itanium_vtable_map(src),
        }
    };
    let arc = std::sync::Arc::new(map);
    if let Some(id) = id
        && let Ok(mut memo) = VTABLE_MEMO.lock()
    {
        *memo = Some((id, arc.clone()));
    }
    Ok(arc)
}

/// Whole-image exception map, memoized per immutable image exactly like the
/// vtable map above. `.eh_frame` is walked once (14 355 FDEs on `libQt6Core.so.6`)
/// and every later function looks its regions up by address, so attaching
/// exception edges costs one scan per process rather than one per decompile.
static EH_KEPT: Kept<n0xis_sources::SourceId, EhMap> = Kept::new();

/// A PE's preferred image base — `.pdata` and `.xdata` are written entirely in
/// RVAs, so nothing in them can be read without it. `None` for anything that is
/// not a statically loaded PE.
fn pe_image_base(src: &Src) -> Option<n0xis_contracts::Va> {
    match src {
        Src::Static(img) if img.format() == n0xis_sources::ImageFormat::Pe => Some(img.image_base()),
        _ => None,
    }
}

/// How many instructions a linear disassembly returns when the caller names no
/// count.
///
/// One constant because there are two front doors onto the same operation —
/// `n0xis disasm` and the `decode` capability (which is what an MCP client
/// reaches) — and they had disagreed: 20 against 16, so the same request
/// answered differently depending on which door it came through. A default is
/// part of the contract, and a contract with two implementations needs one
/// source for it.
pub const DEFAULT_DECODE_COUNT: usize = 20;

/// How many bytes `mem span` reads when not told, for the same reason as
/// [`DEFAULT_DECODE_COUNT`]: the CLI and the capability take it from here.
pub const DEFAULT_SPAN: usize = 256;

/// The most `mem span` reads at once. A source that cannot say where its
/// readable stretches start is probed one address at a time across a gap, so
/// the window bounds that work as well as the answer's size.
pub const MAX_SPAN: usize = 64 * 1024;

/// Vtable address → class name for an ELF, from its own `_ZTV` symbols.
///
/// The recovery itself is [`n0xis_core::scan_itanium_rtti`], which `analyze`
/// already used — but every command that had not been through an `analyze`
/// reached this map instead, and this map only knew how to read MSVC RTTI out
/// of `.rdata`. So devirtualization was silently unavailable on an ELF unless
/// the project happened to carry a persisted scan, and a fresh checkout of a
/// 22 415-function target resolved nothing.
fn itanium_vtable_map(src: &Src) -> std::collections::HashMap<u64, String> {
    // A refusal was asked for before this, in `rtti_vtable_map`.
    src.itanium_vtables().ok().flatten().map(|s| s.vtables).unwrap_or_default().into_iter().map(|v| (v.vtable.get(), v.name)).collect()
}

/// Every function extent and protected range the image states, read from
/// whichever unwind table it carries. `None` means it carries neither, which is
/// the one case a caller can report as an error rather than an empty answer.
///
/// **Which table is asked first is not a matter of taste.** A PE states its
/// function extents in `.pdata`, and that is authoritative whether or not the
/// same image also carries `.eh_frame` — which every GCC-family toolchain puts
/// there. Asking `.eh_frame` first on a PE therefore answered for the images
/// this project builds and tests against: 0 functions of the 61 in a mingw
/// build's own table, 273 of 4 270 in one mingw-built runtime DLL, 87 of 1 750
/// in another. `DiscoverPass` takes its declared extents from here, so the
/// same mistake also let a prologue match two bytes inside a real function be
/// reported as a function of its own.
///
/// When an image has both, `.pdata` settles the function set and `.eh_frame`
/// still contributes the protected ranges it describes — neither table is a
/// superset of the other.
///
/// A process's `.pdata` is read as well, with its loaded base: `function eh --pid`
/// used to refuse with "neither table is present" while `profile --pid` counted 56
/// functions in it. Only this question: [`eh_map`] leaves a live PE as it was, since
/// what it feeds (a control-flow graph's extents, `function discover`) would answer
/// differently for every `--pid` on Windows, and that is not this question's to change.
fn scan_unwind(src: &Src) -> Option<Vec<n0xis_core::EhFunction>> {
    let base = match src {
        Src::Live(live) => live.main_module().map(|m| m.base),
        _ => pe_image_base(src),
    };
    scan_unwind_at(src, base).map(|u| u.functions)
}

/// The function extents an unwind table states, and which table states them.
struct UnwindFunctions {
    /// `.pdata` (the image's own `UnwindEntry`) or an `.eh_frame` FDE: the
    /// table the extents come from, which is what `n0xis why` names. Where both
    /// are present `.pdata` states the functions and `.eh_frame` only adds
    /// regions, so it is `.pdata`.
    by: n0xis_core::StatedBy,
    functions: Vec<n0xis_core::EhFunction>,
}

/// [`scan_unwind`], with the table that states the extents — decided here, by
/// the branch that reads it, and nowhere else.
///
/// `.eh_frame` is read in the byte order the source states for it
/// ([`Src::section_in_order`]); it was read little-endian whatever the image
/// said, and a big-endian AArch64 image answered "no FDEs" — every consumer
/// below (`function discover`, `why`, `contradictions`, `function eh`, a
/// CFG's declared extents) then stated nothing, as if it had no table.
fn scan_unwind_stated(src: &Src) -> Option<UnwindFunctions> {
    scan_unwind_at(src, pe_image_base(src))
}

/// `base`: what `.pdata`'s RVAs are relative to, and without it `.pdata` is not read.
fn scan_unwind_at(src: &Src, base: Option<Va>) -> Option<UnwindFunctions> {
    let eh_frame = src.section_in_order(".eh_frame");
    let pdata = match (src.section_range(".pdata"), base) {
        (Some(range), Some(base)) => Some((range, base)),
        _ => None,
    };
    match (pdata, eh_frame) {
        (Some((range, base)), eh) => {
            let mut fns = n0xis_core::scan_pdata(src.as_mem(), base, range);
            if let Some((eh, order)) = eh {
                merge_regions(&mut fns, n0xis_core::scan_eh_frame(src.as_mem(), eh, order));
            }
            Some(UnwindFunctions { by: n0xis_core::StatedBy::Image(n0xis_sources::StartReason::UnwindEntry), functions: fns })
        }
        (None, Some((eh, order))) => {
            Some(UnwindFunctions { by: n0xis_core::StatedBy::EhFrame, functions: n0xis_core::scan_eh_frame(src.as_mem(), eh, order) })
        }
        (None, None) => None,
    }
}

/// Fold the protected ranges `extra` describes into whichever function in
/// `into` actually covers them, dropping a range no function covers and one
/// already recorded. `into` keeps its own extents — only regions are added.
fn merge_regions(into: &mut [n0xis_core::EhFunction], extra: Vec<n0xis_core::EhFunction>) {
    if extra.is_empty() {
        return;
    }
    into.sort_unstable_by_key(|f| f.start.get());
    for f in extra {
        for r in f.regions {
            let i = match into.binary_search_by_key(&r.try_start.get(), |f| f.start.get()) {
                Ok(i) => i,
                Err(0) => continue,
                Err(i) => i - 1,
            };
            let host = &mut into[i];
            if r.try_end.get() > host.end.get() || host.regions.contains(&r) {
                continue;
            }
            host.regions.push(r);
        }
    }
}

/// The unwind-stated functions, and for every address the one whose protected
/// ranges a control-flow graph starting there attaches: the **first in table
/// order** whose `[start, end)` holds it, the rule a scan of the table gives.
///
/// The lookup was that scan, once per graph, and a reference search names each
/// row's function by building a graph for every start nothing states an end
/// for: 6 760 rows on a 73 MB image, each a different stub, scanned all of its
/// ~210 000 unwind entries apiece, and that was most of a 1.8 s -> 13.5 s
/// slowdown. The answer is now read once per image into [`EhMap::holders`],
/// beside the table it indexes, and asked by a binary search. It is built on the
/// first question, so what reads only the table (`function discover`, through
/// [`stated_functions`]) does not pay for it.
///
/// The table is not assumed sorted or its extents disjoint: `.eh_frame` states
/// FDEs in whatever order the linker wrote them, and nothing forbids two to
/// overlap. Where they do, the index keeps the scan's answer — the earlier entry
/// in the table — not the nearest start.
struct EhMap {
    unwind: Option<UnwindFunctions>,
    /// `(from, holder)` ascending by `from`, no two neighbours with one holder:
    /// every address in `[from, the next from)` lies first in
    /// `unwind.functions[holder]`, or in none. Below the first `from`, none.
    holders: std::sync::OnceLock<Vec<(u64, Option<usize>)>>,
}

impl EhMap {
    fn new(unwind: Option<UnwindFunctions>) -> Self {
        EhMap { unwind, holders: std::sync::OnceLock::new() }
    }

    /// The protected ranges of the unwind-stated function `start` lies in (empty
    /// where none): what a control-flow graph of the function at `start` attaches.
    fn regions_at(&self, start: Va) -> &[n0xis_core::EhRegion] {
        let holders = self.holders.get_or_init(|| self.unwind.as_ref().map(|u| first_holders(&u.functions)).unwrap_or_default());
        let at = holders.partition_point(|&(from, _)| from <= start.get());
        at.checked_sub(1)
            .and_then(|i| holders[i].1)
            .and_then(|f| self.unwind.as_ref()?.functions.get(f))
            .map_or(&[][..], |f| f.regions.as_slice())
    }
}

/// [`EhMap::holders`] for `functions`: a sweep over every start and end, keeping
/// the functions open at each point and recording the lowest-indexed one, which
/// is the one a scan in table order finds first. An entry whose end is not past
/// its start holds no address, as the scan's `start <= a < end` says.
fn first_holders(functions: &[n0xis_core::EhFunction]) -> Vec<(u64, Option<usize>)> {
    let held = || functions.iter().enumerate().filter(|(_, f)| f.start.get() < f.end.get());
    let mut opens: Vec<(u64, usize)> = held().map(|(i, f)| (f.start.get(), i)).collect();
    let mut closes: Vec<(u64, usize)> = held().map(|(i, f)| (f.end.get(), i)).collect();
    opens.sort_unstable();
    closes.sort_unstable();
    let mut open = std::collections::BTreeSet::new();
    let mut out: Vec<(u64, Option<usize>)> = Vec::new();
    let (mut o, mut c) = (0, 0);
    while o < opens.len() || c < closes.len() {
        let at = match (opens.get(o), closes.get(c)) {
            (Some(&(a, _)), Some(&(b, _))) => a.min(b),
            (Some(&(a, _)), None) => a,
            (None, Some(&(b, _))) => b,
            (None, None) => unreachable!("the loop runs while either has one"),
        };
        // `[start, end)`: what ends here no longer holds `at`; what starts here does.
        while let Some(&(_, i)) = closes.get(c).filter(|(end, _)| *end == at) {
            open.remove(&i);
            c += 1;
        }
        while let Some(&(_, i)) = opens.get(o).filter(|(start, _)| *start == at) {
            open.insert(i);
            o += 1;
        }
        let holder = open.first().copied();
        if out.last().map_or(holder.is_some(), |&(_, last)| last != holder) {
            out.push((at, holder));
        }
    }
    out
}

fn eh_map(src: &Src) -> std::sync::Arc<EhMap> {
    EH_KEPT.or_make(src.as_mem().identity(), || EhMap::new(scan_unwind_stated(src)))
}

/// Everything the image states about where its functions are, as
/// `Ctx::functions` wants it: `.eh_frame` FDEs on an ELF (but the linker's
/// over its PLT sections), the `.pdata` table on a PE, the functions of a PE's
/// matching PDB, every exported entry point, every ELF `STT_FUNC` symbol with a
/// size in code, and every function of a PE's COFF symbol table. Shares
/// `eh_map`'s memo, so asking for this costs one scan per binary.
///
/// A pair with `end <= start` is a declared *start* of unknown length.
/// `DiscoverPass` seeds it and leaves the extent to be inferred, which is
/// exactly what an export is: the file's own word that a function begins here,
/// and nothing about how long it is.
///
/// **Public because it must have one definition.** The CLI kept its own copy of
/// the `.eh_frame`/`.pdata` half, so when exports were added here the two front
/// doors answered differently about the same image — 2 394 functions through
/// one and 2 396 through the other. A fact the file states is not a per-frontend
/// opinion.
///
/// Each function carries what states it ([`n0xis_core::StatedBy`]), recorded
/// here where each table is read, so `n0xis why` names the table and does not
/// work it out again.
///
/// Made once for an image: a session asks with every command, and on an image of 170 MB the
/// list takes longer than the rest of a listing's answer.
pub fn stated_functions(src: &Src) -> std::sync::Arc<Vec<n0xis_core::StatedFunction>> {
    static KEPT: Kept<(n0xis_sources::SourceId, FoundPdb), Vec<n0xis_core::StatedFunction>> = Kept::new();
    let Src::Static(image) = src else { return std::sync::Arc::new(read_stated_functions(src)) };
    let key = src.as_mem().identity().map(|id| (id, FoundPdb(crate::pdb_syms::lookup(image))));
    KEPT.or_make(key, || read_stated_functions(src))
}

/// The PDB some of an image's functions are from: another one found for it (`symbols add`) is
/// another list.
struct FoundPdb(std::sync::Arc<crate::pdb_syms::PdbLookup>);

impl PartialEq for FoundPdb {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

fn read_stated_functions(src: &Src) -> Vec<n0xis_core::StatedFunction> {
    use n0xis_core::{StatedBy, StatedFunction};
    use n0xis_sources::StartReason;
    // An FDE that starts in a PLT section is the linker's statement about the
    // section, not a function's: GNU ld writes one over all of `.plt` and one
    // over `.plt.got`, and read as functions they made the PLT's header a
    // function swallowing every lazy stub and the first `.plt.got` stub one
    // ending after the last (every declared end the rule-accuracy corpus found
    // wrong, docs/VERIFICATION.md). The stubs keep the names the image gives
    // them; what lists them is not this FDE.
    let plt = match src {
        Src::Static(img) => img.plt_ranges(),
        Src::Live(_) | Src::Snap(_) | Src::Remote(_) => Vec::new(),
    };
    let in_plt = |va: Va| plt.iter().any(|&(lo, hi)| va >= lo && va < hi);
    let mut out: Vec<StatedFunction> = match &eh_map(src).unwind {
        Some(unwind) => unwind.functions.iter().filter(|f| !in_plt(f.start)).map(|f| StatedFunction::of_unwind(f, unwind.by)).collect(),
        None => Vec::new(),
    };
    if let Src::Static(img) = src {
        // The PDB's functions, where the image's own table states no extent: a
        // leaf function has no unwind entry, and a static has no export. Where
        // the image states one, its own table stands.
        let extents: std::collections::HashSet<u64> = out.iter().filter(|f| f.end.0 > f.start.0).map(|f| f.start.0).collect();
        if let Some(pdb) = crate::pdb_syms::lookup(img).symbols() {
            out.extend(pdb.functions().into_iter().filter(|(s, _)| !extents.contains(&s.0)).map(|(s, e)| StatedFunction::new(s, e, StatedBy::Pdb)));
        }
        out.extend(img.declared_entry_points().into_iter().map(|va| StatedFunction::new(va, va, StatedBy::Image(StartReason::Export))));
        // A symbol with a size in code declares a start and its end, beside
        // whatever else does: where its size and an FDE disagree, both stay,
        // as two extents of one start, and `contradictions` names the two.
        out.extend(img.symbol_functions().into_iter().map(|f| StatedFunction::new(f.start, f.end, StatedBy::Image(f.why))));
    }
    if let Src::Static(img) = src
        && let Some(every) = img.every_declared_function()
    {
        out.extend(every.into_iter().map(|f| StatedFunction::new(f.start, f.end, StatedBy::Image(f.why))));
    }
    // Sorted by `(start, end)`, one entry per extent with all its sources:
    // the same list of extents the bare pairs were, sorted and deduplicated.
    StatedFunction::merged(out)
}

/// Whether [`stated_functions`] are every function the image has: the image's
/// own word ([`n0xis_sources::StartCoverage`]), `Every` for a WebAssembly
/// module, `Some` for every other source. Asked beside the list wherever one
/// is attached, so discovery cannot take a module's bodies for some of its
/// functions and go looking for more.
pub fn stated_coverage(src: &Src) -> n0xis_sources::StartCoverage {
    match src {
        Src::Static(img) => img.image().start_coverage(),
        Src::Live(_) | Src::Snap(_) | Src::Remote(_) => n0xis_sources::StartCoverage::Some,
    }
}

/// A remark when the requested address is inside the image but in **no section
/// the image marks executable**.
///
/// Asked about `0x100b9000` — the middle of a PE's export directory — every
/// code command answered `ok: true` and none of them mentioned that the bytes
/// are not code: `decomp pseudo` returned `void sub_100b9000()` with
/// `quality: 0.67`, `function summary` reported a complete clobber set, and
/// the section table saying `READONLY, DATA` was in the same file the whole
/// time. An address arrives from a pointer, a vtable slot or an arithmetic
/// slip as often as from a function list, and a plausible function is the
/// worst possible answer to "what is at this address".
///
/// A **note**, not a refusal, on purpose: a packer puts real code in a data
/// section, and unpacking is a thing this tool is meant to do (ROADMAP Phase
/// 15). Disassembling data is a legitimate request; not being told is not.
///
/// Silent when the source declares no executable range at all — `--bytes` and
/// a snapshot know of none, and absence of knowledge is not evidence.
fn outside_code_note(src: &Src, start: Va) -> Option<String> {
    let ranges = src.as_mem().code_ranges();
    if ranges.is_empty() || ranges.iter().any(|(va, len)| start.get() >= va.get() && start.get() < va.get() + len) {
        return None;
    }
    Some(format!(
        "{start} is not in any section this image marks executable; the bytes are decoded as code because they were asked for, not because they are"
    ))
}

/// What a listing from `start` is of, where that is a part of a function and none itself.
fn a_part_note(ctx: &n0xis_core::Ctx, start: Va) -> Option<String> {
    ctx.function_holding(start).filter(|f| f.start == start && f.is_a_part())?;
    Some(format!(
        "{start} is no function but a part of one, placed apart from it: the image's unwind table states a frame at its first instruction, which nothing there has made. A jump or an exception of that function enters it, and what it reads before it sets is that function's, no parameter"
    ))
}

/// Add a remark without discarding one the capability already made. `with_note`
/// replaces, and a capability that explains its own result (`decomp pseudo`
/// does) would silently lose that explanation.
fn add_note<T>(mut resp: Response<T>, note: Option<String>) -> Response<T> {
    let Some(note) = note else { return resp };
    if let Response::Ok(ok) = &mut resp {
        ok.meta.note = Some(match ok.meta.note.take() {
            Some(existing) => format!("{note}; {existing}"),
            None => note,
        });
    }
    resp
}

/// Spell every register a response names the way the **target** spells it, at
/// the one boundary every front door shares.
///
/// The canonical register name is a 64-bit spelling on x86. That is right as an
/// *identity* — `al`, `ax`, `eax` and `rax` are one register, and every join
/// depends on them sharing one token — and false as a *claim* on a 32-bit
/// image, where `rax` and `rsp` do not exist. The mismatch shipped: one
/// `ir build` object carried `"text":"sub esp,0Ch"` beside `"reads":["rsp"]`
/// (the same register, two names, adjacent fields), `function summary`
/// answered `clobbers:["rax"]`, `ir value-set` reported sets for
/// `rax`/`rcx`/`rdx`/`rsp`, and `decomp pseudo` rendered `rax.1 = …` — all for
/// an i386 binary whose own disassembly said `esp`.
///
/// It runs **here**, after the analysis and before the JSON, for two reasons.
/// The analyses must keep the canonical name: the backward slice matches a
/// user's `--reg` against exactly these strings after
/// [`Arch::normalize_reg`](n0xis_arch::Arch::normalize_reg), so renaming at
/// construction would leave it hunting a token no record carries. And doing it
/// once for every capability makes the affected set a *measured* property
/// rather than a claim — a fifth command that reports a register is covered
/// without being found first, and cannot regress quietly.
///
/// Only a whole string that **is** a register name is rewritten — `"rsp"`, or
/// a versioned SSA name like `"rax.1"` — never a substring, so a disassembly
/// line, a symbol or a comment containing those letters is untouched. Object
/// *keys* are rewritten too: `ir value-set` reports its sets in a map keyed by
/// SSA name. A target whose canonical names already are its own has an empty
/// [`Arch::display_reg_map`](n0xis_arch::Arch::display_reg_map) and pays a
/// single `is_empty`.
fn spelled(arch: &dyn n0xis_arch::Arch, mut resp: Response<Value>) -> Response<Value> {
    let map = arch.display_reg_map();
    if map.is_empty() {
        return resp;
    }
    if let Response::Ok(ok) = &mut resp {
        walk(map, &mut ok.data);
    }
    return resp;

    /// `rsp` → `esp`, `rax.1` → `eax.1`; `None` when the string is not a
    /// register name this target spells differently.
    fn spell(map: &[(&'static str, &'static str)], s: &str) -> Option<String> {
        let (stem, version) = match s.split_once('.') {
            Some((stem, v)) if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) => (stem, Some(v)),
            Some(_) => return None,
            None => (s, None),
        };
        let target = map.iter().find(|(c, _)| *c == stem)?.1;
        Some(match version {
            Some(v) => format!("{target}.{v}"),
            None => target.to_string(),
        })
    }

    fn walk(map: &[(&'static str, &'static str)], v: &mut Value) {
        match v {
            Value::String(s) => {
                if let Some(t) = spell(map, s) {
                    *s = t;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|i| walk(map, i)),
            Value::Object(o) => {
                let renamed: Vec<(String, String)> =
                    o.keys().filter_map(|k| spell(map, k).map(|t| (k.clone(), t))).collect();
                for (from, to) in renamed {
                    if let Some(val) = o.remove(&from) {
                        o.insert(to, val);
                    }
                }
                o.values_mut().for_each(|i| walk(map, i));
            }
            _ => {}
        }
    }
}

/// The decompiler's styles by the name a request gives them. Each style names
/// its own variables, so the variables a function has are every style's.
pub(crate) const DECOMP_STYLES: [(&str, n0xis_core::DecompStyle); 3] = [
    ("ssa", n0xis_core::DecompStyle::Ssa),
    ("structured", n0xis_core::DecompStyle::Structured),
    ("goto", n0xis_core::DecompStyle::Goto),
];

fn decomp_style(name: &str) -> Option<n0xis_core::DecompStyle> {
    DECOMP_STYLES.iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

/// The variables the function at `input` shows in any style, by key —
/// what a saved variable annotation is placed among
/// (`AnnotationRecord::placed_vars`), by the decompile and by every
/// `annotate` command alike, so a rename lands on the same slot whichever of
/// them asks.
///
/// Read from decompiles with no renames or types applied: a key is a
/// variable's name before any rename, so renames cannot change the set, and
/// the set is what decides where a saved rename goes — it cannot depend on one.
/// With them, whether the slots among them are called what they were before slots
/// were named from one origin: a rename saved then is applied only where they are.
fn function_vars(
    ctx: &n0xis_core::Ctx,
    input: n0xis_core::CfgInput,
    struct_defs: &std::collections::HashMap<String, BTreeMap<i64, String>>,
) -> Result<n0xis_project::annotate::FunctionVars, String> {
    let none = std::collections::HashMap::new();
    let mut keys = std::collections::BTreeSet::new();
    for (_, style) in DECOMP_STYLES {
        let (pf, _) = n0xis_pipeline::decomp_cached(ctx, input, style, &none, &none, struct_defs).map_err(|e| e.to_string())?;
        let vars = pf.get("variables").and_then(|v| v.as_array()).ok_or_else(|| "the decompiler listed no variables".to_string())?;
        keys.extend(vars.iter().filter_map(|v| v.get("key").and_then(|k| k.as_str())).map(str::to_string));
    }
    let (cfg, _) = n0xis_pipeline::cfg_cached(ctx, input).map_err(|e| e.to_string())?;
    let slots_named_as_written = n0xis_core::slots_named_as_written(ctx, cfg.clone()).map_err(|e| e.to_string())?;
    let parameters = n0xis_core::slot_names_of_parameters(ctx, cfg).map_err(|e| e.to_string())?;
    Ok(n0xis_project::annotate::FunctionVars { keys, slots_named_as_written, parameters })
}

/// [`function_vars`] for the function a request names (`addr` and an
/// image, as `decomp.pseudo` reads them).
pub(crate) fn function_vars_at(args: &Value) -> Result<n0xis_project::annotate::FunctionVars, String> {
    let mut found = None;
    let answer = with_cfg_ctx(args, RttiUse::Answers, |ctx, input, _, _| {
        let struct_defs = n0xis_project::types_db::field_maps().into_iter().collect();
        found = Some(function_vars(ctx, input, &struct_defs));
        Response::success("", Value::Null)
    });
    match (answer, found) {
        (_, Some(vars)) => vars,
        (Response::Err(f), None) => Err(format!("{}: {}", f.error.code, f.error.message)),
        (Response::Ok(_), None) => Err("the function could not be decompiled".to_string()),
    }
}

/// Add to an answer about a function, as `waiting_vars`, the variable names and
/// types its user saved that are applied to nothing in it. Absent when there are none.
pub(crate) fn list_waiting(data: &mut Value, waiting: &[n0xis_project::annotate::WaitingVar]) {
    if !waiting.is_empty()
        && let Some(data) = data.as_object_mut()
    {
        data.insert("waiting_vars".to_string(), json!(waiting));
    }
}

/// Whether a command's answer rests on the image's C++ RTTI — the question
/// [`with_cfg_ctx`] asks every caller, so none can be added without answering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RttiUse {
    /// The decompiler. Its answer names vtables and resolves virtual calls
    /// through the vtable map, so an image whose RTTI is refused
    /// ([`Src::rtti_refusal`]) is refused with the refusal's typed error
    /// rather than decompiled as if it had no classes.
    ///
    /// That is every big-endian image, whether or not it has C++ in it:
    /// `decomp pseudo` (and `annotate var`'s check against its variables)
    /// refuses an `aarch64_be` function the build before this refusal
    /// decompiled right
    /// (`return (uint32_t)((uint32_t)x1 + (uint32_t)x0);` for `a + b`). A right
    /// answer traded for a refusal, recorded at `n0xis_core::RttiRefusal`.
    Answers,
    /// Every other command: the map is attached where it is read and left off
    /// where it is refused, and the command answers as it did. (It reads the
    /// image little-endian like every reader that is not an RTTI path — an
    /// open item, not a decision.)
    Attached,
}

fn with_cfg_ctx(
    args: &Value,
    rtti: RttiUse,
    work: impl FnOnce(&n0xis_core::Ctx, n0xis_core::CfgInput, &str, &n0xis_project::annotate::Scope) -> Response<Value>,
) -> Response<Value> {
    let addr = match required_addr(args, "addr") {
        Ok(v) => v,
        Err((code, msg)) => return Response::error(code, msg),
    };
    let addr_rva = bool_arg(args, "addr_rva");

    // With `addr_rva` the real address is not known until the source is open
    // (the module base comes from it), so inline bytes fall back to base 0 —
    // they have no module and are rejected below anyway.
    // With `addr_rva` the real address is not known until the source is open
    // (the module base comes from it), so inline bytes fall back to base 0 —
    // they have no module and are rejected below anyway.
    let spec = spec_at(args, if addr_rva { Va(0) } else { addr });
    let resolved = match resolve(spec) {
        Ok(r) => r,
        Err((c, m)) => return Response::error(&c, m),
    };
    // Arch is picked *after* the source so a 32-bit PE auto-selects the i386
    // decoder instead of being mis-read as x64 (the silent-garbage bug).
    let arch = match resolved.src.pick_arch(args.get("arch").and_then(|v| v.as_str())) {
        Ok(a) => a,
        Err(e) => return Response::error("bad-arch", e),
    };
    // Every command built on this one reads the control-flow graph, the IR or
    // the decompiler, and each of those is the lift's.
    if let Some((code, message)) = crate::lift_refusal(arch.as_ref()) {
        return Response::error(&code, message);
    }
    let start = if addr_rva {
        match crate::source::base_for_module(&resolved.src, args.get("addr_module").and_then(|v| v.as_str())) {
            Ok(base) => base.offset(addr.0),
            Err(e) => return Response::error("no-module", e),
        }
    } else {
        addr
    };
    let input = n0xis_core::CfgInput { start, max_bytes: usize_arg(args, "size", 4096), auto_end: !bool_arg(args, "no_auto_end") };
    let label = resolved.label.clone();

    // A ImageSource is also a SymbolProvider + ModuleProvider — feed those seams
    // so call targets resolve to names.
    //
    // Phase 12 item 2: when the project holds an IL2CPP index that fits this
    // target, chain it *over* whatever the binary itself provides. On a static
    // PE that means managed names beside the runtime exports; on a live process
    // it means names at all, since `LiveProcess` provides none — which is the
    // long-standing "no symbols on --pid" blind spot, closed here for IL2CPP
    // targets. Every downstream pass gains this without a line of its own.
    let attach = crate::aot_syms::ManagedNames::for_target(args, &resolved.src);
    let managed = attach.layer();

    // RTTI (ROADMAP Phase 10 item 7): pre-scan `.rdata` for MSVC vtables once so
    // any function-scoped pass can name a vtable constant `&Class::vtable`. Only
    // a static PE with an image base and `.rdata` yields entries; every other
    // target gets an empty map and renders exactly as before. The scan reads the
    // section buffer once and indexes in memory, so it is cheap per invocation.
    let vtables = match (rtti_vtable_map(&resolved.src), rtti) {
        (Ok(map), _) => Some(map),
        (Err(refused), RttiUse::Answers) => return Response::error(refused.code(), refused.message()),
        (Err(_), RttiUse::Attached) => None,
    };
    let subclassed = vtables.as_ref().map(|_| subclassed_classes(&resolved.src));
    let slots = resolved.src.vtable_slots();

    // Exception edges for THIS function (ROADMAP Phase 10, priority 0). A
    // landing pad has no incoming branch, so without this it is an unreachable
    // island the structurer cannot place. Empty for a PE, a stripped image, or
    // any target with no `.eh_frame` — behaviour then is exactly as before.
    // Whole-program types `analyze --typeflow` persisted. Empty until it has
    // run, and always outranked by what a function proves about itself.
    let flow = crate::PersistedTypeFlow::load();
    // Program-wide class layouts `analyze --layout` unified. Empty until it has
    // run; a dispatch through a field then stays indirect exactly as before.
    let layout = crate::PersistedLayout::load();

    let eh_all = eh_map(&resolved.src);
    let eh_regions = eh_all.regions_at(start);
    // How the image ends its strings: a NativeAOT image's literals are the
    // runtime's string objects, whose text the decompiler prints at the object's
    // address, and where a length cuts them no text is read to a NUL.
    let string_ends = resolved.src.string_ends();

    // FLIRT-class signature naming (Phase 10 priority 8): if a `flirt` database
    // is supplied, statically-linked CRT/STL functions that carry no symbol get
    // named by matching their bytes. Chained *below* the real symbol sources, so
    // a genuine name always wins and FLIRT only fills the `sub_XXXX` gaps.
    //
    // This is the *ad-hoc* path — one command, no project. The durable one is
    // `analyze --flirt`, which persists its matches into `.n0x/` so every
    // consumer sees them through `LocalNames` without a flag.
    let flirt_db = crate::flirt_syms::load_chain(&crate::flirt_syms::paths_from_arg(args.get("flirt"))).0;

    // Project-local names (Phase — interactive annotations): the user's own
    // renames (`.n0x/annotations.json`) plus the class names `analyze` recovered
    // from RTTI (`.n0x/rtti-symbols.json`), chained as the **primary** provider so
    // a rename wins over a recovered name wins over an export wins over `sub_…`.
    // Owns its data, so it wraps whatever binary-derived chain the source yields
    // as one unit — no 2^N match on which sources happen to be present.
    let scope = crate::annotation_syms::scope_of(&resolved.src);
    let local = crate::annotation_syms::LocalNames::load(&scope);

    let resp = match &resolved.src {
        Src::Static(pe) => {
            let flirt = flirt_db
                .as_ref()
                .map(|(db, fp)| crate::flirt_syms::FlirtSymbols::new(db, pe.as_ref(), &label, fp.clone()));
            let pdb = crate::pdb_syms::lookup(pe.as_ref());
            let full = crate::static_names::StaticNames::new(
                &local,
                pdb.symbols(),
                managed,
                pe.as_ref(),
                flirt.as_ref().map(|f| f as &dyn n0xis_sources::SymbolProvider),
            );
            let stated = stated_functions(&resolved.src);
            let bases = crate::table_bases::ImageTableBases::new(&resolved.src, arch.as_ref(), &label, &stated);
            let mut ctx = n0xis_core::Ctx::new(pe.as_ref(), arch.as_ref())
                .with_symbols(&full)
                .with_modules(pe.as_ref())
                .with_eh(eh_regions)
                .with_stated_functions(&stated, stated_coverage(&resolved.src))
                .with_table_bases(&bases)
                .with_type_flow(&flow)
                .with_layout(&layout);
            if let (Some(vtables), Some(subclassed), Some(slots)) = (&vtables, &subclassed, slots) {
                ctx = ctx.with_vtables(vtables, slots).with_subclassed(subclassed);
            }
            ctx = ctx.with_string_ends(&string_ends).with_image(pe.as_ref());
            add_note(work(&ctx, input, &label, &scope), a_part_note(&ctx, start))
        }
        Src::Live(l) => {
            let full;
            let sym: &dyn n0xis_sources::SymbolProvider = match managed.map(crate::static_names::Managed::provider) {
                Some(m) => { full = n0xis_sources::ChainedSymbols::new(&local, m); &full }
                None => &local,
            };
            work(&n0xis_core::Ctx::new(l.as_ref(), arch.as_ref()).with_symbols(sym), input, &label, &scope)
        }
        Src::Snap(s) => work(&n0xis_core::Ctx::new(s, arch.as_ref()).with_symbols(&local), input, &label, &scope),
        Src::Remote(r) => work(&n0xis_core::Ctx::new(r.as_ref(), arch.as_ref()).with_symbols(&local), input, &label, &scope),
    };
    let resp = add_note(resp, outside_code_note(&resolved.src, start));
    spelled(&*arch, attach.annotate(resp))
}

/// Resolve the target and ISA, then hand the caller a `Ctx` plus the resolved
/// source itself — for range-scoped analysis (xref, string xref, call-graph
/// trace), which derives its own `.text`/`.rdata` windows from the source
/// rather than taking a single function address.
///
/// `bytes_base` is where an inline `bytes` source gets mapped; each capability
/// picks it from whichever explicit start it honors, so `--bytes` behaves the
/// same here as it did in the CLI's hand-written handlers.
/// Why `xref to` read no words of data on a source: it takes a table of the
/// image to say a word is an address.
fn not_an_image(src: &Src) -> &'static str {
    match src {
        Src::Static(_) => "a module's data is in a linear memory, which holds no address of the module",
        Src::Live(_) | Src::Remote(_) => "a live process: no relocation table says which of its words are addresses",
        Src::Snap(_) => "a snapshot or bytes: no relocation table says which of its words are addresses",
    }
}

/// Of a WebAssembly module, the element segment items that hold the function
/// whose body starts at `addr`, and how many segments were read; `None` for
/// any other source. `wasm-objdump -x` lists them as `elem[i] = ref.func:n`
/// under `segment[s]`: a function a table holds, called through
/// `call_indirect` and named by no instruction, which `xref to` answered with
/// a bare count of 0 (claims audit, 2026-11-14).
fn element_refs_to(src: &Src, ctx: &n0xis_core::Ctx, addr: Va) -> Option<(usize, Vec<n0xis_core::ElementRef>)> {
    let Src::Static(img) = src else { return None };
    let n0xis_sources::FormatTables::Wasm(module) = img.tables() else { return None };
    let segments = module.module().elements();
    let index = n0xis_core::function_index(ctx, addr);
    let mut refs = Vec::new();
    for (segment, seg) in segments.iter().enumerate() {
        let holds = |item: usize| refs_function(&seg.items, item, index);
        let items = match &seg.items {
            n0xis_wasm::ElementItems::Functions(f) => f.len(),
            n0xis_wasm::ElementItems::Expressions(e) => e.len(),
        };
        refs.extend((0..items).filter(|&i| holds(i)).map(|item| n0xis_core::ElementRef { segment: segment as u32, item: item as u32 }));
    }
    Some((segments.len(), refs))
}

/// Whether item `item` of an element segment is function `index`: a function
/// index, or a constant expression that is `ref.func` of it.
fn refs_function(items: &n0xis_wasm::ElementItems, item: usize, index: Option<u32>) -> bool {
    let Some(index) = index else { return false };
    match items {
        n0xis_wasm::ElementItems::Functions(f) => f.get(item).is_some_and(|f| f.0 == index),
        n0xis_wasm::ElementItems::Expressions(e) => {
            e.get(item).is_some_and(|expr| expr.iter().any(|l| matches!(l.instr, n0xis_wasm::Instr::RefFunc(f) if f.0 == index)))
        }
    }
}

/// Fold one code window's string-xref result into the accumulated one.
///
/// The data side does not move between windows, so every window rediscovers the
/// same literals and differs only in which instructions referenced them.
/// Concatenating would report one literal N times with its references split
/// across the copies; merging by address keeps one hit carrying all of them.
fn merge_string_hits(acc: &mut n0xis_core::StringXrefArtifact, next: n0xis_core::StringXrefArtifact) {
    for hit in next.hits {
        match acc.hits.iter_mut().find(|h| h.address == hit.address) {
            Some(existing) => existing.xrefs.extend(hit.xrefs),
            None => acc.hits.push(hit),
        }
    }
    acc.count = acc.hits.len();
}

/// Whether a command's answer rests on the lift — the question [`with_src_ctx`]
/// asks every caller, so none can be added without answering, and a
/// decode-only architecture (a WebAssembly module's) is refused here, once,
/// by every command that needs the lift (docs/design/WASM.md §5 decision 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lift {
    /// The command builds control-flow graphs, SSA or a decompile.
    Needed,
    /// The command decodes instructions and reads their fields, and nothing
    /// more: function discovery, cross-references, string references.
    NotNeeded,
}

fn with_src_ctx(
    args: &Value,
    bytes_base: Va,
    lift: Lift,
    work: impl FnOnce(&n0xis_core::Ctx, &Src, Option<usize>, &str) -> Response<Value>,
) -> Response<Value> {
    with_src_ctx_names(args, bytes_base, lift, |ctx, src, region_len, label, _| work(ctx, src, region_len, label))
}

/// [`with_src_ctx`], also handing over the name composition the `Ctx`'s
/// symbols are: what `why` asks which layer gave a name or a length. The same
/// object, not a second one built beside it, so the layer it names is the one
/// that answered.
fn with_src_ctx_names(
    args: &Value,
    bytes_base: Va,
    lift: Lift,
    work: impl FnOnce(&n0xis_core::Ctx, &Src, Option<usize>, &str, &crate::static_names::StaticNames) -> Response<Value>,
) -> Response<Value> {
    let mut spec = spec_of(args);
    spec.bytes_base = Some(bytes_base);
    let resolved = match resolve(spec) {
        Ok(r) => r,
        Err((c, m)) => return Response::error(&c, m),
    };
    // 32-bit PE auto-selects the i386 decoder (see `pick_arch`).
    let arch = match resolved.src.pick_arch(args.get("arch").and_then(|v| v.as_str())) {
        Ok(a) => a,
        Err(e) => return Response::error("bad-arch", e),
    };
    if lift == Lift::Needed
        && let Some((code, message)) = crate::lift_refusal(arch.as_ref())
    {
        return Response::error(&code, message);
    }
    let (src, label, region_len) = (resolved.src, resolved.label, resolved.region_len);
    // Phase 12 item 2, second half. The function-scoped helper above chained
    // the managed index; this range-scoped one did not — so `xref to`,
    // `xref from` and `function trace` kept rendering `sub_…` on a target whose
    // names were sitting in the project all along. A call graph is exactly
    // where managed names pay off most, since it is read as a whole rather than
    // one address at a time.
    let attach = crate::aot_syms::ManagedNames::for_target(args, &src);
    let managed = attach.layer();

    // Project-local names as the primary provider, so `xref to/from` and call-graph
    // traces render user renames and recovered RTTI class names too — the
    // range-scoped twin of the wiring in `with_cfg_ctx`.
    let local = crate::annotation_syms::LocalNames::load(&crate::annotation_syms::scope_of(&src));

    // …and the same for an ad-hoc signature corpus. `ir manifest` is the triage
    // surface — a per-function index over the *whole* image — so it is exactly
    // where naming the statically-linked library instead of listing 1 400
    // `sub_XXXX` entries pays off; it was the one ctx builder FLIRT never
    // reached, which is why the matcher looked like a decompiler-only feature.
    let flirt_db = crate::flirt_syms::load_chain(&crate::flirt_syms::paths_from_arg(args.get("flirt"))).0;

    // The recovered vtable → class map. `with_cfg_ctx` has always attached it;
    // this builder did not, so a *range-scoped* pass — including whole-program
    // type propagation, whose entire point is to move RTTI class names — ran
    // with `ctx.vtables == None` and therefore saw no classes at all.
    // An image whose RTTI is refused gets no map here: nothing built on this
    // helper answers *from* RTTI the way the decompiler does (see `RttiUse`).
    let vtables = rtti_vtable_map(&src).ok();
    let subclassed = vtables.as_ref().map(|_| subclassed_classes(&src));
    let slots = src.vtable_slots();

    let resp = match &src {
        Src::Static(pe) => {
            let flirt = flirt_db
                .as_ref()
                .map(|(db, fp)| crate::flirt_syms::FlirtSymbols::new(db, pe.as_ref(), &label, fp.clone()));
            let pdb = crate::pdb_syms::lookup(pe.as_ref());
            let full = crate::static_names::StaticNames::new(
                &local,
                pdb.symbols(),
                managed,
                pe.as_ref(),
                flirt.as_ref().map(|f| f as &dyn n0xis_sources::SymbolProvider),
            );
            // The extents the image declares — the whole-program passes that
            // run through here (`function summary`, `function typeflow`) each
            // build a CFG per function, and without these the extent heuristic
            // stretched an 82-byte function to the whole decode window.
            let stated = stated_functions(&src);
            let bases = crate::table_bases::ImageTableBases::new(&src, arch.as_ref(), &label, &stated);
            let mut ctx = n0xis_core::Ctx::new(pe.as_ref(), arch.as_ref())
                .with_symbols(&full)
                .with_modules(pe.as_ref())
                .with_stated_functions(&stated, stated_coverage(&src))
                .with_table_bases(&bases);
            if let (Some(vtables), Some(subclassed), Some(slots)) = (&vtables, &subclassed, slots) {
                ctx = ctx.with_vtables(vtables, slots).with_subclassed(subclassed);
            }
            work(&ctx, &src, region_len, &label, &full)
        }
        // The project's names, then a managed index where one fits: the
        // composition's rules for two layers are the ones `ChainedSymbols`
        // applied here, kept (static_names.rs tests them), and one rule for
        // every source is what lets `why` name the layer on each.
        Src::Live(l) => {
            let names = crate::static_names::StaticNames::without_image(&local, managed);
            work(&n0xis_core::Ctx::new(l.as_ref(), arch.as_ref()).with_symbols(&names), &src, region_len, &label, &names)
        }
        Src::Snap(s) => {
            let names = crate::static_names::StaticNames::without_image(&local, None);
            work(&n0xis_core::Ctx::new(s, arch.as_ref()).with_symbols(&names), &src, region_len, &label, &names)
        }
        Src::Remote(r) => {
            let names = crate::static_names::StaticNames::without_image(&local, None);
            work(&n0xis_core::Ctx::new(r.as_ref(), arch.as_ref()).with_symbols(&names), &src, region_len, &label, &names)
        }
    };
    spelled(&*arch, attach.annotate(resp))
}

/// Which addresses a scan reads.
enum ScanRegions<'a> {
    /// A caller's window, or on a process every committed writable region.
    Window { start: Option<&'a str>, size: Option<usize> },
    /// The ones a saved working set holds, whatever source they are read from.
    Saved,
}

/// What a scan's regions were chosen as, and the process they were chosen in:
/// what its answer is built from, so that no scan answers without saying what
/// it searched.
struct ScanTarget<'a> {
    scope: crate::source::ScanScope,
    live: Option<&'a dyn n0xis_sources::LiveTarget>,
}

impl ScanTarget<'_> {
    /// What the scan searched, at `stride`: asked after the sweep, see
    /// [`crate::source::ScanScope::searched`].
    fn searched(&self, stride: u64) -> n0xis_contracts::Searched {
        self.scope.searched(self.live, stride)
    }

    /// The answer: the result, what the sweep did not read, and what it
    /// searched, about a process or a window of an image alike. A window of an
    /// image used to state no coverage, as what a file holds does not change;
    /// but a window crosses gaps between sections, and the answer said nothing
    /// of the part it had not read. Reading nothing is the error `nothing-readable`.
    fn answer<T: serde::Serialize>(&self, schema: &str, swept: n0xis_sources::Swept<T>, stride: u64, label: &str) -> Response<Value> {
        match swept.stated(self.searched(stride)) {
            Ok(stated) => ok_json(schema, stated, label),
            Err(nothing) => Response::error(n0xis_sources::NOTHING_READABLE, nothing.to_string()),
        }
    }
}

/// Answer a first scan or a rescan, and save the working set `scan.filter`
/// narrows. A scan that read nothing saves nothing: it would overwrite the set
/// under that name with an empty one.
fn answer_and_save(target: &ScanTarget<'_>, swept: n0xis_sources::Swept<n0xis_core::ScanState>, save_as: &str, force: bool, label: &str) -> Response<Value> {
    let n0xis_sources::Swept { answer: state, read } = swept;
    let stride = state.align as u64;
    let report = state.report(&read, &target.searched(stride));
    let answer = target.answer(n0xis_contracts::schema::v1::SCAN, n0xis_sources::Swept { answer: report, read }, stride, label);
    if matches!(answer, Response::Err(_)) {
        return answer;
    }
    // Persist the full working set compactly; emit only the bounded report (a
    // full hit list is routinely millions).
    match n0xis_project::dump::save(save_as, "scan", &state.encode(), force) {
        Ok(_) => answer,
        Err(e) => Response::error("save-failed", e.to_string()),
    }
}

/// The data-side twin of [`with_src_ctx`]: resolve a `pid` (live, regions
/// clipped to what is actually committed) or a `file` (explicit start+size)
/// and hand over the regions to scan.
///
/// Deliberately narrower than [`SourceSpec`]: a value scan over a snapshot or
/// a remote agent is not supported, and quietly accepting one would scan
/// nothing and report success. The ISA comes from [`crate::resolve_arch`]
/// rather than a hardcoded `X64` — nothing here decodes an instruction, but
/// the default belongs in one place either way.
fn with_scan_ctx(
    args: &Value,
    addresses: ScanRegions<'_>,
    work: impl FnOnce(&n0xis_core::Ctx, Vec<(Va, usize)>, &str, &ScanTarget<'_>) -> Response<Value>,
) -> Response<Value> {
    let explicit = args.get("arch").and_then(|v| v.as_str());
    if let Some(pid) = pid_arg(args, "pid") {
        let arch = match crate::resolve_arch(explicit) {
            Ok(a) => a,
            Err(e) => return Response::error("bad-arch", e),
        };
        let live = match crate::source::attach_live(pid) {
            Ok(l) => l,
            Err((c, m)) => return Response::error(&c, m),
        };
        let (regions, scope) = match addresses {
            ScanRegions::Window { start, size } => match crate::source::live_scan_scope(live.as_ref(), start, size) {
                Ok(r) => r,
                Err(e) => return Response::error("bad-region", e),
            },
            ScanRegions::Saved => (Vec::new(), crate::source::ScanScope::Saved),
        };
        let label = n0xis_sources::MemorySource::label(live.as_ref());
        let ctx = n0xis_core::Ctx::new(live.as_ref(), arch.as_ref());
        return work(&ctx, regions, &label, &ScanTarget { scope, live: Some(live.as_ref()) });
    }
    if let Some(file) = args.get("file").and_then(|v| v.as_str()) {
        let window = match addresses {
            ScanRegions::Window { start, size } => {
                let (Some(start_s), Some(size)) = (start, size) else {
                    return Response::error("missing-region", "provide start and size for a file source");
                };
                match Va::parse(start_s) {
                    Ok(v) => Some((v, size)),
                    Err(e) => return Response::error("bad-addr", e.to_string()),
                }
            }
            ScanRegions::Saved => None,
        };
        let pe = match crate::source::load_image_cached(std::path::Path::new(file)) {
            Ok(p) => p,
            Err((c, m)) => return Response::error(&c, m),
        };
        // The window cut where the image's bytes start and stop, each stretch
        // read whole and each gap noted: see `n0xis_sources::window_regions`.
        let (regions, scope) = match window {
            Some((start, size)) => match n0xis_sources::window_regions(pe.as_ref(), start, size) {
                Ok(r) => (r, crate::source::ScanScope::Window { start, size: size as u64 }),
                Err(e) => return Response::error("read-failed", e.to_string()),
            },
            None => (Vec::new(), crate::source::ScanScope::Saved),
        };
        let label = n0xis_sources::MemorySource::label(pe.as_ref());
        // A WebAssembly module's architecture is the one built from it, never
        // the default: the image picks it, as for every other command, and it
        // states no pointer width, which `scan dissect` reads. A native file
        // keeps the flag's choice, as before — these scans read bytes, and
        // refusing a machine this build does not decode would refuse a value
        // search on it.
        let arch = if matches!(pe.tables(), n0xis_sources::FormatTables::Wasm(_)) {
            Src::Static(pe.clone()).pick_arch(explicit)
        } else {
            crate::resolve_arch(explicit)
        };
        let arch = match arch {
            Ok(a) => a,
            Err(e) => return Response::error("bad-arch", e),
        };
        let ctx = n0xis_core::Ctx::new(pe.as_ref(), arch.as_ref());
        return work(&ctx, regions, &label, &ScanTarget { scope, live: None });
    }
    Response::error("missing-source", "provide pid or file")
}

/// Decompile one side of a diff: resolve its own target, build the CFG, render
/// pseudo-C. Returns `(lines, provenance label)`.
///
/// Each side's instruction set is its own image's ([`Src::pick_arch`]): the
/// two builds a diff compares need not be one machine, and the default this
/// took for both — x86-64 whatever the files declared — decompiled an AArch64
/// pair as x86, `ok: true`.
fn decompile_side(
    spec: SourceSpec<'_>,
    addr: Va,
    size: usize,
    style: n0xis_core::DecompStyle,
    explicit_arch: Option<&str>,
) -> Result<(Vec<String>, String), (String, String)> {
    let mut spec = spec;
    spec.bytes_base = Some(addr);
    let resolved = resolve(spec)?;
    let arch = resolved.src.pick_arch(explicit_arch).map_err(|e| ("bad-arch".to_string(), e))?;
    if let Some(refused) = crate::lift_refusal(arch.as_ref()) {
        return Err(refused);
    }
    let arch = arch.as_ref();
    let input = n0xis_core::CfgInput { start: addr, max_bytes: size, auto_end: true };
    let run = |ctx: &n0xis_core::Ctx| -> Result<Vec<String>, (String, String)> {
        let (cfg, _cached) = n0xis_pipeline::cfg_cached(ctx, input).map_err(|e| ("ir-failed".to_string(), e.to_string()))?;
        let pf = n0xis_core::Pass::run(&n0xis_core::DecompPass, ctx, n0xis_core::DecompInput { cfg, style, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() })
            .map_err(|e| ("decomp-failed".to_string(), e.to_string()))?;
        Ok(pf.pseudo)
    };
    let pseudo = match &resolved.src {
        Src::Static(pe) => run(&n0xis_core::Ctx::new(pe.as_ref(), arch).with_symbols(pe.as_ref())),
        Src::Live(l) => run(&n0xis_core::Ctx::new(l.as_ref(), arch)),
        Src::Snap(s) => run(&n0xis_core::Ctx::new(s, arch)),
        Src::Remote(r) => run(&n0xis_core::Ctx::new(r.as_ref(), arch)),
    }?;
    Ok((pseudo, resolved.label))
}

/// Why there is no function list for `why` to read.
enum NoFunctionList {
    /// The image declares every function it has, and none
    /// ([`crate::discovered::DECLARES_NO_FUNCTIONS`]).
    DeclaresNone,
    /// No window of code could be resolved to scan.
    NoRange,
    /// Discovery failed, with its error.
    Failed(String),
}

/// The function list `why` reads: the one `function discover` gives over the
/// windows `ranges`, through the same door ([`crate::discovered::discovered_ranges`]).
/// `why` and every reference row's [`n0xis_core::XrefEntry::in_function`] ask
/// it, so the two answer one question one way.
fn why_function_list(ctx: &n0xis_core::Ctx, src: &Src, label: &str, ranges: &[(Va, usize)]) -> Result<std::sync::Arc<n0xis_core::Discovered>, NoFunctionList> {
    if ranges.is_empty() {
        return Err(if crate::discovered::declares_no_functions(src).is_some() { NoFunctionList::DeclaresNone } else { NoFunctionList::NoRange });
    }
    crate::discovered::discovered_ranges(ctx, src, label, ranges).map_err(|e| NoFunctionList::Failed(e.to_string()))
}

/// Where the function at a start nothing states an end for ends, for `why`:
/// where its control-flow graph does — built as `ir cfg` builds it by default
/// (a 4 KiB window, the end heuristic on, the unwind regions of the function it
/// lies in attached).
fn why_graph_end<'a>(ctx: &'a n0xis_core::Ctx<'a>, src: &Src) -> impl Fn(Va) -> crate::why::CfgEnd + 'a {
    let eh_all = eh_map(src);
    move |start: Va| -> crate::why::CfgEnd {
        if let Some((_, message)) = crate::lift_refusal(ctx.arch) {
            return crate::why::CfgEnd::NotBuilt { why: message };
        }
        let cfg_ctx = ctx.with_eh(eh_all.regions_at(start));
        // The graph's end is the function's only where its heuristic decided
        // it; where the bytes ran out first, the answer says the graph was cut
        // there.
        match n0xis_core::Pass::run(&n0xis_core::CfgPass, &cfg_ctx, n0xis_core::CfgInput::new(start, 4096)) {
            Ok(cfg) => match cfg.end_by {
                n0xis_core::GraphEnd::BytesRanOut { read, .. } | n0xis_core::GraphEnd::InstructionCap { read, .. } => crate::why::CfgEnd::Cut { at: cfg.end, read },
                n0xis_core::GraphEnd::Heuristic { by } => crate::why::CfgEnd::End { at: cfg.end, by: Some(by) },
                n0xis_core::GraphEnd::Stated | n0xis_core::GraphEnd::NotAsked => crate::why::CfgEnd::End { at: cfg.end, by: None },
            },
            Err(e) => crate::why::CfgEnd::NotBuilt { why: e.to_string() },
        }
    }
}

/// Fills every row's [`n0xis_core::XrefEntry::in_function`]: what `why --addr
/// <from>` says of the function `from` lies in, from the function list of
/// `module`'s code (every executable range of the image, as `why` scans it, where
/// no module is named), whatever window the references were searched in. Where
/// there is no list to read, every row says why. A reference search and `why`
/// answer from one list; a second containment rule here would be a copy that
/// drifts.
#[allow(clippy::too_many_arguments)]
fn name_holding_functions<'r>(
    rows: impl IntoIterator<Item = &'r mut n0xis_core::XrefEntry>,
    ctx: &n0xis_core::Ctx,
    src: &Src,
    label: &str,
    names: &crate::static_names::StaticNames,
    module: Option<&str>,
    region_len: Option<usize>,
    base: Va,
) -> Result<(), crate::why::Inconsistent> {
    let mut rows = rows.into_iter().peekable();
    // Nothing to name: the list, which may cost a scan of the image, is not built.
    if rows.peek().is_none() {
        return Ok(());
    }
    let ranges: Vec<(Va, usize)> = crate::source::scan_ranges_or(&src.code_ranges_of(module), src.text_range_in(module), region_len, None, None, base)
        .into_iter()
        .filter(|(_, size)| *size > 0)
        .collect();
    let found = why_function_list(ctx, src, label, &ranges);
    let graph_end = why_graph_end(ctx, src);
    // A start's graph is built once however many rows lie in it, and a `from`
    // asked once however many rows it has (a jump's table, `xref from`).
    let ends: std::cell::RefCell<BTreeMap<Va, crate::why::CfgEnd>> = std::cell::RefCell::new(BTreeMap::new());
    let cfg_end = |start: Va| -> crate::why::CfgEnd {
        if let Some(end) = ends.borrow().get(&start) {
            return end.clone();
        }
        let end = graph_end(start);
        ends.borrow_mut().insert(start, end.clone());
        end
    };
    let mut asked: BTreeMap<Va, n0xis_core::InFunction> = BTreeMap::new();
    for row in rows {
        let holding = match &found {
            Ok(found) => match asked.get(&row.from) {
                Some(h) => h.clone(),
                None => {
                    let h = crate::why::in_function(ctx, names, found, row.from, &cfg_end)?;
                    asked.insert(row.from, h.clone());
                    h
                }
            },
            Err(NoFunctionList::DeclaresNone) => n0xis_core::InFunction::None { why: crate::discovered::DECLARES_NO_FUNCTIONS.to_string() },
            Err(NoFunctionList::NoRange) => n0xis_core::InFunction::None { why: "no window of code could be resolved to list the functions in".to_string() },
            Err(NoFunctionList::Failed(e)) => n0xis_core::InFunction::None { why: format!("the function list could not be built: {e}") },
        };
        row.in_function = Some(holding);
    }
    Ok(())
}

/// The name of each imported function a reference names by index alone (a
/// WebAssembly `call n` to an import, which has no position for the symbol
/// layer to name), as the module states it
/// ([`n0xis_sources::WasmModule::imported_function_name`]).
fn name_imported_functions(refs: &mut [n0xis_core::XrefEntry], src: &Src) {
    let Src::Static(img) = src else { return };
    let n0xis_sources::FormatTables::Wasm(module) = img.tables() else { return };
    for r in refs.iter_mut().filter(|r| r.to.is_none() && r.sym.is_none()) {
        r.sym = r.to_function.and_then(|index| module.imported_function_name(index));
    }
}

fn to_hex_spaced(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// A number from a request, as exact as the request made it. A JSON integer serde
/// holds exactly up to `u64::MAX`; one past that arrives as a double, and a client
/// whose own numbers are doubles may have rounded before we saw it, so text is taken
/// as well: `"value": "1002855686537490445"` cannot be rounded by anyone.
fn number_arg(args: &Value, key: &str) -> Result<Option<NumberLiteral>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => crate::parse_number(s).map(Some).map_err(|e| format!("'{key}': {e}")),
        Some(Value::Number(n)) => Ok(Some(if let Some(v) = n.as_i64() {
            NumberLiteral::Integer(i128::from(v))
        } else if let Some(v) = n.as_u64() {
            NumberLiteral::Integer(i128::from(v))
        } else {
            NumberLiteral::from_double(n.as_f64().unwrap_or(f64::NAN))
        })),
        Some(other) => Err(format!("'{key}' must be a number or a string holding one, not {other}")),
    }
}

/// The criterion's `min`/`max`, or `None` when either is absent.
fn range_args(args: &Value) -> Result<Option<(NumberLiteral, NumberLiteral)>, String> {
    Ok(number_arg(args, "min")?.zip(number_arg(args, "max")?))
}

fn parse_value_type(name: &str) -> Result<n0xis_core::ValueType, String> {
    use n0xis_core::ValueType as T;
    Ok(match name.to_ascii_lowercase().as_str() {
        "i8" => T::I8,
        "u8" => T::U8,
        "i16" => T::I16,
        "u16" => T::U16,
        "i32" => T::I32,
        "u32" => T::U32,
        "i64" => T::I64,
        "u64" => T::U64,
        "f32" => T::F32,
        "f64" => T::F64,
        other => return Err(format!("unknown value type '{other}' (i8|u8|i16|u16|i32|u32|i64|u64|f32|f64)")),
    })
}

fn opt_addr_arg(args: &Value, key: &str) -> Result<Option<Va>, (&'static str, String)> {
    match args.get(key).and_then(|v| v.as_str()) {
        Some(s) => Va::parse(s).map(Some).map_err(|e| ("bad-addr", e.to_string())),
        None => Ok(None),
    }
}

fn ok_json<T: serde::Serialize>(schema: &str, value: T, label: &str) -> Response<Value> {
    match serde_json::to_value(value) {
        Ok(v) => Response::success(schema, v).with_source(label.to_string()),
        Err(e) => Response::error("serialize", e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Built-in capabilities.
// ---------------------------------------------------------------------------

/// The analysis passes, registered exactly the way a third party would
/// register theirs.
pub struct AnalysisPasses;

impl Plugin for AnalysisPasses {
    fn name(&self) -> &str {
        "n0xis.analysis"
    }

    fn register(&self, reg: &mut Registry) {
        reg.add(Capability::new(
            "decode",
            "Linear disassembly of `count` instructions from `addr`.",
            Some(n0xis_contracts::schema::v1::DECODE),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((code, msg)) => return Response::error(code, msg),
                };
                let resolved = match resolve(spec_at(args, addr)) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                if let Some(refusal) = refuse_unreadable(&resolved.src, addr) {
                    return refusal;
                }
                let arch = match resolved.src.pick_arch(args.get("arch").and_then(|v| v.as_str())) {
                    Ok(a) => a,
                    Err(e) => return Response::error("bad-arch", e),
                };
                let ctx = n0xis_core::Ctx::new(resolved.src.as_mem(), arch.as_ref());
                let input = n0xis_core::DecodeInput::count(addr, usize_arg(args, "count", DEFAULT_DECODE_COUNT));
                let note = outside_code_note(&resolved.src, addr);
                let tables = crate::listed_tables::ListedTables::of(&resolved.src, arch.as_ref(), &resolved.label, input);
                match n0xis_core::list_with_tables(&ctx, input, &tables.tables) {
                    Ok(out) => match serde_json::to_value(&out) {
                        Ok(mut v) => {
                            attach_comments(&mut v, &crate::annotation_syms::scope_of(&resolved.src));
                            // Fewer instructions than asked for says why, first.
                            let data = out.insns.len() - out.count;
                            let rows = (data > 0).then(|| format!("{data} of the rows are a jump table's data"));
                            let why: Vec<String> = rows.into_iter().chain(out.short.map(|why| why.to_string())).collect();
                            let short = (!why.is_empty()).then(|| format!("{} of {} instructions asked: {}", out.count, input.max_insns, why.join(", and ")));
                            let resp = Response::success(n0xis_contracts::schema::v1::DECODE, v).with_source(resolved.label);
                            add_note(add_note(add_note(resp, tables.note(&resolved.src, &out)), short), note)
                        }
                        Err(e) => Response::error("serialize", e.to_string()),
                    },
                    Err(e) => Response::error("decode-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "rtti.scan",
            "Recover MSVC RTTI vtables and their class names by walking `.rdata`'s COL→TypeDescriptor chains (PE/MSVC only).",
            Some(n0xis_contracts::schema::v1::RTTI_SCAN),
            Origin::Builtin,
            Box::new(|args| {
                let resolved = match resolve(spec_of(args)) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                let text = resolved.src.text_range();
                // Two ABIs, one output shape. An ELF's classes come from Itanium
                // RTTI (`_ZTV…`), not from `.rdata` COL chains, so dispatch on the
                // image rather than failing every ELF with "no .rdata".
                let itanium = match resolved.src.itanium_vtables() {
                    Ok(scan) => scan,
                    Err(refused) => return Response::error(refused.code(), refused.message()),
                };
                // A class the scan does not report is counted, not dropped:
                // there is no place in a vtable list for a class without a
                // vtable address, and an absent class must not read as one the
                // image does not have.
                let (mut refused_virtual_bases, mut refused_first_slot_not_code, mut refused_first_slot_empty) = (0usize, 0usize, 0usize);
                let (mut refused_several_tables, mut structure_not_read) = (0usize, None);
                let msvc_only = itanium.is_none();
                let vtables = if let Some(itanium) = itanium {
                    refused_several_tables = itanium.count_refused(n0xis_core::VtableRefusal::SeveralTables);
                    structure_not_read = itanium.structure_not_read.clone();
                    refused_virtual_bases = itanium.count_refused(n0xis_core::VtableRefusal::VirtualBases);
                    refused_first_slot_not_code = itanium.count_refused(n0xis_core::VtableRefusal::FirstSlotNotCode);
                    refused_first_slot_empty = itanium.count_refused(n0xis_core::VtableRefusal::FirstSlotEmpty);
                    itanium.vtables
                } else {
                    let Some(image_base) = resolved.src.module_base() else {
                        return Response::error("no-image-base", "RTTI scan needs a static PE image base".to_string());
                    };
                    let Some(rdata) = resolved.src.section_range(".rdata") else {
                        return Response::error("no-rdata", "no .rdata section — MSVC RTTI lives there".to_string());
                    };
                    let _ = rdata;
                    // A source with no pointer width was refused by
                    // `itanium_vtables` above, with its reason.
                    let Some(pointer_size) = resolved.src.pointer_size() else {
                        let refused = n0xis_core::RttiRefusal::NoNativePointers;
                        return Response::error(refused.code(), refused.message());
                    };
                    n0xis_core::scan_msvc_rtti(resolved.src.as_mem(), image_base, &resolved.src.data_ranges_of(None), text, pointer_size)
                };
                let none_found = vtables.is_empty();
                let mut payload = json!({
                    "count": vtables.len(),
                    "vtables": vtables,
                    "refused_virtual_bases": refused_virtual_bases,
                    "refused_first_slot_not_code": refused_first_slot_not_code,
                    "refused_first_slot_empty": refused_first_slot_empty,
                });
                // Said where they apply, and absent where not, so that an answer with
                // symbols reads as it did.
                if refused_several_tables > 0 {
                    payload["refused_several_tables"] = json!(refused_several_tables);
                }
                if let Some(why) = structure_not_read {
                    payload["structure_not_read"] = json!(why);
                }
                // On a PE only MSVC's RTTI is read. A PE gcc or clang built for
                // the GNU ABI (mingw) holds Itanium RTTI, `_ZTV`/`_ZTI` objects
                // named in a COFF symbol table, and was answered `count: 0` as if
                // it had no class (audit 2026-11-06). Said where nothing was
                // found, so an MSVC image's classes read as they did.
                if msvc_only && none_found {
                    payload["not_read"] = json!(
                        "only MSVC RTTI is read on a PE: the Itanium RTTI a PE built for the GNU ABI (mingw) holds is not read, so count 0 says nothing of its classes"
                    );
                }
                ok_json(n0xis_contracts::schema::v1::RTTI_SCAN, payload, &resolved.label)
            }),
        ));

        reg.add(Capability::new(
            "function.eh",
            "Exception edges: each function's protected ranges and the landing pads they unwind to — ELF `.eh_frame` + `.gcc_except_table`, or PE `.pdata` + `.xdata` scope tables (which also give an authoritative extent for every function).",
            Some(n0xis_contracts::schema::v1::FUNCTION_EH),
            Origin::Builtin,
            Box::new(|args| {
                let resolved = match resolve(spec_of(args)) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                // The same reader `stated_functions` uses. It was two readers,
                // and on a PE carrying both tables they answered differently
                // about the same image.
                let Some(all) = scan_unwind(&resolved.src) else {
                    // Both tables are found by their section's name. An image
                    // that states no section may hold one all the same (an ELF's
                    // `PT_GNU_EH_FRAME` segment), and was told it had neither
                    // (audit 2026-11-06).
                    if let Src::Static(img) = &resolved.src
                        && img.image().sections().is_empty()
                    {
                        return Response::error(
                            "no-exception-table",
                            "the image states no section headers, and `.eh_frame` and `.pdata` are found by their section's name: \
                             its exception tables, if it has any, are not read"
                                .to_string(),
                        );
                    }
                    return Response::error(
                        "no-exception-table",
                        "neither `.eh_frame` (ELF DWARF CFI) nor `.pdata` (PE unwind) is present in this image".to_string(),
                    );
                };
                // `addr` narrows to the one function that contains it, which is
                // what a per-function question ("does this have a try block?")
                // wants; without it the whole-image map is returned.
                let filtered: Vec<_> = match opt_addr_arg(args, "addr") {
                    Ok(Some(a)) => all.into_iter().filter(|f| a.get() >= f.start.get() && a.get() < f.end.get()).collect(),
                    Ok(None) => all,
                    Err((c, m)) => return Response::error(c, m),
                };
                let regions: usize = filtered.iter().map(|f| f.regions.len()).sum();
                let payload = json!({
                    "count": filtered.len(),
                    "regions": regions,
                    "functions": filtered.iter().map(|f| json!({
                        "va": format!("{}", f.start),
                        "end": format!("{}", f.end),
                        "regions": f.regions.iter().map(|r| json!({
                            "try_start": format!("{}", r.try_start),
                            "try_end": format!("{}", r.try_end),
                            "landing_pad": format!("{}", r.landing_pad),
                        })).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                });
                ok_json(n0xis_contracts::schema::v1::FUNCTION_EH, payload, &resolved.label)
            }),
        ));

        reg.add(Capability::new(
            "function.summary",
            "Per-function interprocedural summary: does it return, what types are its parameters and result, which volatile registers does it clobber, and whom does it call.",
            Some(n0xis_contracts::schema::v1::FUNCTION_SUMMARY),
            Origin::Builtin,
            Box::new(|args| {
                let limit = usize_arg(args, "limit", 200);
                let max_bytes = usize_arg(args, "max_bytes", 4096);
                let explicit = match opt_addr_arg(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                with_src_ctx(args, Va(0), Lift::Needed, move |ctx, src, _region_len, label| {
                    // `returns: false` of a function that ends in a call to one of the
                    // image's own that does not come back is for that callee's body to
                    // say, as a decompile asks it. Not asked, `NR_wrapper(c) { NR_exit(c
                    // + 1); }` was said to return on i386, where no filler follows the
                    // call to say otherwise (audit 2026-11-06, row 7).
                    let asking = ctx.with_noreturn_on_demand();
                    let ctx = &asking;
                    // One address summarizes just that function; without it the
                    // whole discovered set up to `limit`.
                    let (functions, shown) = match explicit {
                        Some(a) => (vec![a], n0xis_contracts::Shown { total: 1, truncated: false }),
                        None => crate::discovered_functions(ctx, src, module.as_deref(), limit),
                    };
                    let total = functions.len();
                    // Only when the caller named the address. Without one this
                    // summarizes the *discovered* set, every member of which is
                    // in a code range by construction.
                    let note = explicit.and_then(|a| outside_code_note(src, a));
                    match n0xis_core::Pass::run(&n0xis_core::SummaryPass, ctx, n0xis_core::SummaryInput { functions, max_bytes }) {
                        Ok(sums) => add_note(
                            ok_json(
                                n0xis_contracts::schema::v1::FUNCTION_SUMMARY,
                                json!({ "count": sums.len(), "requested": total, "summaries": sums, "total": shown.total, "truncated": shown.truncated }),
                                label,
                            ),
                            note,
                        ),
                        Err(e) => Response::error("summary-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "function.typeflow",
            "Whole-program type propagation: flow recovered types along the call graph to a fixpoint, so a class recovered in one function reaches every function that touches the same object.",
            Some(n0xis_contracts::schema::v1::FUNCTION_TYPEFLOW),
            Origin::Builtin,
            Box::new(|args| {
                let limit = usize_arg(args, "limit", 400);
                let max_bytes = usize_arg(args, "max_bytes", 4096);
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                with_src_ctx(args, Va(0), Lift::Needed, move |ctx, src, _region_len, label| {
                    let (functions, shown) = crate::discovered_functions(ctx, src, module.as_deref(), limit);
                    if functions.is_empty() {
                        return Response::error("no-functions", "no functions discovered to propagate types over".to_string());
                    }
                    let total = functions.len();
                    match n0xis_core::Pass::run(
                        &n0xis_core::TypePropagatePass,
                        ctx,
                        n0xis_core::TypePropInput { functions, max_bytes },
                    ) {
                        Ok(store) => ok_json(
                            n0xis_contracts::schema::v1::FUNCTION_TYPEFLOW,
                            json!({ "considered": total, "store": store, "total": shown.total, "truncated": shown.truncated }),
                            label,
                        ),
                        Err(e) => Response::error("typeflow-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "function.layout",
            "Program-wide class layouts: unify per-function field recovery into one field set per RTTI class, and type each field from what is stored into it.",
            Some(n0xis_contracts::schema::v1::FUNCTION_LAYOUT),
            Origin::Builtin,
            Box::new(|args| {
                let limit = usize_arg(args, "limit", 400);
                let max_bytes = usize_arg(args, "max_bytes", 4096);
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                let only = args.get("class").and_then(Value::as_str).map(str::to_string);
                let explicit = match opt_addr_arg(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                with_src_ctx(args, Va(0), Lift::Needed, move |ctx, src, _region_len, label| {
                    // One address reports what that single function contributes —
                    // the audit answer to "why does this class have that field?",
                    // which a merged store deliberately cannot give.
                    let (functions, shown) = match explicit {
                        Some(a) => (vec![a], n0xis_contracts::Shown { total: 1, truncated: false }),
                        None => crate::discovered_functions(ctx, src, module.as_deref(), limit),
                    };
                    if functions.is_empty() {
                        return Response::error("no-functions", "no functions discovered to unify layouts over".to_string());
                    }
                    let total = functions.len();
                    match n0xis_core::Pass::run(
                        &n0xis_core::ClassLayoutPass,
                        ctx,
                        n0xis_core::ClassLayoutInput { functions, max_bytes, owners: src.itanium_method_owners() },
                    ) {
                        Ok(mut store) => {
                            if let Some(c) = &only {
                                store.classes.retain(|name, _| name == c);
                            }
                            ok_json(
                                n0xis_contracts::schema::v1::FUNCTION_LAYOUT,
                                json!({ "considered": total, "store": store, "total": shown.total, "truncated": shown.truncated }),
                                label,
                            )
                        }
                        Err(e) => Response::error("layout-failed", e.to_string()),
                    }
                })
            }),
        ));

        // --- function-scoped analysis, all sharing `with_cfg_ctx` ---

        reg.add(Capability::new(
            "ir.cfg",
            "Control-flow graph + block/def-use IR for the function at `addr`.",
            Some(n0xis_contracts::schema::v1::IR_CFG),
            Origin::Builtin,
            Box::new(|args| {
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| match n0xis_pipeline::cfg_cached(ctx, input) {
                    // A cut graph says so as every answer built on one does,
                    // with `cut` (`at`, `end_by`, `words`): `end_by` alone was
                    // read as a graph's end by an audit of the commands, which
                    // took a function cut at its 4 KiB window for a whole one.
                    Ok((art, _cached)) => match (serde_json::to_value(&art), art.cut()) {
                        (Ok(mut v), cut) => {
                            if let (Some(cut), Some(obj)) = (cut, v.as_object_mut()) {
                                obj.insert("cut".into(), serde_json::to_value(cut).unwrap_or(Value::Null));
                            }
                            Response::success(n0xis_contracts::schema::v1::IR_CFG, v).with_source(label.to_string())
                        }
                        (Err(e), _) => Response::error("serialize", e.to_string()),
                    },
                    Err(e) => Response::error("ir-failed", e.to_string()),
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.explain",
            "Human-readable summary of the function's CFG (blocks, returns, calls, indirect branches).",
            Some(n0xis_contracts::schema::v1::IR_EXPLAIN),
            Origin::Builtin,
            Box::new(|args| {
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| match n0xis_pipeline::cfg_cached(ctx, input) {
                    Ok((art, _)) => ok_json(n0xis_contracts::schema::v1::IR_EXPLAIN, json!({ "lines": n0xis_core::explain(&art) }), label),
                    Err(e) => Response::error("ir-failed", e.to_string()),
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.dot",
            "Graphviz DOT rendering of the function's CFG.",
            Some(n0xis_contracts::schema::v1::IR_DOT),
            Origin::Builtin,
            Box::new(|args| {
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| match n0xis_pipeline::cfg_cached(ctx, input) {
                    Ok((art, _)) => ok_json(n0xis_contracts::schema::v1::IR_DOT, n0xis_core::dot(&art), label),
                    Err(e) => Response::error("ir-failed", e.to_string()),
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.value-set",
            "Value-set analysis over the function's SSA form: what each value can be.",
            Some(n0xis_contracts::schema::v1::VALUE_SET),
            Origin::Builtin,
            Box::new(|args| {
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| {
                    let cfg = match n0xis_pipeline::cfg_cached(ctx, input) {
                        Ok((a, _)) => a,
                        Err(e) => return Response::error("ir-failed", e.to_string()),
                    };
                    let ssa = match n0xis_core::Pass::run(&n0xis_core::SsaPass, ctx, cfg) {
                        Ok(s) => s,
                        Err(e) => return Response::error("ssa-failed", e.to_string()),
                    };
                    match n0xis_core::Pass::run(&n0xis_core::ValueSetPass, ctx, ssa) {
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::VALUE_SET, art, label),
                        Err(e) => Response::error("value-set-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.deobfuscate",
            "Junk-instruction and opaque-predicate detection over the function.",
            Some(n0xis_contracts::schema::v1::DEOBFUSCATE),
            Origin::Builtin,
            Box::new(|args| {
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| {
                    let cfg = match n0xis_pipeline::cfg_cached(ctx, input) {
                        Ok((a, _)) => a,
                        Err(e) => return Response::error("ir-failed", e.to_string()),
                    };
                    match n0xis_core::Pass::run(&n0xis_core::DeobfuscatePass, ctx, cfg) {
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::DEOBFUSCATE, art, label),
                        Err(e) => Response::error("deobfuscate-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.slice",
            "Backward register slice: what computed `reg` at `at` (defaults to the function's last instruction).",
            Some(n0xis_contracts::schema::v1::IR_SLICE),
            Origin::Builtin,
            Box::new(|args| {
                let Some(reg_name) = args.get("reg").and_then(|v| v.as_str()).map(str::to_string) else {
                    return Response::error("missing-arg", "'reg' is required (the register to slice on)");
                };
                let at = match opt_addr_arg(args, "at") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                with_cfg_ctx(args, RttiUse::Attached, |ctx, input, label, _| {
                    let start = input.start;
                    let art = match n0xis_pipeline::cfg_cached(ctx, input) {
                        Ok((a, _)) => a,
                        Err(e) => return Response::error("ir-failed", e.to_string()),
                    };
                    // An empty slice is an answer about a register at a place
                    // in the function: of a name that is no register, or of a
                    // place outside the function, it is not, and both came back
                    // `ok: true` with no nodes (audit 2026-11-06).
                    let insns = || art.blocks.iter().flat_map(|b| &b.insns);
                    let reg = ctx.arch.normalize_reg(&reg_name);
                    if ctx.arch.regs().by_name(&reg).is_none() && !insns().any(|i| i.reads.contains(&reg) || i.writes.contains(&reg)) {
                        return Response::error(
                            "unknown-register",
                            format!("`{reg_name}` is not a register of {}, and no instruction of the function reads or writes it", ctx.arch.name()),
                        );
                    }
                    if let Some(at) = at
                        && !insns().any(|i| at.get() >= i.va.get() && at.get() < i.va.get() + u64::from(i.len))
                    {
                        return Response::error(
                            "not-in-function",
                            format!("{at} is in no instruction of the function at {start} ({}..{}), so nothing there computes `{reg_name}`", art.start, art.end),
                        );
                    }
                    // Default the query point to the last decoded instruction —
                    // "the final value of `reg`" is what you usually want.
                    let query = at.unwrap_or_else(|| {
                        art.blocks.iter().flat_map(|b| &b.insns).map(|i| i.va).max_by_key(|v| v.get()).unwrap_or(start)
                    });
                    ok_json(n0xis_contracts::schema::v1::IR_SLICE, n0xis_core::slice(ctx.arch, &art, query, &reg_name), label)
                })
            }),
        ));

        reg.add(Capability::new(
            "decomp.pseudo",
            "Decompile the function at `addr` to pseudo-C. `style`: goto | structured | ssa (default, optimized).",
            Some(n0xis_contracts::schema::v0::DECOMP_PSEUDO),
            Origin::Builtin,
            Box::new(|args| {
                let requested = args.get("style").and_then(|v| v.as_str()).unwrap_or("ssa").to_ascii_lowercase();
                let Some(style) = decomp_style(&requested) else {
                    return Response::error("bad-style", format!("unknown style '{requested}', expected goto|structured|ssa"));
                };
                let explain = bool_arg(args, "explain");
                with_cfg_ctx(args, RttiUse::Answers, |ctx, input, label, scope| {
                    // A body must not run past a call that does not come back into
                    // code of another path, and only the callee's own body can say.
                    let asking = ctx.with_noreturn_on_demand();
                    let ctx = &asking;
                    let fn_start = input.start;
                    // The project's struct catalog (field names) — the decompiler
                    // also synthesizes `vftable@0` for RTTI classes on its own.
                    let struct_defs: std::collections::HashMap<String, std::collections::BTreeMap<i64, String>> =
                        n0xis_project::types_db::field_maps().into_iter().collect();
                    // The function's annotation record carries both its variable
                    // renames (fed into the pass / cache key) and its comment
                    // (rendered as a header after). Loaded once from `.n0x/`.
                    // Its variable keys are placed among the function's own
                    // variables first: a key saved under an earlier naming of stack
                    // locals may be another slot's name now, and is applied only
                    // where the function shows which slot it meant.
                    //
                    // A store that cannot be read renders the function without
                    // it; `Registry::dispatch` puts the reason on the answer.
                    let rec = n0xis_project::annotate::get(scope, fn_start).unwrap_or(None);
                    let placed = match rec.as_ref().map(|r| r.placed_vars(|| function_vars(ctx, input, &struct_defs).map(Some))) {
                        None => n0xis_project::annotate::PlacedVars::default(),
                        Some(Ok(placed)) => placed,
                        Some(Err(e)) => return Response::error("decomp-failed", format!("the function's variables could not be listed to place its saved renames: {e}")),
                    };
                    let var_names: std::collections::HashMap<String, String> = placed.var_names.clone().into_iter().collect();
                    let var_types: std::collections::HashMap<String, String> = placed.var_types.clone().into_iter().collect();
                    // The display case goes through the content-addressed decomp
                    // cache (instant re-view). `explain` (the large opt-delta) is
                    // rare and re-viewed rarely, so it runs uncached.
                    let mut val = if explain {
                        let built = n0xis_pipeline::with_kept_answers(ctx, || {
                            let cfg = n0xis_pipeline::cfg_cached(ctx, input).map_err(|e| ("ir-failed", e.to_string()))?.0;
                            n0xis_core::Pass::run(&n0xis_core::DecompPass, ctx, n0xis_core::DecompInput { cfg, style, explain: true, strip_block_labels: true, var_names, var_types, struct_defs: struct_defs.clone() })
                                .map_err(|e| ("decomp-failed", e.to_string()))
                        });
                        match built {
                            Ok(pf) => match serde_json::to_value(&pf) {
                                Ok(v) => v,
                                Err(e) => return Response::error("encode-failed", e.to_string()),
                            },
                            Err((code, e)) => return Response::error(code, e),
                        }
                    } else {
                        match n0xis_pipeline::decomp_cached(ctx, input, style, &var_names, &var_types, &struct_defs) {
                            Ok((v, _cached)) => v,
                            Err(e) => return Response::error("decomp-failed", e.to_string()),
                        }
                    };
                    // Render the user's comment at the function start as a header,
                    // so an `annotate comment` shows live in the decompiler. Done
                    // on the JSON *after* the cache, so a comment edit re-injects
                    // without a decompile.
                    if let Some(text) = rec.and_then(|r| r.comment).filter(|c| !c.trim().is_empty())
                        && let Some(arr) = val.get_mut("pseudo").and_then(|p| p.as_array_mut())
                    {
                        let mut lines: Vec<Value> = text.lines().map(|l| Value::from(format!("// {l}"))).collect();
                        lines.append(arr);
                        *arr = lines;
                    }
                    let on_page: std::collections::BTreeSet<&str> =
                        val.get("variables").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.get("key")?.as_str()).collect();
                    let not_printed = placed.not_printed(&on_page);
                    let mut waiting = n0xis_project::annotate::waiting_vars(&placed.earlier);
                    waiting.extend(not_printed.iter().cloned());
                    list_waiting(&mut val, &waiting);
                    let resp = ok_json(n0xis_contracts::schema::v0::DECOMP_PSEUDO, val, label);
                    // What became of a rename saved under an earlier naming is
                    // said first: the page alone cannot tell.
                    let mut notes = placed.notes();
                    notes.extend(not_printed.into_iter().map(|w| w.note));
                    if style == n0xis_core::DecompStyle::Ssa && !explain {
                        notes.push("optimizer delta omitted (it measured larger than the pseudocode); pass explain:true, or use `ir.explain`".to_string());
                    }
                    if notes.is_empty() { resp } else { resp.with_note(notes.join("; ")) }
                })
            }),
        ));

        // --- raw memory access ---

        reg.add(Capability::new(
            "mem.read",
            "Read `size` bytes at `addr` from any source; returns spaced hex.",
            Some(n0xis_contracts::schema::v1::MEM_READ),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let size = usize_arg(args, "size", 64);
                let mut spec = spec_of(args);
                if spec.bytes_base.is_none() {
                    spec.bytes_base = Some(addr);
                }
                let resolved = match resolve(spec) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                match resolved.src.as_mem().read(addr, size) {
                    Ok(bytes) => ok_json(
                        n0xis_contracts::schema::v1::MEM_READ,
                        json!({ "address": addr, "requested": size, "read": bytes.len(), "hex": to_hex_spaced(&bytes) }),
                        &resolved.label,
                    ),
                    Err(e) => Response::error("read-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "mem.span",
            "Every readable stretch of `size` bytes from `addr`, as runs. A gap (an unmapped address, a zero-fill tail) lies between two runs instead of ending the read.",
            Some(n0xis_contracts::schema::v1::MEM_SPAN),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let size = usize_arg(args, "size", DEFAULT_SPAN);
                if size > MAX_SPAN {
                    return Response::error("bad-arg", format!("a span reads at most {MAX_SPAN} bytes; {size} were asked for"));
                }
                let mut spec = spec_of(args);
                if spec.bytes_base.is_none() {
                    spec.bytes_base = Some(addr);
                }
                let resolved = match resolve(spec) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                match n0xis_sources::read_runs(resolved.src.as_mem(), addr, size) {
                    Ok(runs) => {
                        let read: usize = runs.iter().map(|(_, b)| b.len()).sum();
                        let runs: Vec<Value> = runs
                            .iter()
                            .map(|(va, bytes)| json!({ "address": va, "read": bytes.len(), "hex": to_hex_spaced(bytes) }))
                            .collect();
                        ok_json(
                            n0xis_contracts::schema::v1::MEM_SPAN,
                            json!({ "address": addr, "size": size, "read": read, "runs": runs }),
                            &resolved.label,
                        )
                    }
                    Err(e) => Response::error("read-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "mem.write",
            "Write hex `bytes` at `addr` in a live process. Prefer `patch apply` — it journals for undo; this does not.",
            Some(n0xis_contracts::schema::v1::MEM_WRITE),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let Some(hex) = args.get("bytes").and_then(|v| v.as_str()) else {
                    return Response::error("missing-arg", "'bytes' is required (hex)");
                };
                let bytes = match crate::parse::parse_hex_bytes(hex) {
                    Ok(b) => b,
                    Err(e) => return Response::error("bad-bytes", e),
                };
                let Some(pid) = pid_arg(args, "pid") else {
                    return Response::error("missing-source", "'pid' is required — writes only apply to a live process");
                };
                let live = match crate::source::attach_live(pid) {
                    Ok(l) => l,
                    Err((c, m)) => return Response::error(&c, m),
                };
                // Unjournaled, so what was there is read only to say, if the write fails,
                // how much of it changed: "write-failed" alone read as "nothing changed"
                // after 4 of 8 bytes had (audit 2026-11-06, row 10).
                let before = n0xis_sources::read_across(live.as_ref(), addr, bytes.len()).unwrap_or_default();
                match n0xis_sources::MemorySource::write(live.as_ref(), addr, &bytes) {
                    Ok(()) => ok_json(
                        n0xis_contracts::schema::v1::MEM_WRITE,
                        json!({ "address": addr, "written": bytes.len(), "hex": to_hex_spaced(&bytes) }),
                        &n0xis_sources::MemorySource::label(live.as_ref()),
                    ),
                    Err(e) => Response::error("write-failed", format!("{e}: {}", n0xis_project::patch::Landed::read(live.as_ref(), addr, &before, bytes.len()))),
                }
            }),
        ));

        reg.add(Capability::new(
            "mem.map",
            "The live process's address-space region map (base, size, state, protection).",
            Some(n0xis_contracts::schema::v1::MEM_MAP),
            Origin::Builtin,
            Box::new(|args| {
                let limit = usize_arg(args, "limit", 200);
                let Some(pid) = pid_arg(args, "pid") else {
                    return Response::error("missing-source", "'pid' is required — only a live process has a region map");
                };
                let live = match crate::source::attach_live(pid) {
                    Ok(l) => l,
                    Err((c, m)) => return Response::error(&c, m),
                };
                // The whole map, then the cut: `regions(limit)` stopped listing at
                // the limit and the answer said `count: 256` of a map of 440.
                let mut regions = live.regions(n0xis_sources::ALL_REGIONS);
                let shown = n0xis_contracts::Shown::cap(&mut regions, limit);
                let regions_v = serde_json::to_value(&regions).unwrap_or(Value::Null);
                ok_json(
                    n0xis_contracts::schema::v1::MEM_MAP,
                    json!({ "count": regions.len(), "regions": regions_v, "total": shown.total, "truncated": shown.truncated }),
                    &n0xis_sources::MemorySource::label(live.as_ref()),
                )
            }),
        ));

        // --- data-side scanning, sharing `with_scan_ctx` ---

        reg.add(Capability::new(
            "scan.value",
            "Value scan over a live process (or a file window): `type`, `criterion` (exact|in-range|unknown), saved under `save_as` for `scan.filter` to narrow.",
            Some(n0xis_contracts::schema::v1::SCAN),
            Origin::Builtin,
            Box::new(|args| {
                let Some(type_name) = args.get("type").and_then(|v| v.as_str()) else {
                    return Response::error("missing-arg", "'type' is required (i32, f32, ...)");
                };
                let value_type = match parse_value_type(type_name) {
                    Ok(t) => t,
                    Err(e) => return Response::error("bad-type", e),
                };
                let criterion = match args.get("criterion").and_then(|v| v.as_str()).unwrap_or("exact") {
                    "exact" => match number_arg(args, "value").and_then(|v| v.map(|v| value_type.bind(v)).transpose()) {
                        Ok(Some(value)) => n0xis_core::ScanCriterion::Exact { value },
                        Ok(None) => return Response::error("bad-criterion", "exact criterion needs 'value'"),
                        Err(e) => return Response::error("bad-value", e),
                    },
                    "in-range" | "inrange" => match range_args(args) {
                        Ok(Some((min, max))) => match value_type.bind(min).and_then(|min| Ok((min, value_type.bind(max)?))) {
                            Ok((min, max)) => n0xis_core::ScanCriterion::InRange { min, max },
                            Err(e) => return Response::error("bad-value", e),
                        },
                        Ok(None) => return Response::error("bad-criterion", "in-range needs 'min' and 'max'"),
                        Err(e) => return Response::error("bad-value", e),
                    },
                    "unknown" => n0xis_core::ScanCriterion::Unknown,
                    other => return Response::error("bad-criterion", format!("unknown scan criterion '{other}' (exact|in-range|unknown)")),
                };
                let Some(save_as) = args.get("save_as").and_then(|v| v.as_str()).map(str::to_string) else {
                    return Response::error("missing-arg", "'save_as' is required — the working set is what `scan.filter` narrows");
                };
                let force = bool_arg(args, "force");
                let align = args.get("align").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or_else(|| value_type.size());
                let start = args.get("start").and_then(|v| v.as_str()).map(str::to_string);
                let size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                with_scan_ctx(args, ScanRegions::Window { start: start.as_deref(), size }, move |ctx, regions, label, target| {
                    let input = n0xis_core::ScanInput { regions, value_type, criterion, align };
                    match n0xis_core::Pass::run(&n0xis_core::ScanPass, ctx, input) {
                        Ok(swept) => answer_and_save(target, swept, &save_as, force, label),
                        Err(e) => Response::error("scan-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "scan.filter",
            "Narrow a saved scan (`from`) by a criterion: exact|increased|decreased|changed|unchanged|in-range. Reads the addresses the saved scan holds from `pid` or `file`, and states what it could not read.",
            Some(n0xis_contracts::schema::v1::SCAN),
            Origin::Builtin,
            Box::new(|args| {
                let Some(from) = args.get("from").and_then(|v| v.as_str()) else {
                    return Response::error("missing-arg", "'from' is required (a previous scan's save_as name)");
                };
                // What the criterion names, with its numbers unbound: they mean
                // nothing until the saved scan below says which type it holds.
                enum Wanted {
                    Exact(NumberLiteral),
                    InRange(NumberLiteral, NumberLiteral),
                    Plain(n0xis_core::FilterCriterion),
                }
                let wanted = match args.get("criterion").and_then(|v| v.as_str()).unwrap_or("") {
                    "exact" => match number_arg(args, "value") {
                        Ok(Some(v)) => Wanted::Exact(v),
                        Ok(None) => return Response::error("bad-criterion", "exact needs 'value'"),
                        Err(e) => return Response::error("bad-value", e),
                    },
                    "increased" => Wanted::Plain(n0xis_core::FilterCriterion::Increased),
                    "decreased" => Wanted::Plain(n0xis_core::FilterCriterion::Decreased),
                    "changed" => Wanted::Plain(n0xis_core::FilterCriterion::Changed),
                    "unchanged" => Wanted::Plain(n0xis_core::FilterCriterion::Unchanged),
                    "in-range" | "inrange" => match range_args(args) {
                        Ok(Some((min, max))) => Wanted::InRange(min, max),
                        Ok(None) => return Response::error("bad-criterion", "in-range needs 'min' and 'max'"),
                        Err(e) => return Response::error("bad-value", e),
                    },
                    other => {
                        return Response::error(
                            "bad-criterion",
                            format!("unknown filter criterion '{other}' (exact|increased|decreased|changed|unchanged|in-range)"),
                        );
                    }
                };
                let prev_bytes = match n0xis_project::dump::show(from, Some("scan")) {
                    Ok(d) => d.bytes,
                    Err(e) => return Response::error("no-scan", e.to_string()),
                };
                let previous = match n0xis_core::ScanState::decode(&prev_bytes) {
                    Ok(v) => v,
                    Err(e) => return Response::error("bad-scan-dump", e.to_string()),
                };
                let ty = previous.value_type;
                let criterion = match wanted {
                    Wanted::Plain(c) => c,
                    Wanted::Exact(v) => match ty.bind(v) {
                        Ok(value) => n0xis_core::FilterCriterion::Exact { value },
                        Err(e) => return Response::error("bad-value", e),
                    },
                    Wanted::InRange(min, max) => match ty.bind(min).and_then(|min| Ok((min, ty.bind(max)?))) {
                        Ok((min, max)) => n0xis_core::FilterCriterion::InRange { min, max },
                        Err(e) => return Response::error("bad-value", e),
                    },
                };
                let save_as = args.get("save_as").and_then(|v| v.as_str()).unwrap_or(from).to_string();
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(true);
                // A filter rescans the addresses it already holds, so it needs
                // no region resolution — only the source they live in. A file is
                // as good a source as a process: the same image for a value
                // criterion, another build of it for `changed`.
                with_scan_ctx(args, ScanRegions::Saved, move |ctx, _regions, label, target| {
                    let input = n0xis_core::FilterInput { previous, criterion };
                    match n0xis_core::Pass::run(&n0xis_core::FilterPass, ctx, input) {
                        Ok(swept) => answer_and_save(target, swept, &save_as, force, label),
                        Err(e) => Response::error("filter-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "scan.aob",
            "Array-of-bytes pattern scan (`pattern`, `??` wildcards). Live: every committed writable region unless start/size given; goes on past a region that does not read and states what it did not read (`regions_scanned`, `regions_not_read`, `not_read`, `regions_read_short`, `read_short`), and when no region reads the answer is the error `nothing-readable`.",
            Some(n0xis_contracts::schema::v1::AOB_SCAN),
            Origin::Builtin,
            Box::new(|args| {
                let Some(pattern_str) = args.get("pattern").and_then(|v| v.as_str()) else {
                    return Response::error("missing-arg", "'pattern' is required");
                };
                let pattern = match n0xis_core::parse_aob(pattern_str) {
                    Ok(p) => p,
                    Err(e) => return Response::error("bad-pattern", e),
                };
                let start = args.get("start").and_then(|v| v.as_str()).map(str::to_string);
                let size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                with_scan_ctx(args, ScanRegions::Window { start: start.as_deref(), size }, move |ctx, regions, label, target| {
                    match n0xis_core::Pass::run(&n0xis_core::AobSweepPass, ctx, n0xis_core::AobSweepInput { regions, pattern }) {
                        // A pattern is tried at every byte.
                        Ok(swept) => target.answer(n0xis_contracts::schema::v1::AOB_SCAN, swept, 1, label),
                        Err(e) => Response::error("aob-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "scan.dissect",
            "Classify the bytes at `start` as a struct: pointers, floats, ints, strings.",
            Some(n0xis_contracts::schema::v1::DISSECT),
            Origin::Builtin,
            Box::new(|args| {
                let start = match required_addr(args, "start") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let size = usize_arg(args, "size", 64);
                // Pass the window through as the file-source region so a static
                // dissect needs no separate start/size argument pair.
                let start_s = args.get("start").and_then(|v| v.as_str()).map(str::to_string);
                with_scan_ctx(args, ScanRegions::Window { start: start_s.as_deref(), size: Some(size) }, move |ctx, _regions, label, _target| {
                    match n0xis_core::Pass::run(&n0xis_core::DissectPass, ctx, n0xis_core::DissectInput { start, size }) {
                        // An architecture with no native pointer width (a
                        // WebAssembly module's) has no value that is a pointer
                        // into the image (`DissectPass` guesses none), and the
                        // answer says why its fields hold none.
                        Ok(art) if ctx.arch.pointer_size().is_none() => add_note(
                            ok_json(n0xis_contracts::schema::v1::DISSECT, art, label),
                            Some(n0xis_core::NO_NATIVE_POINTERS.to_string()),
                        ),
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::DISSECT, art, label),
                        Err(e) => Response::error("dissect-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "scan.group",
            "Group scan: find struct bases where several interrelated values co-occur within `window` bytes — `fields` is a list of `TYPE=VALUE` (e.g. i32=3), no layout needed. Anchors on the rarest value, so one distinctive field carries the search.",
            Some(n0xis_contracts::schema::v1::SCAN_GROUP),
            Origin::Builtin,
            Box::new(|args| {
                let Some(field_specs) = args.get("fields").and_then(|v| v.as_array()) else {
                    return Response::error("missing-arg", "'fields' is required — a list of \"TYPE=VALUE\" (e.g. [\"i32=3\",\"i32=1\",\"i32=0\"])");
                };
                if field_specs.is_empty() {
                    return Response::error("bad-fields", "'fields' must not be empty");
                }
                let mut fields = Vec::with_capacity(field_specs.len());
                for spec in field_specs {
                    let Some(s) = spec.as_str() else {
                        return Response::error("bad-fields", "each field must be a string \"TYPE=VALUE\"");
                    };
                    let Some((ty_s, val_s)) = s.split_once('=').or_else(|| s.split_once(':')) else {
                        return Response::error("bad-fields", format!("field '{s}' must be TYPE=VALUE (e.g. i32=3)"));
                    };
                    let value_type = match parse_value_type(ty_s.trim()) {
                        Ok(t) => t,
                        Err(e) => return Response::error("bad-type", e),
                    };
                    let value = match crate::parse_number(val_s).and_then(|v| value_type.bind(v)) {
                        Ok(v) => v,
                        Err(e) => return Response::error("bad-value", format!("field '{s}': {e}")),
                    };
                    fields.push(n0xis_core::GroupField { value_type, value });
                }
                let window = args.get("window").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(256);
                // Default stride = the smallest field's natural size (fine for the
                // usual dword struct fields); `align=1` to catch unaligned ones.
                let min_size = fields.iter().map(|f| f.value_type.size()).min().unwrap_or(1);
                let align = args.get("align").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(min_size);
                let limit = args.get("limit").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(100);
                let start = args.get("start").and_then(|v| v.as_str()).map(str::to_string);
                let size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                with_scan_ctx(args, ScanRegions::Window { start: start.as_deref(), size }, move |ctx, regions, label, target| {
                    let input = n0xis_core::GroupScanInput { regions, fields, window, align, limit };
                    let stride = align.max(1) as u64;
                    match n0xis_core::Pass::run(&n0xis_core::GroupScanPass, ctx, input) {
                        Ok(swept) => target.answer(n0xis_contracts::schema::v1::SCAN_GROUP, swept, stride, label),
                        Err(e) => Response::error("group-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "pointer.path",
            "Find stable pointer chains from a module's address range to `target` (live process only).",
            Some(n0xis_contracts::schema::v1::POINTER_PATH),
            Origin::Builtin,
            Box::new(|args| {
                let target = match required_addr(args, "target") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let modules: Vec<String> = match args.get("modules").and_then(|v| v.as_array()) {
                    Some(a) if !a.is_empty() => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                    _ => return Response::error("missing-arg", "'modules' is required (array of module names to root chains in)"),
                };
                let max_depth = usize_arg(args, "max_depth", 3);
                let max_offset = args.get("max_offset").and_then(|v| v.as_u64()).unwrap_or(0x1000);
                let Some(pid) = pid_arg(args, "pid") else {
                    return Response::error("missing-source", "'pid' is required — pointer chains only exist in a live process");
                };
                {
                    let arch = match crate::resolve_arch(args.get("arch").and_then(|v| v.as_str())) {
                        Ok(a) => a,
                        Err(e) => return Response::error("bad-arch", e),
                    };
                    let live = match crate::source::attach_live(pid) {
                        Ok(l) => l,
                        Err((c, m)) => return Response::error(&c, m),
                    };
                    let mods = n0xis_sources::ModuleProvider::modules(live.as_ref()).to_vec();
                    let mut roots = Vec::new();
                    for name in &modules {
                        let Some(m) = mods.iter().find(|m| m.name.eq_ignore_ascii_case(name)) else {
                            return Response::error("no-module", format!("no module named '{name}' in this process"));
                        };
                        roots.push(n0xis_core::PointerRoot { label: m.name.clone(), start: m.base, size: m.size });
                    }
                    let search_regions: Vec<(Va, usize)> = live
                        .regions(n0xis_sources::ALL_REGIONS)
                        .into_iter()
                        .filter(|r| r.state == "commit" && matches!(r.protect.as_str(), "rw-" | "rwx" | "rc-" | "rcx" | "r--" | "r-x"))
                        .map(|r| (r.base, r.size as usize))
                        .collect();
                    let label = n0xis_sources::MemorySource::label(live.as_ref());
                    let ctx = n0xis_core::Ctx::new(live.as_ref(), arch.as_ref());
                    let input = n0xis_core::PointerPathInput { target, search_regions, roots, max_depth, max_offset, pointer_size: 8 };
                    match n0xis_core::Pass::run(&n0xis_core::PointerPathPass, &ctx, input) {
                        Ok(swept) => match swept.live() {
                            Ok(stated) => ok_json(n0xis_contracts::schema::v1::POINTER_PATH, stated, &label),
                            Err(nothing) => Response::error(n0xis_sources::NOTHING_READABLE, nothing.to_string()),
                        },
                        Err(e) => Response::error("pointer-path-failed", e.to_string()),
                    }
                }
            }),
        ));

        reg.add(Capability::new(
            "aot.symbols",
            "Recover managed method names for a .NET NativeAOT image (`RVA ↔ Namespace.Type.Method`) from both its stack-trace metadata (framework/generic-heavy) and its reflection InvokeMap (the reflection-registered surface, where an application's own methods live) — each symbol is tagged with its `source`. Works on `--file` and `--pid`. Filter with `name` (case-insensitive substring) or `rva` (hex), and bound the listing with `limit` (default 200); `method_count` reports the full total, with `stacktrace_count`/`invoke_count` breakdown; `invoke_refused` counts InvokeMap entries given no name because the type declaring the method could not be established the way the runtime establishes it.",
            Some(n0xis_contracts::schema::v1::AOT_SYMBOLS),
            Origin::Builtin,
            Box::new(|args| {
                let name_filter = args.get("name").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
                let rva_filter = args
                    .get("rva")
                    .and_then(|v| v.as_str())
                    .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let limit = usize_arg(args, "limit", 200);
                let module_filter = args.get("module").and_then(|v| v.as_str()).map(|s| s.to_lowercase());

                // Resolve the image and parse its NativeAOT metadata. The parser
                // discovers sections from the PE header itself, so one call
                // serves both a `--file` image and a live `--pid` module.
                let parsed: Result<(n0xis_core::AotArtifact, String), Response<Value>> = if let Some(pid) =
                    pid_arg(args, "pid")
                {
                    match crate::source::attach_live(pid) {
                        Ok(live) => {
                            let label = n0xis_sources::MemorySource::label(live.as_ref());
                            let mods = n0xis_sources::ModuleProvider::modules(live.as_ref()).to_vec();
                            let mut art = None;
                            // Why each module was rejected, deduplicated. Throwing
                            // these away left one generic "no metadata found" on a
                            // Linux NativeAOT target whose image demonstrably
                            // carries the `RTR\0` header — the true answer was
                            // "this reader parses PE modules", which is a different
                            // thing from "there is nothing here".
                            let mut reasons: Vec<String> = Vec::new();
                            let mut considered = 0usize;
                            for m in &mods {
                                if let Some(f) = &module_filter
                                    && !m.name.to_lowercase().contains(f)
                                {
                                    continue;
                                }
                                considered += 1;
                                match n0xis_core::parse_aot(live.as_ref(), m.base) {
                                    Ok(a) => {
                                        art = Some(a);
                                        break;
                                    }
                                    Err(e) => {
                                        let r = e.to_string();
                                        if !reasons.contains(&r) {
                                            reasons.push(r);
                                        }
                                    }
                                }
                            }
                            match art {
                                Some(a) => Ok((a, label)),
                                None => Err(Response::error(
                                    "no-aot",
                                    format!(
                                        "no NativeAOT stack-trace metadata read from any of {considered} module(s); \
                                         each was rejected because: {}. Name the module with `module` if the target \
                                         is not the first with a ReadyToRunHeader",
                                        if reasons.is_empty() { "no module matched the filter".to_string() } else { reasons.join("; ") }
                                    ),
                                )),
                            }
                        }
                        Err((c, m)) => Err(Response::error(&c, m)),
                    }
                } else if let Some(file) = args.get("file").and_then(|v| v.as_str()) {
                    match n0xis_sources::ImageSource::load(std::path::Path::new(file)) {
                        Ok(pe) => {
                            let label = n0xis_sources::MemorySource::label(&pe);
                            match n0xis_core::parse_aot(&pe, pe.image_base()) {
                                Ok(a) => Ok((a, label)),
                                Err(e) => Err(Response::error("aot-failed", e.to_string())),
                            }
                        }
                        Err(e) => Err(Response::error("load-failed", e.to_string())),
                    }
                } else {
                    Err(Response::error("missing-source", "provide pid or file"))
                };

                let (mut art, label) = match parsed {
                    Ok(x) => x,
                    Err(e) => return e,
                };

                // Filter + truncate the listing; `method_count` keeps the total.
                if let Some(rva) = rva_filter {
                    art.symbols.retain(|s| s.rva == rva);
                } else if let Some(nf) = &name_filter {
                    art.symbols.retain(|s| s.name.to_lowercase().contains(nf));
                }
                art.symbols.truncate(limit);
                ok_json(n0xis_contracts::schema::v1::AOT_SYMBOLS, art, &label)
            }),
        ));

        // --- range-scoped analysis, all sharing `with_src_ctx` ---

        reg.add(Capability::new(
            "xref",
            "Cross-references to (`dir`:\"to\") or from (`dir`:\"from\") `addr`, scanned over a code range.",
            Some(n0xis_contracts::schema::v1::XREF),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let dir = match args.get("dir").and_then(|v| v.as_str()).unwrap_or("to").to_ascii_lowercase().as_str() {
                    "to" => n0xis_core::XrefDir::To,
                    "from" => n0xis_core::XrefDir::From,
                    other => return Response::error("bad-dir", format!("unknown dir '{other}', expected to|from")),
                };
                let explicit_start = match opt_addr_arg(args, "start") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let explicit_size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                // Which module's code to scan. Live IL2CPP targets need this: the
                // main module is a thin launcher and the code is in a DLL.
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                let base = explicit_start.unwrap_or(Va(0));
                with_src_ctx_names(args, base, Lift::NotNeeded, |ctx, src, region_len, label, names| {
                    // Every executable section, not just `.text` — see
                    // `scan_ranges_or`. A cross-reference search that silently
                    // skips 89% of the code answers "no references" to a
                    // question it never asked.
                    let code_ranges = src.code_ranges_of(module.as_deref());
                    // An unmatched module must refuse, not quietly scan the main
                    // one: being handed a different module's code is how a wrong
                    // answer comes to look right.
                    if let Some(name) = module.as_deref()
                        && code_ranges.is_empty()
                    {
                        return Response::error("no-module", format!("no loaded module matches {name:?}; run `module list` to see what is loaded"));
                    }
                    // Fast path: whole-program reverse index for `xref to` over the
                    // full code of an IMMUTABLE source (static PE/ELF, snapshot). The
                    // index is built once and cached in `.n0x/xref-index/`, so this
                    // and every future query is a map lookup instead of re-decoding
                    // the whole code section (~seconds). Skipped when the caller
                    // narrows the search (explicit start/size) or on a live target,
                    // whose bytes can change under the memo (fall through to a scan).
                    if dir == n0xis_core::XrefDir::To
                        && explicit_start.is_none()
                        && explicit_size.is_none()
                        && !code_ranges.is_empty()
                        && matches!(src, Src::Static(_) | Src::Snap(_))
                    {
                        let code_refs = src.code_references();
                        let idx = n0xis_pipeline::xref_index_for(ctx, &code_ranges, label, &code_refs);
                        let refs = idx
                            .to(addr)
                            .into_iter()
                            .map(|from| {
                                // The index stores only source addresses; re-derive the
                                // reference kind and instruction text by decoding just
                                // this one `from` instruction (aligned, so exact).
                                let (kind, named, len, text) = ctx
                                    .source
                                    .read(from, 16)
                                    .ok()
                                    .and_then(|b| ctx.arch.decode_range(&b, from, b.len()).into_iter().next())
                                    .map(|i| (n0xis_core::indexed_kind(&i, addr, ctx.arch), i.target_function.map(|f| f.index), i.len, i.text))
                                    .unwrap_or(("branch", None, 0, String::new()));
                                (n0xis_core::xref_entry(ctx, from, Some(addr), named, kind, text), len)
                            })
                            .collect::<Vec<_>>();
                        // A word a relocation writes inside one of these instructions is
                        // the instruction's reference, and is not listed again.
                        let instructions: Vec<(u64, u64)> = refs.iter().map(|(r, len)| (r.from.0, r.from.0 + u64::from(*len))).collect();
                        let mut refs: Vec<n0xis_core::XrefEntry> = refs.into_iter().map(|(r, _)| r).collect();
                        let code: Vec<n0xis_core::SearchedCode> = code_ranges.iter().map(|&(start, size)| n0xis_core::SearchedCode { start, size }).collect();
                        // Words of data. A word of a live process or a snapshot has no
                        // table saying it is an address; this reads the image's.
                        let held = match src {
                            Src::Static(img) => img.words_holding(addr).map(|held| (img, held)),
                            _ => None,
                        };
                        let section_at = |at: u64| match src {
                            Src::Static(img) => img.section_at(at),
                            _ => None,
                        };
                        // A jump's table, read first: a word of one is a reference
                        // from the jump, and is not listed a second time as a word.
                        let n0xis_core::JumpTableReferences { refs: table_refs, searched: jump_tables, tables } = n0xis_core::jump_table_references(ctx, addr, &idx, &section_at);
                        let searched = match held {
                            Some((_, held)) => {
                                // Every data address code takes, which is what a
                                // relative table is relative to.
                                let bases: Vec<u64> = held
                                    .ranges
                                    .iter()
                                    .flat_map(|&(start, size)| idx.edges.targets_in(start.0..start.0.saturating_add(size)).iter().copied())
                                    .chain(tables.iter().map(|&(base, _)| base))
                                    .collect::<std::collections::BTreeSet<u64>>()
                                    .into_iter()
                                    .collect();
                                let in_table = |slot: u64| tables.iter().any(|&(base, end)| slot >= base && slot < end);
                                let in_instruction = |slot: u64| instructions.iter().any(|&(s, e)| slot >= s && slot < e);
                                refs.extend(
                                    n0xis_core::held_references(ctx, addr, &held, &code_ranges, &bases, &section_at)
                                        .into_iter()
                                        .filter(|r| !r.held.as_ref().is_some_and(|h| in_table(h.slot.0) || in_instruction(h.slot.0))),
                                );
                                n0xis_core::XrefSearched::with_held(code, &held, jump_tables, &code_refs)
                            }
                            None => {
                                let mut s = n0xis_core::XrefSearched::code_only(code, not_an_image(src));
                                s.jump_tables = jump_tables;
                                s
                            }
                        };
                        refs.extend(table_refs);
                        let mut searched = searched;
                        searched.address_outside_image = matches!(src, Src::Static(img) if img.section_at(addr.0).is_none());
                        let element_refs = element_refs_to(src, ctx, addr);
                        searched.element_segments = element_refs.as_ref().map(|(segments, _)| n0xis_core::SearchedElements::Read { segments: *segments });
                        let element_refs = element_refs.map(|(_, refs)| refs);
                        if let Err(crate::why::Inconsistent(m)) = name_holding_functions(&mut refs, ctx, src, label, names, module.as_deref(), region_len, base) {
                            return Response::error("why-inconsistent", m);
                        }
                        let art = n0xis_core::XrefArtifact { addr, dir, count: refs.len(), refs, searched, jump_table: None, element_refs };
                        return ok_json(n0xis_contracts::schema::v1::XREF, art, label);
                    }
                    let windows =
                        crate::source::scan_ranges_or(&code_ranges, src.text_range_in(module.as_deref()), region_len, explicit_start, explicit_size, base);
                    if windows.iter().all(|(_, size)| *size == 0) {
                        return Response::error("no-range", "could not resolve a scan range; pass start and size");
                    }
                    let mut merged: Option<n0xis_core::XrefArtifact> = None;
                    for (scan_start, size) in windows.into_iter().filter(|(_, s)| *s > 0) {
                        match n0xis_core::Pass::run(&n0xis_core::XrefPass, ctx, n0xis_core::XrefInput { scan_start, size, addr, dir }) {
                            Ok(art) => match &mut merged {
                                // Keep the first window's framing (start/size
                                // describe where the search began) and grow the
                                // hit list across the rest.
                                Some(acc) => {
                                    acc.refs.extend(art.refs);
                                    acc.searched.code.extend(art.searched.code);
                                }
                                None => merged = Some(art),
                            },
                            Err(e) => return Response::error("xref-failed", e.to_string()),
                        }
                    }
                    match merged {
                        Some(mut art) => {
                            art.count = art.refs.len();
                            name_imported_functions(&mut art.refs, src);
                            // What this path did not read is stated by what it was.
                            if dir == n0xis_core::XrefDir::To && !matches!(src, Src::Static(_)) {
                                art.searched.data = n0xis_core::SearchedData::NotSearched { why: not_an_image(src).to_string() };
                            }
                            art.searched.address_outside_image = matches!(src, Src::Static(img) if img.section_at(addr.0).is_none());
                            if dir == n0xis_core::XrefDir::From {
                                let section_at = |at: u64| match src {
                                    Src::Static(img) => img.section_at(at),
                                    _ => None,
                                };
                                // The index says where other tables begin. A live source has
                                // none kept, and an empty one says nothing of them.
                                let idx = match src {
                                    Src::Static(_) | Src::Snap(_) if !code_ranges.is_empty() => n0xis_pipeline::xref_index_for(ctx, &code_ranges, label, &src.code_references()),
                                    _ => Default::default(),
                                };
                                if let Some((table_refs, answer)) = n0xis_core::jump_table_from(ctx, addr, &idx, &section_at) {
                                    art.refs.extend(table_refs);
                                    art.count = art.refs.len();
                                    art.jump_table = Some(answer);
                                }
                            }
                            if let Err(crate::why::Inconsistent(m)) = name_holding_functions(&mut art.refs, ctx, src, label, names, module.as_deref(), region_len, base) {
                                return Response::error("why-inconsistent", m);
                            }
                            ok_json(n0xis_contracts::schema::v1::XREF, art, label)
                        }
                        None => Response::error("no-range", "could not resolve a scan range; pass start and size"),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "xref.string",
            "Find a string literal in a data window and the instructions that reference it.",
            Some(n0xis_contracts::schema::v1::XREF_STRING),
            Origin::Builtin,
            Box::new(|args| {
                let Some(query) = args.get("query").and_then(|v| v.as_str()).map(str::to_string) else {
                    return Response::error("missing-arg", "'query' is required");
                };
                let explicit_code_start = match opt_addr_arg(args, "start") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let explicit_data_start = match opt_addr_arg(args, "data_start") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let code_size_arg = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                let data_size_arg = args.get("data_size").and_then(|v| v.as_u64()).map(|v| v as usize);
                let limit = usize_arg(args, "limit", 50);
                // Data window wins as the inline-bytes base: a `--bytes` run of
                // this capability is looking for the string, not the code.
                // Which module's code to scan. Live IL2CPP targets need this: the
                // main module is a thin launcher and the code is in a DLL.
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                let base = explicit_data_start.or(explicit_code_start).unwrap_or(Va(0));
                // Needed on a module: its code reaches a string by an address in
                // linear memory that its instructions compute, which only the
                // lift follows (a native image's reference is an operand the
                // decoder reads, and every native architecture lifts).
                with_src_ctx_names(args, base, Lift::Needed, move |ctx, src, region_len, label, names| {
                    // String literals and the code pointing at them sit in
                    // different sections, and *neither* is a single section. The
                    // data side spans every initialized/read-only data range
                    // (`data_ranges_of` — the one place that knows the list) and
                    // the code side every executable range (`code_ranges_of`).
                    // This is the command the whole finding came out of, twice:
                    // an IL2CPP build keeps its internal-call names in `.rdata`
                    // and the `lea`s that reference them in the `il2cpp` section,
                    // so scanning only `.text` returned `count: 0`; and an ELF
                    // keeps its C strings in `.rodata`, which a `.rdata`->`.text`
                    // data default never reached, so `count: 0` again for a
                    // string that is plainly there.
                    let data_ranges = src.data_ranges_of(module.as_deref());
                    let code_ranges = src.code_ranges_of(module.as_deref());
                    // An unmatched module must refuse, not quietly scan the main
                    // one: being handed a different module's code is how a wrong
                    // answer comes to look right.
                    if let Some(name) = module.as_deref()
                        && code_ranges.is_empty()
                    {
                        return Response::error("no-module", format!("no loaded module matches {name:?}; run `module list` to see what is loaded"));
                    }
                    let code_windows =
                        crate::source::scan_ranges_or(&code_ranges, src.text_range_in(module.as_deref()), region_len, explicit_code_start, code_size_arg, base);
                    // The primary data section (first in `data_ranges_of`) is the
                    // single-window default: `.rdata` on a PE, `.rodata` on an ELF.
                    let data_windows =
                        crate::source::scan_ranges_or(&data_ranges, data_ranges.first().copied(), region_len, explicit_data_start, data_size_arg, base);
                    if data_windows.iter().all(|(_, size)| *size == 0) || code_windows.iter().all(|(_, size)| *size == 0) {
                        return Response::error("no-range", "could not resolve a data/code range; pass data_start/data_size and start/size");
                    }
                    let code: Vec<(Va, usize)> = code_windows.iter().copied().filter(|(_, s)| *s > 0).collect();
                    let mut merged: Option<n0xis_core::StringXrefArtifact> = None;
                    // How the image ends its strings, the same answer the decompiler
                    // reads its literals by: string objects, a length, or a NUL; a
                    // process is not read for it, and the answer says so.
                    let ends = src.string_ends();
                    let string_objects = ends.runtime_strings();
                    for (data_start, data_size) in data_windows.into_iter().filter(|(_, s)| *s > 0) {
                        // Words of data that reach the text, which the image's tables
                        // say. A window of code asks about that code alone.
                        let terminated = ends.strings_are_terminated();
                        let held = match src {
                            Src::Static(img) if explicit_code_start.is_none() && code_size_arg.is_none() => ctx.source.read(data_start, data_size).ok().and_then(|data| {
                                let occurrences = n0xis_core::StringOccurrences::find(&data, data_start, &query, terminated, string_objects.objects());
                                img.words_where(&|v| occurrences.reaches(v))
                            }),
                            _ => None,
                        };
                        let why = if matches!(src, Src::Static(_)) { "a window of code was asked for, or the image has no words of data" } else { not_an_image(src) };
                        let code_refs = src.code_references();
                        let (words, listed) = match held {
                            Some(h) => {
                                let code_only = n0xis_core::XrefSearched::with_held(Vec::new(), &h, n0xis_core::SearchedJumps::NotRead { why: String::new() }, &code_refs);
                                (code_only.data, h.words)
                            }
                            None => (n0xis_core::SearchedData::NotSearched { why: why.to_string() }, Vec::new()),
                        };
                        let input = n0xis_core::StringXrefInput {
                            data_start,
                            data_size,
                            code: code.clone(),
                            query: query.clone(),
                            limit,
                            held: listed,
                            references: code_refs.as_ref().clone(),
                            words,
                            strings_are_terminated: terminated,
                            string_objects: string_objects.clone(),
                        };
                        // Data sections are disjoint address ranges, so each
                        // contributes new literals and its own tally of
                        // found-but-unreferenced occurrences, which sums.
                        match n0xis_core::Pass::run(&n0xis_core::StringXrefPass, ctx, input) {
                            Ok(pd) => match &mut merged {
                                Some(acc) => {
                                    let unref = pd.found_unreferenced;
                                    merge_string_hits(acc, pd);
                                    acc.found_unreferenced += unref;
                                }
                                None => merged = Some(pd),
                            },
                            Err(e) => return Response::error("xref-string-failed", e.to_string()),
                        }
                    }
                    match merged {
                        Some(mut art) => {
                            // The functions are those of the image's code, whatever
                            // window of code or data was searched.
                            let rows = art.hits.iter_mut().flat_map(|h| h.xrefs.iter_mut());
                            if let Err(crate::why::Inconsistent(m)) = name_holding_functions(rows, ctx, src, label, names, module.as_deref(), region_len, base) {
                                return Response::error("why-inconsistent", m);
                            }
                            ok_json(n0xis_contracts::schema::v1::XREF_STRING, art, label)
                        }
                        None => Response::error("no-range", "could not resolve a data/code range; pass data_start/data_size and start/size"),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "ir.manifest",
            "Per-function index over a code range with quality scoring — discover, then measure how well each decompiles.",
            Some(n0xis_contracts::schema::v1::IR_MANIFEST),
            Origin::Builtin,
            Box::new(|args| {
                let explicit_start = match opt_addr_arg(args, "start") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let explicit_size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                let limit = usize_arg(args, "limit", 200);
                let max_bytes = usize_arg(args, "max_bytes", 4096);
                // Which module's code to scan. Live IL2CPP targets need this: the
                // main module is a thin launcher and the code is in a DLL.
                let module = args.get("module").and_then(Value::as_str).map(str::to_string);
                let base = explicit_start.unwrap_or(Va(0));
                with_src_ctx(args, base, Lift::Needed, move |ctx, src, region_len, label| {
                    // Triage must see the whole image, or it ranks the tenth of
                    // it that happens to be `.text` and calls that the program.
                    let code_ranges = src.code_ranges_of(module.as_deref());
                    // An unmatched module must refuse, not quietly scan the main
                    // one: being handed a different module's code is how a wrong
                    // answer comes to look right.
                    if let Some(name) = module.as_deref()
                        && code_ranges.is_empty()
                    {
                        return Response::error("no-module", format!("no loaded module matches {name:?}; run `module list` to see what is loaded"));
                    }
                    let windows =
                        crate::source::scan_ranges_or(&code_ranges, src.text_range_in(module.as_deref()), region_len, explicit_start, explicit_size, base);
                    if windows.iter().all(|(_, size)| *size == 0) {
                        return Response::error("no-range", "could not resolve a scan range; pass start and size");
                    }
                    // Every candidate is discovered and the cut made after, on the
                    // result and once across windows, so the answer can say how many
                    // there were: it said `count: 200` of 1126 and nothing more.
                    // Discovery is a prologue scan; the cost the limit bounds is the
                    // lift of each entry below, which stays bounded.
                    let mut candidates: Vec<n0xis_core::ManifestCandidate> = Vec::new();
                    for (start, size) in windows.into_iter().filter(|(_, s)| *s > 0) {
                        let discovered = match n0xis_core::Pass::run(
                            &n0xis_core::DiscoverPass,
                            ctx,
                            n0xis_core::DiscoverInput { start, size, limit: 0, offset: 0 },
                        ) {
                            Ok(d) => d,
                            Err(e) => return Response::error("discover-failed", e.to_string()),
                        };
                        candidates.extend(discovered.functions.into_iter().map(|f| n0xis_core::ManifestCandidate { name: f.name, va: f.va }));
                    }
                    let shown = n0xis_contracts::Shown::cap(&mut candidates, limit);
                    match n0xis_core::Pass::run(&n0xis_core::ManifestPass, ctx, n0xis_core::ManifestInput { candidates, max_bytes }) {
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::IR_MANIFEST, n0xis_contracts::Listed { list: art, shown }, label),
                        Err(e) => Response::error("manifest-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "function.trace",
            "Walk the call graph from `addr` to `depth`, naming what each function calls.",
            Some(n0xis_contracts::schema::v1::FUNCTION_TRACE),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let addr_rva = bool_arg(args, "addr_rva");
                let depth = usize_arg(args, "depth", 3);
                let max_nodes = usize_arg(args, "max_nodes", 500);
                let max_bytes = usize_arg(args, "max_bytes", 4096);
                with_src_ctx(args, addr, Lift::Needed, move |ctx, src, _region_len, label| {
                    let root = if addr_rva {
                        match src.module_base() {
                            Some(base) => base.offset(addr.0),
                            None => return Response::error("no-module", "no module base resolved for addr_rva"),
                        }
                    } else {
                        addr
                    };
                    let input = n0xis_core::TraceInput { root, depth, max_nodes, max_bytes };
                    match n0xis_core::Pass::run(&n0xis_core::TracePass, ctx, input) {
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::FUNCTION_TRACE, art, label),
                        Err(e) => Response::error("trace-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "diff.functions",
            "Decompile two functions (each with its own target: `a_pid`/`a_file`/`a_bytes`, `b_*`) and diff the pseudo-C.",
            Some(n0xis_contracts::schema::v1::DIFF),
            Origin::Builtin,
            Box::new(|args| {
                let a_addr = match required_addr(args, "a_addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let b_addr = match required_addr(args, "b_addr") {
                    Ok(v) => v,
                    Err((c, m)) => return Response::error(c, m),
                };
                let style = match args.get("style").and_then(|v| v.as_str()).unwrap_or("goto").to_ascii_lowercase().as_str() {
                    "goto" => n0xis_core::DecompStyle::Goto,
                    "structured" => n0xis_core::DecompStyle::Structured,
                    "ssa" => n0xis_core::DecompStyle::Ssa,
                    other => return Response::error("bad-style", format!("unknown style '{other}', expected goto|structured|ssa")),
                };
                let explicit_arch = args.get("arch").and_then(|v| v.as_str());
                // The comparison itself decodes nothing: this is the empty
                // context it runs in, each side having picked its own.
                let arch = match crate::resolve_arch(explicit_arch.filter(|a| !a.eq_ignore_ascii_case("wasm"))) {
                    Ok(a) => a,
                    Err(e) => return Response::error("bad-arch", e),
                };
                let size = usize_arg(args, "size", 4096);
                // Each side names its own target — the whole point is comparing
                // two builds, so they are rarely the same source.
                let side = |prefix: &str| SourceSpec {
                    pid: pid_arg(args, &format!("{prefix}_pid")),
                    file: args.get(format!("{prefix}_file")).and_then(|v| v.as_str()),
                    bytes: args.get(format!("{prefix}_bytes")).and_then(|v| v.as_str()),
                    ..Default::default()
                };
                let (pseudo_a, label_a) = match decompile_side(side("a"), a_addr, size, style, explicit_arch) {
                    Ok(x) => x,
                    Err((c, m)) => return Response::error(format!("a-{c}"), m),
                };
                let (pseudo_b, label_b) = match decompile_side(side("b"), b_addr, size, style, explicit_arch) {
                    Ok(x) => x,
                    Err((c, m)) => return Response::error(format!("b-{c}"), m),
                };
                // The diff itself reads no memory; an empty snapshot satisfies
                // `Ctx` without pretending either side is "the" source.
                let snap = n0xis_sources::Snapshot::builder().build();
                let ctx = n0xis_core::Ctx::new(&snap, arch.as_ref());
                match n0xis_core::Pass::run(&n0xis_core::DiffPass, &ctx, n0xis_core::DiffInput { a: pseudo_a, b: pseudo_b }) {
                    Ok(art) => ok_json(n0xis_contracts::schema::v1::DIFF, art, &format!("a={label_a} b={label_b}")),
                    Err(e) => Response::error("diff-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "function.discover",
            "Heuristic function discovery over a code range (defaults to `.text`).",
            Some(n0xis_contracts::schema::v1::FUNCTION_DISCOVER),
            Origin::Builtin,
            Box::new(|args| {
                // Through `with_src_ctx`, like every other capability — it is
                // what attaches the symbol chain (the image's exports, a managed
                // index, FLIRT matches, the user's own renames). This built its
                // own `Ctx` instead, so the function list came back as a wall of
                // `sub_XXXX`: measured on a 32-bit system DLL, **0 of 4 143
                // functions carried a name here against 1 152 through the CLI**,
                // with `ok: true` and nothing to say a name was even possible.
                let explicit_start = args.get("start").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok());
                let explicit_size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                let limit = usize_arg(args, "limit", 64);
                let offset = usize_arg(args, "offset", 0);
                with_src_ctx(args, explicit_start.unwrap_or(Va(0)), Lift::NotNeeded, move |ctx, src, region_len, label| {
                    let ranges = crate::discovered::image_code_ranges(src, src.text_range(), region_len, explicit_start, explicit_size, Va(0));
                    if ranges.is_empty()
                        && let Some(none) = crate::discovered::declares_no_functions(src)
                    {
                        return ok_json(n0xis_contracts::schema::v1::FUNCTION_DISCOVER, none, label)
                            .with_page(0, 0)
                            .with_note(crate::discovered::DECLARES_NO_FUNCTIONS);
                    }
                    if ranges.is_empty() {
                        return Response::error("no-range", "could not resolve a scan range; pass start and size");
                    }
                    // The scan is kept for an image that cannot change, so paging
                    // through a long list costs it once; names are attached per page.
                    match crate::discovered::discovered_ranges(ctx, src, label, &ranges) {
                        Ok(found) => {
                            let page = found.page(ctx, offset, limit);
                            let returned = page.count;
                            ok_json(n0xis_contracts::schema::v1::FUNCTION_DISCOVER, page, label).with_page(found.total(), returned)
                        }
                        Err(e) => Response::error("discover-failed", e.to_string()),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "why",
            "For one address: the function it is in, and where each fact about it came from — every source of its start, the source of its end, the layer that named it (docs/design/WHY.md).",
            Some(n0xis_contracts::schema::v1::WHY),
            Origin::Builtin,
            Box::new(|args| {
                let addr = match required_addr(args, "addr") {
                    Ok(v) => v,
                    Err((code, msg)) => return Response::error(code, msg),
                };
                // The function list `function discover` gives, over the same
                // windows and through the same door: `why` reads the sources
                // that list recorded and never runs a discovery of its own.
                let explicit_start = args.get("start").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok());
                let explicit_size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                with_src_ctx_names(args, explicit_start.unwrap_or(Va(0)), Lift::NotNeeded, move |ctx, src, region_len, label, names| {
                    let ranges = crate::discovered::image_code_ranges(src, src.text_range(), region_len, explicit_start, explicit_size, Va(0));
                    let found = match why_function_list(ctx, src, label, &ranges) {
                        Ok(found) => found,
                        Err(NoFunctionList::DeclaresNone) => {
                            let none = crate::why::WhyArtifact {
                                addr,
                                function: crate::why::Containing::None { why: crate::discovered::DECLARES_NO_FUNCTIONS.to_string() },
                            };
                            return ok_json(n0xis_contracts::schema::v1::WHY, none, label);
                        }
                        Err(NoFunctionList::NoRange) => return Response::error("no-range", "could not resolve a scan range; pass start and size"),
                        Err(NoFunctionList::Failed(e)) => return Response::error("discover-failed", e),
                    };
                    let cfg_end = why_graph_end(ctx, src);
                    match crate::why::answer(ctx, names, &found, addr, &cfg_end) {
                        Ok(art) => ok_json(n0xis_contracts::schema::v1::WHY, art, label),
                        Err(crate::why::Inconsistent(m)) => Response::error("why-inconsistent", m),
                    }
                })
            }),
        ));

        reg.add(Capability::new(
            "contradictions",
            "Every place in an image where two sources the engine reads disagree — a start with two stated ends, two stated extents that overlap, two sources naming one address differently, the image reader's own contradictions — each with both sources and their values, and the user's renames counted apart as overrides (docs/design/WHY.md §6).",
            Some(n0xis_contracts::schema::v1::CONTRADICTIONS),
            Origin::Builtin,
            Box::new(|args| {
                let limit = usize_arg(args, "limit", crate::contradictions::DEFAULT_LIMIT);
                let offset = usize_arg(args, "offset", 0);
                // Where inline bytes are placed; nothing else (the whole
                // target is asked about, never a window of it).
                let base = args.get("start").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok()).unwrap_or(Va(0));
                with_src_ctx_names(args, base, Lift::NotNeeded, move |ctx, src, region_len, label, names| {
                    // The function list `function discover` gives over its
                    // default windows: read, never run again here.
                    let ranges = crate::discovered::image_code_ranges(src, src.text_range(), region_len, None, None, base);
                    let found = if ranges.is_empty() {
                        None
                    } else {
                        match crate::discovered::discovered_ranges(ctx, src, label, &ranges) {
                            Ok(found) => Some(found),
                            Err(e) => return Response::error("discover-failed", e.to_string()),
                        }
                    };
                    let image = match src {
                        Src::Static(img) => Some(img.as_ref()),
                        Src::Live(_) | Src::Snap(_) | Src::Remote(_) => None,
                    };
                    let inputs = crate::contradictions::Inputs {
                        ctx,
                        names,
                        image,
                        listed: found.as_ref().map_or(&[][..], |f| f.entries.as_slice()),
                    };
                    let (art, total) = crate::contradictions::answer(&inputs, offset, limit);
                    let returned = art.count;
                    ok_json(n0xis_contracts::schema::v1::CONTRADICTIONS, art, label).with_page(total, returned)
                })
            }),
        ));

        reg.add(Capability::new(
            "function.noreturn",
            "Whole-program noreturn analysis: discover functions, then run the call-graph fixpoint that flags every function proven never to return — including a program's own `FatalError`/`Assert` wrappers, not just named imports. Feeds correct CFG fall-through pruning (ROADMAP Phase 10, priority 0).",
            Some(n0xis_contracts::schema::v1::FUNCTION_NORETURN),
            Origin::Builtin,
            Box::new(|args| {
                let resolved = match resolve(spec_of(args)) {
                    Ok(r) => r,
                    Err((c, m)) => return Response::error(&c, m),
                };
                let arch = match resolved.src.pick_arch(args.get("arch").and_then(|v| v.as_str())) {
                    Ok(a) => a,
                    Err(e) => return Response::error("bad-arch", e),
                };
                // The fixpoint walks every function's control-flow graph.
                if let Some((code, message)) = crate::lift_refusal(arch.as_ref()) {
                    return Response::error(&code, message);
                }
                // A *whole-program* fixpoint defaults to the whole program.
                // Capping it silently made a partial answer indistinguishable
                // from a complete one; `truncated` now says, and the default
                // no longer contradicts the command's own description.
                let limit = usize_arg(args, "limit", 0);
                let max_bytes = usize_arg(args, "max_bytes", 0x4000);
                let mem = resolved.src.as_mem();

                // Function entry set. `DiscoverPass` first — it already folds in
                // the exception table (`Ctx::functions`) and adds what the table
                // does not describe, which is exactly the nodes this pass needs.
                //
                // It used to take `.pdata` alone, on the reasoning that the
                // alternative was a prologue scan that "misses most of them".
                // That reasoning expired: on one C++ DLL the table has 1 398
                // functions and discovery finds 2 106, and the 708 in between
                // include the **import stubs** — a linker routes a call to an
                // import through a six-byte `jmp [rip+slot]`, so the stub is the
                // node between a thrower and the `_CxxThrowException` it calls.
                // Without those nodes the fixpoint proved 2 functions of 1 398;
                // with them, 28, against 12 an independent function table finds
                // (and every one of the extra 20 is a throw helper or a
                // never-returning catch funclet the table under-reports).
                //
                // The `.pdata` branch stays as the fallback for a source whose
                // executable range cannot be resolved.
                let mut available = 0usize;
                let funcs: Vec<Va> = 'entries: {
                    let explicit_start = args.get("start").and_then(|v| v.as_str()).and_then(|s| Va::parse(s).ok());
                    let explicit_size = args.get("size").and_then(|v| v.as_u64()).map(|v| v as usize);
                    let Some((start, size)) =
                        crate::source::scan_range(resolved.src.text_range(), resolved.region_len, explicit_start, explicit_size)
                    else {
                        // No resolvable code range: the exception table is the
                        // only entry set left.
                        if let Some(base) = crate::source::module_base_of(&resolved.src)
                            && let Ok(all) = n0xis_core::discover_pdata(mem, base)
                            && !all.is_empty()
                        {
                            available = all.len();
                            let take = if limit == 0 { available } else { limit };
                            break 'entries all.into_iter().take(take).map(|f| f.va).collect();
                        }
                        break 'entries Vec::new();
                    };
                    let dstated = stated_functions(&resolved.src);
                    let dctx = n0xis_core::Ctx::new(mem, arch.as_ref()).with_stated_functions(&dstated, stated_coverage(&resolved.src));
                    let di = n0xis_core::DiscoverInput { start, size, limit, offset: 0 };
                    // Ask for everything, then cap — otherwise `available`
                    // would be the cap and the truncation invisible.
                    let all = n0xis_core::DiscoverInput { limit: 0, ..di };
                    match n0xis_core::Pass::run(&n0xis_core::DiscoverPass, &dctx, all) {
                        Ok(d) => {
                            available = d.functions.len();
                            let take = if limit == 0 { d.functions.len() } else { limit };
                            d.functions.iter().take(take).map(|f| f.va).collect()
                        }
                        Err(_) => Vec::new(),
                    }
                };
                if funcs.is_empty() {
                    return Response::error("no-functions", "no functions discovered to analyze; pass start/size, or use a PE with a `.pdata` table");
                }

                // Propagate on a symbol-attached `Ctx` (a static PE / snapshot)
                // so noreturn *imports* seed the fixpoint; a live/remote target
                // runs without that seed — still correct, just a smaller base.
                let run = |ctx: &n0xis_core::Ctx| -> Response<Value> {
                    let mut art = n0xis_core::propagate_noreturn(ctx, &funcs, max_bytes);
                    art.total = (available > 0).then_some(available);
                    art.truncated = available > art.considered;
                    match serde_json::to_value(art) {
                        Ok(v) => Response::success(n0xis_contracts::schema::v1::FUNCTION_NORETURN, v),
                        Err(e) => Response::error("serialize", e.to_string()),
                    }
                };
                let resp = match &resolved.src {
                    Src::Static(pe) => run(&n0xis_core::Ctx::new(pe.as_ref(), arch.as_ref()).with_symbols(pe.as_ref()).with_modules(pe.as_ref())),
                    Src::Snap(s) => run(&n0xis_core::Ctx::new(s, arch.as_ref()).with_symbols(s)),
                    Src::Live(l) => run(&n0xis_core::Ctx::new(l.as_ref(), arch.as_ref())),
                    Src::Remote(r) => run(&n0xis_core::Ctx::new(r.as_ref(), arch.as_ref())),
                };
                resp.with_source(resolved.label)
            }),
        ));
    }
}

/// The user's registered process plugins (`.n0x/plugins.json`), exposed as
/// capabilities with the same shape as the built-ins above. This is the whole
/// point of the trait: from a frontend's side, `reg.dispatch("acme.scan", …)`
/// and `reg.dispatch("decode", …)` are the same call.
pub struct ProcessPlugins;

/// Every process plugin's capability is named `plugin.<name>`; a diagnostic
/// about the plugin registry covers this prefix.
const PLUGIN_CAPABILITY_PREFIX: &str = "plugin.";

impl Plugin for ProcessPlugins {
    fn name(&self) -> &str {
        "n0xis.process-plugins"
    }

    fn register(&self, reg: &mut Registry) {
        // A registry that does not exist is `Ok` and empty: no plugins is the
        // true answer there. One that exists and cannot be read used to land
        // in the same `return`, so `capability list` showed no plugin and
        // `capability run plugin.x` answered unknown-capability; now it is a
        // diagnostic, which both read.
        let records = match n0xis_project::plugins::list() {
            Ok(records) => records,
            Err(e) => {
                reg.diagnose(Diagnostic {
                    source: self.name().to_string(),
                    covers: PLUGIN_CAPABILITY_PREFIX.to_string(),
                    code: n0xis_project::plugins::RegistryUnreadable::CODE.to_string(),
                    message: e.to_string(),
                });
                return;
            }
        };
        for rec in records {
            let command = rec.command.clone();
            let handles = rec.handles.join(", ");
            let spawn = command.clone();
            reg.add(Capability::new(
                format!("{PLUGIN_CAPABILITY_PREFIX}{}", rec.name),
                format!("External plugin `{}` (handles: {handles}).", rec.name),
                None,
                Origin::Plugin { command },
                Box::new(move |args| {
                    let argv = match n0xis_sources::split_command_line(&spawn) {
                        Ok(v) if !v.is_empty() => v,
                        Ok(_) => return Response::error("bad-plugin-command", "plugin command is empty"),
                        Err(e) => return Response::error("bad-plugin-command", e),
                    };
                    match n0xis_sources::plugin_call_once(&argv, args, n0xis_sources::PLUGIN_DEADLINE) {
                        Ok(v) => Response::success("n0xis.plugin.v1", v),
                        // Fail-open-but-visible: a wedged plugin is reported,
                        // never a panic and never a silent empty result.
                        Err(e) => Response::error("plugin-failed", e.to_string()),
                    }
                }),
            ));
        }
    }
}

/// **The single composition point.** Everything the process can do is listed
/// here, built-in and external through the identical `Plugin` trait. Adding a
/// capability means adding a registration call — in a plugin's `register`, or
/// one more line here — never editing a frontend's dispatch.
pub fn build_registry() -> Registry {
    let mut reg = Registry::new();
    reg.add_plugin(&AnalysisPasses);
    reg.add_plugin(&crate::project_caps::ProjectOps);
    reg.add_plugin(&crate::method_caps::MethodTools);
    reg.add_plugin(&crate::il2cpp_caps::Il2CppTools);
    reg.add_plugin(&crate::strings_caps::StringTools);
    reg.add_plugin(&crate::symbols_caps::SymbolTools);
    reg.add_plugin(&crate::image_caps::ImageTools);
    reg.add_plugin(&ProcessPlugins);
    reg
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A function `[start, end)` with one protected range whose landing pad is
    /// `tag`, so a lookup's answer says which entry it came from.
    fn eh_fn(start: u64, end: u64, tag: u64) -> n0xis_core::EhFunction {
        n0xis_core::EhFunction {
            start: Va(start),
            end: Va(end),
            detached: Vec::new(),
            begins_in_a_frame: false,
            regions: vec![n0xis_core::EhRegion { try_start: Va(start), try_end: Va(start), landing_pad: Va(tag), pushed_arguments: false, entered: n0xis_core::PadEntry::WithTheException }],
        }
    }

    /// The rule the index replaced, kept here as its definition: the first
    /// entry in table order whose extent holds `start`.
    fn regions_by_scan(functions: &[n0xis_core::EhFunction], start: Va) -> &[n0xis_core::EhRegion] {
        functions.iter().find(|f| start.get() >= f.start.get() && start.get() < f.end.get()).map_or(&[][..], |f| f.regions.as_slice())
    }

    fn eh_map_of(functions: Vec<n0xis_core::EhFunction>) -> EhMap {
        EhMap::new(Some(UnwindFunctions { by: n0xis_core::StatedBy::EhFrame, functions }))
    }

    /// Where two extents overlap, the earlier entry in the table answers, not
    /// the nearer start: a nested FDE written after its container is not asked
    /// for an address both hold. An empty or reversed extent holds nothing.
    #[test]
    fn eh_map_answers_as_a_scan_in_table_order() {
        let map = eh_map_of(vec![eh_fn(0x100, 0x200, 1), eh_fn(0x140, 0x160, 2), eh_fn(0x300, 0x300, 3), eh_fn(0x380, 0x340, 4), eh_fn(0x80, 0x120, 5)]);
        let tag = |a: u64| map.regions_at(Va(a)).first().map(|r| r.landing_pad.get());
        assert_eq!(tag(0x7f), None);
        assert_eq!(tag(0x80), Some(5));
        assert_eq!(tag(0x100), Some(1));
        assert_eq!(tag(0x150), Some(1));
        assert_eq!(tag(0x1ff), Some(1));
        assert_eq!(tag(0x200), None);
        assert_eq!(tag(0x300), None);
        assert_eq!(tag(0x350), None);
        assert!(eh_map_of(Vec::new()).regions_at(Va(0)).is_empty());
        assert!(EhMap::new(None).regions_at(Va(0x100)).is_empty());
    }

    /// The index against the scan it replaced on tables of every shape —
    /// unsorted, nested, overlapping, sharing starts and ends, empty and
    /// reversed extents — at every boundary, either side of it, and between.
    #[test]
    fn eh_map_agrees_with_the_scan_everywhere() {
        // A fixed linear congruential sequence: the same tables every run.
        let mut seed: u64 = 0x2026_1221;
        let mut next = move |bound: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        for _ in 0..200 {
            let count = next(40);
            let functions: Vec<n0xis_core::EhFunction> = (0..count)
                .map(|i| {
                    let start = next(64) * 4;
                    eh_fn(start, (start + next(48) * 4).saturating_sub(32), i + 1)
                })
                .collect();
            let map = eh_map_of(functions.clone());
            for a in 0..300u64 {
                assert_eq!(map.regions_at(Va(a)), regions_by_scan(&functions, Va(a)), "at {a:#x} in {:?}", functions.iter().map(|f| (f.start.get(), f.end.get())).collect::<Vec<_>>());
            }
        }
    }

    struct Fake;
    impl Plugin for Fake {
        fn name(&self) -> &str {
            "fake"
        }
        fn register(&self, reg: &mut Registry) {
            reg.add(Capability::new(
                "fake.echo",
                "Echo the arguments back.",
                None,
                Origin::Builtin,
                Box::new(|args| Response::success("test.echo.v1", args.clone())),
            ));
        }
    }

    /// A PE built with a GCC-family toolchain carries `.eh_frame` **and**
    /// `.pdata`. Which one is asked first is not a matter of taste: `.pdata` is
    /// where a PE states its function extents, and taking `.eh_frame` because
    /// it happened to be present answered for exactly the images this project
    /// builds and tests against — 0 functions of the 61 in a mingw build's own
    /// table, 273 of 4 270 in one mingw-built runtime DLL. `DiscoverPass` reads
    /// its declared extents from here, so that also cost the default
    /// `function discover` its 61-of-61 recall and let a prologue match two
    /// bytes inside a real function pass as a function of its own.
    #[test]
    fn a_pe_carrying_both_unwind_tables_is_read_as_a_pe() {
        let path = std::env::temp_dir().join(format!("n0xis_both_tables_{}.exe", std::process::id()));
        std::fs::write(&path, pe_with_both_tables()).unwrap();
        let img = n0xis_sources::ImageSource::load(&path).expect("the synthetic PE loads");
        let src = Src::Static(std::sync::Arc::new(img));

        let fns = scan_unwind(&src).expect("an image with either table has an answer");
        assert_eq!(
            fns.iter().map(|f| (f.start.get(), f.end.get())).collect::<Vec<_>>(),
            vec![(0x140001000, 0x140001010), (0x140001020, 0x140001040)],
            "the `.pdata` extents, not whatever the `.eh_frame` section holds"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// PE32+ with three sections — `.text`, a two-entry `.pdata`, and an
    /// `.eh_frame` holding bytes that are not a CIE, so a reader that picks it
    /// reports nothing and the difference is unmistakable.
    ///
    /// `.eh_frame` is nine characters and a PE section name is eight, so it is
    /// spelled the way a real mingw image spells it: `/4`, an offset into the
    /// COFF string table. Writing the truncated `.eh_fram` instead gave an
    /// image with no such section at all, and the test then passed against the
    /// unfixed code — which is what calibration is for.
    fn pe_with_both_tables() -> Vec<u8> {
        const E_LFANEW: usize = 0x40;
        const OPT: usize = E_LFANEW + 24;
        const OPT_SIZE: u16 = 240;
        let sec_table = OPT + OPT_SIZE as usize;
        let headers = 0x400usize; // SizeOfHeaders / first section's raw offset
        let mut b = vec![0u8; headers + 3 * 0x200];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());
        b[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
        b[E_LFANEW + 4..E_LFANEW + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        b[E_LFANEW + 6..E_LFANEW + 8].copy_from_slice(&3u16.to_le_bytes()); // sections
        b[E_LFANEW + 20..E_LFANEW + 22].copy_from_slice(&OPT_SIZE.to_le_bytes());
        b[E_LFANEW + 22..E_LFANEW + 24].copy_from_slice(&0x22u16.to_le_bytes()); // executable, large-address-aware
        b[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        b[OPT + 24..OPT + 32].copy_from_slice(&0x140000000u64.to_le_bytes()); // ImageBase
        b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        b[OPT + 56..OPT + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        b[OPT + 60..OPT + 64].copy_from_slice(&(headers as u32).to_le_bytes()); // SizeOfHeaders
        b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // DataDirectory[3] = IMAGE_DIRECTORY_ENTRY_EXCEPTION -> the `.pdata` section
        b[OPT + 112 + 24..OPT + 112 + 28].copy_from_slice(&0x2000u32.to_le_bytes());
        b[OPT + 112 + 28..OPT + 112 + 32].copy_from_slice(&24u32.to_le_bytes());

        // The COFF string table lives past the section data; `/4` names its
        // first entry, which is how a long section name is spelled in a PE.
        let strtab = headers + 3 * 0x200;
        b[E_LFANEW + 12..E_LFANEW + 16].copy_from_slice(&(strtab as u32).to_le_bytes()); // PointerToSymbolTable
        b[E_LFANEW + 16..E_LFANEW + 20].copy_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols
        let long_name = b".eh_frame\0";
        b.extend_from_slice(&((4 + long_name.len()) as u32).to_le_bytes());
        b.extend_from_slice(long_name);

        let sections: [(&[u8], u32, u32, u32); 3] = [
            (b".text\0\0\0", 0x1000, headers as u32, 0x200),
            (b".pdata\0\0", 0x2000, headers as u32 + 0x200, 0x200),
            (b"/4\0\0\0\0\0\0", 0x3000, headers as u32 + 0x400, 0x200),
        ];
        for (i, (name, rva, raw, size)) in sections.iter().enumerate() {
            let h = sec_table + i * 40;
            let n = name.len().min(8);
            b[h..h + n].copy_from_slice(&name[..n]);
            b[h + 8..h + 12].copy_from_slice(&size.to_le_bytes()); // VirtualSize
            b[h + 12..h + 16].copy_from_slice(&rva.to_le_bytes());
            b[h + 16..h + 20].copy_from_slice(&size.to_le_bytes()); // SizeOfRawData
            b[h + 20..h + 24].copy_from_slice(&raw.to_le_bytes());
            b[h + 36..h + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code, read, execute
        }
        // Two RUNTIME_FUNCTIONs in `.pdata`'s raw bytes.
        let pdata = headers + 0x200;
        for (i, (begin, end)) in [(0x1000u32, 0x1010u32), (0x1020, 0x1040)].iter().enumerate() {
            let at = pdata + i * 12;
            b[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            b[at + 8..at + 12].copy_from_slice(&0u32.to_le_bytes()); // no unwind info
        }
        b
    }

    /// `--limit 0` is this command's default and is documented as "every
    /// function". In the `.pdata` branch it was passed straight to `take`,
    /// which asked for none — so the whole-program analysis refused to run at
    /// all on every x64 PE, which is every image it is built for. It failed
    /// with `no-functions` on a PE whose table holds 3 988 of them.
    #[test]
    fn the_whole_program_noreturn_pass_runs_with_its_default_limit() {
        let path = std::env::temp_dir().join(format!("n0xis_noreturn_limit_{}.exe", std::process::id()));
        std::fs::write(&path, pe_with_both_tables()).unwrap();
        let mut reg = Registry::new();
        reg.add_plugin(&AnalysisPasses);
        let v = serde_json::to_value(reg.dispatch("function.noreturn", &json!({ "file": path.to_str().unwrap() }))).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(v["ok"], true, "the default limit must not empty the entry set: {v}");
        // Both declared functions, and nothing invented out of the fixture's
        // zero-filled `.text`. The entry set is the full discovery now, not the
        // exception table alone — a whole-program pass needs the nodes the
        // table does not describe (an import stub is one) — so this asserts the
        // table's functions are *included*, not that they are all there is.
        assert_eq!(v["data"]["considered"], 2, "the two declared functions, and no invented ones: {v}");
    }

    #[test]
    fn a_plugin_registers_and_dispatches() {
        let mut reg = Registry::new();
        reg.add_plugin(&Fake);
        let resp = reg.dispatch("fake.echo", &json!({ "hello": 1 }));
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["hello"], 1);
    }

    #[test]
    fn an_unknown_capability_is_an_envelope_not_a_panic() {
        let reg = Registry::new();
        let v = serde_json::to_value(reg.dispatch("nope", &json!({}))).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "unknown-capability");
    }

    /// A diagnostic answers for the names it covers that are not registered,
    /// and for nothing else: a registered name under the prefix still runs,
    /// and a name outside it is still unknown. `describe` lists it, and lists
    /// an empty `diagnostics` when there is none.
    #[test]
    fn a_diagnostic_answers_for_the_unregistered_names_it_covers_only() {
        let mut reg = Registry::new();
        assert_eq!(reg.describe()["diagnostics"], json!([]), "present and empty when nothing was reported");
        reg.add(Capability::new(
            "plugin.real",
            "registered before the failure",
            None,
            Origin::Builtin,
            Box::new(|args| Response::success("test.echo.v1", args.clone())),
        ));
        reg.diagnose(Diagnostic {
            source: "test".into(),
            covers: "plugin.".into(),
            code: "test-unreadable".into(),
            message: "the test registry could not be read".into(),
        });

        let v = serde_json::to_value(reg.dispatch("plugin.unknown", &json!({}))).unwrap();
        assert_eq!(v["error"]["code"], "test-unreadable", "{v}");
        assert_eq!(v["error"]["message"], "the test registry could not be read", "{v}");
        let v = serde_json::to_value(reg.dispatch("plugin.real", &json!({ "n": 1 }))).unwrap();
        assert_eq!(v["data"]["n"], 1, "a registered name under the prefix runs: {v}");
        let v = serde_json::to_value(reg.dispatch("decode.unknown", &json!({}))).unwrap();
        assert_eq!(v["error"]["code"], "unknown-capability", "outside the prefix: {v}");

        assert_eq!(
            reg.describe()["diagnostics"],
            json!([{ "source": "test", "covers": "plugin.", "code": "test-unreadable", "message": "the test registry could not be read" }])
        );
    }

    #[test]
    fn builtins_are_registered_through_the_same_trait_as_plugins() {
        let reg = build_registry();
        let decode = reg.get("decode").expect("decode is registered");
        assert_eq!(decode.origin, Origin::Builtin);
        assert_eq!(decode.schema.as_deref(), Some("n0xis.decode.v1"));
        // The catalog is machine-readable and names the origin of each entry.
        let d = reg.describe();
        assert!(d["count"].as_u64().unwrap() >= 2);
        assert!(d["capabilities"].as_array().unwrap().iter().any(|c| c["name"] == "decode"));
    }

    #[test]
    fn a_builtin_runs_end_to_end_over_inline_bytes() {
        let reg = build_registry();
        // 48 89 c8 = mov rax, rcx ; c3 = ret
        let resp = reg.dispatch(
            "decode",
            &json!({ "bytes": "48 89 c8 c3", "bytes_base": "0x140001000", "addr": "0x140001000", "count": 4 }),
        );
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["data"]["count"], 2);
        assert_eq!(v["data"]["insns"][0]["mnemonic"], "mov");
    }

    #[test]
    fn a_capability_reports_a_bad_arch_instead_of_defaulting() {
        let reg = build_registry();
        let v = serde_json::to_value(reg.dispatch("decode", &json!({ "bytes": "c3", "addr": "0x0", "arch": "mips" }))).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "bad-arch");
    }
}
