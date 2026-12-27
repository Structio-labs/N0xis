// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Project-database capabilities: annotations, selections, dumps and `.n0xt`
//! tables.
//!
//! These differ from the analysis capabilities in [`crate::registry`] in one
//! way that matters: they never resolve a source or an ISA. They read and
//! write `.n0x/` — the project *is* the target. Everything else is the same
//! contract, which is the point: from a frontend's side, `annotate.set` and
//! `decomp.pseudo` are the same kind of call.

use n0xis_contracts::{Response, TableEntry, TableLocator, TableValueType, Va, schema};
use n0xis_project::annotate::{AnnotationRecord, EarlierVar, Scope, VarWrite, earlier_notes};
use serde_json::{Value, json};

use crate::registry::{Capability, Origin, Plugin, Registry};

fn err_pair(code: &str, msg: impl Into<String>) -> Response<Value> {
    Response::error(code, msg)
}

/// Argument helpers return `(code, message)` rather than a whole `Response`:
/// the envelope's `Err` arm is ~200 bytes, which is a lot to carry on every
/// argument lookup. Callers turn the pair into an envelope at the boundary.
type ArgErr = (&'static str, String);

fn to_env(e: ArgErr) -> Response<Value> {
    err_pair(e.0, e.1)
}

fn addr_of(args: &Value, key: &str) -> Result<Va, ArgErr> {
    match args.get(key).and_then(|v| v.as_str()) {
        Some(s) => Va::parse(s).map_err(|e| ("bad-addr", e.to_string())),
        None => Err(("missing-arg", format!("'{key}' is required"))),
    }
}

fn str_of<'a>(args: &'a Value, key: &str) -> Result<&'a str, ArgErr> {
    args.get(key).and_then(|v| v.as_str()).ok_or(("missing-arg", format!("'{key}' is required")))
}

fn ok<T: serde::Serialize>(schema_id: &str, data: T) -> Response<Value> {
    match serde_json::to_value(data) {
        Ok(v) => Response::success(schema_id, v),
        Err(e) => err_pair("serialize", e.to_string()),
    }
}

/// The fields a request names an image with, as `decomp.pseudo` reads them.
const SOURCE_KEYS: [&str; 5] = ["file", "pid", "bytes", "snapshot", "remote_cmd"];

/// One variable as `decomp pseudo` lists it.
#[derive(serde::Deserialize, Clone)]
struct ListedVar {
    name: String,
    key: String,
    kind: String,
}

/// Whether the request names an image the function can be decompiled from.
fn names_image(args: &Value) -> bool {
    SOURCE_KEYS.iter().any(|k| args.get(*k).is_some_and(|v| !v.is_null()))
}

/// Whose records a request reads and writes ([`Scope`]): the image it names,
/// the way every other command names one; naming none, the session's target
/// (`attach`, which every other command falls back to the same way, and which
/// `serve` holds for its session). With neither there is no image the record is
/// about, and the request is refused: it went to the map every native target
/// shared, and a rename made on one image was printed on any other at that
/// address (audit 2026-11-06).
///
/// A WebAssembly module is named the same way, by the request or by the
/// session: its offsets mean nothing without the module.
/// `(code, message)` when there is no target or it cannot be opened.
fn scope_for(args: &Value) -> Result<Target, crate::source::FrontendError> {
    if !names_image(args) {
        // A session file that cannot be read is an error, as it is for every
        // command that falls back to it.
        let session = n0xis_project::session::current().map_err(|e| ("session-unreadable".to_string(), format!("{e:#}")))?;
        if !session.is_some_and(|s| s.pid.is_some() || s.file.is_some()) {
            return Err((
                "no-image".to_string(),
                "an annotation is kept for the image it is about: name it with --file <image> or --pid <pid> (or attach a session)".to_string(),
            ));
        }
    }
    let resolved = crate::source::resolve(crate::registry::spec_of(args))?;
    let module = match &resolved.src {
        crate::Src::Static(img) => match img.tables() {
            n0xis_sources::FormatTables::Wasm(module) => Some(std::sync::Arc::clone(module)),
            n0xis_sources::FormatTables::Native => None,
        },
        _ => None,
    };
    Ok(Target { scope: crate::annotation_syms::scope_of(&resolved.src), module })
}

/// The records made before images were told apart, as an answer's `unbound`:
/// how many, the records, and the command that binds them. `None` when there
/// are none.
fn unbound_field() -> Result<Option<Value>, String> {
    let records = n0xis_project::annotate::unbound().map_err(|e| format!("{e:#}"))?;
    Ok((!records.is_empty()).then(|| {
        json!({
            "count": records.len(),
            "records": records,
            "applied": false,
            "bind": "annotate bind --file <image>: these were made before a record named its image, apply to no image, and that command moves them under the image named",
        })
    }))
}

/// Whose records a request reads and writes, and for a WebAssembly module the
/// module itself, which states the function each record's position is in.
struct Target {
    scope: Scope,
    module: Option<std::sync::Arc<n0xis_sources::WasmModule>>,
}

impl Target {
    /// An annotation answer, with the index of the function each record's
    /// position is in beside it (`function`) where the target is a
    /// WebAssembly module: every wasm answer carries the function index
    /// beside the position (docs/design/WASM.md §5 decision 1), and a record
    /// at a module offset is one. The records themselves stay keyed by
    /// position alone: the index is the module's to state, read from it here.
    /// A native target's answer is unchanged.
    fn answer<T: serde::Serialize>(&self, data: T) -> Response<Value> {
        let mut v = match serde_json::to_value(data) {
            Ok(v) => v,
            Err(e) => return err_pair("serialize", e.to_string()),
        };
        if let Some(module) = &self.module {
            let index_of = |va: &Value| -> Option<u32> {
                let at = Va::parse(va.as_str()?).ok()?;
                let (f, _) = module.module().function_containing(usize::try_from(at.0).ok()?)?;
                Some(f.0)
            };
            let mut place = |row: &mut Value| {
                if let Some(index) = row.get("va").and_then(index_of) {
                    row["function"] = json!(index);
                }
            };
            place(&mut v);
            if let Some(records) = v.get_mut("records").and_then(Value::as_array_mut) {
                records.iter_mut().for_each(&mut place);
            }
        }
        Response::success(schema::v1::ANNOTATION, v)
    }
}

/// The variables of the function at `addr` in every decompiler style (each
/// style names its own), when the request names an image to decompile; `None`
/// when it names none and nothing can be checked.
fn listed_variables(args: &Value, addr: &str) -> Option<Result<Vec<ListedVar>, String>> {
    if !names_image(args) {
        return None;
    }
    let registry = crate::build_registry();
    let mut all = Vec::new();
    for (style, _) in crate::registry::DECOMP_STYLES {
        let mut query = json!({ "addr": addr, "style": style });
        for k in SOURCE_KEYS.iter().chain(&["arch"]) {
            if let Some(v) = args.get(*k).filter(|v| !v.is_null()) {
                query[*k] = v.clone();
            }
        }
        match registry.dispatch("decomp.pseudo", &query) {
            Response::Ok(answer) => match serde_json::from_value::<Vec<ListedVar>>(answer.data["variables"].clone()) {
                Ok(vars) => all.extend(vars),
                Err(e) => return Some(Err(format!("the decompiler listed no variables ({e})"))),
            },
            Response::Err(f) => return Some(Err(format!("{}: {}", f.error.code, f.error.message))),
        }
    }
    Some(Ok(all))
}

/// What `var` names among `vars`: a key as given, or a name the page shows,
/// mapped to the key its rename or type is stored under. Answers the key, its
/// kind, and a note when the name was mapped.
fn resolve_var(vars: &[ListedVar], var: &str, addr: &str) -> Result<(String, String, Option<String>), ArgErr> {
    if let Some(v) = vars.iter().find(|v| v.key == var) {
        return Ok((v.key.clone(), v.kind.clone(), None));
    }
    let mut shown: Vec<&ListedVar> = vars.iter().filter(|v| v.name == var).collect();
    shown.sort_by(|a, b| a.key.cmp(&b.key));
    shown.dedup_by(|a, b| a.key == b.key);
    match shown.as_slice() {
        [one] => Ok((one.key.clone(), one.kind.clone(), Some(format!("`{var}` is shown for `{}`; stored under that name", one.key)))),
        [] => {
            let mut names: Vec<&str> = vars.iter().map(|v| v.name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            let listed = names.iter().take(40).copied().collect::<Vec<_>>().join(", ");
            Err(("not-a-variable", format!("`{var}` is not a variable of the function at {addr}; it has: {listed}")))
        }
        many => {
            let keys: Vec<&str> = many.iter().map(|v| v.key.as_str()).collect();
            Err(("ambiguous-variable", format!("`{var}` is shown for {}; name one of those instead", keys.join(", "))))
        }
    }
}

/// The variables a saved variable annotation is placed among — the same the
/// decompile places it among — or `None` when the request
/// names no image and there is no function to look at.
fn placement_vars(args: &Value) -> Result<Option<n0xis_project::annotate::FunctionVars>, String> {
    if !names_image(args) {
        return Ok(None);
    }
    crate::registry::function_vars_at(args).map(Some)
}

/// A record's answer with what became of each of its variable annotations stored
/// under an earlier naming: `waiting_vars` for those applied to nothing, and a note
/// after the ones given.
fn record_answer(target: &Target, record: AnnotationRecord, earlier: &[EarlierVar], mut notes: Vec<String>) -> Response<Value> {
    notes.extend(earlier_notes(earlier));
    let mut data = match serde_json::to_value(record) {
        Ok(data) => data,
        Err(e) => return err_pair("serialize", e.to_string()),
    };
    crate::registry::list_waiting(&mut data, &n0xis_project::annotate::waiting_vars(earlier));
    let answer = target.answer(data);
    if notes.is_empty() { answer } else { answer.with_note(notes.join("; ")) }
}

/// A variable write's answer: the record, how `var` was read, and which waiting
/// name or type the write set again.
fn var_write_answer(target: &Target, write: VarWrite, note: Option<String>) -> Response<Value> {
    let again = write.replaced.iter().map(|key| format!("what was saved under `{key}` before slots were renamed is set here, and waits no longer"));
    let notes = note.into_iter().chain(again).collect();
    record_answer(target, write.record, &write.earlier, notes)
}

/// The note a write carries when nothing could check `var`.
const UNCHECKED: &str = "not checked against the function's variables: name the image (`--file`) to have it checked";

fn parse_table_type(name: &str) -> Result<TableValueType, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "i8" => TableValueType::I8,
        "u8" => TableValueType::U8,
        "i16" => TableValueType::I16,
        "u16" => TableValueType::U16,
        "i32" => TableValueType::I32,
        "u32" => TableValueType::U32,
        "i64" => TableValueType::I64,
        "u64" => TableValueType::U64,
        "f32" => TableValueType::F32,
        "f64" => TableValueType::F64,
        other => return Err(format!("unknown value type '{other}'")),
    })
}

/// Annotations, selections, dumps and tables — the `.n0x/` database as
/// capabilities.
pub struct ProjectOps;

impl Plugin for ProjectOps {
    fn name(&self) -> &str {
        "n0xis.project-ops"
    }

    fn register(&self, reg: &mut Registry) {
        // --- annotations -------------------------------------------------

        reg.add(Capability::new(
            "annotate.set",
            "Record a `name`, `type` or `comment` at an address. `field` picks which; prior values are kept as history. With `file` naming a WebAssembly module, in that module's own records (its offsets start near 0 like every module's); otherwise in the records native targets share.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                // `None` clears the field — the CLI's optional `--value` maps
                // straight through, so "unset" stays expressible.
                let value = args.get("value").and_then(|v| v.as_str()).map(str::to_string);
                let result = match args.get("field").and_then(|v| v.as_str()).unwrap_or("name") {
                    "name" => n0xis_project::annotate::set_name(scope, va, value),
                    "type" => n0xis_project::annotate::set_type(scope, va, value),
                    "comment" => n0xis_project::annotate::set_comment(scope, va, value),
                    other => return err_pair("bad-field", format!("unknown field '{other}' (name|type|comment)")),
                };
                match result {
                    Ok(rec) => target.answer(rec),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.var",
            "Rename (or clear) one decompiled variable on the function at `addr`. `var` is the variable's current displayed name (`local_78`, `rcx`, `v3`); omit `value` to clear.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let Some(var) = args.get("var").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                    return err_pair("bad-var", "`var` (the variable's displayed name) is required".to_string());
                };
                let addr = args.get("addr").and_then(|v| v.as_str()).unwrap_or_default();
                // A rename stored under a name that is not a variable changes
                // nothing; with an image to decompile, that is refused instead.
                let (key, note) = match listed_variables(args, addr) {
                    None => (var.to_string(), Some(UNCHECKED.to_string())),
                    Some(Err(e)) => return err_pair("not-checked", format!("the function's variables could not be listed: {e}")),
                    Some(Ok(vars)) => match resolve_var(&vars, var, addr) {
                        Ok((key, _, note)) => (key, note),
                        Err(refusal) => return to_env(refusal),
                    },
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                let value = args.get("value").and_then(|v| v.as_str()).map(str::to_string);
                match n0xis_project::annotate::set_var_name(scope, va, &key, value, || placement_vars(args)) {
                    Ok(write) => var_write_answer(&target, write, note),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "type.struct",
            "Define (or replace) a named struct: `{name, size?, fields:[{offset,name,ctype?}]}`. The decompiler renders `p->name` for a pointer typed to it.",
            Some(schema::v1::TYPES),
            Origin::Builtin,
            Box::new(|args| match serde_json::from_value::<n0xis_project::types_db::StructDef>(args.clone()) {
                Ok(def) => match n0xis_project::types_db::put_struct(def) {
                    Ok(()) => ok(schema::v1::TYPES, json!({ "ok": true })),
                    Err(e) => err_pair("type-failed", e.to_string()),
                },
                Err(e) => err_pair("bad-struct", e.to_string()),
            }),
        ));

        reg.add(Capability::new(
            "type.enum",
            "Define (or replace) a named enum: `{name, members:[{name,value}]}`.",
            Some(schema::v1::TYPES),
            Origin::Builtin,
            Box::new(|args| match serde_json::from_value::<n0xis_project::types_db::EnumDef>(args.clone()) {
                Ok(def) => match n0xis_project::types_db::put_enum(def) {
                    Ok(()) => ok(schema::v1::TYPES, json!({ "ok": true })),
                    Err(e) => err_pair("type-failed", e.to_string()),
                },
                Err(e) => err_pair("bad-enum", e.to_string()),
            }),
        ));

        reg.add(Capability::new(
            "type.list",
            "Every defined struct and enum in the project.",
            Some(schema::v1::TYPES),
            Origin::Builtin,
            Box::new(|_args| match n0xis_project::types_db::load() {
                Ok(db) => ok(schema::v1::TYPES, json!({ "structs": db.structs, "enums": db.enums })),
                Err(e) => err_pair("type-failed", e.to_string()),
            }),
        ));

        reg.add(Capability::new(
            "type.rm",
            "Remove a struct or enum by name.",
            Some(schema::v1::TYPES),
            Origin::Builtin,
            Box::new(|args| {
                let Some(name) = args.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                    return err_pair("bad-name", "`name` is required".to_string());
                };
                match n0xis_project::types_db::remove(name) {
                    Ok(removed) => ok(schema::v1::TYPES, json!({ "removed": removed })),
                    Err(e) => err_pair("type-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.vartype",
            "Set (or clear) the C type of one variable/param/return on the function at `addr`. `var` is the displayed name or `@return`; omit `value` to clear. Applied in the decompiler's signature and declarations.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let Some(var) = args.get("var").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                    return err_pair("bad-var", "`var` (the variable's displayed name, or @return) is required".to_string());
                };
                let addr = args.get("addr").and_then(|v| v.as_str()).unwrap_or_default();
                // Types apply to parameters and locals (and the return value);
                // one stored for anything else changes nothing, so with an image
                // to decompile it is refused instead.
                let (key, note) = if var == "@return" {
                    (var.to_string(), None)
                } else {
                    match listed_variables(args, addr) {
                        None => (var.to_string(), Some(UNCHECKED.to_string())),
                        Some(Err(e)) => return err_pair("not-checked", format!("the function's variables could not be listed: {e}")),
                        Some(Ok(vars)) => match resolve_var(&vars, var, addr) {
                            Ok((key, kind, _)) if kind != "param" && kind != "local" => {
                                return err_pair(
                                    "takes-no-type",
                                    format!("`{key}` is neither a parameter nor a local; the decompiler applies a type only to those, so this one would change nothing"),
                                );
                            }
                            Ok((key, _, note)) => (key, note),
                            Err(refusal) => return to_env(refusal),
                        },
                    }
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                let value = args.get("value").and_then(|v| v.as_str()).map(str::to_string);
                match n0xis_project::annotate::set_var_type(scope, va, &key, value, || placement_vars(args)) {
                    Ok(write) => var_write_answer(&target, write, note),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.bookmark",
            "Bookmark ('favorite') an address so it shows in the Bookmarks/Notes list. `on:false` removes it. A WebAssembly module named by `file` keeps its own records.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                let on = args.get("on").and_then(|v| v.as_bool()).unwrap_or(true);
                match n0xis_project::annotate::set_bookmark(scope, va, on) {
                    Ok(rec) => target.answer(rec),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.show",
            "Every annotation recorded at an address, including its history. A variable name or type stored under a key of an earlier stack-local naming (`earlier_var_names`/`earlier_var_types`, `version_2_var_names`/`version_2_var_types`) is applied only where the function shows which slot it meant; those applied to nothing are listed in `waiting_vars`, and the note says why.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                match n0xis_project::annotate::get(scope, va) {
                    Ok(Some(rec)) => {
                        // The image is decompiled only when a saved key's place
                        // depends on the function's variables.
                        let placed = match rec.placed_vars(|| placement_vars(args)) {
                            Ok(placed) => placed,
                            Err(e) => return err_pair("not-checked", format!("the function's variables could not be listed: {e}")),
                        };
                        record_answer(&target, rec, &placed.earlier, Vec::new())
                    }
                    Ok(None) => err_pair("not-found", format!("no annotations recorded at {va}")),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.list",
            "Every annotated address of the image `file` or `pid` names (a WebAssembly module's own records for a module), and the records made before a record named its image, as `unbound`. With no image named and no session, only those.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let unbound = match unbound_field() {
                    Ok(u) => u,
                    Err(e) => return err_pair("annotate-failed", e),
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    // No image: the records of none, and those that name none.
                    Err((code, _)) if code == "no-image" => {
                        let mut v = json!({ "count": 0, "records": [] });
                        if let Some(u) = unbound {
                            v["unbound"] = u;
                        }
                        return ok(schema::v1::ANNOTATION, v)
                            .with_note("no image named: name one with --file or --pid to list its records".to_string());
                    }
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                match n0xis_project::annotate::list(scope) {
                    Ok(records) => {
                        // No function is decompiled here, so a key of an earlier
                        // stack-local naming cannot be placed; say which records
                        // hold one.
                        let pending: Vec<String> = records.iter().filter(|r| r.needs_function_vars()).map(|r| r.va.to_string()).collect();
                        let mut notes = Vec::new();
                        if !pending.is_empty() {
                            notes.push(format!(
                                "{} hold variable names or types stored under keys of an earlier stack-local naming (`earlier_var_names`/`earlier_var_types`, `version_2_var_names`/`version_2_var_types`), which apply only where the function shows which slot they meant; `annotate show --addr <addr> --file <image>` says what becomes of each",
                                pending.join(", ")
                            ));
                        }
                        // A listing of an image's records is not every record:
                        // each module's are kept apart, and are said to exist.
                        if matches!(scope, Scope::Image(_)) {
                            match n0xis_project::annotate::module_scopes() {
                                Ok(modules) if !modules.is_empty() => {
                                    let held: usize = modules.iter().map(|(_, n)| n).sum();
                                    notes.push(format!(
                                        "{held} more records belong to {} WebAssembly module(s) and are kept apart from these; name the module (`--file`) to list its records",
                                        modules.len()
                                    ));
                                }
                                Ok(_) => {}
                                Err(e) => notes.push(format!("the WebAssembly modules' records could not be read ({e:#})")),
                            }
                        }
                        if let Scope::Unidentified(why) = scope {
                            notes.push(format!("no record is kept for this target: {why}"));
                        }
                        let mut v = json!({ "count": records.len(), "records": records });
                        if let Some(u) = unbound {
                            v["unbound"] = u;
                        }
                        let answer = target.answer(v);
                        if notes.is_empty() { answer } else { answer.with_note(notes.join("; ")) }
                    }
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.rm",
            "Drop every annotation at an address. A WebAssembly module named by `file` keeps its own records.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let scope = &target.scope;
                match n0xis_project::annotate::remove(scope, va) {
                    Ok(removed) => target.answer(json!({ "va": va, "removed": removed })),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        reg.add(Capability::new(
            "annotate.bind",
            "Bind the records made before a record named its image to the image `file` or `pid` names: each moves under that image, unless it already holds a record at that address.",
            Some(schema::v1::ANNOTATION),
            Origin::Builtin,
            Box::new(|args| {
                let target = match scope_for(args) {
                    Ok(s) => s,
                    Err((code, message)) => return err_pair(&code, message),
                };
                let Scope::Image(identity) = &target.scope else {
                    let why = match &target.scope {
                        Scope::Unidentified(why) => why.clone(),
                        _ => "a WebAssembly module keeps its own records, and none was made for it before modules were told apart".to_string(),
                    };
                    return err_pair("not-bindable", format!("unbound records are bound to a native image's file: {why}"));
                };
                match n0xis_project::annotate::bind_unbound(identity) {
                    Ok((bound, left)) => ok(schema::v1::ANNOTATION, json!({ "bound": bound, "left_unbound": left, "image": identity })),
                    Err(e) => err_pair("annotate-failed", format!("{e:#}")),
                }
            }),
        ));

        // --- selections ---------------------------------------------------

        reg.add(Capability::new(
            "selection.save",
            "Name an address range so later commands can refer to it.",
            Some(schema::v1::SELECTION),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                let start = match addr_of(args, "start") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let end = match addr_of(args, "end") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let label = args.get("label").and_then(|v| v.as_str()).map(str::to_string);
                match n0xis_project::selection::save(&name, start, end, label) {
                    Ok(rec) => ok(schema::v1::SELECTION, json!({ "op": "save", "selection": rec })),
                    Err(e) => err_pair("selection-save-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "selection.list",
            "Every named range in the project.",
            Some(schema::v1::SELECTION),
            Origin::Builtin,
            Box::new(|_args| match n0xis_project::selection::list() {
                Ok(items) => ok(schema::v1::SELECTION, json!({ "op": "list", "count": items.len(), "selections": items })),
                Err(e) => err_pair("selection-list-failed", e.to_string()),
            }),
        ));

        reg.add(Capability::new(
            "selection.show",
            "One named range.",
            Some(schema::v1::SELECTION),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                match n0xis_project::selection::get(name) {
                    Ok(rec) => ok(schema::v1::SELECTION, json!({ "op": "show", "selection": rec })),
                    Err(e) => err_pair("selection-not-found", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "selection.clear",
            "Forget a named range.",
            Some(schema::v1::SELECTION),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                match n0xis_project::selection::remove(&name) {
                    Ok(true) => ok(schema::v1::SELECTION, json!({ "op": "clear", "name": name, "removed": true })),
                    Ok(false) => err_pair("selection-not-found", format!("no selection named '{name}'")),
                    Err(e) => err_pair("selection-clear-failed", e.to_string()),
                }
            }),
        ));

        // --- dumps ----------------------------------------------------------

        reg.add(Capability::new(
            "dump.save",
            "Store a payload under `.n0x/dumps/<kind>/<name>`. Content comes from `content` (text) or `file`.",
            Some(schema::v1::DUMP),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("raw").to_string();
                // No stdin arm here on purpose: a capability is called with
                // arguments, not a pipe. The CLI still reads stdin and passes
                // the result in as `content`.
                let bytes: Vec<u8> = if let Some(c) = args.get("content").and_then(|v| v.as_str()) {
                    c.as_bytes().to_vec()
                } else if let Some(f) = args.get("file").and_then(|v| v.as_str()) {
                    match std::fs::read(f) {
                        Ok(b) => b,
                        Err(e) => return err_pair("read-failed", e.to_string()),
                    }
                } else {
                    return err_pair("missing-arg", "provide 'content' or 'file'");
                };
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                match n0xis_project::dump::save(&name, &kind, &bytes, force) {
                    Ok(saved) => ok(schema::v1::DUMP, json!({ "op": "save", "dump": saved })),
                    Err(e) => err_pair("dump-save-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "dump.list",
            "Stored dumps, optionally filtered by `kind`.",
            Some(schema::v1::DUMP),
            Origin::Builtin,
            Box::new(|args| {
                let kind = args.get("kind").and_then(|v| v.as_str());
                match n0xis_project::dump::list(kind) {
                    Ok(items) => ok(schema::v1::DUMP, json!({ "op": "list", "count": items.len(), "items": items })),
                    Err(e) => err_pair("dump-list-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "dump.show",
            "A dump's contents: text as-is, `raw`/`hex` kinds as a bounded hex preview (`preview` bytes).",
            Some(schema::v1::DUMP),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let kind = args.get("kind").and_then(|v| v.as_str());
                let preview = args.get("preview").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(256);
                match n0xis_project::dump::show(name, kind) {
                    Ok(content) => {
                        let binaryish = content.kind == "raw" || content.kind == "hex";
                        let text = if binaryish {
                            let n = preview.min(content.bytes.len());
                            content.bytes[..n].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
                        } else {
                            String::from_utf8_lossy(&content.bytes).into_owned()
                        };
                        ok(
                            schema::v1::DUMP,
                            json!({
                                "op": "show",
                                "name": name,
                                "kind": content.kind,
                                "bytes": content.bytes.len(),
                                "truncated": binaryish && preview < content.bytes.len(),
                                "content": text,
                            }),
                        )
                    }
                    Err(e) => err_pair("dump-not-found", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "dump.rm",
            "Delete a stored dump.",
            Some(schema::v1::DUMP),
            Origin::Builtin,
            Box::new(|args| {
                let name = match str_of(args, "name") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                let kind = args.get("kind").and_then(|v| v.as_str());
                match n0xis_project::dump::remove(&name, kind) {
                    Ok(removed) => ok(schema::v1::DUMP, json!({ "op": "rm", "name": name, "removed": removed })),
                    Err(e) => err_pair("dump-rm-failed", e.to_string()),
                }
            }),
        ));

        // --- .n0xt tables ---------------------------------------------------

        reg.add(Capability::new(
            "table.add",
            "Add (or overwrite, by name) a table entry with a fixed-address locator.",
            Some(schema::v1::TABLE),
            Origin::Builtin,
            Box::new(|args| {
                let table = match str_of(args, "table") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                let name = match str_of(args, "name") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                let va = match addr_of(args, "addr") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let value_type = match parse_table_type(args.get("type").and_then(|v| v.as_str()).unwrap_or("i32")) {
                    Ok(t) => t,
                    Err(e) => return err_pair("bad-type", e),
                };
                let entry = TableEntry {
                    name,
                    locator: TableLocator::Address { va },
                    value_type,
                    description: args.get("description").and_then(|v| v.as_str()).map(str::to_string),
                    hotkey: None,
                    groups: Vec::new(),
                    frozen: false,
                    freeze_value: None,
                    provenance: Default::default(),
                    verification: Default::default(),
                };
                match n0xis_project::table::add_entry(&table, entry) {
                    Ok(t) => match serde_json::to_value(t) {
                        Ok(v) => Response::success(schema::v1::TABLE, v).with_source(format!("table:{table}")),
                        Err(e) => err_pair("serialize", e.to_string()),
                    },
                    Err(e) => err_pair("table-add-failed", e.to_string()),
                }
            }),
        ));

        reg.add(Capability::new(
            "table.list",
            "Table names, or one table's entries when `table` is given.",
            Some(schema::v1::TABLE),
            Origin::Builtin,
            Box::new(|args| match args.get("table").and_then(|v| v.as_str()) {
                Some(name) => match n0xis_project::table::load(name) {
                    Ok(t) => ok(schema::v1::TABLE, t),
                    Err(e) => err_pair("table-not-found", e.to_string()),
                },
                None => match n0xis_project::table::list() {
                    Ok(names) => ok(schema::v1::TABLE, json!({ "tables": names })),
                    Err(e) => err_pair("table-list-failed", e.to_string()),
                },
            }),
        ));

        reg.add(Capability::new(
            "table.show",
            "One table, or one entry within it when `name` is given.",
            Some(schema::v1::TABLE),
            Origin::Builtin,
            Box::new(|args| {
                let table_name = match str_of(args, "table") {
                    Ok(v) => v,
                    Err(e) => return to_env(e),
                };
                let table = match n0xis_project::table::load(table_name) {
                    Ok(t) => t,
                    Err(e) => return err_pair("table-not-found", e.to_string()),
                };
                match args.get("name").and_then(|v| v.as_str()) {
                    Some(name) => match table.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name)) {
                        Some(entry) => ok(schema::v1::TABLE, entry),
                        None => err_pair("entry-not-found", format!("no entry named '{name}' in table '{table_name}'")),
                    },
                    None => ok(schema::v1::TABLE, table),
                }
            }),
        ));

        reg.add(Capability::new(
            "table.rm",
            "Remove one entry, or the whole table when `name` is omitted.",
            Some(schema::v1::TABLE),
            Origin::Builtin,
            Box::new(|args| {
                let table = match str_of(args, "table") {
                    Ok(v) => v.to_string(),
                    Err(e) => return to_env(e),
                };
                match args.get("name").and_then(|v| v.as_str()) {
                    Some(name) => match n0xis_project::table::remove_entry(&table, name) {
                        Ok(removed) => ok(schema::v1::TABLE, json!({ "removed": removed })),
                        Err(e) => err_pair("table-rm-failed", e.to_string()),
                    },
                    None => match n0xis_project::table::delete(&table) {
                        Ok(removed) => ok(schema::v1::TABLE, json!({ "removedTable": removed })),
                        Err(e) => err_pair("table-rm-failed", e.to_string()),
                    },
                }
            }),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Registry;

    #[test]
    fn project_ops_register_under_their_own_plugin() {
        let mut reg = Registry::new();
        reg.add_plugin(&ProjectOps);
        for name in ["annotate.set", "annotate.list", "selection.save", "dump.list", "table.list"] {
            assert!(reg.get(name).is_some(), "{name} should be registered");
        }
        // A project-op still reports its origin like any other capability.
        assert_eq!(reg.get("annotate.set").unwrap().origin, Origin::Builtin);
    }

    #[test]
    fn a_missing_required_argument_is_an_envelope_not_a_panic() {
        let mut reg = Registry::new();
        reg.add_plugin(&ProjectOps);
        let v = serde_json::to_value(reg.dispatch("annotate.set", &json!({}))).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "missing-arg");
    }
}
