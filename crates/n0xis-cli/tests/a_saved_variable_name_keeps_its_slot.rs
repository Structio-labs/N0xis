// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **A variable name or type the user saved stays on the variable it was saved
//! for, across a change of the names the decompiler synthesizes.**
//!
//! A stack local's annotation is stored under the local's synthesized name. That
//! name was `local_<hex>` of the offset's magnitude, so `rsp + 8` and `rsp - 8`
//! were both `local_8`; it is now signed (`local_8` / `local_neg_8`). Read by the
//! current naming, a `local_8` saved for the `-8` slot attached to the `+8` slot
//! of any function that has one — a different variable, silently — and to
//! nothing in one that has only `-8`.
//!
//! The image is `fixtures/stack_slots.so`, built from `fixtures/stack_slots.s`:
//! four functions whose whole bodies are the stack loads that define their
//! slots, at addresses read with `nm`. The saved annotations are
//! `fixtures/stack_slots_v1_annotations.json`, **written by the build before the
//! version field existed** (`annotate var/vartype` with no image, so nothing
//! checked the key): it pins the format an existing project has on disk.
//!
//! The name then changed again, from the offset as written to the slot's distance from
//! one origin. `fixtures/slot_names.so` and `fixtures/slot_names_v2_annotations.json`,
//! written by the released 0.3.9, are the same for that change.
//!
//! A word over the return address that is only read is a parameter now, `arg6` for `rsp + 8`
//! and `arg7` for the next, and what was saved for the slot under it is on the parameter.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

mod support;

/// `both_slots`: `rsp + 8` and `rsp - 8`.
const BOTH: &str = "0x1000";
/// `below_only`: `rsp - 8`.
const BELOW: &str = "0x100b";
/// `above_only`: `rsp + 8`.
const ABOVE: &str = "0x1011";
/// `other_slot`: `rsp + 0x10`, neither slot the earlier `local_8` named.
const OTHER: &str = "0x1017";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn image() -> String {
    fixture("stack_slots.so").to_str().expect("utf-8 path").to_string()
}

/// One envelope, or — when the binary printed none, as an older build does for
/// a flag it does not know — an object saying so, so the failure lands on the
/// caller's assertion and not inside this helper.
fn envelope(out: &std::process::Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        serde_json::json!({
            "unparsed": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
    })
}

/// A temp folder with its own `.n0x/` — without one the engine writes to the
/// user's global project — holding the given annotations file, if any.
struct Project {
    dir: PathBuf,
}

impl Project {
    fn new(tag: &str, annotations: Option<&Path>) -> Self {
        let dir = std::env::temp_dir().join(format!("n0xis-var-slot-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".n0x")).expect("temp project");
        if let Some(src) = annotations {
            std::fs::copy(src, dir.join(".n0x/annotations.json")).expect("plant annotations");
        }
        Project { dir }
    }

    /// The fixture's records, bound to the image: written before a record
    /// named its image, they apply to none until `annotate bind` says which.
    fn with_v1_annotations(tag: &str) -> Self {
        let p = Project::new(tag, Some(&fixture("stack_slots_v1_annotations.json")));
        let bound = p.run(&["annotate", "bind", "--file", &image()]);
        assert_eq!(bound["data"]["bound"], 4, "{bound}");
        p
    }

    fn run(&self, args: &[&str]) -> Value {
        let out = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")))
            .current_dir(&self.dir)
            .args(args)
            .arg("--quiet")
            .output()
            .expect("run n0xis");
        envelope(&out)
    }

    fn decomp(&self, addr: &str) -> Value {
        self.run(&["decomp", "pseudo", "--file", &image(), "--addr", addr])
    }

    /// The image's records as they are on disk: its one map in the store of
    /// every image's.
    fn stored(&self) -> Value {
        let raw = std::fs::read_to_string(self.dir.join(".n0x/annotations-images.json")).expect("annotations-images.json");
        let all: Value = serde_json::from_str(&raw).expect("annotations-images.json is JSON");
        let images = all.as_object().expect("a map by image");
        assert_eq!(images.len(), 1, "one image annotated: {all}");
        images.values().next().unwrap().clone()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pseudo(decomp: &Value) -> String {
    decomp["data"]["pseudo"].as_array().map(|l| l.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")).unwrap_or_default()
}

fn note(answer: &Value) -> &str {
    answer["meta"]["note"].as_str().unwrap_or("")
}

/// The `-8` slot is the only one `local_8` can have meant here: it takes the
/// saved name and the saved type, and the answer says where they came from.
/// The current naming read `local_8` as `+8`, which this function does not
/// have, and applied neither.
#[test]
fn an_earlier_key_lands_on_the_one_slot_below() {
    let p = Project::with_v1_annotations("below");
    let d = p.decomp(BELOW);
    assert_eq!(d["ok"], true, "{d}");
    let text = pseudo(&d);
    assert!(text.contains("int64_t planted_below;"), "the -8 slot takes the name and the type saved as `local_8`:\n{text}");
    assert!(!text.contains("local_neg_8"), "{text}");
    assert!(note(&d).contains("planted_below") && note(&d).contains("applied there"), "{d}");
}

/// The `+8` slot is the only one here: it takes the saved name.
#[test]
fn an_earlier_key_lands_on_the_one_slot_above() {
    let p = Project::with_v1_annotations("above");
    let d = p.decomp(ABOVE);
    assert_eq!(d["ok"], true, "{d}");
    let text = pseudo(&d);
    assert!(text.contains("planted_above"), "the +8 slot takes the name saved as `local_8`:\n{text}");
}

/// Both slots exist: `local_8` may have meant either, so it is applied to
/// neither, and every answer that shows the function's annotations says so,
/// naming the key and both slots. The current naming put it on `+8`.
#[test]
fn an_earlier_key_with_both_slots_present_lands_on_neither_and_says_so() {
    let p = Project::with_v1_annotations("both");
    let d = p.decomp(BOTH);
    assert_eq!(d["ok"], true, "{d}");
    let text = pseudo(&d);
    assert!(!text.contains("planted_both"), "applied to a slot it may not have meant:\n{text}");
    assert!(text.contains("arg6") && text.contains("local_neg_8"), "{text}");
    let says_so = |n: &str| n.contains("planted_both") && n.contains("`arg6`") && n.contains("`local_neg_8`");
    assert!(says_so(note(&d)), "the decompile names the key and both slots: {d}");

    let shown = p.run(&["annotate", "show", "--addr", BOTH, "--file", &image()]);
    assert!(says_so(note(&shown)), "`annotate show` with the image names the key and both slots: {shown}");

    // A `serve` session supplies its own image to `annotate show`.
    let mut session = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")))
        .current_dir(&p.dir)
        .args(["serve", "--quiet", "--file", &image()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    {
        use std::io::Write;
        let mut stdin = session.stdin.take().expect("stdin");
        writeln!(stdin, "annotate show --addr {BOTH}").expect("write line");
        writeln!(stdin).expect("a blank line ends the session");
    }
    let out = session.wait_with_output().expect("serve");
    let answer: Value = String::from_utf8_lossy(&out.stdout).lines().nth(1).and_then(|l| serde_json::from_str(l).ok()).unwrap_or(Value::Null);
    assert!(says_so(note(&answer)), "a session's `annotate show` places against the session's image: {answer}");

    // With no image there is no image whose record it is: refused, naming the
    // ways to name one. It answered from the map every image shared.
    let unchecked = p.run(&["annotate", "show", "--addr", BOTH]);
    assert_eq!(unchecked["error"]["code"], "no-image", "{unchecked}");
    assert!(unchecked["error"]["message"].as_str().is_some_and(|n| n.contains("--file") && n.contains("--pid")), "{unchecked}");
}

/// Neither slot exists: applied nowhere, as before, and the answer says so.
#[test]
fn an_earlier_key_with_neither_slot_present_lands_nowhere() {
    let p = Project::with_v1_annotations("neither");
    let d = p.decomp(OTHER);
    assert_eq!(d["ok"], true, "{d}");
    let text = pseudo(&d);
    assert!(text.contains("arg7") && !text.contains("planted_none"), "{text}");
    assert!(note(&d).contains("planted_none") && note(&d).contains("none of them"), "{d}");
}

/// A write to a version-1 record moves every key that lands on one slot to
/// that slot's current name, keeps the value, records the move, and makes the
/// record version 3. The rest of the file is rewritten as version 3 too, each
/// earlier key set aside with its value.
#[test]
fn a_write_moves_a_version_1_record_onto_the_current_naming() {
    let p = Project::with_v1_annotations("migrate");
    let w = p.run(&["annotate", "vartype", "--file", &image(), "--addr", BELOW, "--var", "local_neg_8", "--value", "char *"]);
    assert_eq!(w["ok"], true, "{w}");

    let rec = &p.stored()[BELOW];
    assert_eq!(rec["var_names"], serde_json::json!({ "local_neg_8": "planted_below" }), "the name moved to the slot it meant: {rec}");
    assert_eq!(rec["var_types"], serde_json::json!({ "local_neg_8": "char *" }), "{rec}");
    assert_eq!(rec["var_key_version"], 3, "{rec}");
    let moved = rec["history"].as_array().into_iter().flatten().any(|h| h["field"] == "var-key" && h["old"] == "local_8" && h["new"] == "local_neg_8");
    assert!(moved, "the move is in the record's history: {rec}");
    let stored = p.stored();
    for (untouched, value) in [(BOTH, "planted_both"), (ABOVE, "planted_above"), (OTHER, "planted_none")] {
        let rec = &stored[untouched];
        assert_eq!(rec["var_key_version"], 3, "{rec}");
        assert_eq!(rec["earlier_var_names"]["local_8"], value, "kept aside, never read as a current key: {rec}");
        assert!(rec.get("var_names").is_none(), "{rec}");
    }

    let text = pseudo(&p.decomp(BELOW));
    assert!(text.contains("char * planted_below;"), "{text}");
}

/// A write elsewhere in a function whose earlier key is ambiguous never drops
/// that key's value and never lets it land on a slot: it stays, with the note.
#[test]
fn a_write_keeps_an_ambiguous_earlier_key_and_its_note() {
    let p = Project::with_v1_annotations("keep");
    let w = p.run(&["annotate", "var", "--file", &image(), "--addr", BOTH, "--var", "local_neg_8", "--value", "fresh_below"]);
    assert_eq!(w["ok"], true, "{w}");
    assert_eq!(p.stored()[BOTH]["earlier_var_names"]["local_8"], "planted_both", "the user's value is kept");
    assert!(note(&w).contains("planted_both"), "the write's answer names what is still not applied: {w}");

    let d = p.decomp(BOTH);
    let text = pseudo(&d);
    assert!(text.contains("fresh_below") && !text.contains("planted_both"), "{text}");
    assert!(note(&d).contains("planted_both"), "{d}");
}

/// A write to the very name an ambiguous earlier key has lands on the current
/// variable of that name and never overwrites the earlier value: both stay.
#[test]
fn an_ambiguous_earlier_key_survives_a_write_to_the_same_name() {
    let p = Project::with_v1_annotations("same");
    let w = p.run(&["annotate", "var", "--file", &image(), "--addr", BOTH, "--var", "arg6", "--value", "fresh_above"]);
    assert_eq!(w["ok"], true, "{w}");
    let rec = &p.stored()[BOTH];
    assert_eq!(rec["var_names"]["arg6"], "fresh_above", "{rec}");
    assert_eq!(rec["earlier_var_names"]["local_8"], "planted_both", "{rec}");

    let d = p.decomp(BOTH);
    let text = pseudo(&d);
    assert!(text.contains("fresh_above") && text.contains("local_neg_8") && !text.contains("planted_both"), "{text}");
    assert!(note(&d).contains("planted_both"), "{d}");
}

/// With no image a write is refused, and the earlier key stays aside (it was
/// written, settling nothing); the next write that names the image — whose
/// function has one of the two slots — settles it there.
#[test]
fn a_later_write_settles_an_earlier_key_once_the_image_disambiguates() {
    let p = Project::with_v1_annotations("settle");
    let blind = p.run(&["annotate", "vartype", "--addr", BELOW, "--var", "@return", "--value", "int"]);
    assert_eq!(blind["error"]["code"], "no-image", "{blind}");
    assert_eq!(p.stored()[BELOW]["earlier_var_names"]["local_8"], "planted_below", "nothing to settle it against");

    let seen = p.run(&["annotate", "vartype", "--file", &image(), "--addr", BELOW, "--var", "@return", "--value", "long"]);
    assert_eq!(seen["ok"], true, "{seen}");
    let rec = &p.stored()[BELOW];
    assert_eq!(rec["var_names"], serde_json::json!({ "local_neg_8": "planted_below" }), "{rec}");
    assert!(rec.get("earlier_var_names").is_none(), "{rec}");
}

/// A key written now is exact: `arg6` is the `+8` slot, though the function
/// has `-8` as well.
#[test]
fn a_key_written_now_is_exact() {
    let p = Project::new("v2", None);
    let w = p.run(&["annotate", "var", "--file", &image(), "--addr", BOTH, "--var", "arg6", "--value", "written_now"]);
    assert_eq!(w["ok"], true, "{w}");
    assert_eq!(p.stored()[BOTH]["var_key_version"], 3, "a record written now is version 3");

    let d = p.decomp(BOTH);
    let text = pseudo(&d);
    assert!(text.contains("written_now") && text.contains("local_neg_8"), "`arg6` is +8 exactly:\n{text}");
    assert!(!note(&d).contains("written_now"), "{d}");
}

/// `two_places` of `fixtures/slot_names.so`: gcc's, with `rsp` 16 bytes lower once two
/// arguments are pushed. By its instructions `late` is at `rsp+8` before that, and the
/// pushed `7` is at the `rsp+8` slot of the numbering of now.
const TWO_PLACES: &str = "0x1030";
/// `one_place` of the same: `given` is at `rsp+8` throughout.
const ONE_PLACE: &str = "0x10a4";

/// A project with the records the released 0.3.9 wrote for that image, bound to it:
/// `local_8` of `two_places` is `late`, an `unsigned long`, `rdi` is `n`, and `local_8`
/// of `one_place` is `given`.
fn with_v2_annotations(tag: &str) -> (Project, String) {
    let file = fixture("slot_names.so").to_str().expect("utf-8 path").to_string();
    let p = Project::new(tag, Some(&fixture("slot_names_v2_annotations.json")));
    let bound = p.run(&["annotate", "bind", "--file", &file]);
    assert_eq!(bound["data"]["bound"], 2, "{bound}");
    (p, file)
}

/// A slot's name was the offset its address was written with, and is now its distance
/// from one origin. `local_8`, which the user called `late`, is now the name of the
/// slot an argument is pushed to: read as a current key it printed `late = 0x7;`. It is
/// applied to nothing, and the answers list it; what names no slot is applied.
#[test]
fn a_name_of_a_slot_as_written_is_not_shown_on_the_slot_named_so_now() {
    let (p, file) = with_v2_annotations("as-written");
    let d = p.run(&["decomp", "pseudo", "--file", &file, "--addr", TWO_PLACES]);
    let text = pseudo(&d);
    assert!(text.contains("local_8 = 0x7;"), "the pushed argument is the slot called `local_8` now:\n{text}");
    assert!(!text.contains("late") && !text.contains("unsigned long"), "the user's word is on a slot it was not saved for:\n{text}");
    assert!(text.contains("two_places(uint64_t n)"), "a parameter's name says no slot, and stays:\n{text}");
    let listed = |answer: &Value| -> Vec<(String, String, String, String)> {
        let of = |w: &Value, k: &str| w[k].as_str().unwrap_or_default().to_string();
        answer["data"]["waiting_vars"].as_array().into_iter().flatten().map(|w| (of(w, "field"), of(w, "key"), of(w, "value"), of(w, "why"))).collect()
    };
    let waiting = |field: &str, value: &str| (field.to_string(), "local_8".to_string(), value.to_string(), "slots-renamed".to_string());
    let both = vec![waiting("name", "late"), waiting("type", "unsigned long")];
    assert_eq!(listed(&d), both, "{d}");
    assert!(note(&d).contains("`local_8` = `late`") && note(&d).contains("set it again on the slot it belongs to"), "{d}");
    let shown = p.run(&["annotate", "show", "--addr", TWO_PLACES, "--file", &file]);
    assert_eq!(listed(&shown), both, "{shown}");

    // The slot `late` belongs to, by the instructions: 0x10 above the pushed one.
    let set = p.run(&["annotate", "var", "--file", &file, "--addr", TWO_PLACES, "--var", "local_18", "--value", "late"]);
    assert_eq!(listed(&set), vec![waiting("type", "unsigned long")], "set again, it waits no longer: {set}");
    let rec = &p.stored()[TWO_PLACES];
    assert_eq!(rec["var_names"], serde_json::json!({ "local_18": "late", "rdi": "n" }), "{rec}");
    assert!(rec.get("version_2_var_names").is_none(), "{rec}");
    assert_eq!(rec["version_2_var_types"]["local_8"], "unsigned long", "{rec}");
    let text = pseudo(&p.run(&["decomp", "pseudo", "--file", &file, "--addr", TWO_PLACES]));
    assert!(text.contains("fill(&late)") && text.contains("local_8 = 0x7;"), "{text}");
}

/// Where one place of the stack pointer addresses every slot, the offset as written is
/// the distance from the origin: the name is applied where it was saved, with nothing
/// to say of it.
#[test]
fn a_name_of_a_slot_as_written_stays_where_the_slots_kept_their_names() {
    let (p, file) = with_v2_annotations("kept");
    let d = p.run(&["decomp", "pseudo", "--file", &file, "--addr", ONE_PLACE]);
    let text = pseudo(&d);
    assert!(text.contains("given = rax.1;") && !text.contains("local_8"), "{text}");
    assert!(d["data"].get("waiting_vars").is_none() && !note(&d).contains("given"), "{d}");
    let w = p.run(&["annotate", "var", "--file", &file, "--addr", ONE_PLACE, "--var", "local_0", "--value", "late"]);
    assert_eq!(w["ok"], true, "{w}");
    assert_eq!(p.stored()[ONE_PLACE]["var_names"], serde_json::json!({ "local_0": "late", "local_8": "given" }));
}

/// The file an existing project has — no version field anywhere — loads, every
/// saved value reads back, and reading it never rewrites it.
#[test]
fn a_file_without_the_version_field_still_loads() {
    let raw = std::fs::read_to_string(fixture("stack_slots_v1_annotations.json")).expect("fixture");
    assert!(!raw.contains("var_key_version"), "the fixture is the format from before the field");

    // Records from before a record named its image are unbound: listed as
    // such, applied to no image, and bound when asked.
    let p = Project::new("load", Some(&fixture("stack_slots_v1_annotations.json")));
    let before = p.run(&["annotate", "list", "--file", &image()]);
    assert_eq!((before["data"]["count"].clone(), before["data"]["unbound"]["count"].clone()), (0.into(), 4.into()), "{before}");
    assert_eq!(before["data"]["unbound"]["applied"], false, "{before}");
    assert!(before["data"]["unbound"]["bind"].as_str().unwrap().contains("annotate bind --file"), "{before}");
    assert_eq!(p.run(&["annotate", "bind", "--file", &image()])["data"]["bound"], 4);
    let list = p.run(&["annotate", "list", "--file", &image()]);
    assert_eq!(list["ok"], true, "{list}");
    assert_eq!(list["data"]["count"], 4, "{list}");
    assert!(list["data"].get("unbound").is_none(), "{list}");
    let bound = std::fs::read_to_string(p.dir.join(".n0x/annotations-images.json")).expect("annotations-images.json");
    let shown = p.run(&["annotate", "show", "--addr", BELOW, "--file", &image()]);
    assert_eq!(shown["ok"], true, "{shown}");
    assert_eq!(shown["data"]["earlier_var_names"]["local_8"], "planted_below", "{shown}");
    assert_eq!(shown["data"]["earlier_var_types"]["local_8"], "int64_t", "{shown}");
    for addr in [BOTH, BELOW, ABOVE, OTHER] {
        assert_eq!(p.decomp(addr)["ok"], true);
    }
    // Reading writes nothing: the bound records keep their bytes.
    let after = std::fs::read_to_string(p.dir.join(".n0x/annotations-images.json")).expect("annotations-images.json");
    assert_eq!(after, bound, "nobody wrote, so the file keeps its bytes");
}

/// A store this build cannot read — here, a record of a version it does not
/// know — is said, never swallowed: a decompile still renders and names the
/// error, `annotate show` and `list` answer with it, and every write refuses,
/// so the record it cannot read is never written over.
#[test]
fn an_unreadable_store_is_said_and_never_overwritten() {
    let p = Project::new("unreadable", None);
    // Under the image's identity: FNV-1a 64 of its file, by its published
    // constants.
    let bytes = std::fs::read(image()).expect("image");
    let digest = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
    let store = format!(
        r#"{{ "fnv1a64:{digest:016x}": {{ "{BOTH}": {{ "va": "{BOTH}", "var_names": {{ "local_8": "from_a_newer_build" }}, "var_key_version": 99 }} }} }}"#
    );
    let path = p.dir.join(".n0x/annotations-images.json");
    std::fs::write(&path, &store).expect("plant");

    let d = p.decomp(ABOVE);
    assert_eq!(d["ok"], true, "the decompile still renders: {d}");
    assert!(note(&d).contains("annotations could not be read") && note(&d).contains("99"), "{d}");

    let file = image();
    let shown = p.run(&["annotate", "show", "--addr", BOTH, "--file", &file]);
    assert_eq!(shown["ok"], false, "{shown}");
    assert!(shown["error"]["message"].as_str().is_some_and(|m| m.contains("99")), "{shown}");
    assert_eq!(p.run(&["annotate", "list", "--file", &file])["ok"], false);

    for write in [
        vec!["annotate", "comment", "--addr", ABOVE, "--value", "x", "--file", &file],
        vec!["annotate", "var", "--addr", ABOVE, "--var", "local_8", "--value", "x", "--file", &file],
        vec!["annotate", "bookmark", "--addr", ABOVE, "--file", &file],
    ] {
        assert_eq!(p.run(&write)["ok"], false, "{write:?}");
    }
    assert_eq!(std::fs::read_to_string(&path).expect("store"), store, "the record it cannot read is untouched");
}
