// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **Every reference row names the function its `from` is in** — on images
//! whose tables are written down beside them, so CI holds the answer without an
//! external tool.
//!
//! Before this, a row of `xref to`, `xref from` or `xref string` said where the
//! referencing instruction was and what it referenced, and a reader who wanted
//! to know *who* references a thing asked `why --addr` once per row. The row now
//! carries `in_function`, which is `why`'s own answer for `from`, cut to the
//! start and the name, or `none` with the reason.
//!
//! The truths, read with tools that are not this one when this was written:
//!
//! - `tests/fixtures/native_pe.dll`: `llvm-readobj --unwind` lists three
//!   `RuntimeFunction`s, `0x140001000..0x14000102A`, `0x14000102A..0x140001051`
//!   and `0x140001051..0x140001077`; `--coff-exports` one export, `entry` at RVA
//!   `0x1051` (image base `0x140000000`), so nothing the image's tables hold
//!   names the second, and it has the list's own name, `sub_14000102A`.
//!   `objdump -d` puts the calls to `0x140001000` at `0x140001035` and
//!   `0x140001040` (in the second function) and `0x140001067` (in `entry`), and
//!   `entry`'s call to `0x14000102A` at `0x140001059`.
//! - `tests/fixtures/strings_planted.so`: `nm -S` gives `n0x_pick` at `0x10e9`,
//!   `0x32` bytes; `objdump -d` its `lea rax, [rip+…]` of the GOT slot `0x3fc0` at
//!   `0x10f5`; `readelf -rW` that slot a `R_X86_64_GLOB_DAT` of `n0x_ascii`
//!   (`0x2050`), and the `.init_array` word at `0x3e18` a `R_X86_64_RELATIVE` of
//!   `0x10e0`. A word of data is in no function.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

mod support;

fn n0xis(args: &[&str], image: &Path) -> Value {
    // A project of its own: the function list the rows read is kept there.
    let dir = std::env::temp_dir().join(format!("n0xis_xref_in_function_{}_{}", std::process::id(), args.join("_").replace(['-', ' '], "")));
    std::fs::create_dir_all(dir.join(".n0x")).expect("project");
    let out = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")))
        .args(args)
        .args(["--quiet", "--file"])
        .arg(image)
        .current_dir(&dir)
        .output()
        .expect("run n0xis");
    let _ = std::fs::remove_dir_all(&dir);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("one JSON object ({e}): {}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(v["ok"], true, "{v}");
    v["data"].clone()
}

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(rel)
}

/// `from` → `in_function` of every row, each row checked to carry one: a row
/// the front end did not fill is `null`, which is refused here by name.
fn holders(rows: &[Value]) -> Vec<(String, Value)> {
    rows.iter()
        .map(|r| {
            let from = r["from"].as_str().unwrap_or_else(|| panic!("a row with no `from`: {r}")).to_string();
            let holder = r.get("in_function").cloned().unwrap_or(Value::Null);
            assert!(holder.is_object(), "the row from {from} does not say which function it is in: {r}");
            (from, holder)
        })
        .collect()
}

fn refs(data: &Value) -> Vec<(String, Value)> {
    holders(data["refs"].as_array().unwrap_or_else(|| panic!("no refs: {data}")))
}

#[test]
fn each_caller_of_a_function_is_named_with_its_start() {
    let data = n0xis(&["xref", "to", "--addr", "0x140001000"], &fixture("native_pe.dll"));
    let mid = json!({"found": {"start": "0x14000102a", "name": "sub_14000102A"}});
    let entry = json!({"found": {"start": "0x140001051", "name": "entry"}});
    assert_eq!(
        refs(&data),
        vec![("0x140001035".to_string(), mid.clone()), ("0x140001040".to_string(), mid), ("0x140001067".to_string(), entry)],
        "{data}"
    );
}

#[test]
fn what_an_instruction_references_names_the_function_it_is_in() {
    let data = n0xis(&["xref", "from", "--addr", "0x140001059"], &fixture("native_pe.dll"));
    assert_eq!(refs(&data), vec![("0x140001059".to_string(), json!({"found": {"start": "0x140001051", "name": "entry"}}))], "{data}");
}

#[test]
fn an_elf_function_is_named_by_its_symbol() {
    let data = n0xis(&["xref", "to", "--addr", "0x3fc0"], &fixture("strings_planted.so"));
    let rows = refs(&data);
    let code: Vec<&(String, Value)> = rows.iter().filter(|(from, _)| from == "0x10f5").collect();
    assert_eq!(code.len(), 1, "the `lea` at 0x10f5 is a reference to the slot: {data}");
    assert_eq!(code[0].1, json!({"found": {"start": "0x10e9", "name": "n0x_pick"}}), "{data}");
}

#[test]
fn a_word_of_data_is_in_no_function_and_says_why() {
    let data = n0xis(&["xref", "to", "--addr", "0x10e0"], &fixture("strings_planted.so"));
    let rows = refs(&data);
    let word: Vec<&(String, Value)> = rows.iter().filter(|(from, _)| from == "0x3e18").collect();
    assert_eq!(word.len(), 1, "the `.init_array` word is a reference: {data}");
    let why = word[0].1["none"]["why"].as_str().unwrap_or_else(|| panic!("not `none`: {}", word[0].1));
    assert!(why.contains("0x3e18"), "the reason is about the word's address: {why}");
}

#[test]
fn a_string_reference_names_its_function_or_says_why_not() {
    let data = n0xis(&["xref", "string", "--query", "n0xis-planted-ascii-7f3a"], &fixture("strings_planted.so"));
    let rows: Vec<Value> = data["hits"].as_array().unwrap_or_else(|| panic!("no hits: {data}")).iter().flat_map(|h| h["xrefs"].as_array().cloned().unwrap_or_default()).collect();
    let rows = holders(&rows);
    let slot: Vec<&(String, Value)> = rows.iter().filter(|(from, _)| from == "0x3fc0").collect();
    assert_eq!(slot.len(), 1, "the GOT slot holding the text is a reference: {data}");
    assert!(slot[0].1["none"]["why"].as_str().is_some_and(|w| w.contains("0x3fc0")), "a GOT slot is in no function: {}", slot[0].1);
}
