// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **`disasm` prints a jump table in the code as a table.**
//!
//! `oracle/base_switch.S` holds the layout MSVC gives x86-64: the table of a `switch` in the
//! code, after its function. A listing printed its words as instructions, and the first of
//! the next function in the wrong step.
//!
//! Where each table's bytes are is `nm`'s answer, by the symbols the source puts around them;
//! what lies around them is `objdump`'s, started at each side of the table so that it reads
//! none of it. The two states a listing is made in are both asked: with no `xref` index, where
//! the function around the address is read, and with it.
//!
//! Behind the `oracle` feature: it needs `gcc`.

#![cfg(feature = "oracle")]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The functions of `base_switch.S` by the name of their tables' symbols.
const FUNCTIONS: [(&str, &str); 7] = [
    ("emu_base_switch_one", "one"),
    ("emu_base_switch_into_base", "into"),
    ("emu_base_switch_two", "two"),
    ("emu_base_switch_renamed", "renamed"),
    ("emu_base_switch_nested", "nested"),
    ("emu_base_switch_mid", "mid"),
    ("emu_base_switch_loop", "loop"),
];

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn read(tool: &str, args: &[&str], file: &Path) -> String {
    let out = Command::new(tool).args(args).arg(file).env("LC_ALL", "C").output().expect("the tool runs");
    assert!(out.status.success(), "{tool}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `(start, size)` of each function and the address of each table's symbols, from `nm`.
fn symbols(so: &Path) -> BTreeMap<String, (u64, u64)> {
    read("nm", &["-D", "--defined-only", "-S"], so)
        .lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let number = |w: &str| u64::from_str_radix(w, 16).ok();
            Some((words.last()?.to_string(), (number(words.first()?)?, if words.len() == 4 { number(words[1])? } else { 0 })))
        })
        .collect()
}

/// The addresses of the instructions of `[from, to)`, by `objdump`.
fn instructions(so: &Path, from: u64, to: u64) -> Vec<u64> {
    if from >= to {
        return Vec::new();
    }
    read("objdump", &["-d", "-w", &format!("--start-address={from:#x}"), &format!("--stop-address={to:#x}")], so)
        .lines()
        .filter_map(|l| {
            let (at, rest) = l.trim_start().split_once(':')?;
            rest.starts_with('\t').then(|| u64::from_str_radix(at, 16).ok())?
        })
        .collect()
}

fn command(dir: &Path, args: &[&str]) -> Value {
    let mut cmd = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
    let out = cmd.args(args).arg("--quiet").current_dir(dir).output().expect("the binary runs");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    assert_eq!(v["ok"], true, "{args:?}: {v}");
    v
}

fn hex(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap_or_else(|| panic!("an address: {v}")).trim_start_matches("0x"), 16).expect("hexadecimal")
}

/// Every row of `[from, to)`, each beginning where the one before ends.
fn rows(dir: &Path, so: &Path, from: u64, to: u64) -> (Vec<Value>, Value) {
    let count = (to - from).to_string();
    let v = command(dir, &["disasm", "--file", so.to_str().unwrap(), "--addr", &format!("{from:#x}"), "--count", &count]);
    let mut at = from;
    let mut data = 0;
    let all = v["data"]["insns"].as_array().expect("rows");
    for row in all {
        assert_eq!(hex(&row["va"]), at, "a row begins where the one before ends: {row}");
        at += row["len"].as_u64().unwrap();
        data += usize::from(row["kind"] == "data");
    }
    assert_eq!(v["data"]["count"], all.len() - data, "`count` is of instructions");
    (all.iter().filter(|r| hex(&r["va"]) < to).cloned().collect(), v["meta"]["note"].clone())
}

/// The library in a folder of the test's own, with a project in it.
fn built(of: &str) -> Option<(PathBuf, PathBuf)> {
    if !have("gcc") || !have("nm") || !have("objdump") {
        eprintln!("skip: needs gcc, nm and objdump — nothing was checked");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("n0xis-listed-tables-{of}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join(".n0x")).expect("a folder");
    let so = dir.join("base_switch.so");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle/base_switch.S");
    assert!(Command::new("gcc").args(["-shared", "-fPIC", "-o"]).arg(&so).arg(source).status().expect("gcc runs").success());
    Some((dir, so))
}

#[test]
fn a_table_in_the_code_is_listed_as_data() {
    let Some((dir, so)) = built("rows") else { return };
    let symbols = symbols(&so);
    let index = dir.join(".n0x/xref-index");
    let mut listed: Vec<Vec<Value>> = Vec::new();
    for with_index in [false, true] {
        if with_index {
            command(&dir, &["xref", "to", "--file", so.to_str().unwrap(), "--addr", &format!("{:#x}", symbols[FUNCTIONS[0].0].0)]);
        }
        assert_eq!(index.is_dir(), with_index, "a listing builds no index and leaves no folder for one");
        let mut of_state = Vec::new();
        for (name, table) in FUNCTIONS {
            let (from, size) = symbols[name];
            let to = from + size;
            let (table, end) = (symbols[&format!("emu_base_{table}_table")].0, symbols[&format!("emu_base_{table}_end")].0);
            assert!(from < table && table < end && end <= to, "{name}: the table is in the function");
            let (rows, note) = rows(&dir, &so, from, to);
            let (data, code): (Vec<&Value>, Vec<&Value>) = rows.iter().partition(|r| r["kind"] == "data");
            // Every byte of the table in one row of data, and nothing else in any.
            assert_eq!((hex(&data[0]["va"]), hex(&data[data.len() - 1]["va"]) + data[data.len() - 1]["len"].as_u64().unwrap()), (table, end), "{name}");
            assert_eq!(data.iter().map(|r| r["len"].as_u64().unwrap()).sum::<u64>(), end - table, "{name}");
            let around: Vec<u64> = instructions(&so, from, table).into_iter().chain(instructions(&so, end, to)).collect();
            assert_eq!(code.iter().map(|r| hex(&r["va"])).collect::<Vec<_>>(), around, "{name}: the instructions are objdump's");
            for row in data {
                // An entry leads into its function, and says so only with the value that takes it there.
                assert_eq!(row["target"].is_null(), row["table"]["first_value"].is_null() || row["mnemonic"] == "db", "{name}: {row}");
                assert!(row["target"].is_null() || around.contains(&hex(&row["target"])), "{name}: {row}");
                assert!(around.contains(&hex(&row["table"]["jump"])), "{name}: {row}");
            }
            assert!(!with_index || !note.as_str().unwrap_or_default().contains("is not built"), "{name}: {note}");
            of_state.extend(rows);
        }
        listed.push(of_state);
    }
    assert_eq!(listed[0], listed[1], "the same rows with the index and without");
    let _ = std::fs::remove_dir_all(&dir);
}

/// What lies past the function asked about is said not to be looked at, and with the index
/// there is nothing to say.
#[test]
fn a_listing_says_where_it_did_not_look() {
    let Some((dir, so)) = built("where") else { return };
    let symbols = symbols(&so);
    let (first, _) = symbols[FUNCTIONS[0].0];
    let (second, size) = symbols[FUNCTIONS[1].0];
    let (_, note) = rows(&dir, &so, first, second + size);
    assert!(
        note.as_str().unwrap_or_default().contains(&format!("from {second:#x} on a jump table in the code would be listed as instructions: only the function at {first:#x} was read for them, and the image's `xref` index")),
        "{note}"
    );
    command(&dir, &["xref", "to", "--file", so.to_str().unwrap(), "--addr", &format!("{first:#x}")]);
    let (rows, note) = rows(&dir, &so, first, second + size);
    assert!(!note.as_str().unwrap_or_default().contains("a jump table in the code would"), "{note}");
    let table = symbols["emu_base_into_table"].0;
    assert!(rows.iter().any(|r| hex(&r["va"]) == table && r["kind"] == "data"));
    let _ = std::fs::remove_dir_all(&dir);
}
