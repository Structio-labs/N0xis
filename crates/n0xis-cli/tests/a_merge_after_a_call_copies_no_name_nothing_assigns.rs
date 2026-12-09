// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **Where switch cases that call meet, no line copies a name nothing assigns.**
//!
//! A call leaves the registers the convention lets a callee change holding
//! nothing, and the lift says so with a marker the text hides. Where a case that
//! called meets one that did not, leaving SSA made a copy along every path into
//! the meeting, the calling ones included: `rsi.4 = rsi.1;` out of the marker's
//! version, which no printed line assigns, and `rdx.7 = rdx.0;` out of the value a
//! register the signature does not take came in with. A reader is told a value
//! moves where none exists. On one image's input-polling function the default
//! style printed 73 such copies, from 55 names, once its label-relative table was
//! read and its cases came to merge.
//!
//! The target is `oracle/switch_call_merge.S`. `objdump` says what holds: the
//! cases that call go straight from the call to the meeting, writing neither
//! register, and the sink's first argument is the function's second parameter.
//!
//! Behind the `oracle` feature: it needs `gcc` and `objdump`.

#![cfg(feature = "oracle")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

mod support;

/// What a register preserved by the System V convention holds on entry is the
/// caller's, and a function saving it reads it: a read the text may show.
const PRESERVED: [&str; 6] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];

fn n0xis_exe() -> PathBuf {
    let mut p = std::env::current_exe().expect("test exe");
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join(if cfg!(windows) { "n0xis.exe" } else { "n0xis" })
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// `objdump -d` of `switch_call_merge`, one `(mnemonic, operands)` per line.
fn disassemble(binary: &Path) -> Vec<(String, String)> {
    let out = Command::new("objdump").env("LC_ALL", "C").args(["-d", "--no-show-raw-insn"]).arg(binary).output().expect("objdump");
    let text = String::from_utf8_lossy(&out.stdout);
    let body = text.split("<switch_call_merge>:\n").nth(1).expect("objdump: no switch_call_merge");
    body.lines()
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let rest = l.split_once(':')?.1.trim();
            let (m, ops) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            Some((m.to_string(), ops.trim().to_string()))
        })
        .collect()
}

/// The versioned names (`rsi.4`) in a piece of printed text, each with whether
/// the engine marked it as the caller's leftover right before it.
fn names(text: &str) -> Vec<(String, bool)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let starts = (b[i].is_ascii_alphabetic() || b[i] == b'_') && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'.'));
        if !starts {
            i += 1;
            continue;
        }
        let from = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push((text[from..i].to_string(), text[..from].ends_with("/*from caller*/")));
        }
    }
    out
}

#[test]
fn no_line_copies_or_reads_a_name_no_line_assigns() {
    if !have("gcc") || !have("objdump") {
        eprintln!("skip: needs gcc and objdump — nothing was checked");
        return;
    }
    let dir = std::env::temp_dir().join(format!("n0xis-switch-call-merge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".n0x")).expect(".n0x");
    let so = dir.join("switch_call_merge.so");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle/switch_call_merge.S");
    let built = Command::new("gcc").args(["-shared", "-fPIC", "-o"]).arg(&so).arg(&src).status().expect("gcc runs");
    assert!(built.success(), "gcc could not assemble oracle/switch_call_merge.S");

    // What the bytes say: each case that calls goes from the call straight to the
    // meeting, so `rsi` and `rdx` hold there what the callee left; and the sink's
    // first argument is the second parameter, kept in `rbx` across the cases.
    let insns = disassemble(&so);
    for callee in ["ext_first", "ext_second"] {
        let at = insns.iter().position(|(m, o)| m.starts_with("call") && o.contains(&format!("<{callee}@plt>"))).unwrap_or_else(|| panic!("objdump: no call to {callee}"));
        assert!(insns[at + 1].0.starts_with("jmp"), "the case calling {callee} writes before the meeting: {:?}", insns[at + 1]);
    }
    assert!(insns.iter().any(|(m, o)| m == "mov" && o == "%rsi,%rbx"), "objdump: the second parameter is not kept in rbx");
    let sink = insns.iter().position(|(m, o)| m.starts_with("call") && o.contains("<ext_sink@plt>")).expect("objdump: no call to ext_sink");
    assert_eq!(insns[sink - 1], ("mov".to_string(), "%rbx,%rdi".to_string()), "objdump: the sink's first argument");

    let start = Command::new("nm").args(["-D", "--defined-only"]).arg(&so).env("LC_ALL", "C").output().expect("nm");
    let start = String::from_utf8_lossy(&start.stdout)
        .lines()
        .find_map(|l| l.ends_with(" switch_call_merge").then(|| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())?)
        .expect("nm: switch_call_merge");
    let out = support::isolated(Command::new(n0xis_exe()))
        .current_dir(&dir)
        .args(["decomp", "pseudo", "--file", so.to_str().unwrap(), "--addr", &format!("{start:#x}"), "--quiet"])
        .output()
        .expect("run n0xis");
    let _ = std::fs::remove_dir_all(&dir);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not one JSON object ({e}): {}", String::from_utf8_lossy(&out.stdout)));
    let pseudo: Vec<String> = v["data"]["pseudo"].as_array().unwrap_or_else(|| panic!("{v}")).iter().map(|l| l.as_str().unwrap_or_default().to_string()).collect();
    let body = pseudo.join("\n");

    // The shape this is about, or the check proves nothing: the table was read,
    // and the cases that call are printed as cases.
    assert!(body.contains("switch (") && body.contains("ext_first(") && body.contains("ext_second("), "the switch and its calling cases:\n{body}");

    let assigned: BTreeSet<String> = pseudo[1..]
        .iter()
        .filter_map(|l| l.trim().split_once(" = ").map(|(d, _)| d.to_string()))
        .filter(|d| names(d).len() == 1 && names(d)[0].0 == *d)
        .collect();
    let mut nowhere = Vec::new();
    for line in &pseudo[1..] {
        let read = line.trim().split_once(" = ").map_or(line.trim(), |(d, v)| if assigned.contains(d) { v } else { line.trim() });
        for (name, marked) in names(read) {
            let entry = name.strip_suffix(".0");
            let said = marked || entry.is_some_and(|r| PRESERVED.contains(&r));
            if !assigned.contains(&name) && !said {
                nowhere.push(format!("`{name}` in `{}`", line.trim()));
            }
        }
    }
    assert!(nowhere.is_empty(), "{} reads of a name no line assigns:\n{}\n\n{body}", nowhere.len(), nowhere.join("\n"));

    // And the value that is there is still said: the sink's first argument is the
    // second parameter, which the signature names `rsi`.
    let call = pseudo.iter().find(|l| l.contains("ext_sink(")).unwrap_or_else(|| panic!("no call to the sink:\n{body}"));
    let first = call.split("ext_sink(").nth(1).and_then(|a| a.split([',', ')']).next()).map(str::trim);
    assert_eq!(first, Some("rsi"), "the sink's first argument, printed: {call}");
}
