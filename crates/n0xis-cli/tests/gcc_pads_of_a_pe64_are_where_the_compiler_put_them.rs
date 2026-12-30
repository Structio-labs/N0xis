// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **Where an exception goes in a PE64 GCC built.** The handler of such a function is
//! `__gxx_personality_seh0`, and its data the call-site table an ELF keeps in
//! `.gcc_except_table`. `function eh` read the tables of MSVC's handlers alone and answered
//! `regions: []` for a function that catches, and the text of its `catch` read what the
//! call that threw had not returned.
//!
//! `fixtures/gcc_eh_pe64/build.sh` builds the image and records the ranges and pads as the
//! compiler wrote them: the labels of its assembly, at the addresses `nm` gives them.

use std::collections::BTreeSet;
use std::process::Command;

use serde_json::Value;

mod support;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gcc_eh_pe64");

fn run(args: &[&str]) -> Value {
    let image = format!("{DIR}/catcher.dll");
    let project = std::env::temp_dir().join(format!("n0xis-gcc-eh-{}-{}", std::process::id(), args.join("-")));
    std::fs::create_dir_all(project.join(".n0x")).expect("a project of its own");
    let mut command = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
    let out = command.args(args).args(["--file", &image, "--quiet"]).current_dir(&project).output().expect("run n0xis");
    let _ = std::fs::remove_dir_all(&project);
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("one JSON object from {args:?}: {e}"));
    assert_eq!(answer["ok"], true, "{args:?}: {answer}");
    answer["data"].clone()
}

/// The recorded lines, as words.
fn recorded() -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(format!("{DIR}/ranges.txt")).expect("the recording");
    let lines: Vec<Vec<String>> = text.lines().filter(|l| !l.starts_with('#')).map(|l| l.split(' ').map(str::to_string).collect()).collect();
    assert!(lines.iter().any(|l| l[3] == "-") && lines.iter().filter(|l| l[3] != "-").count() >= 3, "{lines:?}");
    lines
}

#[test]
fn function_eh_lists_the_ranges_and_pads_gcc_wrote_into_a_pe64() {
    let want: BTreeSet<Vec<String>> = recorded().into_iter().filter(|l| l[3] != "-").map(|l| l[1..].to_vec()).collect();
    let data = run(&["function", "eh"]);
    let regions = data["functions"].as_array().expect("functions").iter().flat_map(|f| f["regions"].as_array().expect("regions"));
    let word = |r: &Value, key: &str| r[key].as_str().expect("an address").to_string();
    let got: BTreeSet<Vec<String>> = regions.map(|r| vec![word(r, "try_start"), word(r, "try_end"), word(r, "landing_pad")]).collect();
    assert_eq!(got, want);
}

/// The pad of `catches` begins with `mov rcx, rax` and hands that to the rest of the catch:
/// the exception, not what the call that threw never returned.
#[test]
fn a_catch_of_gccs_on_windows_is_given_the_exception() {
    let discovered = run(&["function", "discover"]);
    let catches = discovered["functions"].as_array().expect("functions").iter().find(|f| f["name"] == "catches");
    let address = catches.expect("an exported function")["va"].as_str().expect("an address");
    let data = run(&["decomp", "pseudo", "--addr", address]);
    let text = data["pseudo"].as_array().expect("lines").iter().map(|l| l.as_str().expect("a line")).collect::<Vec<_>>().join("\n");
    let (_, pad) = text.split_once("exception landing pad").unwrap_or_else(|| panic!("no pad in\n{text}"));
    // Read in two places, it has a name, and each is given that.
    let object = pad.lines().find_map(|l| l.trim().strip_suffix(" = __exception_object();")).unwrap_or("__exception_object()");
    assert!(pad.contains(&format!("({object}")), "{text}");
}
