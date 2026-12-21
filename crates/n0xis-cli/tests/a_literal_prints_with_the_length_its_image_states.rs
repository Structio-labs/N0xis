// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **On an image rustc built, the decompiler prints a literal as exactly the text
//! its length states, and as its address where none is stated.** A `&str` has no
//! terminator, so its literals sit back to back: read to the next NUL, one ran
//! on into the others. The length is the image's ([`n0xis_core::LiteralRefs`]),
//! the one reading `strings` cuts its runs by.
//!
//! Rung 1: `tests/fixtures/literals/lengths.rs`, compiled here with `-O`, holds
//! each literal in a function of its own, the code stating its length as a call's
//! next argument, as a slot beside the pointer and as a returned pair; one beside
//! a prefix of it; one whose `eprintln!` hands over `(ptr, 2n+1)`; one under two
//! lengths and one under none. What is true is the source; where a literal
//! sits is read from the file with `goblin`, not asked of the tool.
//!
//! A local instrument behind `oracle`: what rustc emits depends on its version.

#![cfg(feature = "oracle")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

mod support;

/// Every literal of the fixture, as C prints it.
const SOURCE: &[&str] = &[
    "LENFIX_PRINTED_LINE\\n",
    "LENFIX_CALL",
    "LENFIX_CALL_LONGER",
    "LENFIX_CALL_THIRD_OF_THEM",
    "LENFIX_SLOT",
    "LENFIX_SLOT_SECOND",
    "LENFIX_RETURNED",
    "LENFIX_RETURNED_TOO",
    "LENFIX_TWO_LENGTHS",
    "LENFIX_UNSTATED",
    "LENFIX_PANICKED",
    "LENFIX_EXPECTED_TEXT",
];

/// Each function, and the literals that must print in it. One handed over as
/// `(ptr, 2n+1)`, and one returned or panicked with, may print or stay an
/// address; no literal may print as anything but its text.
const MUST_PRINT: &[(&str, &[&str])] = &[
    ("call_pair", &["LENFIX_CALL", "LENFIX_CALL_LONGER", "LENFIX_CALL_THIRD_OF_THEM"]),
    ("store_pair", &["LENFIX_SLOT", "LENFIX_SLOT_SECOND"]),
    ("returned", &[]),
    ("sink_str", &[]),
    ("expected", &["LENFIX_EXPECTED_TEXT"]),
    ("panicked", &[]),
    ("printed", &[]),
];

/// Each function whose literal has no one length, and that literal.
const AN_ADDRESS: &[(&str, &[u8])] = &[("two_lengths", b"LENFIX_TWO_LENGTHS"), ("unstated", b"LENFIX_UNSTATED")];

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/literals/lengths.rs")
}

/// The quoted literals of `lines` that hold the fixture's marker, as printed.
fn literals(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let mut rest = line.as_str();
        while let Some(open) = rest.find('"') {
            let body = &rest[open + 1..];
            let mut end = None;
            let mut escaped = false;
            for (i, c) in body.char_indices() {
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => {
                        end = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(end) = end else { break };
            if body[..end].contains("LENFIX") {
                out.push(body[..end].to_string());
            }
            rest = &body[end + 1..];
        }
    }
    out
}

#[test]
fn every_literal_prints_as_its_length_states_or_as_its_address() {
    let dir = std::env::temp_dir().join(format!("n0xis_lengths_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".n0x")).expect("project");
    let image = dir.join("lengths");
    let built = Command::new("rustc").args(["-O", "-o"]).arg(&image).arg(fixture()).status().expect("rustc runs");
    assert!(built.success());

    let bytes = std::fs::read(&image).expect("the image");
    let elf = goblin::elf::Elf::parse(&bytes).expect("an ELF");
    let entry = |name: &str| elf.syms.iter().find(|s| elf.strtab.get_at(s.st_name) == Some(name)).map(|s| s.st_value).unwrap_or_else(|| panic!("{name} in the symbol table"));
    let rodata = elf.section_headers.iter().find(|h| elf.shdr_strtab.get_at(h.sh_name) == Some(".rodata")).expect(".rodata");
    let in_file = &bytes[rodata.sh_offset as usize..(rodata.sh_offset + rodata.sh_size) as usize];
    let address_of = |text: &[u8]| -> u64 {
        let at = in_file.windows(text.len()).position(|w| w == text).unwrap_or_else(|| panic!("{} in .rodata", String::from_utf8_lossy(text)));
        rodata.sh_addr + at as u64
    };

    // What tells a length read from rustc's `(ptr, 2n+1)` from the length itself:
    // past the message, 2n+1 bytes still read as text, which a run-on literal would print.
    let message = b"LENFIX_PRINTED_LINE\n";
    let after = &in_file[(address_of(message) - rodata.sh_addr) as usize..][..2 * message.len() + 1];
    assert!(
        after.iter().all(|&b| (0x20..0x7f).contains(&b) || b == b'\n'),
        "the fixture no longer lays text after its message, so a doubled length would not show: {}",
        String::from_utf8_lossy(after)
    );

    let decompile = |name: &str| -> Vec<String> {
        let out = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")))
            .args(["decomp", "pseudo", "--file", image.to_str().expect("a UTF-8 path"), "--addr", &format!("{:#x}", entry(name)), "--quiet"])
            .current_dir(&dir)
            .output()
            .expect("runs");
        let v: Value = serde_json::from_slice(&out.stdout).expect("one JSON object");
        assert_eq!(v["ok"], true, "{name}: {v}");
        v["data"]["pseudo"].as_array().expect("lines").iter().map(|l| l.as_str().expect("a line").to_string()).collect()
    };

    let source: BTreeSet<&str> = SOURCE.iter().copied().collect();
    for &(name, must) in MUST_PRINT {
        let lines = decompile(name);
        let printed = literals(&lines);
        for text in &printed {
            assert!(source.contains(text.as_str()), "{name} printed {text:?}, which is no literal of the source:\n{}", lines.join("\n"));
        }
        for text in must {
            assert!(printed.iter().any(|p| p == text), "{name} does not print {text:?}:\n{}", lines.join("\n"));
        }
    }
    for &(name, text) in AN_ADDRESS {
        let lines = decompile(name);
        assert_eq!(literals(&lines), Vec::<String>::new(), "{name}: a literal with no one length prints as no text:\n{}", lines.join("\n"));
        let address = format!("{:#x}", address_of(text));
        assert!(lines.iter().any(|l| l.contains(&address)), "{name} shows {address}:\n{}", lines.join("\n"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
