// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **The names of a PE's COFF symbol table are the ones `objdump` lists in it.**
//!
//! `fixtures/coff_symbols/build.sh` builds three images of one C file, for
//! x86-64 and i386, and records what GNU `objdump -h -t` lists in them and in
//! two images of other tests. Every record of every recording is accounted for
//! here: a function or a data object is served at its address, and each of the
//! others is one of the kinds that name nothing, name an import, or say too
//! little and are counted as not read.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

use n0xis_contracts::{SymKind, Va};
use n0xis_sources::{Answer, ImageSource, StartReason, SymbolKind, SymbolProvider, SymbolTable};
use serde_json::{Value, json};

mod support;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");

/// Each image, its import stubs (the address, and the slot jumped through), and
/// how many of its records are functions, data, and of no stated type in code.
type Fixture = (&'static str, &'static [(&'static str, u64, u64)], (usize, usize, usize));
const FIXTURES: [Fixture; 5] = [
    ("coff_symbols/names-x86_64.exe", &[("Sleep", 0x1_4000_1110, 0x1_4000_7048)], (8, 10, 2)),
    ("coff_symbols/names-i686.exe", &[("_Sleep@4", 0x40_1128, 0x40_6038)], (8, 10, 1)),
    ("coff_symbols/names-i686.dll", &[("_Sleep@4", 0x66fc_1148, 0x66fc_7038)], (9, 10, 1)),
    ("native_pe_b.dll", &[], (3, 4, 0)),
    ("literals/win64.exe", &[], (0, 8, 4)),
];

/// One line of `objdump -t`, at the address its section gives it.
#[derive(Debug)]
struct Record {
    va: u64,
    name: String,
    in_code: bool,
    is_function: bool,
    class: u32,
}

/// The records of a section, from a recording.
fn recorded(image: &str) -> Vec<Record> {
    let name = image.rsplit('/').next().unwrap();
    let text = std::fs::read_to_string(format!("{DIR}coff_symbols/{name}.objdump.txt")).expect("the recording");
    let mut sections: Vec<(u64, bool)> = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let [index, _, _, va, _, _, _] = words[..]
            && index.parse() == Ok(sections.len())
        {
            sections.push((u64::from_str_radix(va, 16).expect("a VMA"), false));
        } else if line.trim_start().starts_with("CONTENTS, ALLOC") {
            sections.last_mut().expect("a section").1 = line.contains("CODE");
        } else if let Some((_, record)) = line.split_once("](sec") {
            let field = |key: &str| record.split_once(key).and_then(|(_, r)| r.split_once(')')).map(|(v, _)| v.trim()).expect("a field");
            let number: i32 = record.split_once(')').map(|(v, _)| v.trim().parse().expect("a number")).expect("a section");
            let Some(&(start, in_code)) = usize::try_from(number - 1).ok().and_then(|i| sections.get(i)) else { continue };
            let mut last = record.rsplit(' ');
            let name = last.next().expect("a name").to_string();
            let value = u64::from_str_radix(last.next().and_then(|v| v.strip_prefix("0x")).expect("a value"), 16).expect("hex");
            out.push(Record { va: start + value, name, in_code, is_function: field("(ty") == "20", class: field("(scl").parse().expect("a class") });
        }
    }
    out
}

/// A name GNU ld's script gives to a place: where something begins or ends.
fn is_place(name: &str) -> bool {
    name.starts_with("__") && (["_start__", "_end__", "_start", "_end"].iter().any(|end| name.ends_with(end)) || name.contains("_PSEUDO_RELOC_LIST_"))
}

#[test]
fn every_record_of_the_table_is_accounted_for() {
    for (image, stubs, (functions, data, untyped)) in FIXTURES {
        let img = ImageSource::load(&PathBuf::from(format!("{DIR}{image}"))).unwrap_or_else(|e| panic!("{image}: {e}"));
        let (mut want_functions, mut want_data, mut of_no_type) = (BTreeSet::new(), BTreeSet::new(), 0);
        for r in recorded(image) {
            let named = (r.va, r.name.clone());
            let slot = r.name.starts_with("__imp_") || r.name == "fthunk";
            match (r.is_function, r.in_code, r.class) {
                (true, true, 2 | 3) if stubs.iter().any(|s| (s.1, s.0) == (r.va, r.name.as_str())) => {}
                (true, true, 2 | 3) => assert!(want_functions.insert(named)),
                (false, _, 3) if r.name.starts_with('.') => {}
                (false, _, 2) if is_place(&r.name) => {}
                (false, true, 2 | 3 | 6) => of_no_type += 1,
                (false, false, 2 | 3) if slot => {}
                (false, false, 2 | 3) => assert!(want_data.insert(named)),
                other => panic!("{image}: a record this test does not name: {other:?}, {r:?}"),
            }
        }
        assert_eq!((want_functions.len(), want_data.len(), of_no_type), (functions, data, untyped), "{image}: what the recording holds");

        let Answer::Read(symbols) = img.image().symbols() else { panic!("{image}: the symbols are read") };
        let served = |kind: SymbolKind| -> BTreeSet<(u64, String)> {
            symbols.read.iter().filter(|s| s.table == SymbolTable::Coff && s.kind == kind).map(|s| (s.va.0, s.name.clone())).collect()
        };
        assert_eq!(served(SymbolKind::Function), want_functions, "{image}: the functions");
        assert_eq!(served(SymbolKind::Object), want_data, "{image}: the data");

        // Every function is a declared start, a stub under the slot it jumps through.
        let starts = &img.image().declared_starts().read;
        let by_symbol: BTreeSet<u64> =
            starts.iter().filter(|s| s.why == StartReason::Symbol { table: SymbolTable::Coff }).map(|s| s.va.0).collect();
        assert_eq!(by_symbol, want_functions.iter().map(|f| f.0).collect(), "{image}: the starts");
        let by_stub: Vec<(u64, u64)> = starts
            .iter()
            .filter_map(|s| match s.why {
                StartReason::Stub { slot } => Some((s.va.0, slot.0)),
                _ => None,
            })
            .collect();
        assert_eq!(by_stub, stubs.iter().map(|s| (s.1, s.2)).collect::<Vec<_>>(), "{image}: the stubs");
        for &(_, stub, slot) in stubs {
            let named = [img.symbol_at(Va(stub)), img.iat_slot(Va(slot))].map(|s| s.expect("a name"));
            assert!(named.iter().all(|s| s.kind == SymKind::Import && s.module == "KERNEL32.dll" && s.name == "Sleep"), "{image}: {named:?}");
        }

        // What says too little is counted, and nothing else is said to be unread.
        let unread: Vec<&str> = symbols.not_read.iter().map(|u| u.why.as_str()).collect();
        let counted: usize = unread.iter().flat_map(|w| w.split(", ")).filter_map(|w| w.split(' ').next()?.parse::<usize>().ok()).sum();
        assert_eq!((unread.len(), counted), (usize::from(untyped > 0), untyped), "{image}: {unread:?}");
    }
}

fn n0x(args: &[&str]) -> Value {
    let dir = std::env::temp_dir().join(format!("n0xis-coff-names-{}", std::process::id()));
    std::fs::create_dir_all(dir.join(".n0x")).expect("a project of its own");
    let out = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis"))).args(args).current_dir(dir).output().expect("run n0xis");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}: {}", String::from_utf8_lossy(&out.stdout)))
}

/// The commands print them: the list of functions, the C of one and why it is
/// listed. On i386 `_ticks` is one jump through a slot, byte for byte what the
/// stub of `Sleep` is, and keeps its own name. The list prints a name as C can
/// spell it: `_two_words@8` and `@in_registers@4` are stored.
#[test]
fn the_commands_print_the_names() {
    let file = format!("{DIR}coff_symbols/names-i686.exe");
    let discovered = n0x(&["function", "discover", "--file", &file]);
    let list: BTreeMap<&str, &str> = discovered["data"]["functions"]
        .as_array()
        .expect("functions")
        .iter()
        .map(|f| (f["va"].as_str().unwrap(), f["name"].as_str().unwrap()))
        .collect();
    assert_eq!(
        list,
        BTreeMap::from([
            ("0x401000", "_inner"),
            ("0x401010", "_outer"),
            ("0x401030", "_ticks"),
            ("0x401040", "_two_words_8"),
            ("0x401060", "_in_registers_4"),
            ("0x401070", "_init"),
            ("0x4010a0", "_entry"),
            ("0x401128", "Sleep"),
        ])
    );
    let body = n0x(&["decomp", "pseudo", "--file", &file, "--addr", "0x4010a0"])["data"]["pseudo"].to_string();
    for call in ["KERNEL32_dll__Sleep(", "_outer(", "_ticks("] {
        assert!(body.contains(call), "no {call} in {body}");
    }
    assert!(!body.contains("sub_") && !body.contains("GetTickCount"), "{body}");
    let why = &n0x(&["why", "--file", &file, "--addr", "0x401010"])["data"]["function"]["found"];
    assert_eq!((&why["name"]["name"], &why["name"]["table"]), (&json!("_outer"), &json!("coff")), "{why}");
    assert_eq!(why["start_sources"][0], json!({"source": "symbol", "table": "coff"}), "{why}");
}

/// A name the export table gives stays the name, and the same function under
/// the name its object file had is no contradiction.
#[test]
fn an_export_keeps_its_name() {
    let file = format!("{DIR}coff_symbols/names-i686.dll");
    let img = ImageSource::load(&PathBuf::from(&file)).expect("the fixture loads");
    assert_eq!(img.symbol_at(Va(0x66fc_10a0)).expect("a name").name, "offered@4");
    let found = n0x(&["contradictions", "--file", &file]);
    assert_eq!(found["data"]["count"], 0, "{found}");
    assert!(found.to_string().contains("coff"), "the two tables were compared: {found}");
}

/// `sig gen` leaves out start-up code by its C names, `_init` among them. What an
/// i386 table stores as `_init` is a program's own `init`, and is kept.
#[test]
fn a_function_called_init_is_no_start_up_code() {
    for (image, name) in [("names-i686.exe", "_init"), ("names-x86_64.exe", "init")] {
        let generated = n0x(&["sig", "gen", "--file", &format!("{DIR}coff_symbols/{image}")]);
        assert_eq!(generated["data"]["skipped_toolchain_glue"], 0, "{image}: {generated}");
        assert!(generated["data"].to_string().contains(&format!("\"{name}\"")), "{image}: no {name} in {generated}");
    }
}
