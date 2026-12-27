// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **The jump tables MSVC writes for x86-64, checked against the processor.**
//!
//! `oracle/base_switch.S` holds the form: the entries are offsets from the base every
//! table of the image is read through, the table lies in the code after its function,
//! and a sparse `switch` picks its entry through a table of bytes. Of the 3 027 such
//! tables of one image an MSVC build made, the engine read none: it took the image's
//! header for the table, the cases were lost, and the table's bytes were printed as
//! code.
//!
//! The processor runs each function through `oracle/emu_run.c`; each case returns its
//! own constant. The engine's graph is built as `decomp` builds it, and its emulator
//! refuses a jump to anywhere the graph did not record, so a case missed or misread is
//! a wrong number or an unrecorded jump. Where each table's bytes are is `nm`'s answer,
//! and no instruction of the graph, and no reference of the image's index, may come
//! out of them. `xref from` and the printed body are asked for the same cases.
//!
//! Behind the `oracle` feature: it needs `gcc`.

#![cfg(feature = "oracle")]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use n0xis_arch::X64;
use n0xis_contracts::Va;
use n0xis_core::{CfgInput, CfgPass, Ctx, Emulator, OptimizePass, Pass, SsaPass};
use n0xis_frontend::Src;
use n0xis_sources::ImageSource;

/// What `base_switch.S` says of one of its functions.
struct Written {
    name: &'static str,
    /// Its table's symbols are `emu_base_<table>_table` and `_end`.
    table: &'static str,
    /// How many values its guard lets through.
    values: usize,
    /// How many entries the table holds, fewer where bytes pick them.
    entries: usize,
    /// What the code took off a register to get the index, where a structured body
    /// switches on that register: its labels are that much higher. The `goto` style's
    /// are the index's own.
    taken_off: u64,
    /// How many switches it has, each over the same values: past the first, one in a case
    /// of the one before.
    switches: usize,
}

const FUNCTIONS: [Written; 7] = [
    Written { name: "emu_base_switch_one", table: "one", values: 4, entries: 4, taken_off: 0, switches: 1 },
    Written { name: "emu_base_switch_into_base", table: "into", values: 4, entries: 4, taken_off: 0, switches: 1 },
    Written { name: "emu_base_switch_two", table: "two", values: 12, entries: 4, taken_off: 0, switches: 1 },
    Written { name: "emu_base_switch_renamed", table: "renamed", values: 5, entries: 3, taken_off: 0, switches: 1 },
    Written { name: "emu_base_switch_nested", table: "nested", values: 4, entries: 4, taken_off: 0, switches: 2 },
    Written { name: "emu_base_switch_mid", table: "mid", values: 3, entries: 3, taken_off: 0, switches: 1 },
    Written { name: "emu_base_switch_loop", table: "loop", values: 3, entries: 3, taken_off: 1, switches: 1 },
];
/// Argument vectors the driver walks: enough for every case of every function.
const CASES: &str = "120";

fn oracle_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("oracle")
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Symbol addresses from `nm`, an outside parser.
fn addresses(so: &Path) -> BTreeMap<String, u64> {
    let out = Command::new("nm").args(["-D", "--defined-only"]).arg(so).env("LC_ALL", "C").output().expect("nm runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (addr, _, name) = (it.next()?, it.next()?, it.next()?);
            Some((name.to_string(), u64::from_str_radix(addr, 16).ok()?)).filter(|(n, _)| n.starts_with("emu_base"))
        })
        .collect()
}

/// The answer of one command of the built binary, in a folder of its own.
fn command(dir: &Path, args: &[&str]) -> serde_json::Value {
    let mut cmd = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
    let out = cmd.args(args).arg("--quiet").current_dir(dir).output().expect("the binary runs");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"))
}

fn hex(v: &serde_json::Value) -> u64 {
    let s = v.as_str().expect("an address");
    u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("hexadecimal")
}

#[test]
fn an_image_relative_table_dispatches_where_the_processor_dispatches() {
    if !have("gcc") || !have("nm") {
        eprintln!("skip: needs gcc and nm — nothing was checked");
        return;
    }
    let dir = oracle_dir();
    let tmp = std::env::temp_dir().join("n0xis-base-switch");
    std::fs::create_dir_all(tmp.join(".n0x")).expect("tmp dir");
    let driver = tmp.join("emu_run");
    let so = tmp.join("base_switch.so");
    let built = Command::new("gcc").args(["-O2", "-o"]).arg(&driver).arg(dir.join("emu_run.c")).arg("-ldl").status().expect("gcc runs");
    assert!(built.success(), "gcc could not build oracle/emu_run.c");
    let built = Command::new("gcc").args(["-shared", "-fPIC", "-o"]).arg(&so).arg(dir.join("base_switch.S")).status().expect("gcc runs");
    assert!(built.success(), "gcc could not assemble oracle/base_switch.S");

    let addrs = addresses(&so);
    let mut args = vec![so.display().to_string(), CASES.to_string()];
    args.extend(FUNCTIONS.iter().map(|f| f.name.to_string()));
    let out = Command::new(&driver).args(&args).output().expect("the driver runs");
    assert!(out.status.success(), "driver failed: {}", String::from_utf8_lossy(&out.stderr));
    let cpu: Vec<(String, u64, u64, u64)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains("\"fn\""))
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("the driver prints JSON");
            let arg = |i: usize| v["args"][i].as_u64().expect("an argument");
            (v["fn"].as_str().expect("fn").to_string(), arg(0), arg(1), v["ret"].as_u64().expect("ret"))
        })
        .collect();

    // The context `decomp` builds: the image's symbols, the functions it states and
    // its table bases, each from the frontend that takes them for the command.
    let img = Arc::new(ImageSource::load(&so).expect("n0xis loads the library"));
    let src = Src::Static(img.clone());
    let arch = X64::new();
    let label = src.label();
    let stated = n0xis_frontend::stated_functions(&src);
    let bases = n0xis_frontend::table_bases::ImageTableBases::new(&src, &arch, &label, &stated);
    let ctx = Ctx::new(img.as_ref(), &arch).with_symbols(img.as_ref()).with_stated_functions(&stated, n0xis_frontend::stated_coverage(&src)).with_table_bases(&bases);
    let ranges = src.code_ranges_of(None);
    let index = n0xis_core::build_xref_index_with(&ctx, &ranges, &n0xis_core::CodeReferences::default());

    let mut wrong = Vec::new();
    let mut agree = 0usize;
    for f in FUNCTIONS {
        let name = f.name;
        let addr = addrs[name];
        let (from, to) = (addrs[&format!("emu_base_{}_table", f.table)], addrs[&format!("emu_base_{}_end", f.table)]);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(addr), 4096)).unwrap_or_else(|e| panic!("{name}: CFG failed: {e}"));
        // The table is read to the guard: before any emulation, so a table left unread
        // fails on this line and not as a gap further down.
        let read: Vec<(bool, usize)> = cfg.switches.iter().map(|s| (s.resolved, s.cases.len())).collect();
        assert_eq!(read, vec![(true, f.values); f.switches], "{name}: the switch as read: {:?}", cfg.switches);

        // The table's bytes are no code, to the graph and to the sweep.
        let out_of_table: Vec<String> =
            cfg.blocks.iter().flat_map(|b| &b.insns).filter(|i| i.va.0 < to && i.va.0 + u64::from(i.len) > from).map(|i| format!("{} {}", i.va, i.text)).collect();
        assert!(out_of_table.is_empty(), "{name}: instructions read out of the table at {from:#x}..{to:#x}: {out_of_table:?}");
        let swept: Vec<u64> = index.edges.iter().flat_map(|(_, from)| from).copied().filter(|a| (from..to).contains(a)).collect();
        assert!(swept.is_empty(), "{name}: references read out of the table at {from:#x}..{to:#x}: {swept:x?}");

        // `xref from` the jump says the same targets, one for each entry of the table.
        let switch = &cfg.switches[0];
        let answer = command(&tmp, &["xref", "from", "--file", "base_switch.so", "--addr", &switch.at.to_string()]);
        let entries: Vec<(u64, u64)> = answer["data"]["refs"].as_array().expect("refs").iter().map(|r| (hex(&r["slot"]), hex(&r["to"]))).collect();
        let slots: Vec<u64> = (0..f.entries as u64).map(|i| from + 4 * i).collect();
        assert_eq!(entries.iter().map(|e| e.0).collect::<Vec<_>>(), slots, "{name}: `xref from` the jump lists the table's words: {}", answer["data"]["jump_table"]);
        let targets = |of: Vec<u64>| of.into_iter().collect::<BTreeSet<u64>>();
        assert_eq!(targets(entries.iter().map(|e| e.1).collect()), targets(switch.cases.iter().map(|c| c.0).collect()), "{name}: `xref from` and the graph");

        // The printed body has a label for each value, and no jump left open.
        for (style, first) in [("structured", f.taken_off), ("goto", 0)] {
            let answer = command(&tmp, &["decomp", "pseudo", "--file", "base_switch.so", "--addr", &format!("{addr:#x}"), "--style", style]);
            let body = answer["data"]["pseudo"].to_string();
            let printed: BTreeSet<u64> = body.split("case 0x").skip(1).filter_map(|r| u64::from_str_radix(r.split(|c: char| !c.is_ascii_hexdigit()).next()?, 16).ok()).collect();
            assert_eq!(printed, (first..first + f.values as u64).collect(), "{name}, {style}: the cases printed: {body}");
            assert!(!body.contains("unrecovered") && !body.contains("/*index in"), "{name}, {style}: {body}");
        }

        let ssa = SsaPass.run(&ctx, cfg).unwrap_or_else(|e| panic!("{name}: SSA failed: {e}"));
        let opt = OptimizePass.run(&ctx, ssa.clone()).unwrap_or_else(|e| panic!("{name}: optimize failed: {e}"));
        let mut returned = BTreeSet::new();
        for (_, a0, a1, ret) in cpu.iter().filter(|c| c.0 == name) {
            returned.insert(*ret);
            for (form, blocks) in [("SSA", &ssa.blocks), ("optimized", &opt.blocks)] {
                let config = n0xis_core::EmuConfig { entry_scratch: true, ..Default::default() };
                let mut emu = Emulator::with_config(blocks, Some(img.as_ref() as &dyn n0xis_sources::MemorySource), config);
                emu.set_var("rdi", *a0);
                emu.set_var("rsi", *a1);
                match emu.run() {
                    Ok(r) if r.ret == Some(*ret) => agree += 1,
                    got => wrong.push(format!("{name}({a0:#x}, {a1:#x}) {form}: n0xis {got:?}, the processor {ret:#x}")),
                }
            }
        }
        assert!(returned.len() >= f.entries, "{name}: the driver reached {returned:x?}, not every case");
    }
    eprintln!("{agree} agree, {} do not", wrong.len());
    assert!(wrong.is_empty(), "answers that are not what the processor computed:\n  {}", wrong.join("\n  "));
    assert_eq!(agree, cpu.len() * 2, "every case the processor ran was checked in both forms");
}
