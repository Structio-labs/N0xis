// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **A jump table of offsets from a code label, checked against the processor.**
//!
//! `oracle/label_switch.S` holds the form a JIT emits: the table in `.rodata`,
//! its entries offsets from a label in the code, added by a second `lea`.
//! Read as the table's own offsets they name addresses in data, and read from
//! the nearest `lea` they name the code at the label as a table: the engine did
//! both, leaving 7 756 tables of one image unread and reading 80 others out of
//! code bytes.
//!
//! The processor runs both functions through `oracle/emu_run.c`; each case
//! returns its own constant. The engine's graph is built as `decomp` builds it,
//! with the functions and table bases the image states (taken by the frontend,
//! as the command takes them), and its emulator refuses a jump to anywhere the
//! graph did not record: a case missed or misread is a wrong number or an
//! unrecorded jump, and both fail here. Neither is a budget.
//!
//! Behind the `oracle` feature: it needs `gcc`.

#![cfg(feature = "oracle")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use n0xis_arch::X64;
use n0xis_contracts::Va;
use n0xis_core::{CfgInput, CfgPass, Ctx, Emulator, OptimizePass, Pass, SsaPass};
use n0xis_frontend::Src;
use n0xis_sources::ImageSource;

/// The two functions of `label_switch.S`, and how many cases each one's guard
/// lets through: written in the source, `cmp …, 3; ja`.
const FUNCTIONS: [(&str, usize); 2] = [("emu_label_switch_start", 4), ("emu_label_switch_back", 4)];
/// Argument vectors the driver walks. Ten reach every case of both and the default.
const CASES: &str = "10";

fn oracle_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("oracle")
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Function addresses from `nm`, an outside parser.
fn addresses(so: &Path) -> BTreeMap<String, u64> {
    let out = Command::new("nm").args(["-D", "--defined-only"]).arg(so).env("LC_ALL", "C").output().expect("nm runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (addr, kind, name) = (it.next()?, it.next()?, it.next()?);
            (kind == "T" && name.starts_with("emu_label")).then(|| Some((name.to_string(), u64::from_str_radix(addr, 16).ok()?)))?
        })
        .collect()
}

#[test]
fn a_label_relative_table_dispatches_where_the_processor_dispatches() {
    if !have("gcc") || !have("nm") {
        eprintln!("skip: needs gcc and nm — nothing was checked");
        return;
    }
    let dir = oracle_dir();
    let tmp = std::env::temp_dir().join("n0xis-label-switch");
    std::fs::create_dir_all(&tmp).expect("tmp dir");
    let driver = tmp.join("emu_run");
    let so = tmp.join("label_switch.so");
    let built = Command::new("gcc").args(["-O2", "-o"]).arg(&driver).arg(dir.join("emu_run.c")).arg("-ldl").status().expect("gcc runs");
    assert!(built.success(), "gcc could not build oracle/emu_run.c");
    let built = Command::new("gcc").args(["-shared", "-fPIC", "-o"]).arg(&so).arg(dir.join("label_switch.S")).status().expect("gcc runs");
    assert!(built.success(), "gcc could not assemble oracle/label_switch.S");

    let addrs = addresses(&so);
    assert_eq!(addrs.len(), FUNCTIONS.len(), "nm lists {addrs:?}");
    let mut args = vec![so.display().to_string(), CASES.to_string()];
    args.extend(addrs.keys().cloned());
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

    let mut wrong = Vec::new();
    let mut agree = 0usize;
    for (name, cases) in FUNCTIONS {
        let addr = addrs[name];
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(addr), 4096)).unwrap_or_else(|e| panic!("{name}: CFG failed: {e}"));
        // The table is read, from the label, to the guard: before any emulation, so a
        // table left unread fails on this line and not as a gap further down.
        let read: Vec<(bool, usize)> = cfg.switches.iter().map(|s| (s.resolved, s.cases.len())).collect();
        assert_eq!(read, vec![(true, cases)], "{name}: the switch as read: {:?}", cfg.switches);
        let ssa = SsaPass.run(&ctx, cfg).unwrap_or_else(|e| panic!("{name}: SSA failed: {e}"));
        let opt = OptimizePass.run(&ctx, ssa.clone()).unwrap_or_else(|e| panic!("{name}: optimize failed: {e}"));
        for (f, a0, a1, ret) in cpu.iter().filter(|c| c.0 == name) {
            for (form, blocks) in [("SSA", &ssa.blocks), ("optimized", &opt.blocks)] {
                let config = n0xis_core::EmuConfig { entry_scratch: true, ..Default::default() };
                let mut emu = Emulator::with_config(blocks, Some(img.as_ref() as &dyn n0xis_sources::MemorySource), config);
                emu.set_var("rdi", *a0);
                emu.set_var("rsi", *a1);
                match emu.run() {
                    Ok(r) if r.ret == Some(*ret) => agree += 1,
                    got => wrong.push(format!("{f}({a0:#x}, {a1:#x}) {form}: n0xis {got:?}, the processor {ret:#x}")),
                }
            }
        }
    }
    eprintln!("{agree} agree, {} do not", wrong.len());
    assert!(wrong.is_empty(), "answers that are not what the processor computed:\n  {}", wrong.join("\n  "));
    assert_eq!(agree, cpu.len() * 2, "every case the processor ran was checked in both forms");
}
