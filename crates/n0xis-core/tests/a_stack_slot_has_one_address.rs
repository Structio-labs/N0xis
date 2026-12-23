// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **One address for one stack slot, and the processor says whether it is.**
//!
//! A frame set up with `lea rbp,[rsp+0x40]`, which is how MSVC and LLVM build
//! Windows frames, reaches one slot by two registers, and hands the address of an
//! object out of its middle. The optimizer keyed memory by the register and took the
//! one offset an address was taken of for the whole object, and stated, on the
//! functions of `oracle/frame_slots.S`:
//!
//! * a value from before the callee changed it (`fs_stale(5,7)`: 7, where the
//!   processor returns 107);
//! * a value from before a store through the other name replaced it
//!   (`fs_rewritten(5,7)`: 5 for 7);
//! * no store at all to fields the callee reads (`fs_dropped`, `fs_ended`).
//!
//! Two pointers a function is given may be one, and it took them for two: `fs_two(0,5,7)`
//! gave the value from before the second store. The `fs_two…` functions hand one place
//! over twice, to a store, a narrower store, a list, a global and a call.
//!
//! The IR of every function there is executed, as SSA construction leaves it and as
//! the optimizer does, and both have to return what the processor did. A store wrongly
//! removed shows as an unmapped read or a wrong sum, a value wrongly carried forward
//! as the value from before.

#![cfg(feature = "oracle")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use n0xis_arch::X64;
use n0xis_contracts::Va;
use n0xis_core::{BodyMap, CallPolicy, CfgInput, CfgPass, CodeProvider, Ctx, EmuConfig, Emulator, OptimizePass, Pass, SsaPass};
use n0xis_sources::{ImageSource, MemorySource};

struct Case {
    func: String,
    args: Vec<u64>,
    ret: u64,
}

/// The program, and what the processor returned from each function of it.
fn build() -> Option<(PathBuf, Vec<Case>)> {
    if ["gcc", "nm"].iter().any(|t| Command::new(t).arg("--version").output().is_err()) {
        eprintln!("skip: needs gcc and nm — nothing was checked");
        return None;
    }
    let oracle = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("oracle");
    let tmp = std::env::temp_dir().join(format!("n0xis-frame-slots-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("tmp dir");
    let bin = tmp.join("frame_slots");
    let built = Command::new("gcc")
        .args(["-O1", "-fno-stack-protector", "-o"])
        .arg(&bin)
        .args([oracle.join("frame_slots.c"), oracle.join("frame_slots.S")])
        .status()
        .expect("gcc runs");
    assert!(built.success(), "gcc could not build oracle/frame_slots");
    let out = Command::new(&bin).output().expect("the program runs");
    assert!(out.status.success());
    let cases = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("a line of JSON");
            Case {
                func: v["fn"].as_str().expect("fn").to_string(),
                args: v["args"].as_array().expect("args").iter().map(|a| a.as_u64().expect("a number")).collect(),
                ret: v["ret"].as_u64().expect("a number"),
            }
        })
        .collect();
    Some((bin, cases))
}

fn functions(bin: &Path) -> BTreeMap<String, u64> {
    let out = Command::new("nm").arg("--defined-only").arg(bin).env("LC_ALL", "C").output().expect("nm runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (addr, _, name) = (it.next()?, it.next()?, it.next()?);
            name.starts_with("fs_").then(|| Some((name.to_string(), u64::from_str_radix(addr, 16).ok()?)))?
        })
        .collect()
}

#[test]
fn the_ir_of_a_frame_returns_what_the_processor_does() {
    let Some((bin, cases)) = build() else { return };
    let all = functions(&bin);
    let elf = ImageSource::load(&bin).expect("n0xis loads the same program");
    let arch = X64::new();
    let ctx = Ctx::new(&elf, &arch).with_symbols(&elf);

    let (mut raw, mut optimized) = (BodyMap::new(), BodyMap::new());
    for (name, addr) in &all {
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(*addr), 4096)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let ssa = SsaPass.run(&ctx, cfg).unwrap_or_else(|e| panic!("{name}: {e}"));
        let opt = OptimizePass.run(&ctx, ssa.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        raw.insert(Va(*addr), ssa.blocks);
        optimized.insert(Va(*addr), opt.blocks);
    }

    let run = |code: &BodyMap, case: &Case| -> String {
        // A call leaves the stack pointer 8 past a multiple of 16, and where `and
        // rsp,-16` rounds to depends on it.
        let stack_top = EmuConfig::default().stack_top - 8;
        let cfg = EmuConfig { entry_scratch: true, stack_top, calls: CallPolicy::Execute { max_depth: 4 }, ..Default::default() };
        let blocks = code.body(Va(all[&case.func])).expect("every function was recovered");
        let mut emu = Emulator::with_config(blocks, Some(&elf as &dyn MemorySource), cfg)
            .with_code(code as &dyn CodeProvider)
            .with_arg_regs(n0xis_core::abi_arg_registers(&ctx));
        for (reg, val) in n0xis_core::abi_arg_registers(&ctx).iter().zip(&case.args) {
            emu.set_var(reg, *val);
        }
        match emu.run() {
            Ok(r) => r.ret.map_or("nothing".to_string(), |v| v.to_string()),
            Err(e) => e.to_string(),
        }
    };
    let (mut before, mut after) = (Vec::new(), Vec::new());
    for case in &cases {
        for (code, wrong) in [(&raw, &mut before), (&optimized, &mut after)] {
            let got = run(code, case);
            if got != case.ret.to_string() {
                wrong.push(format!("{}{:?}: the processor returns {}, the IR {got}", case.func, case.args, case.ret));
            }
        }
    }
    assert!(cases.len() >= 42, "only {} cases ran", cases.len());
    assert!(before.is_empty(), "the lifted form is wrong before the optimizer:\n  {}", before.join("\n  "));
    assert!(after.is_empty(), "the optimized form of a frame computes something else:\n  {}", after.join("\n  "));
}
