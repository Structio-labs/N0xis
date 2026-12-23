// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **What a call passes and what a function takes, against the source.** The fixtures in
//! `oracle/call-args/` are built for System V and Win64 by every compiler here, and each
//! printed signature and call is compared with the registers, stack words and constants
//! their source means ([`measure.py`]'s docstring says how). Most classes do not print
//! right yet; `holds.txt` lists the ones that do, and this fails when one stops.
//!
//! The comparison is a script, so that any build of the engine can be measured by it, an
//! older one included; this runs it on the build in hand.

// It builds its targets with a compiler at run time, so its answer depends on that
// compiler's version: a local instrument, not a CI gate.
#![cfg(feature = "oracle")]
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

mod support;

#[test]
fn every_class_that_prints_right_still_does() {
    let oracle = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle/call-args");
    let out = std::env::temp_dir().join(format!("n0xis_call_args_{}", std::process::id()));
    let run = support::isolated(Command::new("python3"))
        .arg("-I")
        .arg(oracle.join("measure.py"))
        .arg(env!("CARGO_BIN_EXE_n0xis"))
        .arg(&out)
        .args(["--calibrate", "--holds"])
        .arg(oracle.join("holds.txt"))
        .output()
        .expect("python3, which the gate itself runs on");
    let said = String::from_utf8_lossy(&run.stdout);
    let _ = std::fs::remove_dir_all(&out);
    assert!(run.status.success(), "{said}\n{}", String::from_utf8_lossy(&run.stderr));
    // A scorer that lets a spoilt answer pass would hold nothing.
    let planted = said.lines().find(|l| l.starts_with("planted")).expect("the calibration ran");
    let missed: Vec<&str> = planted.split("; ").filter(|p| !p.ends_with(" 0 not")).collect();
    assert!(missed.is_empty(), "planted mistakes judged right: {missed:?}");
    assert!(planted.contains("an argument dropped"), "{planted}");
}
