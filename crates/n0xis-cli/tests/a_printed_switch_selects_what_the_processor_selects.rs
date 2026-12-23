// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **The value a printed `switch` selects on, by running the printed body.**
//!
//! gcc works out the offset into the jump table before it reads the table, clang keeps the
//! index in the frame past its guard (`oracle/o0_switch.c`). The gcc body printed
//! `switch (v1)`, `v1` being the address the jump goes to, over the labels of the index: no
//! case could match, nothing on the page said so, and a check of the labels alone passed.
//!
//! A sparse `switch` with its base read by MSVC's form (`oracle/base_switch.S`) had the same
//! under one name for a register's versions: `v2 = table[v2]; switch (v2)`, over the labels of
//! what `v2` was before.
//!
//! So the page is run: each printed body is compiled, beside the source it was compiled
//! from, and both are called with the same values. The processor says what each returns.
//!
//! Behind the `oracle` feature: it needs `gcc` and `nm`, and `clang` for its part.

#![cfg(feature = "oracle")]

mod support;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const UNOPTIMIZED: &[&str] = &["o0_switch_index", "o0_switch_from_ten", "o0_switch_wide"];
const BY_THE_BASE: &[&str] = &["emu_base_switch_one", "emu_base_switch_into_base", "emu_base_switch_two", "emu_base_switch_renamed", "emu_base_switch_nested", "emu_base_switch_mid", "emu_base_switch_loop"];
/// `(compiler, source, its functions)`.
const BUILT: [(&str, &str, &[&str]); 3] = [("gcc", "o0_switch.c", UNOPTIMIZED), ("clang", "o0_switch.c", UNOPTIMIZED), ("gcc", "base_switch.S", BY_THE_BASE)];

/// The body as C: `rax.2` is spelled `rax_2`, and what it assigns without a declaration (a
/// register's version, a merged value) is declared a 64-bit word. Nothing else is touched.
fn as_c(name: &str, lines: &[String]) -> String {
    let mut words = BTreeSet::new();
    let mut out = String::new();
    for line in &lines[1..] {
        let line = line.split("//").next().expect("a first part");
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let chars: Vec<char> = line.chars().collect();
        let mut text = String::new();
        for (i, &c) in chars.iter().enumerate() {
            let version = c == '.' && i > 0 && is_word(chars[i - 1]) && chars.get(i + 1).is_some_and(char::is_ascii_digit);
            text.push(if version { '_' } else { c });
        }
        words.extend(text.split(|c: char| !is_word(c)).filter(|w| w.starts_with(['r', 'v']) && w.ends_with(|c: char| c.is_ascii_digit())).map(str::to_string));
        out.push_str(&text);
        out.push('\n');
    }
    words.retain(|w| w.contains('_') || w.starts_with('v'));
    let declared: String = words.iter().map(|w| format!("    uint64_t {w} = 0;\n")).collect();
    format!("static uint64_t printed_{name}(uint64_t rdi, uint64_t rsi) {{\n{declared}{out}\n")
}

#[test]
fn a_printed_switch_selects_what_the_processor_selects() {
    let tmp = std::env::temp_dir().join(format!("n0xis-printed-switch-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join(".n0x")).expect("a folder");
    let ran = |cmd: &mut Command, what: &str| {
        let out = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{what}: {said}{}", String::from_utf8_lossy(&out.stderr));
        said
    };
    for (n, (compiler, source, functions)) in BUILT.into_iter().enumerate() {
        if !Command::new(compiler).arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skip: no {compiler}, and its bodies were not checked");
            continue;
        }
        let so = format!("{n}.so");
        // At an address of its own, which the loader keeps: a body reads the table where the
        // image has it. A newer gcc writes no table at `-O0` unless it is asked to.
        ran(Command::new(compiler).args(["-O0", "-fjump-tables", "-shared", "-fPIC", "-Wl,-Ttext-segment=0x40000000", "-o"]).arg(tmp.join(&so)).arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle").join(source)), "the library is built");
        let mut c = "#include <dlfcn.h>\n#include <stdint.h>\n#include <stdio.h>\n".to_string();
        let mut opened = format!("    void *image = dlopen(\"{}\", RTLD_NOW);\n", tmp.join(&so).display());
        let mut calls = String::new();
        let symbols = ran(Command::new("nm").args(["-D", "--defined-only"]).arg(tmp.join(&so)), "nm");
        for name in functions {
            let addr = symbols.lines().find(|l| l.ends_with(&format!(" {name}"))).and_then(|l| l.split(' ').next()).map(|a| format!("0x{a}")).expect("the library exports it");
            let mut cmd = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
            let out = ran(cmd.args(["decomp", "pseudo", "--file", &so, "--addr", &addr, "--quiet"]).current_dir(&tmp), "decomp");
            let answer: serde_json::Value = serde_json::from_str(&out).expect("JSON");
            let lines: Vec<String> = answer["data"]["pseudo"].as_array().expect("lines").iter().map(|l| l.as_str().expect("text").to_string()).collect();
            let body = lines.join("\n");
            assert!(body.contains("switch ("), "{compiler} {name}: a table was asked for, and no switch is printed:\n{body}");
            assert!(!body.contains("no guard of the switch"), "{compiler} {name}: the guard is there to read:\n{body}");
            c.push_str(&as_c(name, &lines));
            calls.push_str(&format!("        printf(\"{name} %llu %llu %llu\\n\", v, (unsigned long long){name}(v, 3 * v), (unsigned long long)printed_{name}(v, 3 * v));\n"));
            opened.push_str(&format!(
                "    uint64_t (*{name})(uint64_t, uint64_t) = image ? dlsym(image, \"{name}\") : 0;\n    if ((uint64_t){name} != {addr}) {{ puts(\"the image is not where it was built to be\"); return 3; }}\n"
            ));
        }
        c.push_str(&format!(
            "int main(void) {{\n{opened}    for (int i = 0; i < 48; i++) {{\n        unsigned long long v = i < 40 ? (unsigned long long)i : ~0ull >> (i - 40) * 7;\n{calls}    }}\n    return 0;\n}}\n"
        ));
        let (file, exe) = (tmp.join(format!("{n}.c")), tmp.join(format!("{n}-run")));
        std::fs::write(&file, &c).expect("written");
        ran(Command::new("gcc").args(["-w", "-fpermissive", "-O0", "-fwrapv", "-o"]).arg(&exe).arg(&file).arg("-ldl"), &format!("the bodies printed of {source} by {compiler} are compiled"));
        let said = ran(&mut Command::new(&exe), "the bodies are run");
        let (mut wrong, mut returned) = (Vec::new(), BTreeSet::new());
        for line in said.lines() {
            let [name, _, original, printed] = line.split(' ').collect::<Vec<_>>()[..] else { panic!("a line of four: {line}") };
            returned.insert((name.to_string(), original.to_string()));
            if original != printed {
                wrong.push(line.to_string());
            }
        }
        assert_eq!(said.lines().count(), 48 * functions.len(), "every value is run");
        // Every case of the source returns a constant of its own.
        assert!(returned.len() >= 4 * functions.len(), "the values reach the cases: {}", returned.len());
        assert!(wrong.is_empty(), "{source} by {compiler}: function, value, what the original returns, what its printed body does:\n{}", wrong.join("\n"));
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
