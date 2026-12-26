// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **A block no branch the engine read leads to calls with its own arguments.**
//!
//! The arms of an indirect jump nothing resolved are blocks the renaming into SSA
//! never reached. They kept the lift's bare register names, and every later pass
//! read `rcx` there as one SSA name: one arm's `mov %r15,%rcx` made copy
//! propagation rewrite every other arm's `rcx` to `r15`, and the arm's own
//! `mov 0x10(%rbx),%rcx`, read by nothing after that, was removed as dead. The
//! default style printed each arm's call with another arm's arguments, while
//! `--style goto` printed the same arm right.
//!
//! The target is `oracle/unreached_arms.c`, built with gcc and clang at -O1 and
//! -O2. The truth is `objdump` of each arm: the last write to each argument
//! register before the call, followed through the arm's own register copies. A
//! block printed as one no branch reaches is entered from somewhere unknown, so a
//! register it does not write must print as that register.

#![cfg(feature = "oracle")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

mod support;

/// The System V argument registers `sink` takes, in order.
const ARGS: [&str; 3] = ["rdi", "rsi", "rdx"];

/// What the start of the printed text for an unreached block says.
const UNREACHED: &str = "// no branch the engine read comes here: ";

/// What stands before a name no line gives a value: here a register the block
/// reads and does not write. The name after it is what is compared; any other
/// mark, as on a register a call may have changed, is a wrong answer.
const SET_BY_NO_LINE: &str = "/*set by no line*/";

fn n0xis_exe() -> PathBuf {
    env!("CARGO_BIN_EXE_n0xis").into()
}

fn tool(dir: &Path, args: &[&str]) -> Value {
    let out = support::isolated(Command::new(n0xis_exe())).current_dir(dir).args(args).output().expect("run n0xis");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not one JSON object ({e}): {}", String::from_utf8_lossy(&out.stdout)))
}

/// `cc -O<opt>` of the fixture into `dir`; `None` where that compiler is missing.
fn build(dir: &Path, cc: &str, opt: &str) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle/unreached_arms.c");
    let out = dir.join(format!("arms_{cc}_{opt}"));
    let ok = Command::new(cc).arg(format!("-{opt}")).arg("-o").arg(&out).arg(&src).status().is_ok_and(|s| s.success());
    ok.then_some(out)
}

/// One instruction of `objdump -d`: address, mnemonic, operands.
struct Insn {
    va: u64,
    mnemonic: String,
    operands: Vec<String>,
}

/// `objdump -d` of the function `name`.
fn disassemble(binary: &Path, name: &str) -> Vec<Insn> {
    let out = Command::new("objdump").env("LC_ALL", "C").args(["-d", "--no-show-raw-insn"]).arg(binary).output().expect("objdump");
    let text = String::from_utf8_lossy(&out.stdout);
    let body = text.split(&format!("<{name}>:\n")).nth(1).unwrap_or_else(|| panic!("objdump: no {name}"));
    body.lines()
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let (va, rest) = l.split_once(':')?;
            let va = u64::from_str_radix(va.trim(), 16).ok()?;
            let rest = rest.split('#').next()?.trim();
            let (mnemonic, ops) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            Some(Insn { va, mnemonic: mnemonic.to_string(), operands: top_level(ops.trim(), ',') })
        })
        .collect()
}

/// `s` split at `sep` outside parentheses.
fn top_level(s: &str, sep: char) -> Vec<String> {
    let (mut out, mut cur, mut depth) = (Vec::new(), String::new(), 0i32);
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if c == sep && depth == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// What an argument register holds at the call, as the bytes say.
#[derive(Clone, Debug, PartialEq)]
enum Arg {
    Const(i64),
    /// A 64-bit load at `base + disp`.
    Load(String, i64),
    /// The address `base + disp`.
    Addr(String, i64),
    /// What the register held when the arm was entered.
    In(String),
}

/// The 64-bit register an AT&T register operand names, for the registers this
/// fixture passes.
fn register(op: &str) -> Option<String> {
    let r = op.strip_prefix('%')?;
    let wide = match r {
        "edi" | "di" | "dil" => "rdi",
        "esi" | "si" | "sil" => "rsi",
        "edx" | "dx" | "dl" => "rdx",
        "ecx" | "cx" | "cl" => "rcx",
        "eax" | "ax" | "al" => "rax",
        "ebx" | "bx" | "bl" => "rbx",
        "ebp" | "bp" | "bpl" => "rbp",
        _ if r.ends_with('d') && r.starts_with('r') && r[1..r.len() - 1].parse::<u8>().is_ok() => &r[..r.len() - 1],
        _ => r,
    };
    Some(wide.to_string())
}

fn number(s: &str) -> Option<i64> {
    let (neg, s) = s.strip_prefix('-').map_or((false, s), |t| (true, t));
    let v = match s.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok()?,
        None => s.parse().ok()?,
    };
    Some(if neg { -v } else { v })
}

/// `disp(%base)` as `(base, disp)`.
fn memory(op: &str) -> Option<(String, i64)> {
    let (disp, base) = op.strip_suffix(')')?.split_once('(')?;
    let base = register(base)?;
    Some((base, if disp.is_empty() { 0 } else { number(disp)? }))
}

/// The arguments of the first call at or after `start`, before any branch:
/// `None` where the arm branches first.
fn expected(insns: &[Insn], start: u64) -> Option<(u64, Vec<Arg>)> {
    let mut held: Vec<(String, Arg)> = Vec::new();
    let get = |held: &[(String, Arg)], r: &str| held.iter().rev().find(|(h, _)| h == r).map_or(Arg::In(r.to_string()), |(_, a)| a.clone());
    for i in insns.iter().filter(|i| i.va >= start) {
        if i.mnemonic.starts_with("call") {
            return Some((i.va, ARGS.iter().map(|r| get(&held, r)).collect()));
        }
        if i.mnemonic.starts_with('j') || i.mnemonic.starts_with("ret") {
            return None;
        }
        let [src, dst] = &i.operands[..] else { continue };
        let Some(dst) = register(dst) else { continue };
        let arg = if i.mnemonic.starts_with("xor") && register(src).as_deref() == Some(dst.as_str()) {
            Arg::Const(0)
        } else if let Some(imm) = src.strip_prefix('$') {
            Arg::Const(number(imm).expect("an immediate"))
        } else if let Some(from) = register(src) {
            get(&held, &from)
        } else if let Some((base, disp)) = memory(src) {
            if i.mnemonic.starts_with("lea") { Arg::Addr(base, disp) } else { Arg::Load(base, disp) }
        } else {
            continue;
        };
        held.push((dst, arg));
    }
    None
}

/// The register a printed SSA name is a version of, `rdx.3` → `rdx`.
fn root(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') && !s.starts_with(|c: char| c.is_ascii_digit())
}

fn strip_casts(mut s: &str) -> &str {
    loop {
        s = s.trim();
        let Some(rest) = ["(uint64_t)", "(uint32_t)", "(void*)", "(int64_t)", "(int32_t)"].iter().find_map(|c| s.strip_prefix(c)) else {
            return s;
        };
        s = rest;
    }
}

/// Does the printed argument `text` say what `arg` is? `own` is whether the block
/// is printed as one no branch reaches, where a register stands for itself.
fn says(arg: &Arg, text: &str, own: bool) -> bool {
    let base_is = |name: &str, base: &str| is_name(name) && (!own || root(name) == base);
    match arg {
        Arg::Const(v) => text == format!("{v:#x}"),
        Arg::In(r) => base_is(text, r),
        Arg::Load(base, disp) => {
            let inner = text.strip_prefix("*(uint64_t*)").unwrap_or("");
            match inner.strip_prefix('&').and_then(|x| x.split_once("->")) {
                Some((name, field)) => base_is(name, base) && field == format!("field_{disp:#x}"),
                None => *disp == 0 && base_is(inner, base),
            }
        }
        Arg::Addr(base, disp) if base == "rsp" => text == format!("&local_{disp:x}"),
        Arg::Addr(base, disp) => {
            let field = if *disp < 0 { format!("field_neg_{:#x}", -disp) } else { format!("field_{disp:#x}") };
            if let Some((name, f)) = text.strip_prefix('&').and_then(|x| x.split_once("->")) {
                return base_is(name, base) && f == field;
            }
            let sum = text.strip_prefix('(').and_then(|x| x.strip_suffix(')')).and_then(|x| x.split_once(" + "));
            sum.is_some_and(|(name, d)| base_is(name, base) && number(d) == Some(*disp))
        }
    }
}

/// Every `sink(...)` the body prints, each with the block it is printed under
/// (its start, and whether it is printed as one no branch reaches) and its
/// arguments, each followed back through the block's printed assignments.
fn printed_calls(pseudo: &[String]) -> Vec<(Option<(u64, bool)>, Vec<String>)> {
    let mut out = Vec::new();
    let mut block: Option<(u64, bool)> = None;
    let mut assigned: Vec<(String, String)> = Vec::new();
    for line in pseudo {
        let line = line.replace(SET_BY_NO_LINE, "");
        let s = line.trim();
        if let Some(at) = s.strip_prefix(UNREACHED) {
            block = number(at.trim()).map(|a| (a as u64, true));
            assigned.clear();
            continue;
        }
        if s.starts_with("block_")
            && let Some((_, at)) = s.split_once("// ")
        {
            block = number(at.trim()).map(|a| (a as u64, false));
            assigned.clear();
            continue;
        }
        if let Some(i) = s.find("sink(") {
            let rest = &s[i + "sink(".len()..];
            let mut depth = 1;
            let end = rest
                .char_indices()
                .find(|&(_, c)| {
                    depth += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    depth == 0
                })
                .map_or(rest.len(), |(j, _)| j);
            let args = top_level(&rest[..end], ',')
                .iter()
                .map(|a| {
                    let mut t = strip_casts(a).to_string();
                    for _ in 0..8 {
                        match assigned.iter().rev().find(|(n, _)| *n == t) {
                            Some((_, v)) => t = strip_casts(v).to_string(),
                            None => break,
                        }
                    }
                    t
                })
                .collect();
            out.push((block, args));
        }
        if let Some((name, value)) = s.strip_suffix(';').and_then(|x| x.split_once(" = "))
            && is_name(name)
        {
            assigned.push((name.to_string(), value.to_string()));
        }
    }
    out
}

/// The mark of a name no line sets is read through; the register after it is still compared, and another mark is not
/// read through.
#[test]
fn the_register_behind_the_mark_is_the_one_compared() {
    let body = [format!("{UNREACHED}0x10"), format!("rax.1 = sink({SET_BY_NO_LINE}r14.6, *(uint64_t*)&{SET_BY_NO_LINE}r14.6->field_0x8, /*call-clobbered*/rcx.2);")];
    let calls = printed_calls(&body);
    let [(Some((0x10, true)), args)] = &calls[..] else { panic!("{calls:?}") };
    let is = |arg: Arg, k: usize| says(&arg, &args[k], true);
    assert!(is(Arg::In("r14".into()), 0) && !is(Arg::In("r15".into()), 0), "{args:?}");
    assert!(is(Arg::Load("r14".into(), 8), 1) && !is(Arg::Load("rbp".into(), 8), 1) && !is(Arg::Load("r14".into(), 16), 1), "{args:?}");
    assert!(!is(Arg::In("rcx".into()), 2), "{args:?}");
}

#[test]
fn every_arm_calls_sink_with_the_arguments_objdump_shows() {
    let dir = tempdir::Dir::new("unreached-arms");
    std::fs::create_dir_all(dir.path().join(".n0x")).expect(".n0x");
    let mut wrong: Vec<String> = Vec::new();
    let mut built = 0;
    for (cc, opt) in [("gcc", "O1"), ("gcc", "O2"), ("clang", "O1"), ("clang", "O2")] {
        let Some(binary) = build(dir.path(), cc, opt) else {
            eprintln!("skipping {cc} -{opt}: not installed or failed");
            continue;
        };
        built += 1;
        let mut unreached_calls = 0;
        for func in ["run", "pick"] {
            let insns = disassemble(&binary, func);
            let start = insns.first().expect("a body").va;
            let calls = insns.iter().filter(|i| i.mnemonic.starts_with("call") && i.operands.first().is_some_and(|o| o.contains("<sink>"))).count();
            let v = tool(dir.path(), &["decomp", "pseudo", "--file", binary.to_str().unwrap(), "--addr", &format!("{start:#x}"), "--style", "ssa"]);
            let pseudo: Vec<String> =
                v["data"]["pseudo"].as_array().unwrap_or_else(|| panic!("{v}")).iter().map(|l| l.as_str().unwrap_or_default().to_string()).collect();
            let printed = printed_calls(&pseudo);
            let at = format!("{cc} -{opt} {func}");
            if printed.len() != calls {
                wrong.push(format!("{at}: objdump has {calls} calls to sink, the body prints {}", printed.len()));
            }
            for (block, args) in &printed {
                let Some((block, own)) = *block else {
                    wrong.push(format!("{at}: a call to sink printed under no block address: {args:?}"));
                    continue;
                };
                unreached_calls += usize::from(own);
                let Some((call, want)) = expected(&insns, block) else {
                    wrong.push(format!("{at}: objdump has no call in the block at {block:#x}"));
                    continue;
                };
                for (k, arg) in want.iter().enumerate() {
                    let text = args.get(k).map_or("<not printed>", String::as_str);
                    if !says(arg, text, own) {
                        wrong.push(format!("{at}: the call at {call:#x} passes {} = {arg:?}, printed `{text}`", ARGS[k]));
                    }
                }
            }
        }
        // The build holds the shape this is about, or it proves nothing.
        assert!(unreached_calls >= 2, "{cc} -{opt}: calls in blocks no branch reaches: {unreached_calls}");
    }
    if built == 0 {
        eprintln!("skipping: neither gcc nor clang");
        return;
    }
    assert!(wrong.is_empty(), "{} arguments printed unlike the bytes:\n{}", wrong.len(), wrong.join("\n"));
}

/// A directory removed when the test ends, without a crate for it.
mod tempdir {
    pub struct Dir(std::path::PathBuf);
    impl Dir {
        pub fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("n0xis-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("temp dir");
            Dir(p)
        }
        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
