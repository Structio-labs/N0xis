// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **No body reads a name that nothing on the page explains.**
//!
//! A variadic function saves the registers its dots bring, which no parameter is named for.
//! They were printed as `local_48 = v8; local_60 = v14;`: the entry value of a register had
//! taken the name of a variable it met somewhere, and no line sets either. A reader is told
//! a value is stored and not which, and a body that is run stores nothing that was passed.
//!
//! So a name is the signature's, or a line assigns it, or the text says before it what it is
//! (`/*from caller*/rcx.0`). The first test counts the others over the fixtures' every
//! function, by a reader of its own; the second runs what is printed of two variadic
//! functions beside the originals.
//!
//! Behind the `oracle` feature: it needs `gcc`, `clang` and `nm`.

#![cfg(feature = "oracle")]
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

mod support;

const COMPILERS: [(&str, &str); 4] = [("gcc", "g++"), ("clang", "clang++"), ("gcc", "g++"), ("clang", "clang++")];
const LEVELS: [&str; 4] = ["-O1", "-O1", "-O2", "-O2"];

/// What a callee preserves is the caller's to have back, and a body that keeps it says so by
/// its name: `r12.0`. The stack pointer's moves are not in the text.
const STANDS_FOR_ITSELF: [&str; 7] = ["rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"];

/// The second two are the same inside a comment (`/* maybe: from caller rax.0 */`).
const MARKS: [&str; 4] = ["/*from caller*/", "/*set by no line*/", "from caller ", "set by no line "];

fn oracle() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle")
}

struct Dir(PathBuf);
impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("n0xis_{what}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".n0x")).expect("a directory for the fixtures");
        Dir(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `source` as a library in `dir`, by compiler `n` of [`COMPILERS`].
fn built(dir: &Path, source: &str, n: usize) -> PathBuf {
    let cpp = source.ends_with(".cpp");
    let cc = if cpp { COMPILERS[n].1 } else { COMPILERS[n].0 };
    let so = dir.join(format!("{}.{cc}{}.so", source.replace('/', "_"), LEVELS[n]));
    let mut cmd = Command::new(cc);
    // The canary is read through a segment register, which the C a body is run as has no word for.
    let plain = (source == "variadic.c").then_some("-fno-stack-protector");
    cmd.args([LEVELS[n], "-w", "-shared", "-fPIC"]).args(plain).args(cpp.then_some("-std=c++20")).arg(oracle().join(source)).arg("-lm").arg("-o").arg(&so);
    let out = cmd.output().unwrap_or_else(|e| panic!("{cc}: {e}"));
    assert!(out.status.success(), "{cc} on {source}: {}", String::from_utf8_lossy(&out.stderr));
    so
}

/// The functions the library defines, by name.
fn functions(so: &Path) -> Vec<(String, u64)> {
    let out = Command::new("nm").env("LC_ALL", "C").arg("--defined-only").arg(so).output().expect("nm");
    let found: Vec<(String, u64)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (va, kind, name) = (f.next()?, f.next()?, f.next()?);
            (kind.eq_ignore_ascii_case("t") && !name.contains("cold")).then(|| Some((name.to_string(), u64::from_str_radix(va, 16).ok()?)))?
        })
        .collect();
    assert!(!found.is_empty(), "nm names no function in {}", so.display());
    found
}

/// The body of each function at `at`, in one style. An address the engine refuses is left
/// out, and one session that gives fewer answers than it was asked for is a failure.
fn bodies(dir: &Path, so: &Path, at: &[(String, u64)], style: &str) -> Vec<(String, Vec<String>)> {
    let asked = dir.join("asked");
    std::fs::write(&asked, at.iter().map(|(_, va)| format!("decomp pseudo --addr {va:#x} --style {style}\n")).collect::<String>()).expect("the questions");
    let out = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")))
        .current_dir(dir)
        .args(["serve", "--quiet", "--file"])
        .arg(so)
        .stdin(Stdio::from(std::fs::File::open(&asked).expect("the questions")))
        .output()
        .expect("the program under test runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<serde_json::Value> = said.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"))).collect();
    assert_eq!(rows.len(), at.len() + 1, "a greeting and an answer to each question: {}", String::from_utf8_lossy(&out.stderr));
    at.iter()
        .zip(&rows[1..])
        .filter_map(|((name, _), r)| Some((name.clone(), r["data"]["pseudo"].as_array()?.iter().map(|l| l.as_str().expect("a line").to_string()).collect())))
        .collect()
}

/// A name with a version (`rcx.0`), or a merged one (`v8`), as it stands in a line.
struct Seen<'a> {
    name: &'a str,
    marked: bool,
    assigned: bool,
}

fn names(line: &str) -> Vec<Seen<'_>> {
    let b = line.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let (mut out, mut i, mut quoted) = (Vec::new(), 0, false);
    while i < b.len() {
        match b[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            c if !quoted && word(c) => {
                let from = i;
                while i < b.len() && word(b[i]) {
                    i += 1;
                }
                let stem = i;
                if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() && !b[from].is_ascii_digit() {
                    i += 1;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let name = &line[from..i];
                let merged = name.strip_prefix('v').is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()));
                if i > stem || merged {
                    out.push(Seen { name, marked: MARKS.iter().any(|m| line[..from].ends_with(m)), assigned: line[i..].starts_with(" = ") });
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The names `body` reads that nothing on the page explains, each with its line, and how many
/// names it reads. Where versions are printed as they are (`merged` is false) a name two paths
/// meet in is given by no line, so there only what the function was entered with is asked.
fn unexplained(body: &[String], merged: bool) -> (Vec<String>, usize) {
    let given: BTreeSet<&str> = body[1..].iter().flat_map(|l| names(l)).filter(|s| s.assigned).map(|s| s.name).collect();
    let (mut out, mut read) = (Vec::new(), 0);
    for line in &body[1..] {
        for s in names(line).into_iter().filter(|s| !s.assigned) {
            read += 1;
            let (stem, version) = s.name.split_once('.').unwrap_or((s.name, ""));
            let itself = STANDS_FOR_ITSELF.contains(&stem) && (version == "0" || stem == "rsp");
            if !s.marked && !given.contains(s.name) && !itself && (merged || version == "0") {
                out.push(format!("`{}` in `{}`", s.name, line.trim()));
            }
        }
    }
    (out, read)
}

#[test]
fn no_body_reads_a_name_nothing_explains() {
    let dir = Dir::new("explained");
    let sources = ["variadic.c", "emu.c", "emu_fp.c", "emu_calls.c", "emu_switch.c", "emu_simd.c", "lanes.c", "shapes.c", "atomics.c", "call-args/call_args.c", "call-args/call_args.cpp"];
    let (mut read, mut printed, mut unmarked, mut wrong) = (0, 0, 0, Vec::new());
    for source in sources {
        for n in 0..COMPILERS.len() {
            let so = built(&dir.0, source, n);
            let at = functions(&so);
            for style in ["ssa", "structured", "goto"] {
                let all = bodies(&dir.0, &so, &at, style);
                assert!(!all.is_empty(), "{}: no body in {style}", so.display());
                for (name, body) in all {
                    let (bad, seen) = unexplained(&body, style == "ssa");
                    (read, printed) = (read + seen, printed + 1);
                    wrong.extend(bad.into_iter().map(|b| format!("{} {name} {style}: {b}", so.file_name().unwrap().to_string_lossy())));
                    // The same reader over the text without its marks: it has to find what they are on.
                    let bare: Vec<String> = body.iter().map(|l| MARKS.iter().fold(l.clone(), |l, m| l.replace(m, ""))).collect();
                    unmarked += unexplained(&bare, style == "ssa").0.len();
                }
            }
        }
    }
    eprintln!("{printed} bodies, {read} reads of a name, {} unexplained; {unmarked} without the marks", wrong.len());
    assert!(read > 10_000 && unmarked > 500, "too little was looked at: {read} reads, {unmarked} without the marks");
    assert!(wrong.is_empty(), "{} reads of a name nothing explains, the first:\n{}", wrong.len(), wrong[..wrong.len().min(25)].join("\n"));
}

/// `body` as C: a frame whose slots are where their names say, a name for every version, and
/// what the text says came from the caller read from the registers it was entered with. A name
/// nothing explains is a variable nothing set, zero here.
fn as_c(body: &[String]) -> String {
    let spelled = |s: &str| s.replace('.', "_");
    let line_in_c = |line: &str| {
        let mut out = String::new();
        let mut rest = line;
        while let Some(s) = names(rest).into_iter().next() {
            let at = s.name.as_ptr() as usize - rest.as_ptr() as usize;
            let before = &rest[..at];
            match before.strip_suffix("/*from caller*/") {
                Some(b) => {
                    let reg = s.name.trim_end_matches(".0");
                    out += b;
                    out += &reg.strip_prefix("xmm").map_or(format!("at_entry.{reg}"), |n| format!("at_entry.xmm[{n}]"));
                }
                None => {
                    out += before;
                    out += &spelled(s.name);
                }
            }
            rest = &rest[at + s.name.len()..];
        }
        out + rest
    };
    let params = body[0].split_once('(').and_then(|(_, p)| p.rsplit_once(')')).expect("a signature").0;
    let params: Vec<String> = params.split(',').map(str::trim).filter(|p| *p != "...").map(|p| format!("uint64_t {}", p.rsplit([' ', '*']).next().unwrap())).collect();
    let variables: BTreeSet<String> = body[1..].iter().flat_map(|l| names(l)).map(|s| spelled(s.name)).collect();
    let (mut slots, mut code) = (String::new(), String::new());
    for line in &body[1..] {
        let words: Vec<&str> = line.split("//").next().unwrap().trim().trim_end_matches(';').split_whitespace().collect();
        if let [ty, slot] = words[..]
            && let Some(at) = slot.strip_prefix("local_")
        {
            let (sign, at) = at.strip_prefix("neg_").map_or(("+", at), |at| ("-", at));
            // `uint8_t local_18[0x10]`: several places of the frame that are one object.
            let (at, long) = at.find('[').map_or((at, ""), |i| at.split_at(i));
            let slot = slot.trim_end_matches(long);
            slots += &format!("#define {slot} (*({ty}(*){long})(frame + 0x1000 {sign} 0x{at}))\n");
        } else {
            code += &line_in_c(line);
            code.push('\n');
        }
    }
    format!(
        "#include <immintrin.h>\n#include <stdint.h>\n\
         struct {{ uint64_t rdi, rsi, rdx, rcx, r8, r9, rax; __m128 xmm[8]; }} at_entry __attribute__((visibility(\"hidden\")));\n\
         static _Alignas(16) unsigned char frame[0x2000];\n{slots}\
         __attribute__((used, visibility(\"hidden\"))) uint64_t body({}) {{\n{}\n{code}\n\
         __asm__(\".globl entered\\nentered:\\n lea at_entry(%rip),%r11\\n mov %rdi,(%r11)\\n mov %rsi,8(%r11)\\n mov %rdx,16(%r11)\\n mov %rcx,24(%r11)\\n\"\n\
         \" mov %r8,32(%r11)\\n mov %r9,40(%r11)\\n movzbl %al,%eax\\n mov %rax,48(%r11)\\n\"\n\
         \" movaps %xmm0,64(%r11)\\n movaps %xmm1,80(%r11)\\n movaps %xmm2,96(%r11)\\n movaps %xmm3,112(%r11)\\n\"\n\
         \" movaps %xmm4,128(%r11)\\n movaps %xmm5,144(%r11)\\n movaps %xmm6,160(%r11)\\n movaps %xmm7,176(%r11)\\n jmp body\\n\");\n",
        params.join(", "),
        variables.iter().map(|v| format!("uint64_t {v} = 0;")).collect::<String>(),
    )
}

/// Every argument here is in a register, as many as there are: what is past them is read
/// through the address of the caller's words, which a body run elsewhere does not have.
const CALLS: &str = r#"
#include <stdint.h>
#include <stdio.h>
#ifdef INTEGERS
int64_t FN(int n, ...);
int main(void) {
    printf("%lx %lx %lx %lx\n", (long)FN(0), (long)FN(1, 0x1101L), (long)FN(3, 0x1102L, 0x1103L, 0x1104L), (long)FN(5, 1L, 20L, 300L, 4000L, 50000L));
}
#else
int64_t FN(uint64_t kinds, uint64_t n, ...);
int main(void) {
    printf("%lx %lx %lx\n", (long)FN(0, 4, 0x1201L, 0x1202L, 0x1203L, 0x1204L), (long)FN(0x15, 6, 1.5, 0x1205L, 2.25, 0x1206L, 3.125, 0x1207L),
           (long)FN(0xff, 8, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5));
}
#endif
"#;

#[test]
fn a_variadic_body_does_what_the_function_does() {
    let dir = Dir::new("variadic");
    let calls = dir.0.join("calls.c");
    std::fs::write(&calls, CALLS).expect("the calls");
    let run = |what: &Path, function: &str, kind: &str, out: &Path| -> Result<String, String> {
        let made = Command::new("gcc")
            .args(["-w", "-O1", "-fpermissive", "-fwrapv", "-fno-strict-aliasing", &format!("-DFN={function}"), &format!("-D{kind}")])
            .args([calls.as_path(), what])
            .arg("-o")
            .arg(out)
            .output()
            .expect("gcc runs");
        if !made.status.success() {
            return Err(String::from_utf8_lossy(&made.stderr).into_owned());
        }
        let ran = Command::new(out).output().expect("what gcc made runs");
        if ran.status.success() { Ok(String::from_utf8_lossy(&ran.stdout).into_owned()) } else { Err(format!("{}", ran.status)) }
    };
    let mut wrong = Vec::new();
    for n in 0..COMPILERS.len() {
        let so = built(&dir.0, "variadic.c", n);
        let at: Vec<(String, u64)> = functions(&so).into_iter().filter(|(f, _)| f.starts_with("va_")).collect();
        assert_eq!(at.len(), 2, "{at:?}");
        for (name, body) in bodies(&dir.0, &so, &at, "ssa") {
            assert!(body[0].contains("...)"), "the dots are in the line: {}", body[0]);
            let kind = if name == "va_integers" { "INTEGERS" } else { "BOTH" };
            let object = dir.0.join("original.o");
            let made = Command::new(COMPILERS[n].0).args([LEVELS[n], "-w", "-c"]).arg(oracle().join("variadic.c")).arg("-o").arg(&object).status().expect("a compiler runs");
            assert!(made.success());
            let want = run(&object, &name, kind, &dir.0.join("original")).expect("the original");
            let c = dir.0.join("printed.c");
            std::fs::write(&c, as_c(&body)).expect("the body as C");
            let got = run(&c, "entered", kind, &dir.0.join("printed"));
            if got.as_ref() != Ok(&want) {
                wrong.push(format!("{}{} {name}: {want}and what is printed: {}\n{}", COMPILERS[n].0, LEVELS[n], got.unwrap_or_else(|e| e), body.join("\n")));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of 8 bodies do something else:\n{}", wrong.len(), wrong.join("\n\n"));
}
