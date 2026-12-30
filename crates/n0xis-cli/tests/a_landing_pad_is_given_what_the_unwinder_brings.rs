// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **The values an exception landing pad reads, by running the printed body.**
//!
//! No instruction leads to a landing pad, and its body named registers as they stood at the
//! end of the block of the call that threw: after the epilogue had given them back. The
//! memory a `new` is to give back when the constructor throws was printed as
//! `operator delete()` with nothing in it, the exception went on as what `operator new` had
//! returned, and a value only the pad reads was dropped where it was made.
//!
//! So the page is run (`oracle/landing_pads.cpp`): each printed body is compiled as C, with
//! callees that do what the real ones do. One of them is told to throw. In the library the
//! processor and the real unwinder take it from there, and what the cleanups and handlers are
//! given is written down; in the page control goes to the pad the graph has an edge to from
//! that call, and the same is written down. Both lists, and what the function gives back
//! after them, have to be one. The page does not say at what address a pad begins, so one
//! order of its pads has to do for every call and argument of the function.
//!
//! Behind the `oracle` feature: it needs `g++` and `nm`, and `clang++` for its part.

#![cfg(feature = "oracle")]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Each function of the source, and the calls it makes that may be told to throw.
const FUNCTIONS: &[(&str, &[u32])] = &[
    ("lp_one", &[1]),
    ("lp_two", &[1, 2]),
    ("lp_new", &[4]),
    ("lp_catch", &[1]),
    ("lp_slot", &[1]),
    ("lp_nested", &[1, 2, 3]),
    ("lp_loop", &[1, 2, 3]),
];

const FLAGS: &[&str] = &["-shared", "-fPIC", "-w", "-fno-stack-protector", "-Wl,-Bsymbolic"];

/// What the printed names of the callees are in C.
const NAMES: &[(&str, &str)] = &[
    ("operator new(unsigned long)(", "op_new("),
    ("operator delete(void*, unsigned long)(", "op_delete("),
    ("Built::Built(long)(", "THROWS(4, built, "),
    ("Held::~Held()(", "held_gone("),
    ("Slots::~Slots()(", "slots_gone("),
    ("lp_may(", "THROWS_BY_ITS_ARGUMENT("),
    ("libstdc___so_6____cxa_begin_catch(", "begin_catch("),
    ("libstdc___so_6____cxa_end_catch(", "end_catch("),
    ("libgcc_s_so_1___Unwind_Resume(", "return resumed("),
    ("/*call-clobbered*/", "POISON"),
];

/// What the bodies call. `goto *pad` leaves the expression a call stands in, as a throw does.
const CALLEES: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#define POISON 0xdeadbeefdeadbeefull
#define TOKEN 0x5eedull
static long chosen, count, ended, tags[16], values[16];
static int32_t thrown;
static uint64_t given[5];
static void lp_note(long tag, long value, ...) { if (count < 16) tags[count] = tag, values[count++] = value; }
static uint64_t __exception_object(void) { return TOKEN; }
static uint64_t __exception_selector(void) { return caught; }
static uint64_t begin_catch(uint64_t object, ...) { if (object != TOKEN) lp_note(97, object); return (uint64_t)&thrown; }
static uint64_t end_catch() { return POISON; }
static uint64_t resumed(uint64_t object, ...) { if (object != TOKEN) lp_note(98, object); ended = 1; return 0; }
static int place[8];
static long steps;
static sigjmp_buf astray;
static void stray(int signal) { siglongjmp(astray, 1); }
static uint64_t may(long which, ...) { if (++steps > 50) stray(0); return which * 5; }
static uint64_t lp_mix(long v, ...) { return v * 3 + 1; }
static uint64_t lp_after(long v, ...) { return v + 1; }
static uint64_t lp_fill(long *four, long from, ...) { for (long i = 0; i < 4; i++) four[i] = from + i * 10; return POISON; }
static uint64_t held_gone(long *held, ...) { lp_note(1, *held); return POISON; }
static uint64_t slots_gone(long *slots, ...) { lp_note(4, slots[1]); return POISON; }
static uint64_t op_new(uint64_t size, ...) { return (uint64_t)given; }
static uint64_t op_delete(uint64_t what, ...) { lp_note(6, what == (uint64_t)given); return POISON; }
static uint64_t built(uint64_t *what, long a, ...) { lp_note(5, what == given); what[0] = a; return POISON; }
#define THROWS(which, callee, ...) ({ uint64_t back = callee(__VA_ARGS__); if (chosen == (which)) { thrown = 1000 + (which); goto *pads[place[which]]; } back; })
#define THROWS_BY_ITS_ARGUMENT(which, ...) ({ uint64_t now = (uint32_t)(which); if (chosen == now) { thrown = 1000 + now; goto *pads[place[now]]; } may(now); })
"#;

const REAL: &str = r#"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <unistd.h>
extern "C" long page_run(const char *name, long which, long pad, long a, long *tag, long *value, long *count);
static std::string noted(const long *tag, const long *value, long count, long back) {
    std::string all;
    for (long n = 0; n < count; n++) all += std::to_string(tag[n]) + "=" + std::to_string(value[n]) + ",";
    return all + "back=" + std::to_string(back);
}
// LIBRARY, and for each function its name, how many pads it has and "which:pad" of its calls.
int main(int argc, char **argv) {
    alarm(60);
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) { puts(dlerror()); return 2; }
    auto choose = (void (*)(long))dlsym(lib, "lp_choose");
    auto noted_there = (long (*)(long *, long *))dlsym(lib, "lp_noted");
    for (int i = 2; i < argc;) {
        const char *name = argv[i++];
        int pads = atoi(argv[i++]), first = i;
        while (i < argc && strchr(argv[i], ':')) i++;
        auto f = (long (*)(long))dlsym(lib, name);
        int order[8] = {0, 1, 2, 3, 4, 5, 6, 7};
        std::string said, wrong;
        do {
            said.clear(), wrong.clear();
            for (int c = first; c < i; c++) {
                long which, pad;
                sscanf(argv[c], "%ld:%ld", &which, &pad);
                for (long a = 3; a < 40; a += 17) {
                    long tag[16], value[16], back = -1;
                    choose(which);
                    bool out = false;
                    try { back = f(a); } catch (int) { out = true; }
                    if (!strcmp(name, "lp_new") && !out) back = 0;
                    long count = noted_there(tag, value);
                    std::string real = noted(tag, value, count, back);
                    back = page_run(name, which, order[pad], a, tag, value, &count);
                    std::string page = noted(tag, value, count, back);
                    std::string of = std::string(name) + " " + std::to_string(which) + " " + std::to_string(a) + (out ? " threw " : " returned ");
                    said += of + real + "\n";
                    if (real != page) wrong += "WRONG " + of + real + ", and the page " + page + "\n";
                }
            }
        } while (!wrong.empty() && std::next_permutation(order, order + pads));
        printf("%s%s", said.c_str(), wrong.c_str());
    }
}
"#;

struct Page {
    body: String,
    /// The pad each call that may be told to throw has an edge to.
    pads: BTreeMap<u32, u64>,
}

fn ran(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{what}: {said}{}", String::from_utf8_lossy(&out.stderr));
    said
}

fn asked(dir: &Path, args: &[&str]) -> serde_json::Value {
    let mut cmd = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
    serde_json::from_str(&ran(cmd.args(args).arg("--quiet").current_dir(dir), "n0xis")).expect("JSON")
}

fn address(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().expect("an address").trim_start_matches("0x"), 16).expect("hexadecimal")
}

/// The pad each call that may be told to throw has an edge to: the graph's word, which the
/// run then holds against the unwinder's.
fn pads_of(graph: &serde_json::Value) -> BTreeMap<u32, u64> {
    let blocks = graph["data"]["blocks"].as_array().expect("blocks");
    let to = |b: &serde_json::Value| b["successors"].as_array().and_then(|s| s.iter().find(|s| s["kind"] == "eh")).map(|s| address(&s["to"]));
    let mut pads = BTreeMap::new();
    for b in blocks {
        let Some(pad) = to(b) else { continue };
        let insns = b["insns"].as_array().expect("instructions");
        let name = insns.last().and_then(|i| i["target_name"].as_str()).unwrap_or_default().to_string();
        let which = if name.contains("Built") {
            Some(4)
        } else if name.contains("lp_may") {
            // `mov edi, 2`, or through another register of the same value at -O0.
            insns.iter().rev().find_map(|i| i["text"].as_str().and_then(|t| t.strip_prefix("mov edi")).and_then(|t| t.trim_start_matches([',', ' ']).trim_end_matches('h').parse().ok()))
        } else {
            None
        };
        let which: Vec<u32> = which.map_or(if name.contains("lp_may") { vec![1, 2, 3] } else { Vec::new() }, |w| vec![w]);
        for w in which {
            pads.insert(w, pad);
        }
    }
    pads
}

/// The body as C: `rax.2` is `rax_2`, a local is at the offset its name says, and the k-th
/// pad printed begins at the label `pad_k`.
/// And how many there are.
fn as_c(name: &str, page: &Page) -> (String, usize) {
    let mut words = BTreeSet::new();
    let (mut out, mut pads) = (String::new(), 0);
    for line in page.body.lines().skip(1) {
        if line.contains("exception landing pad") {
            out.push_str(&format!("pad_{pads}:;\n"));
            pads += 1;
            continue;
        }
        let mut line = line.to_string();
        for (from, to) in NAMES {
            line = line.replace(from, to);
        }
        let line = line.split("//").next().expect("a first part");
        if let Some((of, name)) = line.trim().strip_suffix(';').and_then(|l| l.split_once(" local_"))
            && !of.contains(['=', ' '])
            // `uint8_t local_18[0x10]`: several places of the frame that are one object.
            && let (name, long) = name.find('[').map_or((name, ""), |i| name.split_at(i))
            && let (sign, digits) = name.strip_prefix("neg_").map_or(('+', name), |below| ('-', below))
            && let Ok(offset) = u32::from_str_radix(digits, 16)
        {
            out.push_str(&format!("#undef local_{name}\n#define local_{name} (*({of}(*){long})(frame + 256 {sign} {offset}))\n"));
            continue;
        }
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let chars: Vec<char> = line.chars().collect();
        let mut text = String::new();
        for (i, &c) in chars.iter().enumerate() {
            let version = c == '.' && i > 0 && is_word(chars[i - 1]) && chars.get(i + 1).is_some_and(char::is_ascii_digit);
            text.push(if version { '_' } else { c });
        }
        words.extend(text.split(|c: char| !is_word(c)).filter(|w| w.starts_with(['r', 'v']) && w.ends_with(|c: char| c.is_ascii_digit())).map(str::to_string));
        // A label before the end of a block, which C does not take.
        out.push_str(&if text.trim_end().ends_with(':') { format!("{};", text.trim_end()) } else { text });
        out.push('\n');
    }
    words.retain(|w| w.contains('_') || w.starts_with('v'));
    let declared: String = words.iter().map(|w| format!("    uint64_t {w} = POISON;\n")).collect();
    let table: Vec<String> = (0..pads).map(|pad| format!("&&pad_{pad}")).collect();
    let all: BTreeSet<u64> = page.pads.values().copied().collect();
    assert!(all.len() <= pads, "{name}: the calls lead to {} pads, and the page has {pads}:\n{}", all.len(), page.body);
    (format!("static uint64_t printed_{name}(uint64_t rdi) {{\n    _Alignas(16) unsigned char frame[512];\n    void *pads[] = {{{}}};\n{declared}{out}\n", table.join(", ")), pads)
}

/// Builds the source, prints each body, and runs it beside the original. The bodies, by name.
fn run_the_pages(compiler: &str, flags: &[&str], functions: &[(&str, &[u32])]) -> Option<BTreeMap<String, String>> {
    if !Command::new(compiler).arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("skip: no {compiler}, and its bodies were not checked");
        return None;
    }
    let tag = format!("{compiler}{}", flags.concat());
    let tmp: PathBuf = std::env::temp_dir().join(format!("n0xis-pads-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join(".n0x")).expect("a folder");
    let oracle = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle");
    let sources = ["landing_pads.cpp", "landing_pads_callees.cpp"].map(|s| oracle.join(s));
    ran(Command::new(compiler).args(FLAGS).args(flags).arg("-o").arg(tmp.join("pads.so")).args(&sources), "the library is built");
    let symbols = ran(Command::new("nm").arg("--defined-only").arg(tmp.join("pads.so")), "nm");
    let (mut c, mut run, mut bodies) = (CALLEES.replace("return caught;", "return 1;"), String::new(), BTreeMap::new());
    let (mut wanted, mut cases): (Vec<String>, usize) = (Vec::new(), 0);
    for (name, throws) in functions {
        let addr = symbols.lines().find(|l| l.ends_with(&format!(" {name}"))).and_then(|l| l.split(' ').next()).map(|a| format!("0x{a}")).expect("the library has it");
        let answer = asked(&tmp, &["decomp", "pseudo", "--file", "pads.so", "--addr", &addr]);
        let lines: Vec<&str> = answer["data"]["pseudo"].as_array().expect("lines").iter().map(|l| l.as_str().expect("text")).collect();
        let page = Page { body: lines.join("\n"), pads: pads_of(&asked(&tmp, &["ir", "build", "--file", "pads.so", "--addr", &addr])) };
        let (body, pads) = as_c(name, &page);
        c.push_str(&body);
        let all: BTreeSet<u64> = page.pads.values().copied().collect();
        wanted.extend([name.to_string(), pads.to_string()]);
        for which in std::iter::once(&0).chain(*throws) {
            let pad = page.pads.get(which).map_or(0, |pad| all.iter().position(|p| p == pad).expect("one of them"));
            assert!(*which == 0 || page.pads.contains_key(which), "{tag}: {name}: an edge from call {which}: {:x?}", page.pads);
            wanted.push(format!("{which}:{pad}"));
            cases += 3;
        }
        run.push_str(&format!("    if (!strcmp(name, \"{name}\")) back = printed_{name}(a);\n"));
        bodies.insert(name.to_string(), page.body);
    }
    c.push_str(&format!(
        r#"
long page_run(const char *name, long which, long pad, long a, long *tag, long *value, long *n) {{
    volatile long back = -1;
    chosen = which, count = 0, ended = 0, steps = 0, place[which] = pad;
    signal(SIGSEGV, stray), signal(SIGBUS, stray);
    if (sigsetjmp(astray, 1)) lp_note(99, 0);
    else {{
{run}    }}
    memcpy(tag, tags, sizeof tags);
    memcpy(value, values, sizeof values);
    *n = count;
    if (!strcmp(name, "lp_new") && !ended) back = back == (long)given ? 0 : back;
    return ended ? -1 : back;
}}
"#
    ));
    std::fs::write(tmp.join("page.c"), &c).expect("written");
    std::fs::write(tmp.join("real.cpp"), REAL).expect("written");
    ran(Command::new("gcc").args(["-std=gnu17", "-w", "-fpermissive", "-O0", "-fwrapv", "-c", "-o"]).arg(tmp.join("page.o")).arg(tmp.join("page.c")), &format!("{tag}: the bodies printed are compiled"));
    ran(Command::new("g++").arg("-o").arg(tmp.join("run")).arg(tmp.join("real.cpp")).arg(tmp.join("page.o")).arg("-ldl"), "the harness is built");
    let said = ran(Command::new(tmp.join("run")).arg(tmp.join("pads.so")).args(&wanted), "the bodies are run");

    let (wrong, said): (Vec<&str>, Vec<&str>) = said.lines().partition(|l| l.starts_with("WRONG"));
    assert_eq!(said.len(), cases, "{tag}: every case is run");
    let threw = said.iter().filter(|l| l.contains(" threw ")).count();
    assert!(threw >= 9, "{tag}: the library threw out of its functions {threw} times");
    assert!(wrong.is_empty(), "{tag}: function, call that throws, argument, what was given to the cleanups (the page is in {}):\n{}", tmp.display(), wrong.join("\n"));
    let _ = std::fs::remove_dir_all(&tmp);
    Some(bodies)
}

/// Every pad of the source reads what the unwinder brings it, by both compilers.
#[test]
fn a_landing_pad_is_given_what_the_unwinder_brings() {
    // gcc puts the handlers of `lp_nested` in a part of their own at `-O2`, entered in three
    // places, which the engine does not take for a part of the function.
    let whole = &["-O2", "-fno-reorder-blocks-and-partition"][..];
    let apart: Vec<(&str, &[u32])> = FUNCTIONS.iter().copied().filter(|(name, _)| *name != "lp_nested").collect();
    for (compiler, flags, functions) in [("g++", &["-O0"][..], FUNCTIONS), ("g++", whole, FUNCTIONS), ("g++", &["-O2"], &apart), ("clang++", &["-O0"], FUNCTIONS), ("clang++", &["-O2"], FUNCTIONS)] {
        run_the_pages(compiler, flags, functions);
    }
}
