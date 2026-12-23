// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **What a floating-point condition prints as, run as C against the processor.**
//!
//! `ucomisd a,b` has four outcomes and a `jcc` holds for a set of them, a NaN's
//! included. The engine printed the negated ones with `~`, the complement of an
//! integer: `if (~v3 > x)` for `!(v3 > x)`, and `(a != b) || (~ordered(a, b))`, which
//! C reads as always true. It also printed "ordered and not equal", which is what
//! `jne` tests, as C's `!=`, which a NaN satisfies.
//!
//! So: every `jcc` a compiler puts after a float compare, in both widths, laid out so
//! that the printed condition is the branch's own and so that it is its negation, and
//! the pairs gcc and clang write for `==` and `!=`. The body the engine prints is
//! compiled as it stands and run beside the function it came from, over every pair of
//! a NaN, the infinities, both zeros and ordinary numbers. The processor is the judge
//! of both.

#![cfg(feature = "oracle")]

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use n0xis_arch::X64;
use n0xis_contracts::Va;
use n0xis_core::{CfgInput, CfgPass, Ctx, DecompInput, DecompPass, DecompStyle, Pass};
use n0xis_sources::ImageSource;

/// `skip`: the branch goes around the one statement, so the `if` around it is the
/// negation. `arms`: both ways return, and the `if` is the branch's own condition.
const ASSEMBLY: &str = "
.intel_syntax noprefix
.text
.macro BEGIN name
.globl \\name
.type \\name,@function
\\name:
.endm
.macro BOTH w cmp jcc
BEGIN skip_\\jcc\\()_\\w
 mov eax, 1
 \\cmp xmm0, xmm1
 \\jcc 1f
 mov eax, 2
1: ret
 .size skip_\\jcc\\()_\\w, .-skip_\\jcc\\()_\\w
BEGIN arms_\\jcc\\()_\\w
 \\cmp xmm0, xmm1
 \\jcc 1f
 mov eax, 2
 ret
1: mov eax, 1
 ret
 .size arms_\\jcc\\()_\\w, .-arms_\\jcc\\()_\\w
.endm
.macro PAIRS w cmp
BEGIN equal_\\w
 mov eax, 2
 \\cmp xmm0, xmm1
 jne 1f
 jp 1f
 mov eax, 1
1: ret
 .size equal_\\w, .-equal_\\w
BEGIN unequal_\\w
 \\cmp xmm0, xmm1
 jne 1f
 jp 1f
 mov eax, 2
 ret
1: mov eax, 1
 ret
 .size unequal_\\w, .-unequal_\\w
.endm
.irp jcc ja, jae, jb, jbe, je, jne, jp, jnp
BOTH sd ucomisd \\jcc
BOTH ss ucomiss \\jcc
.endr
PAIRS sd ucomisd
PAIRS ss ucomiss
.section .note.GNU-stack,\"\",@progbits
";

/// The intrinsics that name a relation C has no operator for, as their names define them.
const PRELUDE: &str = "
#include <stdint.h>
#include <stdio.h>
#include <math.h>
#define __fcmp_uno_sd(a, b) (isnan(a) || isnan(b))
#define __fcmp_ord_sd(a, b) (!isnan(a) && !isnan(b))
#define __fcmp_one_sd(a, b) ((a) < (b) || (a) > (b))
#define __fcmp_ueq_sd(a, b) (!((a) < (b) || (a) > (b)))
#define __fcmp_uno_ss __fcmp_uno_sd
#define __fcmp_ord_ss __fcmp_ord_sd
#define __fcmp_one_ss __fcmp_one_sd
#define __fcmp_ueq_ss __fcmp_ueq_sd
";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().expect("the tool starts");
    assert!(out.status.success(), "{cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("text")
}

/// `nm`'s reading of the library's functions, not the engine's.
fn functions(so: &Path) -> HashMap<String, u64> {
    run(Command::new("nm").arg("--defined-only").arg(so).env("LC_ALL", "C"))
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let (va, kind, name) = (words.next()?, words.next()?, words.next()?);
            (kind == "T" && (name.contains("_sd") || name.contains("_ss"))).then(|| (name.to_string(), u64::from_str_radix(va, 16).expect("hex")))
        })
        .collect()
}

#[test]
fn a_printed_float_condition_holds_where_the_branch_is_taken() {
    if !have("gcc") || !have("nm") {
        eprintln!("skip: needs gcc and nm, nothing was checked");
        return;
    }
    let tmp = std::env::temp_dir().join(format!("n0xis-float-condition-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("tmp dir");
    let (asm, so) = (tmp.join("f.S"), tmp.join("f.so"));
    std::fs::write(&asm, ASSEMBLY).expect("write");
    run(Command::new("gcc").args(["-shared", "-o"]).arg(&so).arg(&asm));
    let functions = functions(&so);
    assert_eq!(functions.len(), 36, "eight branches in two layouts and two pairs, in two widths");

    let image = ImageSource::load(&so).expect("the library loads");
    let arch = X64::new();
    let ctx = Ctx::new(&image, &arch).with_symbols(&image);
    let mut c = String::from(PRELUDE);
    let mut main = String::from("int main(void) {\n");
    let mut checked = 0;
    for (name, va) in &functions {
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(*va), 256)).expect("cfg");
        let out = DecompPass
            .run(
                &ctx,
                DecompInput {
                    cfg,
                    style: DecompStyle::Ssa,
                    explain: false,
                    strip_block_labels: true,
                    var_names: Default::default(),
                    var_types: Default::default(),
                    struct_defs: Default::default(),
                },
            )
            .expect("decompiles");
        let body = out.pseudo.join("\n");
        // The parameters' width is a separate claim, and not this one: the C function
        // takes what the instruction compares.
        let (head, rest) = body.split_once('{').expect("a body");
        assert!(head.contains("xmm0") && head.contains("xmm1"), "{name}: {body}");
        let ty = if name.ends_with("_ss") { "float" } else { "double" };
        c.push_str(&format!("int {name}({ty}, {ty});\nstatic int printed_{name}({ty} xmm0, {ty} xmm1) {{\nuint64_t v1;\n{rest}\n"));
        main.push_str(&format!(
            "  {{ static const {ty} v[] = {{ NAN, -INFINITY, -1.5, -0.0, 0.0, 1.5, 255.0, INFINITY }};\n\
             for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {{ int want = {name}(v[i], v[j]), got = printed_{name}(v[i], v[j]);\n\
             printf(\"%s {name}(%g, %g): the processor %d, the text %d\\n\", want == got ? \"same\" : \"DIFFERS\", (double)v[i], (double)v[j], want, got); }} }}\n"
        ));
        checked += 64;
    }
    main.push_str("  return 0;\n}\n");
    c.push_str(&main);
    let (src, exe) = (tmp.join("printed.c"), tmp.join("printed"));
    std::fs::write(&src, &c).expect("write");
    run(Command::new("gcc").args(["-O0", "-w", "-o"]).arg(&exe).arg(&src).arg(&so).arg("-lm").arg(format!("-Wl,-rpath,{}", tmp.display())));
    let answers = run(&mut Command::new(&exe));
    let _ = std::fs::remove_dir_all(&tmp);
    let wrong: Vec<&str> = answers.lines().filter(|l| l.starts_with("DIFFERS")).collect();
    assert_eq!(answers.lines().count(), checked, "every case ran");
    assert!(wrong.is_empty(), "{} of {checked} printed conditions are not what the processor tests:\n{}", wrong.len(), wrong[..wrong.len().min(20)].join("\n"));
}
