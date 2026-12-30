// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Every vector instruction the lift names, `xadd`, `xchg` and `cmpxchg`, and the string
//! instructions, against the processor running the same bytes.
//!
//! The vector forms are met by walking the encoding space, so a row added to the lift's
//! table is run here without being named here: what is lifted and answered by the
//! emulator is compared, and what the emulator does not answer is a list that has to be
//! kept true. Each runs over values that tell the forms apart: lanes that saturate at
//! either end, that differ in sign, whose product fills the upper half.
//!
//! The bytes go into an executable page between a prologue that loads the registers and
//! an epilogue that keeps them, and through CFG, SSA and the optimizer once for every
//! place an answer can be in.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::collections::{BTreeMap, BTreeSet};

use n0xis_arch::{Arch, CallTarget, MicroExpr, MicroStmt, X64, vector_reads};
use n0xis_contracts::Va;
use n0xis_core::{CfgInput, CfgPass, Ctx, EmuConfig, Emulator, OptimizePass, Pass, SsaBlock, SsaPass};
use n0xis_sources::Snapshot;

/// What an instruction starts from and what it leaves. `rsi` points at `memory`.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq)]
struct State {
    xmm0: u128,
    xmm1: u128,
    rax: u64,
    rcx: u64,
    rdx: u64,
    flags: u64,
    memory: [u64; 4],
}

const PROLOGUE: &[u8] = &[
    0x48, 0x8d, 0x77, 0x40, // lea rsi, [rdi+0x40]
    0x66, 0x0f, 0x6f, 0x07, // movdqa xmm0, [rdi]
    0x66, 0x0f, 0x6f, 0x4f, 0x10, // movdqa xmm1, [rdi+0x10]
    0x48, 0x8b, 0x47, 0x20, // mov rax, [rdi+0x20]
    0x48, 0x8b, 0x4f, 0x28, // mov rcx, [rdi+0x28]
    0x48, 0x8b, 0x57, 0x30, // mov rdx, [rdi+0x30]
];
const EPILOGUE: &[u8] = &[
    0x66, 0x0f, 0x7f, 0x07, // movdqa [rdi], xmm0
    0x66, 0x0f, 0x7f, 0x4f, 0x10, // movdqa [rdi+0x10], xmm1
    0x48, 0x89, 0x47, 0x20, // mov [rdi+0x20], rax
    0x48, 0x89, 0x4f, 0x28, // mov [rdi+0x28], rcx
    0x48, 0x89, 0x57, 0x30, // mov [rdi+0x30], rdx
    0x9c, // pushfq
    0x8f, 0x47, 0x38, // pop [rdi+0x38]
    0xc3,
];

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

/// A page the processor runs instructions from.
struct Processor {
    page: *mut u8,
}

impl Processor {
    const LEN: usize = 4096;

    fn new() -> Self {
        // SAFETY: a fresh anonymous mapping, read, written and executed.
        let page = unsafe { mmap(std::ptr::null_mut(), Self::LEN, 7, 0x22, -1, 0) };
        assert!(page as isize != -1, "mmap failed");
        Processor { page }
    }

    /// `insn` between the prologue and the epilogue, ready to run. It must touch no
    /// register `State` does not hold, and no memory but `State::memory`.
    fn load(&mut self, insn: &[u8]) -> impl Fn(State) -> State {
        let code = [PROLOGUE, insn, EPILOGUE].concat();
        // SAFETY: the page is ours and longer than any instruction with its frame.
        let run: extern "sysv64" fn(*mut State) = unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), self.page, code.len());
            std::mem::transmute(self.page)
        };
        move |mut state| {
            run(&mut state);
            state
        }
    }
}

impl Drop for Processor {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made.
        unsafe { munmap(self.page, Self::LEN) };
    }
}

const MEMORY: u64 = 0x2000;

/// An instruction and what puts one part of its answer into `rax`, through the pipeline
/// as far as SSA and as far as the optimizer.
struct Lifted {
    forms: [Vec<SsaBlock>; 2],
}

impl Lifted {
    fn new(insn: &[u8], tail: &[u8]) -> Self {
        let code = [insn, tail].concat();
        let snap = Snapshot::builder().region(Va(0x1000), code.clone()).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), code.len())).expect("cfg");
        let ssa = SsaPass.run(&ctx, cfg).expect("ssa");
        let optimized = OptimizePass.run(&ctx, ssa.clone()).expect("optimize");
        Lifted { forms: [ssa.blocks, optimized.blocks] }
    }

    /// `rax` at the return, in each form, or what the emulator could not answer.
    fn run(&self, from: &State) -> Result<u64, String> {
        let [ssa, optimized] = self.forms.each_ref().map(|blocks| {
            let mut emu = Emulator::with_config(blocks, None, EmuConfig::default());
            emu.set_var_wide("xmm0", from.xmm0).set_var_wide("xmm1", from.xmm1);
            emu.set_var("rax", from.rax).set_var("rcx", from.rcx).set_var("rdx", from.rdx).set_var("rsi", MEMORY).set_var("rdi", 0);
            for (i, word) in from.memory.iter().enumerate() {
                emu.write_mem(MEMORY + 8 * i as u64, *word, 64);
            }
            emu.run().map_err(|e| e.to_string()).and_then(|r| r.ret.ok_or("returned nothing".to_string()))
        });
        match (ssa, optimized) {
            (Ok(a), Ok(b)) if a != b => panic!("the optimizer changed the answer on {from:x?}: {a:#x}, then {b:#x}"),
            (Ok(a), _) => Ok(a),
            (Err(e), _) => Err(e),
        }
    }
}

/// A name, the instructions that bring the answer to `rax`, and where the
/// processor left it.
type Place = (&'static str, &'static [u8], fn(&State) -> u64);

/// Where an answer can be, and what brings it to `rax`.
const PLACES: [Place; 7] = [
    ("xmm0 low", &[0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3], |s| s.xmm0 as u64),
    ("xmm0 high", &[0x66, 0x0f, 0x73, 0xd8, 0x08, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3], |s| (s.xmm0 >> 64) as u64),
    ("rax", &[0xc3], |s| s.rax),
    ("rcx", &[0x48, 0x89, 0xc8, 0xc3], |s| s.rcx),
    ("rdx", &[0x48, 0x89, 0xd0, 0xc3], |s| s.rdx),
    ("[rsi]", &[0x48, 0x8b, 0x06, 0xc3], |s| s.memory[0]),
    ("[rsi+8]", &[0x48, 0x8b, 0x46, 0x08, 0xc3], |s| s.memory[1]),
];

/// The vector instructions the lift names over `xmm0`, `xmm1`, `eax`, `ecx` and `[rsi]`,
/// with their mnemonics and the places they write: every legacy and VEX encoding of the three opcode maps, an
/// immediate's meanings by a handful of values.
fn vector_instructions(arch: &X64) -> BTreeMap<Vec<u8>, (String, BTreeSet<&'static str>)> {
    let mut starts: Vec<(u8, Vec<u8>)> = Vec::new();
    for (map, bytes) in [(1, &[0x0f][..]), (2, &[0x0f, 0x38]), (3, &[0x0f, 0x3a])] {
        for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3]] {
            for wide in [&[][..], &[0x48]] {
                starts.push((map, [prefix, wide, bytes].concat()));
            }
        }
        for pp in 0..4u8 {
            for w in [0, 0x80] {
                // The first source is `xmm0`, which an unused one is spelled as, or `xmm1`.
                for first in [0x78, 0x70] {
                    starts.push((map, vec![0xc4, 0xe0 | map, w | first | pp]));
                }
            }
        }
    }
    let mut found = BTreeMap::new();
    // The prefix for a 64-bit operand changes nothing in most of these.
    let mut texts = BTreeSet::new();
    for (map, start) in starts {
        for opcode in 0..=0xffu8 {
            // The groups that shift a register by an immediate are told by `/n`.
            let grouped = map == 1 && (0x71..=0x73).contains(&opcode);
            // What a scalar operation keeps is its first source's and not the destination's:
            // it shows only where the two are not one register, so that is asked as well,
            // `op xmm0, xmm1, xmm0` with `eax` where the last one is an integer.
            let apart = start[0] == 0xc4 && start[2] & 0x78 == 0x70;
            let modrm: Vec<u8> = if grouped { (0..8).map(|n| 0xc0 | n << 3).collect() } else if apart { vec![0xc0] } else { vec![0xc1, 0x06] };
            let immediates: &[u8] = if map == 3 || grouped || (0xc2..=0xc6).contains(&opcode) || opcode == 0x70 { &[0x01, 0x04, 0x0b, 0x1b, 0x72, 0xff] } else { &[0] };
            for m in &modrm {
                for immediate in immediates {
                    let code = [&start[..], &[opcode, *m, *immediate]].concat();
                    let Ok(insn) = arch.decode(&code, Va(0x1000)) else { continue };
                    // A blend names its mask in the immediate: any register of the sixteen.
                    let others = (2..16).any(|n| insn.text.contains(&format!("xmm{n}")));
                    let stmts = arch.lift(&insn, "sysv");
                    if insn.text.contains("xmm") && !insn.text.contains("ymm") && !others && names_an_operation(&stmts) && texts.insert(insn.text.clone()) {
                        found.insert(insn.bytes, (insn.mnemonic, stmts.iter().flat_map(places_written).copied().collect()));
                    }
                }
            }
        }
    }
    found
}

/// A multiply-add of four operands (FMA4): VEX, the third opcode map, `5c` to `5f` or `68` to `7f`.
fn of_four_operands(code: &[u8]) -> bool {
    code[0] == 0xc4 && code[1] & 0x1f == 3 && matches!(code[3], 0x5c..=0x5f | 0x68..=0x6f | 0x78..=0x7f)
}

/// The places of [`PLACES`] a statement writes.
fn places_written(stmt: &MicroStmt) -> &'static [&'static str] {
    match stmt {
        MicroStmt::Store { .. } => &["[rsi]", "[rsi+8]"],
        MicroStmt::Assign { dst, .. } => match dst.as_str() {
            "xmm0" => &["xmm0 low", "xmm0 high"],
            "rax" => &["rax"],
            "rcx" => &["rcx"],
            _ => &[],
        },
        _ => &[],
    }
}

/// Whether the statements write a value through an intrinsic, and leave nothing as text.
fn names_an_operation(stmts: &[MicroStmt]) -> bool {
    !stmts.iter().any(|s| matches!(s, MicroStmt::Unlifted { .. }))
        && stmts.iter().any(|s| match s {
            MicroStmt::Assign { value, .. } | MicroStmt::Store { value, .. } => names_one(value),
            _ => false,
        })
}

fn names_one(e: &MicroExpr) -> bool {
    match e {
        MicroExpr::Call { target: CallTarget::Intrinsic(_), .. } => true,
        MicroExpr::Cast { expr, .. } => names_one(expr),
        MicroExpr::Binary(_, l, r) => names_one(l) || names_one(r),
        _ => false,
    }
}

/// What the lift names and the emulator has no answer for, so that nothing here checks
/// it: by the legacy spelling, and the fused multiply-adds as one. Anything else that
/// stops being answered fails, and so does one that starts.
const NOT_ANSWERED: &[&str] = &[
    "broadcastss", "cvtph2ps", "cvtps2ph", "fma", "insertps", "pblendd", "pbroadcastb", "pbroadcastd", "pbroadcastq", "pbroadcastw", "permilpd", "permilps",
    // A reciprocal: the manual gives a bound for its error and each processor its digits.
    "rcpps", "rcpss", "rsqrtps", "rsqrtss",
];

#[test]
fn a_vector_instruction_computes_what_the_processor_computes() {
    if !(is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma") && is_x86_feature_detected!("f16c")) {
        eprintln!("skip: this processor has no AVX2 — nothing was checked");
        return;
    }
    // Some processors run the multiply-adds of four operands without saying they have them; the others stop at one.
    let fma4 = std::arch::x86_64::__cpuid(0x8000_0001).ecx & 1 << 16 != 0;
    let arch = X64::new();
    let mut processor = Processor::new();
    // Lanes at the ends of their ranges, of both signs, equal and unequal; bytes that
    // index; doubles and floats, a NaN and an infinity among them.
    let doubles = |a: f64, b: f64| u128::from(a.to_bits()) | u128::from(b.to_bits()) << 64;
    let floats = |l: [f32; 4]| l.iter().rev().fold(0u128, |acc, f| acc << 32 | u128::from(f.to_bits()));
    let pairs = [
        (0x7fff_8000_ffff_0001_7f80_ff01_8000_7fff, 0x7fff_8000_0001_ffff_0180_7fff_8000_8000),
        (0x8000_0000_7fff_ffff_ffff_ffff_0000_0001, 0x8000_0000_7fff_ffff_0000_0002_ffff_fffe),
        (0x0123_4567_89ab_cdef_fedc_ba98_7654_3210, 0x0f0e_8d0c_0b0a_0908_8706_0504_0302_8100),
        (0x8000_0000_0000_0000_7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff_7fff_ffff_ffff_ffff),
        (0xdead_beef_cafe_babe_0bad_f00d_1337_c0de, 0xffff_ffff_0000_0000_dead_beef_0000_0005),
        (doubles(1.5, -2.25), doubles(-3.0, 1024.0)),
        (doubles(f64::NAN, 9.0), doubles(1.0, f64::INFINITY)),
        (floats([1.5, -2.0, 4.0, 0.0]), floats([-3.5, 9.0, f32::NAN, -0.0])),
    ];
    let mut wrong = Vec::new();
    let mut unanswered = BTreeSet::new();
    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    let starts = pairs.map(|(a, b)| {
        let memory = [b as u64, (b >> 64) as u64, 0, 0];
        State { xmm0: a, xmm1: b, rax: 0x1111_2222_3333_4444, rcx: 0x5555_6666_f777_8889, rdx: 3, flags: 0, memory }
    });
    for (code, (mnemonic, written)) in vector_instructions(&arch) {
        if !fma4 && of_four_operands(&code) {
            continue;
        }
        let run = processor.load(&code);
        let ends = starts.map(&run);
        for (place, tail, of) in PLACES {
            if !written.contains(place) {
                if starts.iter().zip(&ends).any(|(from, to)| of(from) != of(to)) {
                    wrong.push(format!("{mnemonic} {code:02x?}: the processor writes {place}, the IR does not"));
                }
                continue;
            }
            let lifted = Lifted::new(&code, tail);
            for (from, to) in starts.iter().zip(&ends) {
                let answer = match lifted.run(from) {
                    Ok(answer) => answer,
                    Err(e) => {
                        assert!(e.contains(&mnemonic.replacen('v', "", 1)) || e.contains(&mnemonic), "{mnemonic}: {e}");
                        let name = mnemonic.strip_prefix('v').unwrap_or(&mnemonic);
                        let fused = ["fmadd", "fmsub", "fnmadd", "fnmsub"].iter().any(|p| name.starts_with(p));
                        unanswered.insert(if fused { "fma".to_string() } else { name.to_string() });
                        continue;
                    }
                };
                *checked.entry(mnemonic.clone()).or_default() += 1;
                let left = of(to);
                if answer != left {
                    wrong.push(format!("{mnemonic} {code:02x?} {place}: the processor {left:#x}, the IR {answer:#x}, from {:#x} {:#x}", from.xmm0, from.xmm1));
                }
            }
        }
    }
    eprintln!("{} instructions compared, {} answers: {:?}", checked.len(), checked.values().sum::<usize>(), checked.keys().collect::<Vec<_>>());
    eprintln!("not answered: {unanswered:?}");
    assert!(wrong.is_empty(), "{} wrong; first: {:#?}", wrong.len(), &wrong[..wrong.len().min(30)]);
    assert_eq!(unanswered.iter().map(String::as_str).collect::<Vec<_>>(), NOT_ANSWERED, "what is lifted and checked by nothing");
    assert!(checked.len() > 250, "compared only {}", checked.len());
}

/// `movs`, `stos` and `lods` in their four widths, by themselves and `movs` and `stos`
/// under `rep`: the memory, the count and where the two addresses are left, from an address
/// a little above the source, where each element copied may be one just written.
#[test]
fn a_string_instruction_moves_what_the_processor_moves() {
    const PLACES: [Place; 7] = [
        ("rax", &[0xc3], |s| s.rax),
        ("rcx", &[0x48, 0x89, 0xc8, 0xc3], |s| s.rcx),
        ("the addresses", &[0x48, 0x89, 0xd0, 0xc3], |s| s.rdx),
        ("[rsi]", &[0x48, 0x8b, 0x06, 0xc3], |s| s.memory[0]),
        ("[rsi+8]", &[0x48, 0x8b, 0x46, 0x08, 0xc3], |s| s.memory[1]),
        ("[rsi+16]", &[0x48, 0x8b, 0x46, 0x10, 0xc3], |s| s.memory[2]),
        ("[rsi+24]", &[0x48, 0x8b, 0x46, 0x18, 0xc3], |s| s.memory[3]),
    ];
    let mut processor = Processor::new();
    let (mut wrong, mut checked) = (Vec::new(), 0);
    for (name, opcode, prefixes) in [("movs", 0xa4u8, &[&[][..], &[0xf3]][..]), ("stos", 0xaa, &[&[], &[0xf3]]), ("lods", 0xac, &[&[]])] {
        for (width, size, wide) in [(&[][..], 1u8, 0u8), (&[0x66], 2, 1), (&[], 4, 1), (&[0x48], 8, 1)] {
            for prefix in prefixes {
                let insn = [prefix, width, &[opcode + wide]].concat();
                for above in [1u8, 2, 8, 16] {
                    let code = [
                        // push rdi; push rsi; lea rdi, [rsi+above]
                        &[0x57, 0x56, 0x48, 0x8d, 0x7e, above][..],
                        &insn,
                        // rdx = (rdi - what rsi was) + ((rsi - what it was) << 16)
                        &[0x48, 0x89, 0xfa, 0x48, 0x2b, 0x14, 0x24, 0x48, 0x2b, 0x34, 0x24, 0x48, 0xc1, 0xe6, 0x10, 0x48, 0x01, 0xf2],
                        // pop rsi; pop rdi
                        &[0x5e, 0x5f],
                    ]
                    .concat();
                    let run = processor.load(&code);
                    let lifted = PLACES.map(|(_, tail, _)| Lifted::new(&code, tail));
                    for count in (0..=3u8).filter(|n| above + n.max(&1) * size <= 32) {
                        let memory = [0x1716_1514_1312_1110, 0x2726_2524_2322_2120, 0x3736_3534_3332_3130, 0x4746_4544_4342_4140];
                        let from = State { xmm0: 0, xmm1: 0, rax: 0x8182_8384_8586_8788, rcx: count.into(), rdx: 5, flags: 0, memory };
                        let to = run(from);
                        for ((place, _, of), lifted) in PLACES.iter().zip(&lifted) {
                            let answer = lifted.run(&from).unwrap_or_else(|e| panic!("{name} {insn:02x?}: {e}"));
                            checked += 1;
                            if answer != of(&to) {
                                wrong.push(format!("{name} {insn:02x?}, {count} times, {above} above, {place}: the processor {:#x}, the IR {answer:#x}", of(&to)));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong of {checked}; first: {:#?}", wrong.len(), &wrong[..wrong.len().min(20)]);
    assert!(checked > 1500, "compared only {checked}");
}

/// What a scalar fused multiply-add is said to read of its registers, asked of the
/// processor: it is in [`NOT_ANSWERED`], and the check of the other readers, by the
/// emulator, does not reach it.
#[test]
fn a_fused_scalar_reads_no_more_than_is_said() {
    if !is_x86_feature_detected!("fma") {
        eprintln!("skip: this processor has no fused multiply-add");
        return;
    }
    let arch = X64::new();
    let mut processor = Processor::new();
    let number = |sd: bool, x: f64| if sd { u128::from(x.to_bits()) } else { u128::from((x as f32).to_bits()) };
    let mut asked = 0;
    for opcode in [0x99u8, 0x9b, 0x9d, 0x9f, 0xa9, 0xab, 0xad, 0xaf, 0xb9, 0xbb, 0xbd, 0xbf] {
        for sd in [true, false] {
            let w = u8::from(sd) << 7;
            // `op xmm0, xmm1, [rsi]`, `op xmm0, xmm0, xmm1`: the register each operand is.
            for (code, operands) in [([0xc4, 0xe2, w | 0x71, opcode, 0x06], [0, 1, 9]), ([0xc4, 0xe2, w | 0x79, opcode, 0xc1], [0, 0, 1])] {
                let insn = arch.decode(&code, Va(0x1000)).expect("a fused multiply-add");
                let stmts = arch.lift(&insn, "sysv");
                let [MicroStmt::Assign { value: MicroExpr::Call { target: CallTarget::Intrinsic(name), args }, .. }] = stmts.as_slice() else { panic!("{}: {stmts:?}", insn.text) };
                let run = processor.load(&code);
                let rest = 0x1122_3344_5566_7788_99aa_bbcc_0000_0000u128 & if sd { !0 << 64 } else { !0 };
                let held = [number(sd, 1.5) | rest, number(sd, -2.25) | rest >> 1 & !0 << 64];
                let state = |[xmm0, xmm1]: [u128; 2]| State { xmm0, xmm1, rax: 0, rcx: 0, rdx: 0, flags: 0, memory: [number(sd, 7.0) as u64, 0, 0, 0] };
                for d in [if sd { u128::from(u64::MAX) } else { u128::from(u32::MAX) }, u128::MAX] {
                    let left = run(state(held)).xmm0 & d;
                    for register in 0..2 {
                        let read = (0..3).filter(|&at| operands[at] == register).fold(0, |r, at| r | vector_reads(name, args, at, d));
                        let mut changed = held;
                        changed[register] ^= !read;
                        assert_eq!(run(state(changed)).xmm0 & d, left, "{} reads more of xmm{register} than {read:#x}", insn.text);
                        asked += u32::from(read != u128::MAX);
                    }
                }
            }
        }
    }
    assert!(asked > 100, "nothing is said to be unread: {asked}");
}

const CF: u64 = 1;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;

/// The opcode of a `jcc rel8`, and its test of the flags.
type Condition = (u8, fn(u64) -> bool);

/// `jcc rel8`, and what the Intel manual says it tests.
const CONDITIONS: [Condition; 12] = [
    (0x70, |f| f & OF != 0),
    (0x71, |f| f & OF == 0),
    (0x72, |f| f & CF != 0),
    (0x73, |f| f & CF == 0),
    (0x74, |f| f & ZF != 0),
    (0x75, |f| f & ZF == 0),
    (0x76, |f| f & (CF | ZF) != 0),
    (0x78, |f| f & SF != 0),
    (0x7c, |f| (f & SF != 0) != (f & OF != 0)),
    (0x7d, |f| (f & SF != 0) == (f & OF != 0)),
    (0x7e, |f| f & ZF != 0 || (f & SF != 0) != (f & OF != 0)),
    (0x7f, |f| f & ZF == 0 && (f & SF != 0) == (f & OF != 0)),
];

/// `xadd`, `xchg` and `cmpxchg` in every width, with memory and between registers, under
/// `lock` and without: the registers in all their bits, memory and every condition.
///
/// The upper half of `rax` after a 32-bit `cmpxchg` is the reason to ask: found equal it
/// is left as it was, found different it is cleared.
#[test]
fn an_exchange_leaves_what_the_processor_leaves() {
    // 0F C0 /r, 0F B0 /r and 86 /r at 8 bits, and one more at the wider ones.
    let operations: [(&str, &[u8]); 3] = [("xadd", &[0x0f, 0xc0]), ("cmpxchg", &[0x0f, 0xb0]), ("xchg", &[0x86])];
    let mut forms: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, opcode) in operations {
        for width in [8, 16, 32, 64] {
            let prefix: &[u8] = match width {
                16 => &[0x66],
                64 => &[0x48],
                _ => &[],
            };
            let mut op = opcode.to_vec();
            *op.last_mut().expect("an opcode") |= u8::from(width != 8);
            // [rsi],edx; [rsi],eax; ecx,edx; ecx,ecx; ecx,eax; and at 8 bits ch,dl and cl,ch.
            let mut operands = vec![0x16, 0x06, 0xd1, 0xc9, 0xc1];
            if width == 8 {
                operands.extend([0xd5, 0xe9]);
            }
            // eax,edx: `cmpxchg` with its own accumulator stays as text.
            if name != "cmpxchg" {
                operands.push(0xd0);
            }
            for modrm in operands {
                for lock in [&[][..], &[0xf0]] {
                    if !lock.is_empty() && modrm >= 0xc0 {
                        continue;
                    }
                    forms.push((format!("{name} {width} {modrm:02x}{}", if lock.is_empty() { "" } else { " locked" }), [lock, prefix, &op, &[modrm]].concat()));
                }
            }
        }
    }
    let held = [0x7fu64, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff, 0xdead_beef_8000_ff80];
    let brought = [1u64, 0xffff_ffff_8000_8080];
    let mut processor = Processor::new();
    let (mut compared, mut wrong) = (0usize, Vec::new());
    for (name, code) in &forms {
        let run = processor.load(code);
        let mut cases = Vec::new();
        for m in held {
            for r in brought {
                // What is expected: found in all its bits, found under another upper half, not found.
                for a in [m, m ^ 0xaaaa_aaaa_0000_0000, m ^ 1, r] {
                    let from = State { xmm0: 0, xmm1: 0, rax: a, rcx: m, rdx: r, flags: 0, memory: [m, 0, 0, 0] };
                    cases.push((from, run(from)));
                }
            }
        }
        let mut compare = |place: &str, tail: &[u8], of: &dyn Fn(&State) -> u64| {
            let lifted = Lifted::new(code, tail);
            for (from, left) in &cases {
                compared += 1;
                let answer = lifted.run(from);
                if answer != Ok(of(left)) {
                    wrong.push(format!("{name} {place}: the processor {:#x}, the IR {answer:x?}, from {from:x?}", of(left)));
                }
            }
        };
        for (place, tail, of) in PLACES.iter().filter(|(place, ..)| place.starts_with('r') || *place == "[rsi]") {
            compare(place, tail, &|s| of(s));
        }
        if name.starts_with("xchg") {
            continue; // It leaves the flags as they were.
        }
        for (jcc, holds) in CONDITIONS {
            // jcc +6; mov eax, 0; ret; mov eax, 1; ret
            compare(&format!("j{jcc:02x}"), &[jcc, 6, 0xb8, 0, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3], &|s| u64::from(holds(s.flags)));
        }
    }
    assert!(wrong.is_empty(), "{} of {compared} wrong; first: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(compared > 35_000, "compared only {compared}");
}
