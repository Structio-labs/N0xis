// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! `Arm64` — the AArch64 implementation of [`Arch`], backed by `disarm64` (a
//! pure-Rust, no-`unsafe`, no-allocation decoder generated from the ARM
//! instruction spec — the same "reuse a mature decoder, don't reinvent one"
//! choice `X64` made with `iced-x86`). ROADMAP Phase 7: proves the ISA seam
//! built in Phase 1 actually works — everything below is new, but nothing in
//! `n0xis-core` changed to make it possible.
//!
//! **Deliberately scoped, honestly incomplete** (CONCEPT §3 rule 6: sound
//! over complete). This is not the full AArch64 ISA:
//! - [`Arch::reg_access`] is exact for the base integer ISA a compiler
//!   actually emits for ordinary functions (data-processing, loads/stores,
//!   branches). For the SIMD/FP/SVE/SME/crypto/system-register/atomic
//!   classes it reports the general registers the instruction's operands may
//!   write — an over-approximation read off the decoder's definition — and no
//!   reads. An empty write set there was never "silent": `mrs x0, tpidr_el0`
//!   left the old `x0` readable, and a later read took it.
//! - [`Arch::lift`] and [`Arch::branch_condition`] cover the **base integer
//!   families a compiler emits for scalar code** and nothing else — see
//!   [`crate::arm64_lift`], which owns the lowering and lists exactly what is
//!   in and out. Loads and stores are the largest thing still out; everything
//!   unnamed there keeps the trait's `Unlifted` default, so the gap is
//!   visible in the output rather than silent.
//! - [`Arch::detect_switch`] is not implemented (ARM64 jump-table idioms
//!   differ from x64's two; a third pattern-recognizer, not attempted here).
//! - [`Arch::prologues`] only lists a few common exact prolog encodings
//!   (`stp x29, x30, [sp, #-N]!` for the frame sizes GCC/Clang emit most).

use disarm64::registers::get_int_reg_name;
use disarm64::{InsnDisplay, InsnOpcode, decoder};
use disarm64_defn::{InsnClass, InsnFeatureSet, InsnFlags, InsnOperandKind};
use n0xis_contracts::{Reg, Va};

use crate::frame::FrameInfo;
use crate::insn::{DecodeError, DecodedInsn, InsnKind};
use crate::switch::SwitchDispatch;
use crate::{Arch, CallConv, LandingPad, RegAccess, RegDesc, RegisterFile};

/// The length of every A64 instruction, and the step a sweep takes past one
/// that does not decode.
const A64_INSN_BYTES: std::num::NonZeroUsize = std::num::NonZeroUsize::new(4).unwrap();

/// Interned register ids for AArch64. Passes refer to registers *only*
/// through these ids resolved against the [`RegisterFile`] — never by name
/// literal (same discipline as [`crate::x64reg`]).
pub mod arm64reg {
    use n0xis_contracts::Reg;
    pub const X0: Reg = Reg(0);
    pub const X1: Reg = Reg(1);
    pub const X2: Reg = Reg(2);
    pub const X3: Reg = Reg(3);
    pub const X4: Reg = Reg(4);
    pub const X5: Reg = Reg(5);
    pub const X6: Reg = Reg(6);
    pub const X7: Reg = Reg(7);
    pub const X8: Reg = Reg(8);
    pub const X9: Reg = Reg(9);
    pub const X10: Reg = Reg(10);
    pub const X11: Reg = Reg(11);
    pub const X12: Reg = Reg(12);
    pub const X13: Reg = Reg(13);
    pub const X14: Reg = Reg(14);
    pub const X15: Reg = Reg(15);
    pub const X16: Reg = Reg(16);
    pub const X17: Reg = Reg(17);
    pub const X18: Reg = Reg(18);
    pub const X19: Reg = Reg(19);
    pub const X20: Reg = Reg(20);
    pub const X21: Reg = Reg(21);
    pub const X22: Reg = Reg(22);
    pub const X23: Reg = Reg(23);
    pub const X24: Reg = Reg(24);
    pub const X25: Reg = Reg(25);
    pub const X26: Reg = Reg(26);
    pub const X27: Reg = Reg(27);
    pub const X28: Reg = Reg(28);
    /// x29 — frame pointer by AAPCS64 convention (not enforced by hardware).
    pub const FP: Reg = Reg(29);
    /// x30 — link register (return address).
    pub const LR: Reg = Reg(30);
    pub const SP: Reg = Reg(31);
}

static ARM64_REGS: &[RegDesc] = &[
    RegDesc { id: arm64reg::X0, name: "x0", size_bits: 64 },
    RegDesc { id: arm64reg::X1, name: "x1", size_bits: 64 },
    RegDesc { id: arm64reg::X2, name: "x2", size_bits: 64 },
    RegDesc { id: arm64reg::X3, name: "x3", size_bits: 64 },
    RegDesc { id: arm64reg::X4, name: "x4", size_bits: 64 },
    RegDesc { id: arm64reg::X5, name: "x5", size_bits: 64 },
    RegDesc { id: arm64reg::X6, name: "x6", size_bits: 64 },
    RegDesc { id: arm64reg::X7, name: "x7", size_bits: 64 },
    RegDesc { id: arm64reg::X8, name: "x8", size_bits: 64 },
    RegDesc { id: arm64reg::X9, name: "x9", size_bits: 64 },
    RegDesc { id: arm64reg::X10, name: "x10", size_bits: 64 },
    RegDesc { id: arm64reg::X11, name: "x11", size_bits: 64 },
    RegDesc { id: arm64reg::X12, name: "x12", size_bits: 64 },
    RegDesc { id: arm64reg::X13, name: "x13", size_bits: 64 },
    RegDesc { id: arm64reg::X14, name: "x14", size_bits: 64 },
    RegDesc { id: arm64reg::X15, name: "x15", size_bits: 64 },
    RegDesc { id: arm64reg::X16, name: "x16", size_bits: 64 },
    RegDesc { id: arm64reg::X17, name: "x17", size_bits: 64 },
    RegDesc { id: arm64reg::X18, name: "x18", size_bits: 64 },
    RegDesc { id: arm64reg::X19, name: "x19", size_bits: 64 },
    RegDesc { id: arm64reg::X20, name: "x20", size_bits: 64 },
    RegDesc { id: arm64reg::X21, name: "x21", size_bits: 64 },
    RegDesc { id: arm64reg::X22, name: "x22", size_bits: 64 },
    RegDesc { id: arm64reg::X23, name: "x23", size_bits: 64 },
    RegDesc { id: arm64reg::X24, name: "x24", size_bits: 64 },
    RegDesc { id: arm64reg::X25, name: "x25", size_bits: 64 },
    RegDesc { id: arm64reg::X26, name: "x26", size_bits: 64 },
    RegDesc { id: arm64reg::X27, name: "x27", size_bits: 64 },
    RegDesc { id: arm64reg::X28, name: "x28", size_bits: 64 },
    RegDesc { id: arm64reg::FP, name: "x29", size_bits: 64 },
    RegDesc { id: arm64reg::LR, name: "x30", size_bits: 64 },
    RegDesc { id: arm64reg::SP, name: "sp", size_bits: 64 },
];

// AAPCS64 (the AArch64 Procedure Call Standard) — the ABI fact that must
// never be baked into a pass. x0-x7 carry integer/pointer args, x0 the
// return value, x9-x15+x0-x8+x16-x18 are caller-saved; x19-x28 are
// callee-saved (not listed as volatile).
static AAPCS64_INT_ARGS: &[Reg] = &[
    arm64reg::X0, arm64reg::X1, arm64reg::X2, arm64reg::X3,
    arm64reg::X4, arm64reg::X5, arm64reg::X6, arm64reg::X7,
];
static AAPCS64_VOLATILE: &[Reg] = &[
    arm64reg::X0, arm64reg::X1, arm64reg::X2, arm64reg::X3, arm64reg::X4, arm64reg::X5,
    arm64reg::X6, arm64reg::X7, arm64reg::X8, arm64reg::X9, arm64reg::X10, arm64reg::X11,
    arm64reg::X12, arm64reg::X13, arm64reg::X14, arm64reg::X15, arm64reg::X16, arm64reg::X17,
];
static AAPCS64_CC: CallConv = CallConv {
    name: "aapcs64",
    int_args: AAPCS64_INT_ARGS,
    ret: arm64reg::X0,
    volatile: AAPCS64_VOLATILE,
    // The lift models the integer register file only, so there is no modelled
    // float return register and nothing to invalidate across a call. `None`
    // states that about the model; it is not a claim about the ABI, which does
    // return in `v0`/`s0` and clobbers `v0`-`v7`+`v16`-`v31`.
    ret_float: None,
    volatile_float: &[],
    ret_float_second: None,
    // Same as `ret_float`: a statement about this model, not about the ABI —
    // which does pass floating-point arguments in `v0`-`v7`.
    float_args: &[],
    float_args_share_position: false,
    landing_pad: Some(LandingPad { object: arm64reg::X0, selector: arm64reg::X1 }),
};

/// What an AArch64 `svc` leaves changed when control comes back: the result,
/// in `x0` under the Linux kernel ABI, which preserves every other register.
/// See [`Arm64::modelled_access`].
static SVC_WRITES: &[Reg] = &[arm64reg::X0];

/// A handful of exact `stp x29, x30, [sp, #-N]!` prologs — the standard
/// frame-establishing first instruction GCC/Clang emit, for the frame sizes
/// seen most often. Exact-byte matching only (see `DiscoverPass`), so this
/// necessarily misses other frame sizes — a documented limitation, not a
/// silent one.
///
/// `paciasp` too: a function built with return-address signing begins with it,
/// and its `stp` comes one word later. Matched at the `stp` alone, every such
/// function was listed 4 bytes in (48 times in each variant of the
/// rule-accuracy corpus: the C runtime's `_init` and `_fini`); matched at the
/// `paciasp`, the scan's skip past one match steps over the `stp`.
const ARM64_PROLOGUES: &[&[u8]] = &[
    &0xd503233fu32.to_le_bytes(), // paciasp
    &0xa9bf7bfdu32.to_le_bytes(), // stp x29, x30, [sp, #-0x10]!
    &0xa9be7bfdu32.to_le_bytes(), // stp x29, x30, [sp, #-0x20]!
    &0xa9bd7bfdu32.to_le_bytes(), // stp x29, x30, [sp, #-0x30]!
    &0xa9bc7bfdu32.to_le_bytes(), // stp x29, x30, [sp, #-0x40]!
];

/// The AArch64 architecture.
#[derive(Clone, Copy, Debug)]
pub struct Arm64 {
    regfile: RegisterFile,
}

impl Arm64 {
    pub const fn new() -> Self {
        Arm64 { regfile: RegisterFile::new(ARM64_REGS) }
    }
}

impl Default for Arm64 {
    fn default() -> Self {
        Arm64::new()
    }
}

/// `bits[hi:lo]`, inclusive, as an unsigned value.
pub(crate) fn bitrange(bits: u32, hi: u32, lo: u32) -> u32 {
    let width = hi - lo + 1;
    let mask = if width >= 32 { u32::MAX } else { (1u32 << width) - 1 };
    (bits >> lo) & mask
}

/// Sign-extend the low `width` bits of `value` to `i64`.
pub(crate) fn sign_extend(value: u32, width: u32) -> i64 {
    let shift = 32 - width;
    (((value << shift) as i32) >> shift) as i64
}

fn classify(class: InsnClass, mnemonic: &str) -> InsnKind {
    match class {
        InsnClass::BRANCH_IMM => {
            if mnemonic == "bl" {
                InsnKind::Call
            } else {
                InsnKind::Jump
            }
        }
        InsnClass::BRANCH_REG => match mnemonic {
            "ret" | "retaa" | "retab" => InsnKind::Ret,
            "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => InsnKind::Call,
            "br" | "braa" | "brab" | "braaz" | "brabz" => InsnKind::Jump,
            _ => InsnKind::Other, // eret, drps, ...
        },
        InsnClass::CONDBRANCH | InsnClass::COMPBRANCH | InsnClass::TESTBRANCH => InsnKind::CondJump,
        // A call of the kernel, the hypervisor or the secure monitor comes back to the next
        // instruction; `brk`, `hlt` and `udf` do not.
        InsnClass::EXCEPTION if matches!(mnemonic, "svc" | "hvc" | "smc") => InsnKind::Other,
        InsnClass::EXCEPTION => InsnKind::Int,
        _ => InsnKind::Seq,
    }
}

/// PC-relative branch target for the three fixed-width immediate forms ARM64
/// uses for *all* direct branches — no other encodings carry a direct target.
fn direct_target(bits: u32, va: Va, class: InsnClass) -> Option<Va> {
    match class {
        InsnClass::BRANCH_IMM => {
            let imm26 = bitrange(bits, 25, 0);
            Some(Va((va.0 as i64 + sign_extend(imm26, 26) * 4) as u64))
        }
        InsnClass::CONDBRANCH | InsnClass::COMPBRANCH => {
            let imm19 = bitrange(bits, 23, 5);
            Some(Va((va.0 as i64 + sign_extend(imm19, 19) * 4) as u64))
        }
        InsnClass::TESTBRANCH => {
            let imm14 = bitrange(bits, 18, 5);
            Some(Va((va.0 as i64 + sign_extend(imm14, 14) * 4) as u64))
        }
        _ => None,
    }
}

/// GPR name for encoded register number `n` (0-31), honoring the `sf` bit
/// (bit 31, 1 = 64-bit `x`, 0 = 32-bit `w`) that selects width across nearly
/// every base-ISA form. `want_zr` selects which reading of register 31 this
/// specific operand position permits: **not every operand can encode `sp`** —
/// only an `Rd_SP`/`Rn_SP` operand kind can (`add sp, sp, #N`, `and sp, x0,
/// #-16`, the extended `add x0, sp, w1, uxtw`); every other GPR position
/// (register-form ALU operands, `Rt` transfer registers, branch registers) is
/// architecturally `xzr`-only. **Which one applies is a property of the
/// operand, not the instruction class**, and both callers derive it from the
/// definition's operand kinds through [`crate::arm64_lift::kind_is_sp_eligible`]
/// — deciding it from the class instead silently mislabels `subs wzr, …`,
/// `and sp, …` and the extended add/sub, and any `xzr`-using idiom (`madd x,
/// y, z, xzr`, `orr x0, xzr, xzr` as a `mov #0`) as touching the stack pointer
/// instead — caught against real, compiler-generated AArch64 code, not just
/// hand-picked bytes.
/// The **canonical** name of a general-purpose register: always the 64-bit
/// spelling, whatever width the instruction accesses it at.
///
/// `w0` and `x0` are one physical register, and recording them as two names is
/// the defect this project has already paid for once on x86 — where `reg_name`
/// answers with `full_register()` for exactly this reason. On AArch64 the name
/// followed the `sf` bit instead, so a def-use record said `w0` while a query
/// said `x0`, and `ir slice --reg x0` reported `node_count: 0` on `emu_add32`,
/// whose only instruction is `add w0, w0, w1`. That is not a smaller answer, it
/// is a statement that nothing computes the function's return value. C's `int`
/// is 32 bits, so W-register arithmetic is most of what a compiler emits.
///
/// The *disassembly text* still says `w0` — that is what the instruction reads,
/// and it is right. Only the records are canonical, exactly as on x86 where the
/// text says `eax` and the record says `rax`. [`Arch::normalize_reg`] folds a
/// query the same way, so asking about either spelling finds the register.
pub(crate) fn gpr_name(bits: u32, n: u32, want_zr: bool) -> String {
    let _ = bits;
    get_int_reg_name(true, n as u8, want_zr).to_string()
}

fn build_insn(bits: u32, va: Va) -> DecodedInsn {
    match decoder::decode(bits) {
        Some(op) => {
            let def = op.definition();
            let kind = classify(def.class, def.mnemonic);
            let text = format!("{}", op.display_at(va.0));
            // **The mnemonic is the first word of the instruction, not the name
            // of its encoding family.** The decoder's definition calls every
            // conditional branch `b.c`, while the rendering resolves the
            // condition — so one decoded instruction carried `mnemonic: "b.c"`
            // beside `text: "b.ne 0x44"`, two answers in two fields of the same
            // object. Compared with an independent disassembler over a real
            // AArch64 object, that was the only disagreement out of 40 that was
            // not a legitimate alias.
            //
            // Taking it from the text makes the two agree by construction. The
            // *class* still comes from the definition — `classify` above — which
            // is a question about the encoding and rightly asked of it.
            let mnemonic = text.split_whitespace().next().unwrap_or(def.mnemonic).to_string();
            DecodedInsn {
                va,
                len: 4,
                bytes: bits.to_le_bytes().to_vec(),
                mnemonic,
                text,
                kind,
                target: direct_target(bits, va, def.class),
                rip_target: None, // ARM64 has no separate "RIP-relative memory operand" concept the way x64 does; ADR/ADRP recovery is a documented follow-on.
                cond: None,
                stack_adjust: None,
                target_function: None,
            }
        }
        None => DecodedInsn {
            va,
            len: 4,
            bytes: bits.to_le_bytes().to_vec(),
            mnemonic: "(bad)".to_string(),
            text: format!(".inst 0x{bits:08x}"),
            kind: InsnKind::Invalid,
            target: None,
            rip_target: None,
            cond: None,
            stack_adjust: None,
            target_function: None,
        },
    }
}

/// Whether the decoded instruction's definition carries an operand of `kind`.
///
/// An AArch64 instruction has at most one `Rd` operand and at most one `Rn`
/// operand, so "the definition contains an `Rd_SP` operand" unambiguously means
/// the Rd position is stack-pointer-eligible — which is the `sp`-vs-`xzr` fact
/// [`crate::arm64_lift::gpr`] reads *per operand* and [`Arch::reg_access`] needs
/// *per position*. `reg_access` addresses its registers by fixed bit field
/// (`Rd`/`Rt` at 4:0, `Rn` at 9:5), not by operand index, so it asks the
/// question of the whole definition rather than of one operand.
fn has_operand_kind(op: &decoder::Opcode, kind: InsnOperandKind) -> bool {
    op.definition().operands.iter().any(|o| o.kind == kind)
}

/// The base-register write-back a pre-/post-indexed load/store performs.
///
/// A writeback addressing mode updates the base register (`Rn`) it read to form
/// the address by a signed byte delta that is **fully determined by the
/// encoding** — nothing about the memory contents is involved. `stp x29, x30,
/// [sp, #-192]!` does `sp := sp - 192`; `ldr x2, [x1], #8` does `x1 := x1 + 8`.
///
/// This is the **single source** of both the writeback discriminator (which
/// classes update their base) and the delta `K`. [`Arch::reg_access`] calls it
/// to report the base as *written*, and [`crate::arm64_lift`] calls it to emit
/// the precise `base := base + K`; deriving those from one function is what keeps
/// the def-use record and the lift from disagreeing about which register the
/// instruction defines. The discriminator mirrors how `disarm64` itself decides:
///
/// - `LDST_IMM9` (single-register pre/post index, `ldr`/`str [x,#imm]!`,
///   `[x],#imm`): **always** writeback. `imm9` at bits 20:12, signed, **not**
///   scaled (a raw byte offset).
/// - `LDSTPAIR_INDEXED` (`ldp`/`stp` pre/post index): **always** writeback.
///   `imm7` at bits 21:15, signed, **scaled** by the access size — the trap. For
///   a GPR pair the scale is ×4 (32-bit regs, `opc`=00) or ×8 (64-bit regs,
///   `opc`=10); for a SIMD/FP pair (`V`=1, bit 26) it is ×4/×8/×16 for `opc`
///   00/01/10. Both are `imm7 << (2 + (opc >> if V {0} else {1}))`.
/// - `LDST_IMM10` (PAuth `ldraa`/`ldrab`): writeback **iff** the `W` bit (bit
///   11) is set. `imm10` = `S`(bit 22):`imm9`(bits 20:12), signed, scaled ×8.
/// - `ASISDLSEP`/`ASISDLSOP` (the SIMD structure loads and stores, `ld1 {v0.16b},
///   [x1], #16`, `ld1 {v0.d}[1], [x1], x5`): **always** writeback. `Rm` (bits
///   20:16) names the register added to the base, and `Rm` = 31 is the
///   immediate form, whose amount is not encoded at all: it is the number of
///   bytes the instruction transfers ([`simd_structure_bytes`]).
/// - every other load/store class updates no base: `None`.
///
/// **The memory-tagging stores are the exception to both scales.** `stg`,
/// `stzg`, `st2g`, `stz2g` (in `LDST_IMM9`) and `stgp` (in
/// `LDSTPAIR_INDEXED`) count their immediate in tag granules, 16 bytes each
/// (`LOG2_TAG_GRANULE` = 4) — not in bytes, and not in the pair's access size.
/// Read by the class rule, `stg x0, [x1], #16` (`d9201420`) moved `x1` by 1 and
/// `stgp x0, x1, [x2], #32` by 8. Checked against llvm-mc (`-triple=aarch64
/// -mattr=+mte`) for every one of the five, pre- and post-indexed.
///
/// The base register is named `gpr_name(bits, Rn, false)` — reg 31 spells `sp`,
/// exactly the spelling `reg_access` uses when it reads the same base.
pub(crate) struct Writeback {
    /// The base register the writeback updates, spelled as the base *read* is.
    pub base: String,
    /// What is added: the instruction performs `base := base + amount`.
    pub amount: WbAmount,
}

/// What a writeback adds to its base. Two shapes and no third: a SIMD
/// structure access post-indexed by a register (`[x2], x3`) adds that
/// register, everything else adds a constant the encoding fixes.
pub(crate) enum WbAmount {
    /// A signed byte delta.
    Bytes(i64),
    /// The register's value, canonically named.
    Reg(String),
}

/// The bytes one memory tag covers — the unit the tag stores' immediates count
/// in (ARM ARM, `LOG2_TAG_GRANULE` = 4).
const TAG_GRANULE: i64 = 16;

pub(crate) fn writeback(op: &decoder::Opcode) -> Option<Writeback> {
    let bits = op.bits();
    let base = || gpr_name(bits, bitrange(bits, 9, 5), false);
    let class = op.definition().class;
    if matches!(class, InsnClass::ASISDLSEP | InsnClass::ASISDLSOP) {
        let rm = bitrange(bits, 20, 16);
        let amount = if rm == 31 { WbAmount::Bytes(simd_structure_bytes(class, bits)?) } else { WbAmount::Reg(gpr_name(bits, rm, true)) };
        return Some(Writeback { base: base(), amount });
    }
    // A tag granule is 16 bytes; see the memory-tagging note above.
    let tag_store = op.definition().feature_set == InsnFeatureSet::MEMTAG;
    let delta = match class {
        InsnClass::LDST_IMM9 if tag_store => sign_extend(bitrange(bits, 20, 12), 9) * TAG_GRANULE,
        InsnClass::LDSTPAIR_INDEXED if tag_store => sign_extend(bitrange(bits, 21, 15), 7) * TAG_GRANULE,
        InsnClass::LDST_IMM9 => sign_extend(bitrange(bits, 20, 12), 9),
        InsnClass::LDSTPAIR_INDEXED => {
            let imm7 = bitrange(bits, 21, 15);
            let opc = bitrange(bits, 31, 30);
            let is_simd = bitrange(bits, 26, 26) == 1;
            let scale_log2 = 2 + if is_simd { opc } else { opc >> 1 };
            sign_extend(imm7, 7) * (1i64 << scale_log2)
        }
        InsnClass::LDST_IMM10 => {
            // PAuth: the `W` bit (bit 11) selects the pre-indexed writeback form
            // from the base-only (no-writeback) form.
            if bitrange(bits, 11, 11) == 0 {
                return None;
            }
            let imm10 = (bitrange(bits, 22, 22) << 9) | bitrange(bits, 20, 12);
            sign_extend(imm10, 10) * 8
        }
        _ => return None,
    };
    Some(Writeback { base: base(), amount: WbAmount::Bytes(delta) })
}

/// The bytes a SIMD structure load or store transfers — which is what its
/// immediate post-index form adds to the base (`ld1 {v0.16b}, [x1], #16`), the
/// assembler accepting no other immediate. From the ARM ARM's decode of the two
/// classes; `None` for an `opcode` the multiple-structure table leaves
/// unallocated.
///
/// - `ASISDLSEP`, multiple structures: `opcode` (bits 15:12) fixes how many
///   registers are transferred, each 16 bytes when `Q` (bit 30) is set and 8
///   otherwise.
/// - `ASISDLSOP`, one structure or a replicate: `selem` = `opcode<0>`:`R` + 1
///   (bits 13 and 21) elements of one size — from `opcode<2:1>` (bits 15:14):
///   a byte, a halfword, a word or a doubleword by `size<0>` (bit 10), and for
///   the replicate forms (`ld1r`…`ld4r`, `opcode<2:1>` = 3) `1 << size`.
fn simd_structure_bytes(class: InsnClass, bits: u32) -> Option<i64> {
    let bytes = if class == InsnClass::ASISDLSEP {
        let regs = match bitrange(bits, 15, 12) {
            0b0000 | 0b0010 => 4,
            0b0100 | 0b0110 => 3,
            0b1000 | 0b1010 => 2,
            0b0111 => 1,
            _ => return None,
        };
        regs * if bitrange(bits, 30, 30) == 1 { 16 } else { 8 }
    } else {
        let selem = ((bitrange(bits, 13, 13) << 1) | bitrange(bits, 21, 21)) + 1;
        let esize = match bitrange(bits, 15, 14) {
            0 => 1,
            1 => 2,
            2 if bitrange(bits, 10, 10) == 0 => 4,
            2 => 8,
            _ => 1 << bitrange(bits, 11, 10),
        };
        selem * esize
    };
    Some(i64::from(bytes))
}

/// Whether [`Arm64::modelled_access`]'s answer is everything the instruction
/// touches. [`Arch::reg_access`] returns the registers either way — a partial
/// record is still the best def-use this file has — but an unlifted
/// instruction may only state an *exact* read set; a partial one has to be
/// stated as unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    Exact,
    Partial,
}

/// The load/store classes: the ones whose operands are a transfer register and
/// an address, and the only ones that touch memory through an operand.
fn is_ldst_class(class: InsnClass) -> bool {
    use InsnClass::*;
    matches!(
        class,
        LDST_IMM9 | LDST_IMM10 | LDST_POS | LDST_UNSCALED | LDST_UNPRIV | LDST_REGOFF | LDSTEXCL | LDSTPAIR_OFF
            | LDSTPAIR_INDEXED | LDSTNAPAIR_OFFS | LOADLIT | ASISDLSE | ASISDLSEP | ASISDLSO | ASISDLSOP
    )
}

/// The classes that compute on registers alone — integer and floating-point
/// data processing, the vector and crypto operations, the conditional and
/// compare-and-branch forms. No operand names memory and nothing is accessed
/// implicitly. A call (`bl`, `blr`) is not here: what a callee does to memory
/// is not the instruction's to say.
fn computes_on_registers(class: InsnClass) -> bool {
    use InsnClass::*;
    matches!(
        class,
        ADDSUB_CARRY | ADDSUB_EXT | ADDSUB_IMM | ADDSUB_SHIFT | ASIMDALL | ASIMDDIFF | ASIMDELEM | ASIMDEXT | ASIMDIMM
            | ASIMDINS | ASIMDMISC | ASIMDPERM | ASIMDSAME | ASIMDSHF | ASIMDTBL | ASISDDIFF | ASISDELEM | ASISDMISC
            | ASISDONE | ASISDPAIR | ASISDSAME | ASISDSHF | BFLOAT16 | BITFIELD | CONDCMP_IMM | CONDCMP_REG | CONDSEL
            | CRYPTOAES | CRYPTOSHA2 | CRYPTOSHA3 | CRYPTOSM3 | CRYPTOSM4 | CSSC | DOTPRODUCT | DP_1SRC | DP_2SRC
            | DP_3SRC | EXTRACT | FLOAT2FIX | FLOAT2INT | FLOATCCMP | FLOATCMP | FLOATDP1 | FLOATDP2 | FLOATDP3
            | FLOATIMM | FLOATSEL | FPRCVTFLOAT2INT | FPRCVTINT2FLOAT | LOG_IMM | LOG_SHIFT | MOVEWIDE | PCRELADDR
            | COMPBRANCH | TESTBRANCH | CONDBRANCH
    )
}

impl Arm64 {
    /// What an instruction this file's lift leaves as `asm` reads and does to
    /// memory, for [`crate::MicroStmt::Unlifted`].
    ///
    /// **Reads.** Exact where [`Arm64::modelled_access`] covers the
    /// instruction. Exact and empty for a register-only operation none of
    /// whose operands is a general register (`fadd d0, d1, d2`): the IR names
    /// no floating-point register, so there is nothing it could consume. Every
    /// other case — a class the table does not model, a vector operation with a
    /// general-register operand (`dup v0.4s, w1`), a system instruction — is
    /// [`crate::UnliftedReads::Unknown`]: the general registers' fields are
    /// known per class here, not per operand, and guessing one wrong would
    /// delete the definition it reads.
    ///
    /// **Memory.** Read for a load, write for a store, both for an atomic and
    /// for any other access through an address operand (`cas`, a prefetch is
    /// counted as a read); none for [`computes_on_registers`]; unknown for
    /// everything else — a call, an exception, a system instruction (`dc zva`
    /// writes memory and has no address operand at all).
    pub(crate) fn unlifted_effect(&self, insn: &DecodedInsn) -> (crate::UnliftedReads, crate::MemEffect) {
        use crate::{MemEffect, UnliftedReads};
        use disarm64_defn::InsnOperandClass as C;
        let Some(op) = insn.bytes.first_chunk::<4>().map(|b| u32::from_le_bytes(*b)).and_then(decoder::decode) else {
            return (UnliftedReads::Unknown, MemEffect::Unknown);
        };
        let def = op.definition();
        let mem = if is_ldst_class(def.class) {
            if def.mnemonic.starts_with("st") {
                MemEffect::Write
            } else if def.mnemonic.starts_with("ld") || def.mnemonic.starts_with("prf") {
                MemEffect::Read
            } else {
                MemEffect::ReadWrite
            }
        } else if matches!(def.class, InsnClass::LSE_ATOMIC | InsnClass::LSE128_ATOMIC) {
            MemEffect::ReadWrite
        } else if computes_on_registers(def.class) {
            MemEffect::NoAccess
        } else {
            MemEffect::Unknown
        };
        let names_no_gpr = def.operands.iter().all(|o| !matches!(o.class, C::INT_REG | C::MODIFIED_REG | C::ADDRESS));
        let reads = match self.modelled_access(insn) {
            Some((Coverage::Exact, access)) => {
                UnliftedReads::Exact(access.reads.into_iter().filter(|r| r != "xzr").collect())
            }
            _ if computes_on_registers(def.class) && names_no_gpr => UnliftedReads::Exact(Vec::new()),
            _ => UnliftedReads::Unknown,
        };
        (reads, mem)
    }

    /// The registers one instruction reads and writes, from the per-class
    /// table this file keeps, and whether that table is the instruction's
    /// whole answer ([`Coverage`]). `None` when the word does not decode.
    fn modelled_access(&self, insn: &DecodedInsn) -> Option<(Coverage, RegAccess)> {
        if insn.bytes.len() < 4 {
            return None;
        }
        let bits = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
        let op = decoder::decode(bits)?;
        let class = op.definition().class;
        let mnemonic = op.definition().mnemonic;
        let mut access = RegAccess::default();
        let mut coverage = Coverage::Exact;
        // The transfer register of a load/store is a general register only
        // when its operand is `Rt`/`Rt2`. `ldr d0, [x1]` names register 0 in
        // the same field, as `Ft`, and reading that field as a GPR recorded a
        // write to `x0` — which the lift then invalidated, so a value the
        // function kept in `x0` across a floating-point load was lost.
        let gpr_rt = has_operand_kind(&op, InsnOperandKind::Rt);

        let rd_rt = bitrange(bits, 4, 0);
        let rn = bitrange(bits, 9, 5);
        let rm = bitrange(bits, 20, 16);
        let rt2_ra = bitrange(bits, 14, 10);

        // Whether register 31 reads as `sp` or `xzr` is a property of the
        // *operand kind*, not the instruction class: only an `Rd_SP`/`Rn_SP`
        // operand can encode `sp`. Derive the Rd and Rn choice from the
        // definition so it cannot drift from `arm64_lift::gpr`, which reads the
        // same fact per operand — the class-based version got four positions
        // wrong (`subs wzr` wrote `sp`, `and sp` wrote `xzr`, the extended
        // `add x0, sp, w1, uxtw` read `xzr`, the extended `add sp, x1, x2`
        // wrote `xzr`). Rm, Ra and Rt2 are never sp-eligible, so they stay
        // `want_zr = true`; the load/store base `Rn` is modelled inside an
        // address operand (no `Rn_SP` present), so it keeps its own hardcoded
        // `false` below, unchanged.
        let rd_zr = !has_operand_kind(&op, InsnOperandKind::Rd_SP);
        let rn_zr = !has_operand_kind(&op, InsnOperandKind::Rn_SP);
        match class {
            InsnClass::ADDSUB_IMM => {
                access.writes.push(gpr_name(bits, rd_rt, rd_zr));
                access.reads.push(gpr_name(bits, rn, rn_zr));
            }
            InsnClass::LOG_IMM | InsnClass::MOVEWIDE | InsnClass::BITFIELD | InsnClass::PCRELADDR => {
                access.writes.push(gpr_name(bits, rd_rt, rd_zr));
                if !matches!(class, InsnClass::MOVEWIDE | InsnClass::PCRELADDR) {
                    access.reads.push(gpr_name(bits, rn, rn_zr));
                }
            }
            InsnClass::ADDSUB_SHIFT | InsnClass::ADDSUB_EXT | InsnClass::ADDSUB_CARRY
            | InsnClass::LOG_SHIFT | InsnClass::EXTRACT | InsnClass::CONDSEL
            | InsnClass::CONDCMP_REG | InsnClass::DP_2SRC => {
                access.writes.push(gpr_name(bits, rd_rt, rd_zr));
                access.reads.push(gpr_name(bits, rn, rn_zr));
                access.reads.push(gpr_name(bits, rm, true));
            }
            InsnClass::CONDCMP_IMM => {
                access.reads.push(gpr_name(bits, rn, rn_zr));
            }
            InsnClass::DP_1SRC => {
                access.writes.push(gpr_name(bits, rd_rt, rd_zr));
                access.reads.push(gpr_name(bits, rn, rn_zr));
            }
            InsnClass::DP_3SRC => {
                access.writes.push(gpr_name(bits, rd_rt, rd_zr));
                access.reads.push(gpr_name(bits, rn, rn_zr));
                access.reads.push(gpr_name(bits, rm, true));
                access.reads.push(gpr_name(bits, rt2_ra, true)); // Ra (accumulator)
            }
            InsnClass::LDST_IMM9 | InsnClass::LDST_IMM10 | InsnClass::LDST_POS
            | InsnClass::LDST_UNSCALED | InsnClass::LDST_UNPRIV | InsnClass::LDSTEXCL => {
                access.reads.push(gpr_name(bits, rn, false));
                // The exclusive pairs (`ldxp x0, x1, [x2]`, `stxp w3, x0, x1,
                // [x2]`) are in this class and transfer a second register,
                // `Rt2`. Reading only `Rt` recorded `ldxp` as writing `x0`
                // alone — exactly, so nothing invalidated `x1`.
                let rt2 = has_operand_kind(&op, InsnOperandKind::Rt2).then(|| gpr_name(bits, rt2_ra, true));
                if gpr_rt && mnemonic.starts_with("st") {
                    access.reads.push(gpr_name(bits, rd_rt, true));
                    access.reads.extend(rt2);
                } else if gpr_rt && mnemonic.starts_with("ld") {
                    access.writes.push(gpr_name(bits, rd_rt, true));
                    access.writes.extend(rt2);
                }
            }
            InsnClass::LDST_REGOFF => {
                access.reads.push(gpr_name(bits, rn, false));
                access.reads.push(gpr_name(bits, rm, true));
                if gpr_rt && mnemonic.starts_with("st") {
                    access.reads.push(gpr_name(bits, rd_rt, true));
                } else if gpr_rt && mnemonic.starts_with("ld") {
                    access.writes.push(gpr_name(bits, rd_rt, true));
                }
            }
            InsnClass::LDSTPAIR_OFF | InsnClass::LDSTPAIR_INDEXED | InsnClass::LDSTNAPAIR_OFFS => {
                access.reads.push(gpr_name(bits, rn, false));
                if gpr_rt && mnemonic.starts_with("st") {
                    access.reads.push(gpr_name(bits, rd_rt, true));
                    access.reads.push(gpr_name(bits, rt2_ra, true));
                } else if gpr_rt && mnemonic.starts_with("ld") {
                    access.writes.push(gpr_name(bits, rd_rt, true));
                    access.writes.push(gpr_name(bits, rt2_ra, true));
                }
            }
            InsnClass::LOADLIT => {
                if gpr_rt {
                    access.writes.push(gpr_name(bits, rd_rt, true));
                }
            }
            InsnClass::COMPBRANCH | InsnClass::TESTBRANCH => {
                access.reads.push(gpr_name(bits, rd_rt, true));
            }
            // `svc` comes back with the kernel's result in `x0` (the Linux
            // AArch64 system-call ABI; every other register is preserved), and
            // the instruction names no register, so the operand rule below
            // finds nothing: `mov x0, #5; svc #0; ret` returned 5, and every
            // system-call wrapper tested the number it had just loaded. What
            // the kernel reads is not this table's to say, so the answer stays
            // partial — its reads unknown, as x86-64 `syscall`'s are. Any
            // `svc`, not only `#0`: another kernel ABI may write more, never
            // less.
            InsnClass::EXCEPTION if mnemonic == "svc" => {
                coverage = Coverage::Partial;
                access.writes.extend(SVC_WRITES.iter().filter_map(|&r| self.regfile.name(r)).map(str::to_string));
            }
            InsnClass::BRANCH_REG => {
                // A branch through a register is a jump or a call, and what a
                // call consumes (the argument registers, the stack) is the
                // convention's business, not this table's: it records the
                // target alone, which is not every register the instruction
                // reads.
                coverage = Coverage::Partial;
                if matches!(mnemonic, "br" | "blr") {
                    access.reads.push(gpr_name(bits, rn, true));
                }
            }
            _ => coverage = Coverage::Partial,
        }
        // A load/store's table above names the transfer and address registers
        // by fixed field. That is all the instruction reads only when every
        // operand of its definition is one of those: the exclusive-store status
        // register (`stxr w0, …`), the second register of an exclusive pair,
        // the compare register of a `cas`, an MTE tag form whose register can
        // be `sp` — each is an operand kind this table does not read, and an
        // answer that leaves one out is not exact.
        if is_ldst_class(class)
            && !op.definition().operands.iter().all(|o| {
                use InsnOperandKind::*;
                matches!(
                    o.kind,
                    Rt | Rt2 | Ft | Ft2 | ADDR_SIMPLE | ADDR_SIMM7 | ADDR_SIMM9 | ADDR_SIMM10 | ADDR_UIMM12
                        | ADDR_REGOFF | ADDR_PCREL19 | PRFOP
                )
            })
        {
            coverage = Coverage::Partial;
        }
        // A pre-/post-indexed load/store also *writes* its base register: the
        // same `Rn` it read to form the address is updated by the writeback
        // delta. `writeback` is the one source of which classes do this; the
        // base stays in `reads` (it is read to compute the address) and is added
        // to `writes` here, so the lift's precise `base := base + K` and this
        // def-use record name the same defined register.
        if let Some(wb) = writeback(&op) {
            access.writes.push(wb.base);
        }
        // Where the table is not the instruction's whole answer, what it wrote
        // may be missing too: `mrs x0, tpidr_el0`, `fmov x0, d0`, the status
        // register of `stxr`, and the base of a SIMD post-indexed load wrote
        // nothing as far as this record said, so `mov x0, #5; mrs x0,
        // tpidr_el0; ret` returned 5. The definition names every register
        // operand, and [`named_gpr_writes`] reads the writes off it.
        if coverage == Coverage::Partial {
            for w in named_gpr_writes(&op) {
                if !access.writes.contains(&w) {
                    access.writes.push(w);
                }
            }
        }
        Some((coverage, access))
    }
}

/// The general registers an instruction may write, read off the operands its
/// definition names — the answer for an instruction the per-class table in
/// [`Arm64::modelled_access`] does not cover. A *sound over-approximation*,
/// as `arm32::writes_of` is: a write left out lets a later read take a value
/// from before the instruction, which is a wrong answer; an extra one costs a
/// value that was still good, which is a visible gap.
///
/// The decoder states no operand's direction, so the rule is the operand
/// **kind**. A source-only kind — `Rn`, `Rm` and their shifted, extended and
/// `sp` forms, `Ra` — is never written, so it is left alone. Every other
/// general-register kind is a destination in at least one instruction (`Rd`,
/// `Rt`, `Rt2`, `Rs` — the status of `stxr` and the old value of `cas` —, the
/// pair halves, the memory-copy operands) and is counted as written, except
/// where the definition itself says it is read:
///
/// - the transfer registers (`Rt`, `Rt2`, `Rt_SP`, `Rt_LS64`) of a store — the
///   rule the table above already applies to the classes it names;
/// - a register of a system instruction that is not its first operand (`msr
///   tpidr_el0, x0`, `sys #3, c7, c4, #1, x0` — which is `dc zva`), and any
///   register of one the decoder marks as writing a system register. The
///   destination of a system read is always first: `mrs x0, …`, `sysl x0, …`;
/// - the second register of a pair takes the role of the first.
///
/// What remains over-approximate is every register those rules cannot tell is
/// only read — an LSE atomic's addend (`ldadd`) or new value (`cas`), for one.
///
/// Address operands that write their base back are counted too: the SIMD
/// post-index (whose exact update [`writeback`] states) and the RCPC3 pre- and
/// post-index forms, whose amount this file does not model.
fn named_gpr_writes(op: &decoder::Opcode) -> Vec<String> {
    use InsnOperandKind::*;
    let def = op.definition();
    let bits = op.bits();
    let store = def.mnemonic.starts_with("st");
    let system = def.class == InsnClass::IC_SYSTEM;
    let sys_write = def.flags.contains(InsnFlags::IS_SYS_WRITE);
    let number = |o: &disarm64_defn::defn::InsnOperand| {
        o.bit_fields.first().map(|f| bitrange(bits, u32::from(f.lsb) + u32::from(f.width) - 1, u32::from(f.lsb)))
    };
    let mut out: Vec<String> = Vec::new();
    let mut push = |name: String| {
        if !out.contains(&name) {
            out.push(name);
        }
    };
    // The previous register operand — its number and whether it was counted as
    // written — for the pair kinds, which encode no field of their own.
    let mut prev: Option<(u32, bool)> = None;
    for (i, o) in def.operands.iter().enumerate() {
        match o.kind {
            Rd | Rd_SP | Rs | X16 | MOPS_ADDR_Rd | MOPS_ADDR_Rs | MOPS_WB_Rn => {
                let Some(n) = number(o) else { continue };
                push(gpr_name(bits, n, !matches!(o.kind, Rd_SP)));
                prev = Some((n, true));
            }
            Rt | Rt2 | Rt_SP | Rt_SYS | Rt_LS64 | Rt_IN_SYS_ALIASES | LSE128_Rt | LSE128_Rt2 => {
                let Some(n) = number(o) else { continue };
                let transfer = matches!(o.kind, Rt | Rt2 | Rt_SP | Rt_LS64);
                let read = (store && transfer) || (system && (sys_write || i > 0));
                prev = Some((n, !read));
                if read {
                    continue;
                }
                // `ld64b` loads eight consecutive registers from `Rt`.
                let last = if o.kind == Rt_LS64 { (n + 7).min(30).max(n) } else { n };
                for k in n..=last {
                    push(gpr_name(bits, k, o.kind != Rt_SP));
                }
            }
            PAIRREG | PAIRREG_OR_XZR => {
                let Some((n, written)) = prev else { continue };
                if written {
                    push(gpr_name(bits, if n == 31 { 31 } else { n + 1 }, true));
                }
            }
            SIMD_ADDR_POST | RCPC3_ADDR_PREIND_WB | RCPC3_ADDR_POSTIND | RCPC3_ADDR_OPT_PREIND_WB
            | RCPC3_ADDR_OPT_POSTIND => push(gpr_name(bits, bitrange(bits, 9, 5), false)),
            _ => {}
        }
    }
    out
}

impl Arch for Arm64 {
    fn name(&self) -> &'static str {
        "arm64"
    }

    fn pointer_size(&self) -> Option<u8> {
        Some(8)
    }

    fn lifting(&self) -> crate::Lifting {
        crate::Lifting::Lifts
    }

    fn indexed_function(&self, _va: Va) -> Option<crate::IndexedFunction> {
        None
    }

    fn decode(&self, bytes: &[u8], va: Va) -> Result<DecodedInsn, DecodeError> {
        if bytes.len() < 4 {
            return Err(DecodeError::Truncated(va));
        }
        let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let di = build_insn(bits, va);
        if di.kind == InsnKind::Invalid {
            return Err(DecodeError::Invalid(va));
        }
        Ok(di)
    }

    fn decode_stream(&self, bytes: &[u8], va: Va, max: usize) -> Vec<DecodedInsn> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while out.len() < max && offset + 4 <= bytes.len() {
            let bits = u32::from_le_bytes([
                bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3],
            ]);
            let di = build_insn(bits, Va(va.0 + offset as u64));
            let invalid = di.kind == InsnKind::Invalid;
            out.push(di);
            offset += 4;
            if invalid {
                break;
            }
        }
        out
    }

    /// A word. Every A64 instruction is four bytes on a four-byte boundary,
    /// an undefined word included, so the next one begins four bytes on.
    /// [`Arch::detect_switch`] is not implemented here (see the module's head).
    fn recognizes_jump_tables(&self) -> bool {
        false
    }

    fn resync_step(&self, _bytes: &[u8]) -> std::num::NonZeroUsize {
        A64_INSN_BYTES
    }

    fn reg_access(&self, insn: &DecodedInsn) -> RegAccess {
        self.modelled_access(insn).map(|(_, access)| access).unwrap_or_default()
    }

    fn lift(&self, insn: &DecodedInsn, abi: &str) -> Vec<crate::MicroStmt> {
        crate::arm64_lift::lift(self, insn, abi)
    }

    fn lift_tail_call(&self, insn: &DecodedInsn, abi: &str) -> Vec<crate::MicroStmt> {
        crate::arm64_lift::lift_tail_call(self, insn, abi)
    }

    /// AArch64 spells its condition codes differently from the vocabulary
    /// [`crate::flags`] speaks, so this translates first — and that translation
    /// is also where the two architectures' opposite carry-flag polarity is
    /// reconciled. See `arm64_lift::x86_spelling`.
    fn branch_condition(&self, mnemonic: &str, flags_value: &crate::MicroExpr) -> crate::MicroExpr {
        crate::arm64_lift::branch_condition(mnemonic, flags_value)
    }

    /// AArch64 instructions are 4 bytes and entries are at least that aligned.
    fn entry_alignment(&self) -> u64 {
        4
    }

    /// `nop`, what GNU as and lld fill an AArch64 code gap with; a gap of
    /// zero words is the section's fill, which discovery skips before it asks.
    fn is_padding(&self, insn: &DecodedInsn) -> bool {
        insn.mnemonic == "nop"
    }

    /// `brk`: what gcc, clang and rustc write for "cannot get here".
    fn is_trap(&self, insn: &DecodedInsn) -> bool {
        insn.mnemonic == "brk"
    }

    fn prologues(&self, _abi: &str) -> &'static [&'static [u8]] {
        ARM64_PROLOGUES
    }

    fn analyze_frame(&self, instrs: &[DecodedInsn]) -> FrameInfo {
        let mut frame = FrameInfo::default();
        // `stp x29, x30, [sp, #-N]!` — opcode 0xa9800000..=0xa9bf0000-ish family
        // with Rt=29(x29), Rt2=30(x30), Rn=31(sp), pre-indexed, negative
        // immediate. Matched structurally (decoded fields), not by raw byte
        // prefix, so it isn't limited to the four sizes `prologues()` lists.
        let Some(first) = instrs.first() else { return frame };
        if first.bytes.len() < 4 {
            return frame;
        }
        let bits = u32::from_le_bytes([first.bytes[0], first.bytes[1], first.bytes[2], first.bytes[3]]);
        let is_stp_pre = bits & 0xffc0_0000 == 0xa980_0000 && bitrange(bits, 24, 23) == 0b11;
        let rt = bitrange(bits, 4, 0);
        let rt2 = bitrange(bits, 14, 10);
        let rn = bitrange(bits, 9, 5);
        if is_stp_pre && rt == 29 && rt2 == 30 && rn == 31 {
            // The frame size is the magnitude of the writeback delta this
            // pre-indexed `stp` applies to `sp`. Deriving it from `writeback()`
            // keeps the LDSTPAIR-64 ×8 scaling a *single* fact, shared with the
            // lift and `reg_access`, instead of a second copy here. On a decode
            // failure `frame_size` keeps its default (0), as before.
            if let Some(Writeback { amount: WbAmount::Bytes(delta), .. }) = decoder::decode(bits).and_then(|op| writeback(&op)) {
                frame.frame_size = (-delta) as u64;
            }
            frame.spilled_regs.push("x29".to_string());
            frame.spilled_regs.push("x30".to_string());
            frame.prolog.push(first.va);
            // `mov x29, sp` (alias of `add x29, sp, #0`) commonly follows.
            if let Some(second) = instrs.get(1) {
                if second.mnemonic == "add" && second.text.trim_start().starts_with("mov") {
                    frame.uses_rbp = true;
                    frame.prolog.push(second.va);
                } else if second.bytes.len() == 4 {
                    let b2 = u32::from_le_bytes([second.bytes[0], second.bytes[1], second.bytes[2], second.bytes[3]]);
                    // `add x29, sp, #0` raw encoding (ADDSUB_IMM, Rd=29, Rn=31, imm12=0).
                    if b2 & 0xffc0_03ff == 0x9100_03fd {
                        frame.uses_rbp = true;
                        frame.prolog.push(second.va);
                    }
                }
            }
        }
        frame
    }

    /// No register here is kept holding the image's own address.
    fn pic_relative(&self, _state: &mut crate::PicState, _insn: &crate::BareInsn, _read: &dyn Fn(Va, usize) -> Option<Vec<u8>>) -> Option<Va> {
        None
    }

    /// An address here is built by several instructions, or is an index: none is read.
    fn stated_addresses(&self, _insn: &crate::BareInsn) -> Vec<Va> {
        Vec::new()
    }

    /// No guard is read here: [`Arch::detect_switch`] recognizes nothing.
    fn index_guard(&self, _insns: &[DecodedInsn], _dispatch: &SwitchDispatch) -> Option<crate::IndexBound> {
        None
    }

    /// Not read here: no table of this instruction set is followed through a function.
    fn leaves_in(&self, _insn: &DecodedInsn, _reg: &str) -> crate::Leaves {
        crate::Leaves::Other
    }

    fn detect_switch(&self, _block: &[DecodedInsn]) -> Option<SwitchDispatch> {
        None // ARM64 jump-table idioms differ from x64's; not implemented (documented in the module doc).
    }

    /// Fold a register spelling to its canonical 64-bit form, so one physical
    /// register has one identity however it was written.
    ///
    /// `w3` and `x3` are the same register; so are `s0`, `d0`, `q0` and `v0`,
    /// which is the same trap one register file over. `lr` and `fp` are the
    /// procedure-call names for `x30` and `x29`, and a person asking about
    /// `lr` means `x30`.
    fn normalize_reg(&self, reg: &str) -> String {
        let r = reg.trim().to_ascii_lowercase();
        match r.as_str() {
            "lr" => return "x30".into(),
            "fp" => return "x29".into(),
            "wzr" | "xzr" => return "xzr".into(),
            "wsp" | "sp" => return "sp".into(),
            _ => {}
        }
        let fold = |prefix: char, to: &str| -> Option<String> {
            let n: u32 = r.strip_prefix(prefix)?.parse().ok()?;
            (n <= 31).then(|| format!("{to}{n}"))
        };
        // The 32-bit view of a general-purpose register…
        if let Some(x) = fold('w', "x") {
            return x;
        }
        // …and the narrow views of a vector register, which are one register
        // under five names.
        for p in ['b', 'h', 's', 'd', 'q'] {
            if let Some(v) = fold(p, "v") {
                return v;
            }
        }
        r
    }

    fn regs(&self) -> &RegisterFile {
        &self.regfile
    }

    fn calling_conventions(&self) -> &[CallConv] {
        std::slice::from_ref(&AAPCS64_CC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(bits: u32) -> Vec<u8> {
        bits.to_le_bytes().to_vec()
    }

    #[test]
    fn decodes_ret_as_ret_with_no_target() {
        let arch = Arm64::new();
        let di = arch.decode(&le(0xd65f03c0), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "ret");
        assert_eq!(di.kind, InsnKind::Ret);
        assert!(di.target.is_none());
    }

    #[test]
    fn decodes_unconditional_branch_with_resolved_target() {
        let arch = Arm64::new();
        // b <+8>: imm26 = 2 words = 8 bytes.
        let di = arch.decode(&le(0x14000000 | 2), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "b");
        assert_eq!(di.kind, InsnKind::Jump);
        assert_eq!(di.target, Some(Va(0x1008)));
    }

    #[test]
    fn decodes_bl_as_call_with_resolved_target() {
        let arch = Arm64::new();
        let di = arch.decode(&le(0x94000000 | 2), Va(0x2000)).unwrap();
        assert_eq!(di.mnemonic, "bl");
        assert_eq!(di.kind, InsnKind::Call);
        assert_eq!(di.target, Some(Va(0x2008)));
    }

    #[test]
    fn decodes_cbz_as_cond_jump_and_reads_the_tested_register() {
        let arch = Arm64::new();
        // cbz w0, <+8>: Rt=0, imm19=2 words.
        let bits = 0x34000000 | (2 << 5);
        let di = arch.decode(&le(bits), Va(0x1000)).unwrap();
        assert_eq!(di.kind, InsnKind::CondJump);
        assert_eq!(di.target, Some(Va(0x1008)));
        let access = arch.reg_access(&di);
        // The record names the register **canonically**, at 64 bits, even
        // though the instruction reads its 32-bit view. `w0` and `x0` are one
        // register; two names for it is what made `ir slice --reg x0` answer
        // `node_count: 0` on a function whose only instruction writes it.
        assert_eq!(access.reads, vec!["x0".to_string()]);
        assert!(access.writes.is_empty());
    }

    #[test]
    fn decodes_add_immediate_with_correct_def_use() {
        let arch = Arm64::new();
        // add w0, w0, #0 — verified against disarm64's own regression suite.
        let di = arch.decode(&le(0x11000000), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "add");
        assert_eq!(di.kind, InsnKind::Seq);
        let access = arch.reg_access(&di);
        assert_eq!(access.writes, vec!["x0".to_string()]);
        assert_eq!(access.reads, vec!["x0".to_string()]);
    }

    #[test]
    fn decodes_register_form_add_with_two_reads() {
        let arch = Arm64::new();
        // add w0, w0, w0 (ADDSUB_SHIFT, register form) — verified against
        // disarm64's regression suite (0x0b000000, "add\t\tw0, w0, w0").
        let di = arch.decode(&le(0x0b000000), Va(0x1000)).unwrap();
        let access = arch.reg_access(&di);
        assert_eq!(access.writes, vec!["x0".to_string()]);
        assert_eq!(access.reads, vec!["x0".to_string(), "x0".to_string()]);
    }

    /// **One register, one name — at every width.**
    ///
    /// The same operation encoded at 32 and at 64 bits must produce the same
    /// def-use record, because `w0` and `x0` are the same sixty-four bits of
    /// silicon. Recording them separately is the defect this project has
    /// already paid for once on x86 (`xmm0` vs `zmm0`), and it was open here:
    /// `ir slice --reg x0` reported `node_count: 0` on a function whose only
    /// instruction is `add w0, w0, w1`, which is to say the tool denied that
    /// anything computes the function's return value. C's `int` is 32 bits, so
    /// that is most of what a compiler emits.
    ///
    /// This test is the one that was missing. The three above asserted the
    /// 32-bit spelling and so held the defect in place.
    #[test]
    fn the_same_operation_at_two_widths_names_one_register() {
        let arch = Arm64::new();
        let names = |bits: u32| {
            let di = arch.decode(&le(bits), Va(0x1000)).unwrap();
            let a = arch.reg_access(&di);
            (a.reads, a.writes)
        };
        // add x0, x1, x2   vs   add w0, w1, w2 — the same three registers.
        assert_eq!(names(0x8b020020), names(0x0b020020), "one register, one name");
        // And a query for either spelling folds to the same identity, so the
        // records and the question meet.
        for (asked, canonical) in
            [("w0", "x0"), ("x0", "x0"), ("wzr", "xzr"), ("lr", "x30"), ("d5", "v5"), ("q5", "v5")]
        {
            assert_eq!(arch.normalize_reg(asked), canonical, "normalize {asked}");
        }
    }

    #[test]
    fn recognizes_the_standard_frame_pointer_prolog() {
        // stp x29, x30, [sp, #-0x10]! ; add x29, sp, #0
        let stp_bits = 0xa9bf7bfdu32;
        let add_fp_bits = 0x9100_03fdu32;
        let arch = Arm64::new();
        let stp = arch.decode(&le(stp_bits), Va(0x1000)).expect("stp decodes");
        assert_eq!(stp.mnemonic, "stp", "expected the hand-derived prolog encoding to actually be stp");
        let add_fp = arch.decode(&le(add_fp_bits), Va(0x1004)).expect("add decodes");
        let frame = arch.analyze_frame(&[stp, add_fp]);
        assert_eq!(frame.frame_size, 16);
        assert!(frame.uses_rbp);
        assert_eq!(frame.spilled_regs, vec!["x29".to_string(), "x30".to_string()]);
        assert_eq!(frame.prolog.len(), 2);
    }

    #[test]
    fn all_zero_bytes_decode_as_udf_not_a_crash() {
        // 0x00000000 is the architecturally-reserved `udf #0` encoding — a
        // real, decodable instruction (a permanent trap), not a decode
        // failure, so this must succeed with InsnKind::Int (matching how
        // X64 classifies `int3`/`syscall`), not error.
        let arch = Arm64::new();
        let di = arch.decode(&le(0x00000000), Va(0x1000)).expect("udf decodes");
        assert_eq!(di.mnemonic, "udf");
        assert_eq!(di.kind, InsnKind::Int);
    }

    #[test]
    fn truncated_bytes_report_truncated() {
        let arch = Arm64::new();
        let err = arch.decode(&[0x01, 0x02], Va(0x1000));
        assert!(matches!(err, Err(DecodeError::Truncated(_))));
    }

    // The next three cases regression-test a real bug: `gpr_name`'s boolean
    // parameter, passed straight through to `disarm64::get_int_reg_name`'s
    // `with_zr`, was being set backwards for every register-form ALU/branch
    // operand, which any hand-picked single-instruction test happened not to
    // exercise. It surfaced only when a *real*, LLVM-compiled AArch64 object
    // file (`rustc --target aarch64-linux-android --emit=obj`, no hand-picked
    // bytes at all) decoded `xzr`-using idioms as reading/writing `sp`
    // instead — e.g. `madd x9, x9, x10, xzr` reported `reads: ["x9","x10","sp"]`.
    // These three encodings are the exact ones that caught it, still fixed
    // and cross-checked against `disarm64`'s own decoder output before being
    // hardcoded here (not re-derived by hand a second time).

    #[test]
    fn madd_reads_xzr_not_sp_for_a_discarded_accumulator() {
        let arch = Arm64::new();
        // madd x9, x9, x10, xzr — a real LLVM-emitted "x9 = x9*x10" idiom
        // (multiply-add with the accumulate operand discarded via xzr).
        let di = arch.decode(&le(0x9b0a7d29), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "madd");
        let access = arch.reg_access(&di);
        assert_eq!(access.reads, vec!["x9".to_string(), "x10".to_string(), "xzr".to_string()]);
        assert_eq!(access.writes, vec!["x9".to_string()]);
    }

    #[test]
    fn orr_with_xzr_operands_reads_xzr_not_sp() {
        let arch = Arm64::new();
        // orr x0, xzr, xzr — LLVM's "mov x0, #0" idiom (register-form ORR
        // with both source operands zeroed via xzr, not an immediate move).
        let di = arch.decode(&le(0xaa1f03e0), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "orr");
        let access = arch.reg_access(&di);
        assert_eq!(access.reads, vec!["xzr".to_string(), "xzr".to_string()]);
        assert_eq!(access.writes, vec!["x0".to_string()]);
    }

    #[test]
    fn addsub_imm_is_the_one_class_that_really_can_read_and_write_sp() {
        let arch = Arm64::new();
        // sub sp, sp, #0x20 — the standard stack-allocation prologue
        // instruction; ADDSUB_IMM's Rd/Rn are the only GPR positions in the
        // base ISA that can actually encode `sp` (register 31 elsewhere
        // always means `xzr`).
        let di = arch.decode(&le(0xd10083ff), Va(0x1000)).unwrap();
        assert_eq!(di.mnemonic, "sub");
        let access = arch.reg_access(&di);
        assert_eq!(access.reads, vec!["sp".to_string()]);
        assert_eq!(access.writes, vec!["sp".to_string()]);
    }

    /// **The four operand positions where `sp`-vs-`xzr` used to be decided by
    /// the instruction *class* and was therefore wrong.** Each word is a real,
    /// compiler-emitted form disassembled by `llvm-mc`/`aarch64-linux-gnu`
    /// (rung 3, independent of this crate and of `disarm64`). `reg_access` now
    /// derives register 31's reading from the definition's operand kind
    /// (`Rd_SP`/`Rn_SP`) — the same fact the lift uses via
    /// `arm64_lift::kind_is_sp_eligible` — so all four come out right.
    ///
    /// CALIBRATION (verified by reverting the derivation to the old per-class
    /// booleans): with ADDSUB_IMM's Rd back to `false`, the `subs wzr` block
    /// fails on "subs wzr, w0, #1 discards into xzr, not sp"; with LOG_IMM's
    /// Rd back to `true`, the `and sp` block fails on "and sp must write sp";
    /// with the extended add/sub Rn/Rd back to `true`, the two `add … sp`
    /// blocks fail on "extended add reads sp" and "extended add writes sp".
    #[test]
    fn register_31_reads_as_sp_or_xzr_by_operand_kind_not_class() {
        let arch = Arm64::new();
        let access = |bits: u32| arch.reg_access(&arch.decode(&le(bits), Va(0x1000)).unwrap());

        // `subs wzr, w0, #1` (= `cmp w0, #1`): the result is discarded, so Rd
        // is the zero register, not the stack pointer.
        let subs = access(0x7100041f);
        assert!(
            !subs.writes.iter().any(|w| w == "sp"),
            "subs wzr, w0, #1 discards into xzr, not sp: {subs:?}"
        );
        assert!(
            subs.writes.iter().any(|w| w == "xzr"),
            "subs wzr, w0, #1 writes xzr: {subs:?}"
        );

        // `and sp, x0, #-16` (gcc's stack realign): Rd is `Rd_SP`, so `sp`.
        let and_sp = access(0x927cec1f);
        assert!(and_sp.writes.iter().any(|w| w == "sp"), "and sp must write sp: {and_sp:?}");

        // `add x0, sp, w1, uxtw` (ADDSUB_EXT): Rn is `Rn_SP`, so the read is sp.
        let add_ext_read = access(0x8b2143e0);
        assert!(
            add_ext_read.reads.iter().any(|r| r == "sp"),
            "extended add reads sp: {add_ext_read:?}"
        );

        // `add sp, x1, x2` (ADDSUB_EXT, S=0): Rd is `Rd_SP`, so the write is sp.
        let add_ext_write = access(0x8b22603f);
        assert!(
            add_ext_write.writes.iter().any(|w| w == "sp"),
            "extended add writes sp: {add_ext_write:?}"
        );
    }

    /// The classes that were already right must not shift under the operand-kind
    /// derivation. Every word here is independently disassembled
    /// (`aarch64-linux-gnu-as`/`objdump`, `llvm-mc`); the point is that
    /// register 31 keeps its correct reading on both sides of the fix.
    #[test]
    fn the_positions_that_were_already_right_stay_right() {
        let arch = Arm64::new();
        let access = |bits: u32| arch.reg_access(&arch.decode(&le(bits), Va(0x1000)).unwrap());

        // `add x1, sp, #16` — ADDSUB_IMM Rn is `Rn_SP`, reads sp.
        assert!(access(0x910043e1).reads.iter().any(|r| r == "sp"), "add x1, sp, #16 reads sp");
        // `add sp, x0, #16` — ADDSUB_IMM Rd is `Rd_SP`, writes sp.
        assert!(access(0x9100401f).writes.iter().any(|w| w == "sp"), "add sp, x0, #16 writes sp");
        // `ands xzr, x0, #1` (`tst x0, #1`) — LOG_IMM Rd is plain `Rd`, xzr.
        assert!(access(0xf240001f).writes.iter().any(|w| w == "xzr"), "ands xzr writes xzr");
        // `add xzr, x0, x1` — ADDSUB_SHIFT Rd is plain `Rd`, xzr.
        assert!(access(0x8b01001f).writes.iter().any(|w| w == "xzr"), "add xzr shifted writes xzr");
        // `ldr x0, [sp]` — load base stays sp (hardcoded, unchanged by the fix).
        assert!(access(0xf94003e0).reads.iter().any(|r| r == "sp"), "ldr x0, [sp] reads sp base");
        // `str xzr, [x1]` — the stored Rt is the zero register.
        let str_xzr = access(0xf900003f);
        assert!(str_xzr.reads.iter().any(|r| r == "xzr"), "str xzr, [x1] reads xzr: {str_xzr:?}");
        assert!(str_xzr.reads.iter().any(|r| r == "x1"), "str xzr, [x1] reads x1 base");
    }
}
