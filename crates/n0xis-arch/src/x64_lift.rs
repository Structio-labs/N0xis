// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! `X64::lift` — the x86-64 instruction → micro-IR lowering. Kept in its own
//! file (rather than inline in `x64.rs`) purely for size; it is still x64-only
//! ISA knowledge, so it stays behind the `Arch` seam like everything else in
//! this crate.
//!
//! The condition-code reconstruction that used to live here — `branch_condition`
//! and its helpers — is in [`crate::flags`] now, because it reads a [`CmpKind`]
//! rather than an instruction and AArch64 needs the identical rules.
//!
//! Coverage mirrors the archived v0 template renderer
//! (v0's `pseudo.rs::lift_instruction`) — same mnemonic
//! set — but every operand becomes a typed [`MicroExpr`], and every
//! flag-touching instruction (not just `cmp`/`test`) writes the shared
//! [`FLAGS_VAR`], which is what makes SSA construction able to detect a stale
//! compare instead of silently reusing one (see `microir.rs` module docs).

use std::collections::HashMap;
use std::sync::LazyLock;

use iced_x86::{Code, CodeSize, Decoder, DecoderOptions, EncodingKind, Instruction, InstructionInfoFactory, MemorySize, Mnemonic, OpAccess, OpKind, Register};

use crate::insn::DecodedInsn;
use crate::microir::{
    BinOp, Bits, CallTarget, CmpKind, FLAGS_VAR, JUMP_TARGET_VAR, MicroExpr, MicroStmt, OLD_MEMORY_VAR, Repeated, UnOp,
};
use crate::x64::ir_reg_name;
use crate::flags::{self, signed_view};
use crate::{Arch, CallConv, RegisterFile};

/// Re-decode a `DecodedInsn` back to a full iced [`Instruction`] from its
/// captured bytes, for operand-level detail the neutral `DecodedInsn`
/// intentionally omits. Mirrors `x64::decode_raw` (kept separate: that one is
/// private to `x64.rs`, and duplicating a 6-line decode is cheaper than
/// threading visibility through a third module).
fn decode_raw(insn: &DecodedInsn, bitness: u32) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(bitness, &insn.bytes, insn.va.0, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let instr = decoder.decode();
    if instr.is_invalid() { None } else { Some(instr) }
}

fn reg_name(r: Register) -> String {
    if r == Register::None {
        return String::new();
    }
    crate::x64::in_lower_case(&r.full_register())
}

/// The mode the instruction was decoded in. A register's *full* width is the
/// smaller of its container and the mode: `eax` is a sub-register in 64-bit
/// code and the whole register in 32-bit code, and the difference is exactly
/// whether writing it clears anything.
fn mode_bits(instr: &Instruction) -> Bits {
    match instr.code_size() {
        CodeSize::Code16 => 16,
        CodeSize::Code32 => 32,
        _ => 64,
    }
}

/// The four registers that name the *second* byte of their container.
/// The width of the IR's variable. Every consumer — the emulator, the constant
/// folder, a signed predicate — models a 64-bit word, so anything narrower than
/// this has to be stated in the IR rather than left to the container.
const WORD_BITS: Bits = 64;

const HIGH_BYTE: [Register; 4] = [Register::AH, Register::CH, Register::DH, Register::BH];

/// Where a register sits inside the canonical full-width variable that carries
/// it: `(container name, offset in bits, width in bits, container width)`.
///
/// Canonical names are always the widest spelling (`al`, `ax`, `eax` all live
/// in `rax`) so SSA and def-use can treat one register as one variable. That
/// normalization is right, and on its own it is also a **lie**: it says `mov
/// eax, ecx` copies 64 bits. This is the one place that knows otherwise, and
/// every register operand goes through it.
fn reg_slice(instr: &Instruction, r: Register) -> (String, Bits, Bits, Bits) {
    let full = r.full_register();
    let container = mode_bits(instr).min((full.size() * 8) as Bits);
    let offset = if HIGH_BYTE.contains(&r) { 8 } else { 0 };
    (reg_name(r), offset, (r.size() * 8) as Bits, container)
}

/// Read a register operand at its **own** width.
///
/// A sub-register read is the low `width` bits, zero-extended — which is what
/// the value *is*, whatever the consumer does with it next. Only a read of the
/// IR's full word needs no statement.
///
/// **The threshold is the IR's word, not the register's container.** This asked
/// `width >= container`, which is the same thing in 64-bit mode and is not in
/// 32-bit mode: there `eax` *is* the container, so `add eax, ebx` lifted to
/// `rax = rax + rbx` with no width anywhere in it. Every consumer models a
/// 64-bit word, so a 32-bit sum that overflows stayed 33 bits wide, and every
/// signed predicate on a 32-bit value answered the unsigned question — the
/// exact defect class that cost 52 wrong answers on x86-64 and was never closed
/// one bitness down, because nothing had ever executed a 32-bit target.
fn reg_read(instr: &Instruction, r: Register) -> MicroExpr {
    let (name, offset, width, _container) = reg_slice(instr, r);
    let var = MicroExpr::var(name);
    if offset > 0 {
        let shifted = MicroExpr::binary(BinOp::Shr, var, MicroExpr::constant(offset as i128, 8));
        return MicroExpr::Cast { signed: false, bits: width, expr: Box::new(shifted) };
    }
    if width >= WORD_BITS {
        return var;
    }
    MicroExpr::Cast { signed: false, bits: width, expr: Box::new(var) }
}

/// Write a register operand at its **own** width, with x86's two opposite
/// rules made explicit:
///
/// * a 32-bit write in 64-bit mode **zeroes** the upper half;
/// * an 8- or 16-bit write **keeps** it.
///
/// Both are the same instruction family, so a lifter that models one and not
/// the other is wrong exactly once — and silently, since the difference only
/// shows in the bits it dropped.
fn reg_write(instr: &Instruction, r: Register, value: MicroExpr, out: &mut Vec<MicroStmt>) {
    let (name, offset, width, container) = reg_slice(instr, r);
    if width >= WORD_BITS {
        out.push(MicroStmt::Assign { dst: name, value });
        return;
    }
    // A write that fills its whole container still has to *say* how wide it is:
    // the IR's variable is a 64-bit word whatever the container is, and in
    // 32-bit mode `eax` fills its container. Without this the value keeps every
    // bit the operation produced above bit 31 and nothing ever truncates it.
    if width >= container {
        let narrowed = MicroExpr::Cast { signed: false, bits: width, expr: Box::new(value) };
        out.push(MicroStmt::Assign { dst: name, value: narrowed });
        return;
    }
    if offset == 0 && width == 32 && container == 64 {
        let widened = MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(value) };
        out.push(MicroStmt::Assign { dst: name, value: widened });
        return;
    }
    let field = ((1u128 << width) - 1) << offset;
    let keep_mask = (!field & ((1u128 << container) - 1)) as i128;
    let kept = MicroExpr::binary(
        BinOp::And,
        MicroExpr::var(name.clone()),
        MicroExpr::constant(keep_mask, container),
    );
    let narrowed = MicroExpr::Cast { signed: false, bits: width, expr: Box::new(value) };
    let placed = if offset > 0 {
        MicroExpr::binary(BinOp::Shl, narrowed, MicroExpr::constant(offset as i128, 8))
    } else {
        narrowed
    };
    out.push(MicroStmt::Assign {
        dst: name,
        value: MicroExpr::binary(BinOp::Or, kept, placed),
    });
}

/// The width and signedness of a memory operand.
///
/// The width comes from the decoder's own size for the operand, not from a
/// table of the sizes someone thought to list. That table ended in
/// `_ => (64, false)`, so **every operand it did not name read as eight
/// bytes**: a 128-bit `movdqa xmm0, [mem]` loaded half a register and the upper
/// lane was silently zero, and a packed add against a memory operand added
/// zeros to it. A default that answers rather than refuses is the worst shape a
/// fallback can take, because nothing downstream can tell it from a measurement.
///
/// Signedness stays a list, because only a handful of operand sizes are signed
/// and the decoder says so by naming them.
fn mem_bits_signed(size: MemorySize) -> (Bits, bool) {
    use MemorySize as MS;
    let signed = matches!(size, MS::Int8 | MS::Int16 | MS::Int32 | MS::Int64);
    let bits = (size.size() as Bits) * 8;
    // A memory operand whose size the decoder does not state is not something
    // this can size either; the machine word is what it read before and the
    // only thing left to read.
    if bits == 0 { (64, signed) } else { (bits, signed) }
}

/// The effective-address expression of a `Memory`-kind operand.
///
/// An explicit `fs:`/`gs:` override makes the operand relative to a per-thread
/// base the function never loads, so the offset is *not* an address: `fs:0x28`
/// is the stack canary, not a read of the second page of the address space.
/// Wrapping it keeps the offset visible and stops anything downstream from
/// folding it into a global. In 64-bit mode `cs:`/`ds:`/`es:`/`ss:` have a zero
/// base and a prefix on them changes nothing, so those stay bare.
fn mem_addr_expr(instr: &Instruction) -> MicroExpr {
    let addr = mem_offset_expr(instr);
    match instr.segment_prefix() {
        Register::FS => MicroExpr::intrinsic("__seg_fs", vec![addr]),
        Register::GS => MicroExpr::intrinsic("__seg_gs", vec![addr]),
        _ => addr,
    }
}

/// The offset part of a `Memory`-kind operand, ignoring any segment:
/// RIP-relative folds to an absolute constant; otherwise `base + index*scale + disp`.
fn mem_offset_expr(instr: &Instruction) -> MicroExpr {
    if instr.is_ip_rel_memory_operand() {
        return MicroExpr::constant(instr.ip_rel_memory_address() as i128, 64);
    }
    let base = instr.memory_base();
    let index = instr.memory_index();
    let scale = instr.memory_index_scale();
    let disp = instr.memory_displacement64() as i64 as i128;

    let mut parts: Vec<MicroExpr> = Vec::new();
    if base != Register::None {
        parts.push(reg_read(instr, base));
    }
    if index != Register::None {
        let idx = reg_read(instr, index);
        parts.push(if scale > 1 {
            MicroExpr::binary(BinOp::Mul, idx, MicroExpr::constant(scale as i128, 64))
        } else {
            idx
        });
    }
    if disp != 0 || parts.is_empty() {
        parts.push(MicroExpr::constant(disp, 64));
    }
    let mut it = parts.into_iter();
    let first = it.next().expect("at least the displacement is always pushed");
    let addr = it.fold(first, |acc, p| MicroExpr::binary(BinOp::Add, acc, p));

    // **An effective address is computed at the address size, and wraps.** On a
    // 32-bit target `[ebp-0x10]` is `(ebp - 0x10) mod 2^32`, and the IR built it
    // with a 64-bit add that carries: `0xbfffefec + 0xfffffff0` came out
    // `0x1bfffefdc`. Every dword access in a function used that address while a
    // byte access through a `lea`-produced pointer — which *is* truncated,
    // because a register write states its width — used `0xbfffefdc`. Two
    // addresses for one stack slot, so a byte written through the pointer was
    // invisible to the next read of the same local.
    //
    // The width comes from the addressing registers, not from the mode, so a
    // `0x67`-prefixed operand is right too. With no register at all the address
    // is the displacement, which is already the value it will be.
    let addr_bits = address_width(instr);
    if addr_bits < WORD_BITS {
        return MicroExpr::Cast { signed: false, bits: addr_bits, expr: Box::new(addr) };
    }
    addr
}

/// The width an effective address is computed at: the size of whichever
/// register addresses it, else the mode's default.
fn address_width(instr: &Instruction) -> Bits {
    for r in [instr.memory_base(), instr.memory_index()] {
        if r != Register::None {
            return (r.size() * 8) as Bits;
        }
    }
    mode_bits(instr)
}

/// Read operand `idx` as an rvalue expression (register / immediate / memory
/// load / near-branch target).
fn read_operand(instr: &Instruction, idx: u32) -> MicroExpr {
    match instr.op_kind(idx) {
        OpKind::Register => reg_read(instr, instr.op_register(idx)),
        OpKind::Immediate8 => MicroExpr::constant(instr.immediate8() as i128, 8),
        OpKind::Immediate16 => MicroExpr::constant(instr.immediate16() as i128, 16),
        OpKind::Immediate32 => MicroExpr::constant(instr.immediate32() as i128, 32),
        OpKind::Immediate64 => MicroExpr::constant(instr.immediate64() as i128, 64),
        OpKind::Immediate8to16 => MicroExpr::constant(instr.immediate8to16() as i128, 16),
        OpKind::Immediate8to32 => MicroExpr::constant(instr.immediate8to32() as i128, 32),
        OpKind::Immediate8to64 => MicroExpr::constant(instr.immediate8to64() as i128, 64),
        OpKind::Immediate32to64 => MicroExpr::constant(instr.immediate32to64() as i128, 64),
        OpKind::Memory => {
            let (bits, signed) = mem_bits_signed(instr.memory_size());
            MicroExpr::load(mem_addr_expr(instr), bits, signed)
        }
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            MicroExpr::constant(instr.near_branch_target() as i128, 64)
        }
        _ => MicroExpr::Unknown(format!("op{idx}")),
    }
}

/// Name a vector register for the 128-bit SSE view the source used. `reg_name`
/// runs every register through `full_register()`, which widens `xmm6` to
/// `zmm6` — correct for the SSA-normalization of GPRs (`al`→`rax`) but
/// misleading here: a legacy `movaps`/`movdqu` only touches the low 128-bit
/// lane, so it should read as `xmm6`, not imply a full 512-bit `zmm6` write.
fn vector_reg_name(r: Register) -> String {
    ir_reg_name(&reg_name(r))
}

/// One operand of a vector move as an rvalue: an xmm register var, or a load of
/// `bits` width from a memory operand. Unlike [`read_operand`], the memory
/// width comes from the move's own vector size (`memory_size()` reports
/// `Packed128_*`, which [`mem_bits_signed`] deliberately doesn't special-case),
/// so a 128-bit load is modelled as 128 bits rather than the scalar fallback.
fn vector_operand(instr: &Instruction, idx: u32, bits: Bits) -> MicroExpr {
    match instr.op_kind(idx) {
        OpKind::Register => MicroExpr::var(vector_reg_name(instr.op_register(idx))),
        OpKind::Memory => MicroExpr::load(mem_addr_expr(instr), bits, false),
        _ => MicroExpr::Unknown(format!("vop{idx}")),
    }
}

/// Lower a legacy 128-bit SSE **data move** (`movups`/`movupd`/`movaps`/
/// `movapd`/`movdqu`/`movdqa`) — the single largest source of `// asm:` fallout
/// in the corpus census, and pure data movement (no FP/packed *arithmetic*), so
/// modelling it as a load/store/copy is sound. The width is taken from the xmm
/// register operand (16 bytes → 128 bits); one operand is always an xmm
/// register in these forms, so the two sides agree on 128.
fn lift_vector_move(instr: &Instruction, out: &mut Vec<MicroStmt>) {
    if instr.op_count() < 2 {
        return;
    }
    let bits = (0..instr.op_count())
        .find(|&i| instr.op_kind(i) == OpKind::Register)
        .map(|i| (instr.op_register(i).size() as Bits) * 8)
        .unwrap_or(128);
    let src = vector_operand(instr, 1, bits);
    match instr.op_kind(0) {
        OpKind::Register => out.push(MicroStmt::Assign { dst: vector_reg_name(instr.op_register(0)), value: src }),
        OpKind::Memory => out.push(MicroStmt::Store { addr: mem_addr_expr(instr), value: src, bits }),
        _ => {}
    }
}

fn is_vector_reg(r: Register) -> bool {
    r.is_xmm() || r.is_ymm() || r.is_zmm()
}

/// Read operand `idx` naming a vector register by its `xmm` view (`read_operand`
/// would run it through `full_register()` and print `zmm`); everything else —
/// GPRs, immediates, memory — falls to the ordinary reader.
fn smart_read(instr: &Instruction, idx: u32) -> MicroExpr {
    if instr.op_kind(idx) == OpKind::Register && is_vector_reg(instr.op_register(idx)) {
        MicroExpr::var(vector_reg_name(instr.op_register(idx)))
    } else {
        read_operand(instr, idx)
    }
}

/// Write `value` to operand `idx`, vector-aware in the same way as
/// [`smart_read`].
fn smart_write(instr: &Instruction, idx: u32, value: MicroExpr, out: &mut Vec<MicroStmt>) {
    if instr.op_kind(idx) == OpKind::Register && is_vector_reg(instr.op_register(idx)) {
        out.push(MicroStmt::Assign { dst: vector_reg_name(instr.op_register(idx)), value });
    } else {
        write_operand(instr, idx, value, out);
    }
}

/// The intrinsic name for a mnemonic: `Tzcnt` → `__tzcnt`. Uses the mnemonic
/// itself so the name never drifts from what the instruction actually is.
fn mnemonic_intrinsic(m: Mnemonic) -> String {
    format!("__{}", format!("{m:?}").to_lowercase())
}

/// `dst = __name(src)` — a one-operand-in intrinsic (`op0` written, `op1` read).
fn intr_unary(instr: &Instruction, name: &str, out: &mut Vec<MicroStmt>) {
    let src = smart_read(instr, 1);
    smart_write(instr, 0, MicroExpr::intrinsic(name, vec![src]), out);
}

/// Sign-extend the accumulator's low `from` bits into the accumulator sub-
/// register `dst` — the `cbw`/`cwde`/`cdqe` family. The inner cast reinterprets
/// the low `from` bits, the outer sign-extends to `dst`'s width, so it renders
/// as `(int64_t)(int32_t)rax` for `cdqe`.
///
/// The write goes through [`reg_write`] rather than a bare `rax` assign, because
/// only `cdqe` (32→64) is a full-register write. `cbw` (AL→AX) must *preserve*
/// rax[63:16] and `cwde` (AX→EAX) must *zero* rax[63:32] — a 32-bit write's
/// zero-extension, so the value that lands in the 64-bit word is the 16→32
/// sign-extension zero-extended to 64, not sign-extended to 64. Those two
/// partial-register rules already live in `reg_write`; routing through it is the
/// single source of that truth. Lifting all three as a full `rax` clobber was
/// only correct for `cdqe`, and surfaced on any 64-bit consumer of `cbw`/`cwde`.
fn sext_acc(instr: &Instruction, from: Bits, dst: Register, out: &mut Vec<MicroStmt>) {
    let to = (dst.size() * 8) as Bits;
    let low = MicroExpr::Cast { signed: true, bits: from, expr: Box::new(MicroExpr::var("rax")) };
    let value = MicroExpr::Cast { signed: true, bits: to, expr: Box::new(low) };
    reg_write(instr, dst, value, out);
}

/// A BMI2 flag-less shift (`shlx`/`shrx`/`sarx`): `op0 = op1 <shift> op2`, with
/// no flag side effect (unlike the legacy `shl`/`shr`).
///
/// The processor masks the count exactly as it does for the legacy shifts — to
/// 5 bits for a 32-bit operand, 6 for a 64-bit one — and `sarx` reads its
/// operand as signed. Both were missing: the IR's shift is defined past the
/// width (`Shift::apply`: a count of 32 empties the value), so an unmasked
/// `shlx eax, ecx, edx` with `edx = 33` said 0 where the processor shifts by 1,
/// and `sarx eax, ecx, edx` on a negative `ecx` shifted a zero-extended,
/// positive number. Same two rules as [`shift_rmw`], same reasons.
fn bmi_shift(instr: &Instruction, op: BinOp, out: &mut Vec<MicroStmt>) {
    let width = op_bits(instr, 0);
    let mask = if width >= 64 { 63 } else { 31 };
    let src = match op {
        BinOp::Sar => signed_view(read_operand(instr, 1)),
        _ => read_operand(instr, 1),
    };
    let count = MicroExpr::binary(BinOp::And, read_operand(instr, 2), MicroExpr::constant(mask, 8));
    write_operand(instr, 0, MicroExpr::binary(op, src, count), out);
}

/// `dst @= src` for an SSE *bitwise* op — bitwise operations don't cross lanes,
/// so a packed `pxor`/`por`/`pand` is exactly a 128-bit scalar bit-op and needs
/// no intrinsic. Sound and precise.
/// The **source** operands of an ALU-shaped vector instruction, in whichever
/// encoding it came in.
///
/// The legacy SSE form is read-modify-write — `addsd xmm0, xmm1` means
/// `xmm0 = xmm0 + xmm1`, so operand 0 is a source too. The VEX/EVEX form is
/// non-destructive — `vaddsd xmm0, xmm1, xmm2` means `xmm0 = xmm1 + xmm2`, and
/// counting operand 0 as a source would invent a dependency on whatever the
/// destination register held before. `EncodingKind` says which, exactly, rather
/// than guessing from the operand count (`pinsrq` is legacy and takes three).
///
/// A legacy form that only writes its destination — `pshufd xmm1, xmm0, 0x44`,
/// `pextrd eax, xmm0, 1` — is told by the decoder's own account of the operand:
/// counted as a source, the register a hash spread its seed into was a parameter.
fn vec_sources(instr: &Instruction) -> Vec<MicroExpr> {
    let writes_only = || InstructionInfoFactory::new().info(instr).op0_access() == OpAccess::Write;
    let first = u32::from(instr.encoding() != EncodingKind::Legacy || writes_only());
    (first..instr.op_count()).map(|i| smart_read(instr, i)).collect()
}

/// Whether every source of a vector instruction is one register, and none is memory:
/// `pxor xmm0,xmm0`, `vpxor xmm1,xmm2,xmm2`.
fn sources_are_one_register(instr: &Instruction) -> bool {
    let first = u32::from(instr.encoding() != EncodingKind::Legacy);
    let count = instr.op_count().saturating_sub(first);
    count >= 2 && (first..instr.op_count()).all(|i| instr.op_kind(i) == OpKind::Register && instr.op_register(i) == instr.op_register(first))
}

/// What an instruction over one register writes whatever the register held:
/// `xor r,r`, `pxor x,x`, `psubd x,x` and `pcmpgtd x,x` give zero, `pcmpeqd x,x`
/// gives all ones. `None` for every other instruction, and for these over two
/// registers — `xor al, ah` names one container and two values. `or r,-1` and
/// `and r,0` are the same with a constant: how a compiler writes `mov r,-1` short,
/// and a counter so started was a parameter.
///
/// The one place that says so. Read as an operation on the register, the value it
/// held at entry was used, and a function that only cleared or filled an
/// accumulator took a parameter it was never passed. `sbb r,r` is not one of these:
/// it reads the carry. Neither is a float compare or subtraction of a register with
/// itself, whose answer a NaN changes.
fn whatever_it_held(instr: &Instruction) -> Option<i128> {
    use Mnemonic as M;
    if matches!(instr.mnemonic(), M::Or | M::And) {
        let MicroExpr::Const { value, .. } = read_operand(instr, 1) else { return None };
        let ones = u64::MAX.checked_shr(64 - op_bits(instr, 0))?;
        let all = if instr.mnemonic() == M::Or { -1 } else { 0 };
        return (instr.op0_kind() == OpKind::Register && (value ^ all) as u64 & ones == 0).then_some(all);
    }
    let value = match instr.mnemonic() {
        M::Xor | M::Sub => 0,
        M::Pxor | M::Xorps | M::Xorpd | M::Vpxor | M::Vpxord | M::Vpxorq | M::Vxorps | M::Vxorpd => 0,
        M::Pandn | M::Andnps | M::Andnpd | M::Vpandn | M::Vpandnd | M::Vpandnq | M::Vandnps | M::Vandnpd => 0,
        M::Psubb | M::Psubw | M::Psubd | M::Psubq | M::Vpsubb | M::Vpsubw | M::Vpsubd | M::Vpsubq => 0,
        M::Pcmpgtb | M::Pcmpgtw | M::Pcmpgtd | M::Pcmpgtq => 0,
        M::Vpcmpgtb | M::Vpcmpgtw | M::Vpcmpgtd | M::Vpcmpgtq => 0,
        M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd | M::Pcmpeqq => -1,
        // The EVEX form writes a mask register: a bit a lane, not the whole of it.
        M::Vpcmpeqb | M::Vpcmpeqw | M::Vpcmpeqd | M::Vpcmpeqq if is_vector_reg(instr.op0_register()) => -1,
        _ => return None,
    };
    (instr.op_mask() == Register::None && sources_are_one_register(instr)).then_some(value)
}

/// `dst = name(sources…)` for an ALU-shaped vector instruction.
fn vec_intr(instr: &Instruction, name: &str, out: &mut Vec<MicroStmt>) {
    let args = vec_sources(instr);
    smart_write(instr, 0, MicroExpr::intrinsic(name, args), out);
}

/// `dst = name(src)` where the meaningful input is the **last** operand — the
/// shape of a conversion or a square root. In the VEX form the middle operand is
/// only the merge source for the lanes the instruction does not write, which
/// this model has no representation for.
fn vec_intr_unary(instr: &Instruction, name: &str, out: &mut Vec<MicroStmt>) {
    let last = instr.op_count().saturating_sub(1);
    let src = smart_read(instr, last);
    smart_write(instr, 0, MicroExpr::intrinsic(name, vec![src]), out);
}

/// `dst = name(op0, op1, …)` — an intrinsic whose **destination is also an
/// input**, which `vec_sources` deliberately does not assume for a VEX form.
/// FMA is the family that needs it: `vfmadd231sd xmm0, xmm1, xmm2` is
/// `xmm0 = xmm1*xmm2 + xmm0`, so dropping operand 0 would lose an input the
/// instruction really reads.
fn vec_intr_accum(instr: &Instruction, name: &str, out: &mut Vec<MicroStmt>) {
    let args: Vec<MicroExpr> = (0..instr.op_count()).map(|i| smart_read(instr, i)).collect();
    smart_write(instr, 0, MicroExpr::intrinsic(name, args), out);
}

/// What a vector instruction does with its operands: how [`lift`] reads one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VectorForm {
    /// A copy of all of it, from or to memory or a register.
    Move,
    /// An operation on bits, which no lane divides: exact, and no intrinsic.
    Xor,
    Or,
    And,
    /// `(~a) & b`.
    AndNot,
    /// A named operation over every source, an immediate too: [`vec_sources`].
    Sources,
    /// A named operation over the last operand.
    Source,
    /// One lane of each source, under the rest of the first.
    Scalar,
    /// A number computed of one lane of the last register or memory operand, under the rest of what the destination held or, in
    /// the VEX spelling, of the middle operand: [`write_lane`].
    ScalarOf,
}

/// The vector instructions, a row each: the legacy spelling, the VEX one, and the EVEX
/// names of the same. A row is one meaning, so what is known of `vpmuludq` is known of
/// `pmuludq`: listed apart, fifty of these were lifted in the VEX spelling alone, and a
/// compiler that was not told of AVX writes the other. The spellings differ in where
/// the first source is ([`vec_sources`]), and in the bits above 127, which the legacy
/// one keeps and this model has no name for.
macro_rules! vector_forms {
    ($($form:ident { $($legacy:ident $($vex:ident)+,)+ })+) => {
        fn vector_form(mn: Mnemonic) -> Option<VectorForm> {
            Some(match mn {
                $($(Mnemonic::$legacy $(| Mnemonic::$vex)+)|+ => VectorForm::$form,)+
                _ => return None,
            })
        }

        /// What [`mnemonic_intrinsic`] calls each of them.
        static VECTOR_NAMES: LazyLock<HashMap<String, VectorForm>> = LazyLock::new(|| {
            [$($((mnemonic_intrinsic(Mnemonic::$legacy), VectorForm::$form), $((mnemonic_intrinsic(Mnemonic::$vex), VectorForm::$form),)+)+)+].into_iter().collect()
        });
    };
}

/// The row of an intrinsic's name, for [`crate::lanes`].
pub(crate) fn form_named(name: &str) -> Option<VectorForm> {
    VECTOR_NAMES.get(name).copied()
}

vector_forms! {
    Move {
        Movups Vmovups, Movupd Vmovupd, Movaps Vmovaps, Movapd Vmovapd,
        Movdqu Vmovdqu Vmovdqu8 Vmovdqu16 Vmovdqu32 Vmovdqu64, Movdqa Vmovdqa Vmovdqa32 Vmovdqa64,
        Lddqu Vlddqu, Movntdq Vmovntdq, Movntdqa Vmovntdqa, Movntps Vmovntps, Movntpd Vmovntpd,
    }
    Xor {
        Pxor Vpxor Vpxord Vpxorq, Xorps Vxorps, Xorpd Vxorpd,
    }
    Or {
        Por Vpor Vpord Vporq, Orps Vorps, Orpd Vorpd,
    }
    And {
        Pand Vpand Vpandd Vpandq, Andps Vandps, Andpd Vandpd,
    }
    AndNot {
        Pandn Vpandn Vpandnd Vpandnq, Andnps Vandnps, Andnpd Vandnpd,
    }
    Scalar {
        Addsd Vaddsd, Addss Vaddss, Subsd Vsubsd, Subss Vsubss, Mulsd Vmulsd, Mulss Vmulss, Divsd Vdivsd,
        Divss Vdivss, Minsd Vminsd, Minss Vminss, Maxsd Vmaxsd, Maxss Vmaxss,
    }
    ScalarOf {
        Sqrtsd Vsqrtsd, Sqrtss Vsqrtss, Rsqrtss Vrsqrtss, Rcpss Vrcpss, Cvtsd2ss Vcvtsd2ss, Cvtss2sd Vcvtss2sd,
        Roundsd Vroundsd, Roundss Vroundss,
    }
    Sources {
        // Packed floating arithmetic.
        Addpd Vaddpd, Addps Vaddps, Subpd Vsubpd, Subps Vsubps, Mulpd Vmulpd, Mulps Vmulps, Divpd Vdivpd,
        Divps Vdivps, Minpd Vminpd, Minps Vminps, Maxpd Vmaxpd, Maxps Vmaxps,
        // Packed integer arithmetic: wrapping, saturating, products, averages, extremes.
        Paddb Vpaddb, Paddw Vpaddw, Paddd Vpaddd, Paddq Vpaddq, Psubb Vpsubb, Psubw Vpsubw, Psubd Vpsubd,
        Psubq Vpsubq, Paddsb Vpaddsb, Paddsw Vpaddsw, Paddusb Vpaddusb, Paddusw Vpaddusw, Psubsb Vpsubsb,
        Psubsw Vpsubsw, Psubusb Vpsubusb, Psubusw Vpsubusw, Pmullw Vpmullw, Pmulld Vpmulld, Pmulhw Vpmulhw,
        Pmulhuw Vpmulhuw, Pmuldq Vpmuldq, Pmuludq Vpmuludq, Pmaddwd Vpmaddwd, Psadbw Vpsadbw, Pavgb Vpavgb,
        Pavgw Vpavgw, Pminsb Vpminsb, Pminsw Vpminsw, Pminsd Vpminsd, Pminub Vpminub, Pminuw Vpminuw,
        Pminud Vpminud, Pmaxsb Vpmaxsb, Pmaxsw Vpmaxsw, Pmaxsd Vpmaxsd, Pmaxub Vpmaxub, Pmaxuw Vpmaxuw,
        Pmaxud Vpmaxud,
        // Compares: each lane all ones or all zeroes.
        Pcmpeqb Vpcmpeqb, Pcmpeqw Vpcmpeqw, Pcmpeqd Vpcmpeqd, Pcmpeqq Vpcmpeqq, Pcmpgtb Vpcmpgtb,
        Pcmpgtw Vpcmpgtw, Pcmpgtd Vpcmpgtd, Pcmpgtq Vpcmpgtq,
        // Lanes taken from two sources. A selector is an operand like any other: without it
        // `shufps` named four lanes out of eight and did not say which.
        Punpcklbw Vpunpcklbw, Punpcklwd Vpunpcklwd, Punpckldq Vpunpckldq, Punpcklqdq Vpunpcklqdq,
        Punpckhbw Vpunpckhbw, Punpckhwd Vpunpckhwd, Punpckhdq Vpunpckhdq, Punpckhqdq Vpunpckhqdq,
        Unpcklps Vunpcklps, Unpcklpd Vunpcklpd, Unpckhps Vunpckhps, Unpckhpd Vunpckhpd, Packsswb Vpacksswb,
        Packssdw Vpackssdw, Packuswb Vpackuswb, Packusdw Vpackusdw, Shufps Vshufps, Shufpd Vshufpd,
        Palignr Vpalignr, Pblendw Vpblendw, Blendps Vblendps, Blendpd Vblendpd,
        // Lanes of one source, by a selector.
        Pshufb Vpshufb, Pshufd Vpshufd, Pshufhw Vpshufhw, Pshuflw Vpshuflw,
        // One lane in or out, and half a register: the destination is a source of the first.
        Pinsrb Vpinsrb, Pinsrw Vpinsrw, Pinsrd Vpinsrd, Pinsrq Vpinsrq, Pextrb Vpextrb, Pextrw Vpextrw,
        Pextrd Vpextrd, Pextrq Vpextrq, Insertps Vinsertps, Movlps Vmovlps, Movhps Vmovhps, Movlpd Vmovlpd,
        Movhpd Vmovhpd, Movlhps Vmovlhps, Movhlps Vmovhlps,
        // Shifts of every lane, and of the whole register by bytes.
        Psllw Vpsllw, Pslld Vpslld, Psllq Vpsllq, Psrlw Vpsrlw, Psrld Vpsrld, Psrlq Vpsrlq, Psraw Vpsraw,
        Psrad Vpsrad, Pslldq Vpslldq, Psrldq Vpsrldq,
        // Rounding, whose mode is an operand.
        Roundpd Vroundpd, Roundps Vroundps,
    }
    Source {
        // Lanes widened or repeated.
        Pmovzxbw Vpmovzxbw, Pmovzxbd Vpmovzxbd, Pmovzxbq Vpmovzxbq, Pmovzxwd Vpmovzxwd, Pmovzxwq Vpmovzxwq,
        Pmovzxdq Vpmovzxdq, Pmovsxbw Vpmovsxbw, Pmovsxbd Vpmovsxbd, Pmovsxbq Vpmovsxbq, Pmovsxwd Vpmovsxwd,
        Pmovsxwq Vpmovsxwq, Pmovsxdq Vpmovsxdq, Movddup Vmovddup, Movshdup Vmovshdup, Movsldup Vmovsldup,
        // The sign of every lane, gathered into a general register.
        Pmovmskb Vpmovmskb, Movmskps Vmovmskps, Movmskpd Vmovmskpd,
        // A square root, and the processor's own approximation of a reciprocal.
        Sqrtpd Vsqrtpd, Sqrtps Vsqrtps, Rsqrtps Vrsqrtps, Rcpps Vrcpps,
        // Between widths, and between a float and an integer.
        Cvtps2pd Vcvtps2pd, Cvtpd2ps Vcvtpd2ps, Cvtdq2ps Vcvtdq2ps,
        Cvtps2dq Vcvtps2dq, Cvttps2dq Vcvttps2dq, Cvtdq2pd Vcvtdq2pd, Cvtpd2dq Vcvtpd2dq,
        Cvttpd2dq Vcvttpd2dq,
        // The absolute value of every lane.
        Pabsb Vpabsb, Pabsw Vpabsw, Pabsd Vpabsd,
    }
}

/// Lift a vector instruction of [`vector_forms`]. `false` for every other one.
///
/// A **masked** EVEX form is none of them: with a `{k}` operand the operation is
/// conditional per lane, and an unconditional lift would state which lanes changed when
/// the mask decides that at run time.
fn lift_vector_form(instr: &Instruction, out: &mut Vec<MicroStmt>) -> bool {
    let mn = instr.mnemonic();
    let Some(form) = vector_form(mn).filter(|_| instr.op_mask() == Register::None) else { return false };
    if is_vector_reg(instr.op0_register())
        && let Some(value) = whatever_it_held(instr)
    {
        smart_write(instr, 0, MicroExpr::constant(value, op_bits(instr, 0)), out);
        return true;
    }
    match form {
        VectorForm::Move => lift_vector_move(instr, out),
        VectorForm::Xor => vec_binop(instr, BinOp::Xor, out),
        VectorForm::Or => vec_binop(instr, BinOp::Or, out),
        VectorForm::And => vec_binop(instr, BinOp::And, out),
        VectorForm::AndNot => vec_andn(instr, out),
        VectorForm::Sources | VectorForm::Scalar => vec_intr(instr, &mnemonic_intrinsic(mn), out),
        VectorForm::ScalarOf => {
            let first = if instr.encoding() == EncodingKind::Legacy { 1 } else { 2 };
            let args = (first..instr.op_count()).map(|i| smart_read(instr, i)).collect();
            write_lane(instr, MicroExpr::intrinsic(mnemonic_intrinsic(mn), args), out);
        }
        VectorForm::Source => vec_intr_unary(instr, &mnemonic_intrinsic(mn), out),
    }
    true
}

/// Write `value`, one number, to the low lane of the vector register operand 0 names. The
/// rest of it stays: what it held in the legacy spelling, the middle operand's in the VEX
/// one. Stated as the merge the processor makes, `__movsd(kept, value)`: written as a
/// whole copy, `cvtsi2sd xmm0,esi; movups [rdi],xmm0` stored zeroes for the upper eight
/// bytes it had loaded, and nothing said so. Where nothing reads them the merge goes
/// again ([`crate::lanes`]).
fn write_lane(instr: &Instruction, value: MicroExpr, out: &mut Vec<MicroStmt>) {
    let kept = smart_read(instr, u32::from(instr.encoding() != EncodingKind::Legacy));
    let merge = if format!("{:?}", instr.mnemonic()).ends_with("ss") { "__movss" } else { "__movsd" };
    smart_write(instr, 0, MicroExpr::intrinsic(merge, vec![kept, value]), out);
}

/// A fused multiply-add of any of its 48 spellings (`vfmadd132ps`,
/// `vfnmsub231sd`, …). Matched by name because enumerating the family would be
/// a page of mnemonics that says nothing the name does not.
fn is_fma(mn: Mnemonic) -> bool {
    let name = format!("{mn:?}");
    ["Vfmadd", "Vfmsub", "Vfnmadd", "Vfnmsub", "Vfmaddsub", "Vfmsubadd"].iter().any(|p| name.starts_with(p))
}

/// A packed/scalar compare carrying its predicate in the mnemonic
/// (`vcmpnlesd`, `vcmpordps`, …) — iced spells each predicate as its own
/// mnemonic, so the family is matched by name for the same reason as
/// [`is_fma`]. The result is a lane mask, which this IR has no type for.
fn is_vcmp(mn: Mnemonic) -> bool {
    let name = format!("{mn:?}");
    name.starts_with("Vcmp") && ["sd", "ss", "pd", "ps"].iter().any(|suffix| name.ends_with(suffix))
}

/// An exact bit-operation over the source operands, in either encoding.
fn vec_binop(instr: &Instruction, op: BinOp, out: &mut Vec<MicroStmt>) {
    let args = vec_sources(instr);
    let Some((first, rest)) = args.split_first() else { return };
    let value = rest.iter().fold(first.clone(), |acc, a| MicroExpr::binary(op, acc, a.clone()));
    smart_write(instr, 0, value, out);
}

/// `dst = (~a) & b` — `pandn`/`vpandn` and their float-typed spellings.
fn vec_andn(instr: &Instruction, out: &mut Vec<MicroStmt>) {
    let args = vec_sources(instr);
    let (Some(a), Some(b)) = (args.first(), args.get(1)) else { return };
    smart_write(instr, 0, MicroExpr::binary(BinOp::And, MicroExpr::unary(UnOp::Not, a.clone()), b.clone()), out);
}

fn op_bits(instr: &Instruction, idx: u32) -> Bits {
    match instr.op_kind(idx) {
        OpKind::Register => (instr.op_register(idx).size() * 8) as Bits,
        OpKind::Memory => mem_bits_signed(instr.memory_size()).0,
        _ => 32,
    }
}

/// Write `value` to operand `idx` — a register `Assign` or a memory `Store`.
fn write_operand(instr: &Instruction, idx: u32, value: MicroExpr, out: &mut Vec<MicroStmt>) {
    match instr.op_kind(idx) {
        OpKind::Register => reg_write(instr, instr.op_register(idx), value, out),
        OpKind::Memory => {
            let (bits, _signed) = mem_bits_signed(instr.memory_size());
            out.push(MicroStmt::Store { addr: mem_addr_expr(instr), value, bits });
        }
        _ => {}
    }
}

/// The one synthetic name this lifter introduces: a divide's quotient, parked
/// while the remainder still needs the pre-division `rdx:rax`. Not a register,
/// so it can never collide with one; SSA versions it like anything else.
pub const DIV_TEMP: &str = "divt";

/// The same, for the one-operand multiply: both halves read `rax` and the
/// source, and the source is often `rdx`.
const MUL_TEMP: &str = "__mul_hi";

/// The same, for an `xadd` between registers: the sum, while the source register takes
/// what the destination held.
const SUM_TEMP: &str = "__xadd_sum";

/// Where a one-operand `mul`/`imul`/`div`/`idiv` of `width` bits keeps its two
/// halves, `(low, high)`: the product's halves, or the quotient and the
/// remainder. One table for the four instructions, from the manual; `None` for a
/// width the instruction does not have.
fn accumulator_halves(width: Bits) -> Option<(Register, Register)> {
    match width {
        8 => Some((Register::AL, Register::AH)),
        16 => Some((Register::AX, Register::DX)),
        32 => Some((Register::EAX, Register::EDX)),
        64 => Some((Register::RAX, Register::RDX)),
        _ => None,
    }
}

fn opaque_flags(mnemonic: Mnemonic) -> MicroStmt {
    MicroStmt::Assign {
        dst: FLAGS_VAR.to_string(),
        value: MicroExpr::OpaqueFlags { mnemonic: crate::x64::in_lower_case(&mnemonic) },
    }
}

fn compare_flags(kind: CmpKind, lhs: MicroExpr, rhs: MicroExpr) -> MicroStmt {
    MicroStmt::Assign { dst: FLAGS_VAR.to_string(), value: MicroExpr::compare(kind, lhs, rhs) }
}

/// Flags left by a result-producing op (`add`/`sub`/`dec`/`and`/…). The zero
/// flag is a pure function of the written result, so a **register** destination
/// lets `branch_condition` reconstruct an equality branch — `dec ecx; jne`
/// becomes `ecx != 0`, the common loop-latch idiom that previously rendered
/// `/*cond(jne)*/`.
///
/// Any register width works. This was once restricted to 32 and 64 bits, on the
/// reasoning that "`dec cl` doesn't make `rcx == 0` mean `cl == 0`" — true when
/// a byte operand was read by widening it to the whole register, and false
/// since `read_operand` returns the byte itself. The restriction outlived its
/// reason and cost a real condition: mingw compiles `(a & 1) ? b : c` at `-Os`
/// to `and $1, %cl; cmove`, and the `cmove` came out with no condition at all.
/// `logical_flag_cond` already takes a signed view of a narrow result, so the
/// sign branches read bit 7 rather than bit 63.
///
/// A **memory** destination still stays opaque: re-reading it is a load, not a
/// re-read of a `Var`, and nothing guarantees it resolves to the value just
/// stored. An unreconstructable condition, never a wrong one.
///
/// The flags statement is emitted *after* the result write, so its re-read of
/// the destination resolves — under SSA's statement ordering — to the written
/// result, exactly the value whose zero-ness the branch tests.
fn result_flags(instr: &Instruction, mn: Mnemonic, out: &mut Vec<MicroStmt>) {
    if instr.op0_kind() == OpKind::Register {
        let bits = op_bits(instr, 0);
        {
            let result = read_operand(instr, 0);
            // A logical op (`and`/`or`/`xor`) clears OF and CF, so its result
            // reconstructs the full `jcc` family (LogicalResult); an arithmetic
            // op's signed/carry branches need the real flags (Result).
            let kind = if matches!(mn, Mnemonic::And | Mnemonic::Or | Mnemonic::Xor) { CmpKind::LogicalResult } else { CmpKind::Result };
            out.push(compare_flags(kind, result, MicroExpr::constant(0, bits)));
            return;
        }
    }
    out.push(opaque_flags(mn));
}

fn operation_flags(name: &str, args: Vec<MicroExpr>) -> MicroStmt {
    MicroStmt::Assign { dst: FLAGS_VAR.to_string(), value: MicroExpr::intrinsic(name, args) }
}

#[derive(Clone, Copy)]
enum MemoryFlags {
    Add,
    Sub,
    Inc,
    Dec,
}

/// `add`, `sub`, `inc` or `dec` with a memory destination, keeping the flags: the
/// old value is read once, the flags are of it, and the store is of what it became.
/// Where nothing reads the flags, the optimizer folds the read back into the store.
fn memory_arithmetic(instr: &Instruction, op: BinOp, kind: MemoryFlags, out: &mut Vec<MicroStmt>) {
    memory_read_modify_write(instr, kind, &|old, operand| MicroExpr::binary(op, old, operand), out);
}

fn memory_read_modify_write(instr: &Instruction, kind: MemoryFlags, written: &dyn Fn(MicroExpr, MicroExpr) -> MicroExpr, out: &mut Vec<MicroStmt>) {
    let bits = op_bits(instr, 0);
    out.push(MicroStmt::Assign { dst: OLD_MEMORY_VAR.to_string(), value: read_operand(instr, 0) });
    // Bare, the name reads as a register-wide value, and every width below that
    // would then be computed at the wrong one.
    let old = || {
        let var = MicroExpr::var(OLD_MEMORY_VAR);
        if bits < 64 { MicroExpr::Cast { signed: false, bits, expr: Box::new(var) } } else { var }
    };
    let (operand, flags_value) = match kind {
        MemoryFlags::Add => {
            let b = read_operand(instr, 1);
            (b.clone(), operation_flags(flags::ADD_FLAGS, vec![old(), b]))
        }
        MemoryFlags::Sub => {
            let b = read_operand(instr, 1);
            (b.clone(), compare_flags(CmpKind::Cmp, old(), b))
        }
        MemoryFlags::Inc => (MicroExpr::constant(1, bits), operation_flags(flags::INC_FLAGS, vec![old()])),
        MemoryFlags::Dec => (MicroExpr::constant(1, bits), operation_flags(flags::DEC_FLAGS, vec![old()])),
    };
    out.push(flags_value);
    write_operand(instr, 0, written(old(), operand), out);
}

/// Whether the instruction runs as one step to every other processor: under a `lock`
/// prefix, and `xchg` with memory whatever its prefix.
fn is_atomic(instr: &Instruction) -> bool {
    instr.has_lock_prefix() || (instr.mnemonic() == Mnemonic::Xchg && instr.op0_kind() == OpKind::Memory)
}

/// `xadd`, `xchg` or `cmpxchg`: what the destination held goes into a register, and
/// what it holds next is worked out from that. `None` for a form left as text.
///
/// What it held is read once, under [`OLD_MEMORY_VAR`], and everything after reads the
/// name. An atomic one writes through `__atomic_<mnemonic>` of the value held and of
/// what the instruction brings, `xchg` too, which does not use the first: the one shape
/// every atomic write prints in, and none of them a plain store. The others say the
/// value itself.
fn lift_exchange(instr: &Instruction) -> Option<Vec<MicroStmt>> {
    let mut out = Vec::new();
    let bits = op_bits(instr, 0);
    let in_memory = instr.op0_kind() == OpKind::Memory;
    let at_width = |var: &str| {
        let var = MicroExpr::var(var);
        if bits < WORD_BITS { MicroExpr::Cast { signed: false, bits, expr: Box::new(var) } } else { var }
    };
    let old = || at_width(OLD_MEMORY_VAR);
    let brought = read_operand(instr, 1);
    let written = |brings: Vec<MicroExpr>, plain: MicroExpr| {
        if !is_atomic(instr) {
            return plain;
        }
        let name = mnemonic_intrinsic(instr.mnemonic()).replacen("__", "__atomic_", 1);
        MicroExpr::intrinsic(name, std::iter::once(old()).chain(brings).collect())
    };
    out.push(MicroStmt::Assign { dst: OLD_MEMORY_VAR.to_string(), value: read_operand(instr, 0) });
    match instr.mnemonic() {
        // The register takes what was held, then the destination its new value: of
        // `xadd ecx, ecx` the sum stays. The sum waits under a name of its own, since
        // between registers the first write can be to what the second one adds.
        Mnemonic::Xadd => {
            out.push(operation_flags(flags::ADD_FLAGS, vec![old(), brought.clone()]));
            let sum = written(vec![brought.clone()], MicroExpr::binary(BinOp::Add, old(), brought));
            if in_memory {
                write_operand(instr, 0, sum, &mut out);
                write_operand(instr, 1, old(), &mut out);
            } else {
                out.push(MicroStmt::Assign { dst: SUM_TEMP.into(), value: sum });
                write_operand(instr, 1, old(), &mut out);
                write_operand(instr, 0, at_width(SUM_TEMP), &mut out);
            }
        }
        Mnemonic::Xchg => {
            write_operand(instr, 0, written(vec![brought.clone()], brought), &mut out);
            write_operand(instr, 1, old(), &mut out);
        }
        Mnemonic::Cmpxchg => {
            let accumulator = accumulator_halves(bits)?.0;
            // Compared with itself, and `ah` with `al`: one container, two writes.
            if !in_memory && instr.op0_register().full_register() == Register::RAX {
                return None;
            }
            let expected = reg_read(instr, accumulator);
            let same = || MicroExpr::binary(BinOp::Eq, expected.clone(), old());
            out.push(compare_flags(CmpKind::Cmp, expected.clone(), old()));
            // Where the two are equal the accumulator is not written, and where they
            // are not the destination register is not: a 32-bit write clears the upper
            // half of its register, and the processor leaves the upper half of these.
            let half = bits == 32 && mode_bits(instr) == 64;
            let whole = |r: Register| MicroExpr::var(reg_name(r));
            if in_memory {
                let plain = MicroExpr::select(same(), brought.clone(), old());
                write_operand(instr, 0, written(vec![expected.clone(), brought], plain), &mut out);
            } else if half {
                let dst = instr.op0_register();
                out.push(MicroStmt::Assign { dst: reg_name(dst), value: MicroExpr::select(same(), brought, whole(dst)) });
            } else {
                write_operand(instr, 0, MicroExpr::select(same(), brought, old()), &mut out);
            }
            if half {
                out.push(MicroStmt::Assign { dst: reg_name(accumulator), value: MicroExpr::select(same(), whole(accumulator), old()) });
            } else {
                reg_write(instr, accumulator, old(), &mut out);
            }
        }
        _ => return None,
    }
    Some(out)
}

/// `dst = dst <op> src <op> CF` — the carry-consuming add/subtract.
///
/// The carry is emitted as the `setcc:jb` marker because `jb` *is* CF: after
/// `cmp a,b` the carry is `a <u b`, and after a logical op it is provably 0.
/// Both fall out of the existing reconstruction; nothing new has to be trusted.
///
/// `sbb r,r` spreads the carry over a register and takes nothing from what it held: read
/// as `r - r - CF`, a scratch register was a parameter of a function that never looks at it.
fn carry_rmw(instr: &Instruction, op: BinOp, out: &mut Vec<MicroStmt>) {
    if instr.op_count() < 2 {
        return;
    }
    let without_carry = if op == BinOp::Sub && sources_are_one_register(instr) {
        MicroExpr::constant(0, op_bits(instr, 0))
    } else {
        MicroExpr::binary(op, read_operand(instr, 0), read_operand(instr, 1))
    };
    let carry = MicroExpr::OpaqueFlags { mnemonic: "setcc:jb".to_string() };
    write_operand(instr, 0, MicroExpr::binary(op, without_carry, carry), out);
}

/// The canonical name of the stack pointer in the mode this was decoded in.
/// The stack pointer's variable name — **the same one every other register
/// read and write uses**.
///
/// This used to spell it by mode (`sp`/`esp`/`rsp`) while `reg_name` spells
/// every register by its *full* register, which is `rsp` in every mode. So on a
/// 32-bit target `push ebp` decremented a variable called `esp` and the very
/// next instruction, `mov %esp, %ebp`, read one called `rsp` — one register,
/// two names, and the second one still holding the value from function entry.
/// Every stack access after a push read a pointer four bytes stale, which on
/// i386 is every local in every function.
///
/// One fact, one place: it comes from `reg_name` like everything else.
fn stack_pointer(_instr: &Instruction) -> String {
    reg_name(Register::RSP)
}

/// A shift, with the count masked the way the hardware masks it: to 6 bits for
/// a 64-bit operand and to 5 bits otherwise. `shl %cl,%rax` with `rcx` holding
/// `0x8000000000000000` shifts by **zero**, and an IR that says `rax << rcx`
/// there describes a program that was never run.
fn shift_rmw(instr: &Instruction, op: BinOp, out: &mut Vec<MicroStmt>) {
    if instr.op_count() < 2 {
        return;
    }
    let width = op_bits(instr, 0);
    let mask = if width >= 64 { 63 } else { 31 };
    // An **arithmetic** right shift reads its operand as signed. A narrow
    // operand arrives zero-extended — which is what the bits are — so
    // `sar eax, cl` on `0xffffffff` shifted a 64-bit *positive* number and
    // produced zeros where the hardware produces ones. It was never caught in
    // 64-bit mode either: the corpus's only `sar` was on a 64-bit value, where
    // there is no cast to re-read.
    let lhs = match op {
        BinOp::Sar => signed_view(read_operand(instr, 0)),
        _ => read_operand(instr, 0),
    };
    let count = MicroExpr::binary(
        BinOp::And,
        read_operand(instr, 1),
        MicroExpr::constant(mask, 8),
    );
    write_operand(instr, 0, MicroExpr::binary(op, lhs, count), out);
}

/// `shld dst, src, count` / `shrd dst, src, count` — a **double-precision**
/// shift: the bits shifted out of `dst` are replaced by bits shifted in from
/// `src`, without `src` changing.
///
/// Exactly defined by the ISA for a 32- or 64-bit operand, and worth lifting
/// rather than leaving verbatim because clang reaches for it constantly — the
/// magic-number sequence for a signed division by a constant ends in
/// `shld rdx, rax, 63`.
///
/// `c = count & (width - 1)`, then `dst = (dst << c) | (src >> (width - c))`
/// for `shld`, and the mirror for `shrd`. `c == 0` leaves `dst` unchanged, and
/// the expression already says so: the complementary shift is by the full
/// width, which is zero. 16-bit operands are **left unlifted** — the
/// architecture leaves the result undefined for a count above 15 while still
/// masking by 31, and an undefined result is not something to model.
fn double_shift(instr: &Instruction, left: bool, out: &mut Vec<MicroStmt>) {
    let width = op_bits(instr, 0);
    if instr.op_count() < 3 || (width != 32 && width != 64) {
        return;
    }
    let count = MicroExpr::binary(
        BinOp::And,
        read_operand(instr, 2),
        MicroExpr::constant(i128::from(width) - 1, 8),
    );
    let complement =
        MicroExpr::binary(BinOp::Sub, MicroExpr::constant(i128::from(width), 8), count.clone());
    let (dst, src) = (read_operand(instr, 0), read_operand(instr, 1));
    let (a, b) = if left {
        (MicroExpr::binary(BinOp::Shl, dst, count), MicroExpr::binary(BinOp::Shr, src, complement))
    } else {
        (MicroExpr::binary(BinOp::Shr, dst, count), MicroExpr::binary(BinOp::Shl, src, complement))
    };
    write_operand(instr, 0, MicroExpr::binary(BinOp::Or, a, b), out);
}

/// State an expression's width explicitly, when the destination's own width
/// would not already say it. `write_operand` narrows anything below the IR's
/// word; at the word itself there is no narrowing and therefore no statement,
/// which is fine until a consumer models something wider.
fn at_width(instr: &Instruction, value: MicroExpr) -> MicroExpr {
    let bits = op_bits(instr, 0);
    if bits >= WORD_BITS {
        MicroExpr::Cast { signed: false, bits, expr: Box::new(value) }
    } else {
        value
    }
}

/// A read-modify-write binary op: `dst @= src` where `dst` is operand 0
/// (register or memory, read *and* written) and `src` is operand 1.
fn binary_rmw(instr: &Instruction, op: BinOp, out: &mut Vec<MicroStmt>) {
    if instr.op_count() < 2 {
        return;
    }
    let lhs = read_operand(instr, 0);
    let rhs = read_operand(instr, 1);
    write_operand(instr, 0, MicroExpr::binary(op, lhs, rhs), out);
}

/// Map a `setcc` mnemonic to the equivalent `jcc` string that
/// [`branch_condition`] understands. The condition codes are identical — only
/// the opcode family differs (`sete`↔`je`, `setb`↔`jb`, …) — so a `setcc` can
/// reuse the exact branch-condition reconstruction, evaluated against the same
/// reaching flags. `None` for anything that isn't a conditional-set (matched
/// explicitly so unrelated `set*` opcodes like the CET `setssbsy` never slip
/// in).
pub(crate) fn setcc_jcc(m: Mnemonic) -> Option<&'static str> {
    use Mnemonic as M;
    Some(match m {
        M::Sete => "je",
        M::Setne => "jne",
        M::Seta => "ja",
        M::Setae => "jae",
        M::Setb => "jb",
        M::Setbe => "jbe",
        M::Setg => "jg",
        M::Setge => "jge",
        M::Setl => "jl",
        M::Setle => "jle",
        M::Sets => "js",
        M::Setns => "jns",
        M::Seto => "jo",
        M::Setno => "jno",
        M::Setp => "jp",
        M::Setnp => "jnp",
        _ => return None,
    })
}

/// Map a `cmovcc` mnemonic to the equivalent `jcc` string, on the same
/// principle as [`setcc_jcc`] — the condition code is identical, only the
/// opcode family differs (`cmovb`↔`jb`). `None` for a non-conditional-move.
pub(crate) fn cmovcc_jcc(m: Mnemonic) -> Option<&'static str> {
    use Mnemonic as M;
    Some(match m {
        M::Cmove => "je",
        M::Cmovne => "jne",
        M::Cmova => "ja",
        M::Cmovae => "jae",
        M::Cmovb => "jb",
        M::Cmovbe => "jbe",
        M::Cmovg => "jg",
        M::Cmovge => "jge",
        M::Cmovl => "jl",
        M::Cmovle => "jle",
        M::Cmovs => "js",
        M::Cmovns => "jns",
        M::Cmovo => "jo",
        M::Cmovno => "jno",
        M::Cmovp => "jp",
        M::Cmovnp => "jnp",
        _ => return None,
    })
}

pub(crate) fn is_jcc(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Ja | M::Jae
            | M::Jb
            | M::Jbe
            | M::Je
            | M::Jne
            | M::Jg
            | M::Jge
            | M::Jl
            | M::Jle
            | M::Js
            | M::Jns
            | M::Jo
            | M::Jno
            | M::Jp
            | M::Jnp
            | M::Jcxz
            | M::Jecxz
            | M::Jrcxz
    )
}

/// Registers a call may clobber, per the convention. Lives on [`CallConv`]
/// because it is a property of the ABI and both lifters ask it; see there for
/// what it excludes and why.
fn call_clobbers(regs: &RegisterFile, cc: &CallConv) -> Vec<String> {
    cc.clobbered_names(regs)
}

/// The forwarded argument expressions of a call: the convention's integer
/// argument registers, in order. Taken from [`CallConv`] rather than spelled
/// out inline so a second x64 convention (SysV) needs no edit here. Arity is
/// *not* narrowed at this stage — `TypeInferPass` recovers how many are real.
fn call_args(regs: &RegisterFile, cc: &CallConv) -> Vec<MicroExpr> {
    cc.int_arg_names(regs).into_iter().map(MicroExpr::var).collect()
}

/// The convention's integer return register (`rax` on both x86-64 ABIs).
fn ret_reg(regs: &RegisterFile, cc: &CallConv) -> String {
    cc.ret_name(regs).unwrap_or("rax").to_string()
}

/// Pick the [`CallConv`] whose name matches the source `abi` (e.g. `"sysv"`
/// for an ELF, `"win64"` for a PE), falling back to the arch's first/native
/// convention when the name is unknown. This is what makes a `call`'s argument
/// registers *and* its caller-saved clobber set follow the target's ABI rather
/// than always assuming Win64 — on System V that both forwards the right
/// registers (`rdi, rsi, …`) and, crucially, invalidates `rsi`/`rdi` across the
/// call (they are caller-saved there but callee-saved on Win64), so a later read
/// can't unsoundly reuse a pre-call value.
fn cc_for<'a>(arch: &'a crate::X64, abi: &str) -> &'a CallConv {
    // `Arch::calling_convention` answers `None` only for an architecture that
    // declares no conventions at all. x86-64 declares two, in a `static`, and
    // `one_fact_one_place` asserts every architecture's list is non-empty — so
    // this cannot fire, and asserting it here keeps the *second* read of
    // `calling_conventions()` out of the codebase, which is the point.
    arch.calling_convention(abi).expect("x86-64 declares its calling conventions")
}

/// The callee expression of a call-like instruction: a direct near-branch
/// operand, else the RIP-relative memory operand (the IAT-slot shape of both
/// `call qword ptr [rip+disp]` and an import thunk's `jmp qword ptr
/// [rip+disp]`), else whatever the first operand reads. Shared by `call` and
/// by [`lift_tail_call`] — the two differ in what happens *after* the call,
/// never in how the callee is addressed.
fn call_target(instr: &Instruction, insn: &DecodedInsn) -> CallTarget {
    match insn.target {
        Some(va) => CallTarget::Direct { va },
        None => match insn.rip_target {
            Some(slot) => CallTarget::Indirect(Box::new(MicroExpr::load(
                MicroExpr::constant(slot.0 as i128, 64),
                64,
                false,
            ))),
            None => CallTarget::Indirect(Box::new(read_operand(instr, 0))),
        },
    }
}

/// Lower a **tail call** — a `jmp` the CFG determined leaves this function
/// (ROADMAP Phase 10, priority 0: "recognize `jmp func` as call+return").
/// Semantically it is `return f(args)`: the callee runs on this frame and its
/// result *is* this function's result. `lift` cannot see that — it is handed
/// one instruction, not the function bounds — so [`crate::Arch::lift_tail_call`]
/// is a separate entry point the core calls only for a block whose terminator
/// is `tail-call`.
///
/// No clobber invalidation and no flags statement follow the call here (as
/// they do for an ordinary call): control returns to *this function's* caller,
/// so nothing in this frame can observe a clobbered register afterwards.
pub(crate) fn lift_tail_call(arch: &crate::X64, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
    let Some(instr) = decode_raw(insn, arch.bitness()) else {
        return vec![MicroStmt::unlifted_unknown(insn.va, &insn.text)];
    };
    let cc = cc_for(arch, abi);
    let ret = ret_reg(arch.regs(), cc);
    vec![
        MicroStmt::Call {
            target: call_target(&instr, insn),
            args: call_args(arch.regs(), cc),
            ret: Some(ret.clone()),
        },
        MicroStmt::Return(Some(MicroExpr::var(ret))),
    ]
}

/// The i386 PIC PC-thunk idiom. GCC emits `__x86.get_pc_thunk.<reg>` (and the
/// older `__i686.get_pc_thunk.<reg>`) with the two-instruction body
/// `mov e<reg>,[esp]; ret` — it loads the **return address** (the VA of the
/// instruction after the `call`) into the register named by the `<reg>` suffix,
/// which the very next `add e<reg>,<GOT-offset>` turns into the PIC base every
/// GOT-relative access in the function indexes through.
///
/// The generic call lift (`lift_tail_call`/the `Call` arm) cannot express this:
/// it binds the callee's result to the ABI return register (`eax`), producing a
/// dead `eax = __x86_get_pc_thunk_bx()` and leaving the suffix register with no
/// defining statement — so the PIC base has no reaching def and every access
/// through it dangles. Recognizing the idiom needs the resolved callee *name*,
/// which `lift` cannot see (no `Ctx`), so the core resolves it once and routes
/// it here through [`crate::Arch::lift_named_call`].
///
/// Returns the single assignment `<suffix-reg> = <next-insn VA>` (a 32-bit
/// constant), spelled through [`reg_name`] so the def matches the reads def-use
/// records under (the canonical full-width name, e.g. `rbx` for `ebx`). `None`
/// for any other name — the caller then falls back to the generic call lift.
pub(crate) fn lift_named_call(insn: &DecodedInsn, callee: &str) -> Option<Vec<MicroStmt>> {
    // Match `__x86.get_pc_thunk.<reg>` or `__i686.get_pc_thunk.<reg>` exactly,
    // extracting the register suffix. A resolved import keeps a `module!` prefix
    // and a mangled callee would differ, so a plain suffix strip is enough.
    let suffix = callee
        .strip_prefix("__x86.get_pc_thunk.")
        .or_else(|| callee.strip_prefix("__i686.get_pc_thunk."))?;
    // The suffix names a GPR by its 16-bit spelling; map it to the register so
    // `reg_name` gives the canonical full-width name def-use records under. Any
    // other suffix is not a PC-thunk we model — fall back rather than guess.
    let reg = match suffix {
        "ax" => Register::RAX,
        "bx" => Register::RBX,
        "cx" => Register::RCX,
        "dx" => Register::RDX,
        "si" => Register::RSI,
        "di" => Register::RDI,
        "bp" => Register::RBP,
        _ => return None,
    };
    // The value loaded is [esp] at entry to the thunk — the return address the
    // `call` pushed, i.e. the VA of the instruction *after* the call. i386 is a
    // 32-bit address space, so the constant is 32-bit.
    let next_va = insn.va.0.wrapping_add(insn.len as u64) as i128;
    Some(vec![MicroStmt::Assign {
        dst: reg_name(reg),
        value: MicroExpr::constant(next_va, 32),
    }])
}

pub(crate) fn lift(arch: &crate::X64, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
    let Some(instr) = decode_raw(insn, arch.bitness()) else {
        return vec![MicroStmt::unlifted_unknown(insn.va, &insn.text)];
    };
    let mut out: Vec<MicroStmt> = Vec::new();
    let mn = instr.mnemonic();

    // A `lock` prefix is not decoration, and dropping it is not a readability
    // choice — it changes what the instruction *means*. `lock inc [rax]` on a
    // shared reference count is an atomic increment; lifting the bare mnemonic
    // renders it as `*rax = *rax + 1`, which is a different program. Found by
    // differential review on `QFontIconEngine::QFontIconEngine`, where exactly
    // that turned two atomic refcount bumps into ordinary additions.
    //
    // The value effect is kept — the destination is still written from the same
    // inputs — but it goes through an intrinsic that says what it is, so nothing
    // downstream can treat it as a plain arithmetic store. A locked form this
    // does not model falls through to the opaque path rather than being lifted
    // as if the prefix were absent.
    if instr.has_lock_prefix() {
        lift_locked(arch, insn, &instr, mn, &mut out);
        return out;
    }

    if lift_vector_form(&instr, &mut out) {
        return out;
    }
    if let Some(stmts) = lift_string(&instr) {
        return stmts;
    }

    match mn {
        Mnemonic::Mov => {
            let v = read_operand(&instr, 1);
            write_operand(&instr, 0, v, &mut out);
        }
        Mnemonic::Xadd | Mnemonic::Xchg | Mnemonic::Cmpxchg => match lift_exchange(&instr) {
            Some(stmts) => out.extend(stmts),
            None => lift_opaque(arch, insn, mn, &mut out),
        },
        Mnemonic::Movzx => {
            // The zero-extension is the *source* operand's width, which the
            // read now carries. Casting to the destination width instead —
            // what this did — truncates `movzbl %dil,%edi` to 32 bits and
            // never touches the 8 that were the point.
            write_operand(&instr, 0, read_operand(&instr, 1), &mut out);
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let bits = op_bits(&instr, 1);
            let v = read_operand(&instr, 1);
            write_operand(&instr, 0, MicroExpr::Cast { signed: true, bits, expr: Box::new(v) }, &mut out);
        }
        Mnemonic::Lea => {
            let addr = mem_addr_expr(&instr);
            // `lea r11d,[rdi]` adds nothing to the register: a move, and no address of it.
            let value = if matches!(addr, MicroExpr::Var(_)) { addr } else { MicroExpr::AddrOf(Box::new(addr)) };
            write_operand(&instr, 0, value, &mut out);
        }
        Mnemonic::Add if instr.op0_kind() != OpKind::Register => memory_arithmetic(&instr, BinOp::Add, MemoryFlags::Add, &mut out),
        Mnemonic::Add => {
            binary_rmw(&instr, BinOp::Add, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Sub if instr.op0_kind() != OpKind::Register => memory_arithmetic(&instr, BinOp::Sub, MemoryFlags::Sub, &mut out),
        Mnemonic::Sub => {
            // A `sub` sets flags from `dst - src` — **identically to `cmp dst,
            // src`**, which is the same operation without the store. Recording
            // them as a stored *result* kept only the zero and sign conditions,
            // because carry and overflow are not functions of the result alone;
            // recording them as the comparison they are keeps the whole `jcc`
            // family. It matters because that is how clang writes a switch's
            // bounds check — `sub $0xe, %eax; ja default` — so every one of its
            // dispatches came out with no condition at all.
            //
            // The operands must be the ones the subtraction *read*, so they are
            // taken before the write rather than by re-reading afterwards.
            // The flags go **first**. SSA renames by statement position, so a
            // compare emitted after the store would re-read the destination and
            // resolve to the value the subtraction had just written — the same
            // trap `result_flags` documents, arrived at from the other side.
            out.push(compare_flags(
                CmpKind::Cmp,
                read_operand(&instr, 0),
                read_operand(&instr, 1),
            ));
            match whatever_it_held(&instr) {
                Some(value) => write_operand(&instr, 0, MicroExpr::constant(value, op_bits(&instr, 0)), &mut out),
                None => binary_rmw(&instr, BinOp::Sub, &mut out),
            }
        }
        // `adc`/`sbb` read the **carry**, and dropping it is not a rounding
        // error: `sbb rax,rax` is the canonical "materialize CF" idiom, and as
        // a plain subtraction it lifts to a constant zero — a different program
        // on every input. CF is exactly the `jb` condition, so the carry rides
        // the `setcc:` marker the SSA builder already resolves against the
        // reaching flags. Where CF is not recoverable (an arithmetic result
        // carries no borrow), that marker stays a placeholder and the value is
        // honestly unknown instead of confidently wrong.
        Mnemonic::Adc => {
            carry_rmw(&instr, BinOp::Add, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Sbb => {
            carry_rmw(&instr, BinOp::Sub, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
            let op = match mn {
                Mnemonic::And => BinOp::And,
                Mnemonic::Or => BinOp::Or,
                _ => BinOp::Xor,
            };
            match whatever_it_held(&instr) {
                Some(value) => write_operand(&instr, 0, MicroExpr::constant(value, op_bits(&instr, 0)), &mut out),
                None => binary_rmw(&instr, op, &mut out),
            }
            result_flags(&instr, mn, &mut out);
        }
        // The **branchless** float compare: `cmpsd xmm0, xmm1, 4` writes a mask
        // of all-ones or all-zeros rather than flags, and clang reaches for it
        // wherever a comparison feeds arithmetic instead of a branch. iced
        // spells it `Cmpsd` with the predicate as an immediate; the disassembly
        // shows the pseudo-mnemonic `cmpneqsd`, which is the same instruction.
        //
        // The predicate travels in the intrinsic's *name*, in the same
        // vocabulary `float_branch_condition` uses — `o` ordered, `u` "or
        // unordered" — because SSE's `NEQ` is true for a NaN and its `EQ` is
        // not, and a name that said only "neq" would lose that. An immediate
        // outside the eight SSE predicates (AVX extends the range) stays
        // unlifted rather than guessed.
        Mnemonic::Cmpsd
        | Mnemonic::Cmpss
        | Mnemonic::Vcmpsd
        | Mnemonic::Vcmpss
        | Mnemonic::Cmppd
        | Mnemonic::Cmpps
        | Mnemonic::Vcmppd
        | Mnemonic::Vcmpps
            if instr.op_count() >= 3 && is_vector_reg(instr.op_register(0)) =>
        {
            // The packed forms differ from the scalar ones only in how many
            // lanes they write, and the suffix says which.
            let width = match mn {
                Mnemonic::Cmpsd | Mnemonic::Vcmpsd => "sd",
                Mnemonic::Cmpss | Mnemonic::Vcmpss => "ss",
                Mnemonic::Cmppd | Mnemonic::Vcmppd => "pd",
                _ => "ps",
            };
            match sse_compare_predicate(instr.immediate8()) {
                Some(pred) => {
                    let last = instr.op_count() - 1;
                    let first = u32::from(instr.encoding() != EncodingKind::Legacy);
                    let args: Vec<MicroExpr> =
                        (first..last).map(|i| smart_read(&instr, i)).collect();
                    smart_write(
                        &instr,
                        0,
                        MicroExpr::intrinsic(format!("__fcmpmask_{pred}_{width}"), args),
                        &mut out,
                    );
                }
                None => lift_opaque(arch, insn, mn, &mut out),
            }
        }
        Mnemonic::Shld => {
            double_shift(&instr, true, &mut out);
            out.push(opaque_flags(mn));
        }
        Mnemonic::Shrd => {
            double_shift(&instr, false, &mut out);
            out.push(opaque_flags(mn));
        }
        Mnemonic::Shl | Mnemonic::Sal => {
            shift_rmw(&instr, BinOp::Shl, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Shr => {
            shift_rmw(&instr, BinOp::Shr, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Sar => {
            shift_rmw(&instr, BinOp::Sar, &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Inc if instr.op0_kind() != OpKind::Register => memory_arithmetic(&instr, BinOp::Add, MemoryFlags::Inc, &mut out),
        Mnemonic::Dec if instr.op0_kind() != OpKind::Register => memory_arithmetic(&instr, BinOp::Sub, MemoryFlags::Dec, &mut out),
        Mnemonic::Inc => {
            let bits = op_bits(&instr, 0);
            let cur = read_operand(&instr, 0);
            write_operand(&instr, 0, MicroExpr::binary(BinOp::Add, cur, MicroExpr::constant(1, bits)), &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Dec => {
            let bits = op_bits(&instr, 0);
            let cur = read_operand(&instr, 0);
            write_operand(&instr, 0, MicroExpr::binary(BinOp::Sub, cur, MicroExpr::constant(1, bits)), &mut out);
            result_flags(&instr, mn, &mut out);
        }
        // `neg` and `not` are the only unary operations that reach both a
        // scalar register and a vector one — `andnps` lowers to `~a & b` — and
        // a bitwise complement means something different at each width. The
        // scalar form states its width here; the vector form has none to state
        // and is a full-register operation by construction. Without this a
        // 64-bit `not` at a 128-bit interpretation sets bits nothing ever
        // clears, and a `neg` produces a 128-bit two's complement.
        Mnemonic::Neg => {
            let cur = read_operand(&instr, 0);
            write_operand(&instr, 0, at_width(&instr, MicroExpr::unary(UnOp::Neg, cur)), &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Not => {
            let cur = read_operand(&instr, 0);
            write_operand(&instr, 0, at_width(&instr, MicroExpr::unary(UnOp::Not, cur)), &mut out);
            // `not` does not touch the flags.
        }
        Mnemonic::Imul | Mnemonic::Mul if instr.op_count() >= 2 => {
            // 2-operand `imul dst, src` (dst @= src) or 3-operand
            // `imul dst, src1, src2`; the 1-operand implicit-rax:rdx form
            // falls through to the generic unhandled path below.
            let (lhs, rhs) = if instr.op_count() >= 3 {
                (read_operand(&instr, 1), read_operand(&instr, 2))
            } else {
                (read_operand(&instr, 0), read_operand(&instr, 1))
            };
            write_operand(&instr, 0, MicroExpr::binary(BinOp::Mul, lhs, rhs), &mut out);
            result_flags(&instr, mn, &mut out);
        }
        Mnemonic::Test => {
            let lhs = read_operand(&instr, 0);
            let rhs = read_operand(&instr, 1);
            out.push(compare_flags(CmpKind::Test, lhs, rhs));
        }
        Mnemonic::Cmp => {
            let lhs = read_operand(&instr, 0);
            let rhs = read_operand(&instr, 1);
            out.push(compare_flags(CmpKind::Cmp, lhs, rhs));
        }
        Mnemonic::Nop => {}
        // `push`/`pop` move the stack pointer and touch memory, and lifting them
        // to nothing made both invisible. Two consequences, neither of which
        // shows up as an error:
        //
        // * after `push rbp ; mov rsp,rbp`, the frame pointer is **8 too high**,
        //   so every `[rbp-N]` local is off by one slot — consistently, which is
        //   why nothing inside the tool ever disagreed. Measured against DWARF's
        //   `DW_OP_fbreg` addresses, which are the compiler's own.
        // * a callee-saved register `push`ed and `pop`ped around a call was
        //   never restored, so its value after the epilogue was whatever the
        //   call left there.
        //
        // `leave` in this same file already models the whole sequence, so this
        // is the file agreeing with itself rather than a new policy. The exact
        // stack delta comes from the decoder, not from the operand size — the
        // two differ for `push imm8`, and guessing is how an off-by-one returns.
        Mnemonic::Push => {
            let delta = i128::from(instr.stack_pointer_increment());
            let bits = (delta.unsigned_abs() as Bits) * 8;
            let value = read_operand(&instr, 0);
            let slot = MicroExpr::binary(
                BinOp::Add,
                MicroExpr::var(stack_pointer(&instr)),
                MicroExpr::constant(delta, 64),
            );
            // The store is emitted first so both it and the update below read the
            // *pre-push* stack pointer — which is also what makes `push rsp`
            // store the old value, as the manual specifies.
            out.push(MicroStmt::Store { addr: slot.clone(), value, bits });
            out.push(MicroStmt::Assign { dst: stack_pointer(&instr), value: slot });
        }
        Mnemonic::Pop => {
            let delta = i128::from(instr.stack_pointer_increment());
            let bits = (delta.unsigned_abs() as Bits) * 8;
            let sp = stack_pointer(&instr);
            let loaded = MicroExpr::load(MicroExpr::var(sp.clone()), bits, false);
            write_operand(&instr, 0, loaded, &mut out);
            // `pop rsp` loads the new stack pointer and must not then be adjusted
            // — the manual makes the loaded value final.
            let pops_sp = instr.op0_kind() == OpKind::Register
                && reg_name(instr.op0_register()) == sp;
            if !pops_sp {
                out.push(MicroStmt::Assign {
                    dst: sp.clone(),
                    value: MicroExpr::binary(
                        BinOp::Add,
                        MicroExpr::var(sp),
                        MicroExpr::constant(delta, 64),
                    ),
                });
            }
        }
        Mnemonic::Ret | Mnemonic::Retf => {
            out.push(MicroStmt::Return(Some(MicroExpr::var("rax"))));
        }
        // `call 1f; 1: pop %eax` is how clang's i386 PIC code reads its own address:
        // a push of the next instruction's, which goes nowhere. Lifted as a call it
        // left the stack pointer a word high after the `pop`, and every argument the
        // function then read was taken for the one after it. 32-bit code only: x86-64
        // reads its address with `lea` off `rip`, and the tests here write a call
        // with no callee in mind as `e8 00000000`.
        Mnemonic::Call
            if instr.code_size() == CodeSize::Code32
                && matches!(instr.op0_kind(), OpKind::NearBranch32)
                && instr.near_branch_target() == instr.next_ip() =>
        {
            let delta = i128::from(instr.stack_pointer_increment());
            let slot = MicroExpr::binary(BinOp::Add, MicroExpr::var(stack_pointer(&instr)), MicroExpr::constant(delta, 64));
            out.push(MicroStmt::Store { addr: slot.clone(), value: MicroExpr::constant(i128::from(instr.next_ip()), 64), bits: (delta.unsigned_abs() as Bits) * 8 });
            out.push(MicroStmt::Assign { dst: stack_pointer(&instr), value: slot });
        }
        Mnemonic::Call => {
            let cc = cc_for(arch, abi);
            out.push(MicroStmt::Call {
                target: call_target(&instr, insn),
                args: call_args(arch.regs(), cc),
                ret: Some(ret_reg(arch.regs(), cc)),
            });
            for clobbered in call_clobbers(arch.regs(), cc) {
                out.push(MicroStmt::Assign {
                    dst: clobbered,
                    value: MicroExpr::Unknown(crate::CALL_CLOBBER.to_string()),
                });
            }
            out.push(opaque_flags(mn));
        }
        Mnemonic::Jmp => {
            // A **direct** jump is structural: the CFG carries the edge
            // (`CfgArtifact::blocks[..].successors` / `.callsites`) and the
            // address is in the instruction, so there is nothing to compute.
            //
            // An **indirect** one is not. `jmp *(%rdx,%rax,8)` computes an
            // address that appears nowhere else in the IR, and dropping it left
            // every switch dispatch with successors that nothing could check:
            // the resolved cases are a *claim* about where control goes, and
            // without the address there is no second opinion. Recording it is
            // what lets an execution of the IR land on a case and say whether
            // it is one the resolver found.
            if insn.target.is_none() && instr.op_count() > 0 {
                out.push(MicroStmt::Assign {
                    dst: JUMP_TARGET_VAR.to_string(),
                    value: read_operand(&instr, 0),
                });
            }
        }
        m if is_jcc(m) => {
            // Structural: the condition is synthesized by `branch_condition`
            // from whatever SSA value of `FLAGS_VAR` reaches this point, not
            // lifted eagerly here.
        }
        m if setcc_jcc(m).is_some() => {
            // `setcc dst` writes 0/1 from a condition code. The value depends on
            // the *reaching* flags — known only after SSA — so it is emitted as a
            // `setcc:<jcc>` marker the SSA builder resolves through
            // `branch_condition`, exactly as it resolves a `cjmp` terminator (see
            // `n0xis-core::ssa`). Left as a marker here, never guessed.
            let jcc = setcc_jcc(m).expect("guarded by the arm pattern");
            write_operand(&instr, 0, MicroExpr::OpaqueFlags { mnemonic: format!("setcc:{jcc}") }, &mut out);
        }
        m if cmovcc_jcc(m).is_some() => {
            // `cmovcc dst, src` is `dst = cond ? src : dst` — a conditional
            // select, not a branch. The condition rides in the `Select` as a
            // `setcc:<jcc>` marker the SSA builder resolves from the reaching
            // flags (same path as `setcc`); `a` is the source, `b` is the
            // current destination (the value kept when the condition is false).
            let jcc = cmovcc_jcc(m).expect("guarded by the arm pattern");
            let cond = MicroExpr::OpaqueFlags { mnemonic: format!("setcc:{jcc}") };
            let src = read_operand(&instr, 1);
            let keep = read_operand(&instr, 0);
            write_operand(&instr, 0, MicroExpr::select(cond, src, keep), &mut out);
        }
        // Bit scan / population count: `dst = __f(src)`, and each sets flags
        // (ZF at least), so keep an opaque flag write after.
        Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Popcnt | Mnemonic::Bsf | Mnemonic::Bsr => {
            intr_unary(&instr, &mnemonic_intrinsic(mn), &mut out);
            out.push(opaque_flags(mn));
        }
        // Byte swap is one operand, read and written in place, and touches no flags.
        Mnemonic::Bswap => {
            let src = smart_read(&instr, 0);
            smart_write(&instr, 0, MicroExpr::intrinsic("__bswap", vec![src]), &mut out);
        }
        // What only VEX and EVEX have: permutes, inserts and extracts of half a
        // register, blends of 32-bit lanes.
        Mnemonic::Vperm2i128
        | Mnemonic::Vperm2f128
        | Mnemonic::Vpermq
        | Mnemonic::Vpermd
        | Mnemonic::Vpermpd
        | Mnemonic::Vpermps
        | Mnemonic::Vextracti128
        | Mnemonic::Vextractf128
        | Mnemonic::Vinserti128
        | Mnemonic::Vinsertf128
        | Mnemonic::Vpblendd
        | Mnemonic::Vpermilpd
        | Mnemonic::Vpermilps
        // To half precision, by the rounding mode its immediate names.
        | Mnemonic::Vcvtps2ph
            if instr.op_mask() == Register::None =>
        {
            vec_intr(&instr, &mnemonic_intrinsic(mn), &mut out)
        }
        Mnemonic::Vpbroadcastb
        | Mnemonic::Vpbroadcastw
        | Mnemonic::Vpbroadcastd
        | Mnemonic::Vpbroadcastq
        | Mnemonic::Vbroadcastss
        | Mnemonic::Vbroadcastsd
        | Mnemonic::Vcvtph2ps
        | Mnemonic::Vpabsq
            if instr.op_mask() == Register::None =>
        {
            vec_intr_unary(&instr, &mnemonic_intrinsic(mn), &mut out)
        }
        // A blend by the sign of each lane of a mask. The legacy spelling takes the mask
        // from `xmm0` and names no such operand.
        Mnemonic::Blendvps | Mnemonic::Blendvpd | Mnemonic::Pblendvb => {
            let mut args = vec_sources(&instr);
            args.push(MicroExpr::var(vector_reg_name(Register::XMM0)));
            smart_write(&instr, 0, MicroExpr::intrinsic(mnemonic_intrinsic(mn), args), &mut out);
        }
        Mnemonic::Vblendvps | Mnemonic::Vblendvpd | Mnemonic::Vpblendvb => vec_intr(&instr, &mnemonic_intrinsic(mn), &mut out),
        // Scalar FP compares write only flags, and the relation itself is a
        // float comparison this integer IR cannot state — so the flags value
        // stays an opaque intrinsic rather than a `Compare` anything downstream
        // could mistake for an integer relation.
        //
        // What it must NOT do is drop the operands, which is what emitting a
        // bare `opaque_flags` did. `ucomisd xmm1, xmm0` **reads** `xmm0`; with
        // the operands gone, a value whose only consumer is a float comparison
        // had zero uses in the SSA graph. Ten of eleven functions where the
        // return-register rule still answered wrongly on a Qt build traced back
        // to exactly that: a `0.0` compared against and never stored looked like
        // a value computed for the caller. An intrinsic call carries the
        // operands through every walker that already handles `Call`, which is
        // all of them.
        Mnemonic::Ucomisd | Mnemonic::Ucomiss | Mnemonic::Comisd | Mnemonic::Comiss | Mnemonic::Vucomisd | Mnemonic::Vucomiss | Mnemonic::Vcomisd | Mnemonic::Vcomiss => {
            // Every operand is a source here — a compare writes none of them,
            // so `vec_sources`' "skip the VEX destination" rule does not apply.
            let args: Vec<MicroExpr> = (0..instr.op_count()).map(|i| smart_read(&instr, i)).collect();
            out.push(MicroStmt::Assign {
                dst: FLAGS_VAR.to_string(),
                value: MicroExpr::intrinsic(mnemonic_intrinsic(mn), args),
            });
        }
        // `ptest`/`vptest` write only flags.
        Mnemonic::Ptest | Mnemonic::Vptest => out.push(opaque_flags(mn)),
        // `leave` = `mov rsp, rbp; pop rbp` — exact, not an intrinsic. The order
        // matters and is the whole trap: after the first statement `rsp` *is*
        // the old frame pointer, so the load and the adjust both read `rsp`.
        // Reading `rbp` in the last one would read the value just popped into it.
        Mnemonic::Leave => {
            out.push(MicroStmt::Assign { dst: "rsp".into(), value: MicroExpr::var("rbp") });
            out.push(MicroStmt::Assign { dst: "rbp".into(), value: MicroExpr::load(MicroExpr::var("rsp"), 64, false) });
            out.push(MicroStmt::Assign {
                dst: "rsp".into(),
                value: MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(8, 64)),
            });
        }
        // Int↔FP conversions (scalar and packed): `dst = __cvt*(src)`.
        // The integer source of `cvtsi2*` is signed; everything else in this
        // family converts between forms that carry their own sign. Read the ordinary
        // way, the 32-bit register of `cvtsi2sd xmm0, eax` arrives zero-extended and
        // -1 converts to 4294967295: wrong by 2^32, and it looks like a number.
        Mnemonic::Cvtsi2sd | Mnemonic::Cvtsi2ss | Mnemonic::Vcvtsi2sd | Mnemonic::Vcvtsi2ss => {
            let integer = signed_view(smart_read(&instr, instr.op_count() - 1));
            write_lane(&instr, MicroExpr::intrinsic(mnemonic_intrinsic(mn), vec![integer]), &mut out)
        }
        // Float to a signed integer, named at the destination's width. Out of range
        // (NaN included) the processor writes the width's own "integer indefinite":
        // `0x80000000` into `eax`, `0x8000000000000000` into `rax`. One name for both
        // read as the 64-bit conversion, and `(int)d` printed as
        // `(uint32_t)__cvttsd2si(d)`, which for 3e9 is `0xb2d05e00` where the
        // processor says `0x80000000`. The VEX spelling is the same conversion.
        Mnemonic::Cvtsd2si
        | Mnemonic::Cvtss2si
        | Mnemonic::Cvttsd2si
        | Mnemonic::Cvttss2si
        | Mnemonic::Vcvtsd2si
        | Mnemonic::Vcvtss2si
        | Mnemonic::Vcvttsd2si
        | Mnemonic::Vcvttss2si
            if instr.op_mask() == Register::None =>
        {
            let name = mnemonic_intrinsic(mn).replacen("__v", "__", 1);
            let name = if op_bits(&instr, 0) == 32 { format!("{name}32") } else { name };
            intr_unary(&instr, &name, &mut out)
        }
        // Scalar / cross-domain moves (`movss`/`movsd`/`movd`/`movq`). Only lift
        // when a vector register is actually involved — that disambiguates the
        // SSE scalar `movsd` from the string `movsd`, which has no xmm operand.
        Mnemonic::Movss
        | Mnemonic::Movsd
        | Mnemonic::Movd
        | Mnemonic::Movq
        | Mnemonic::Vmovss
        | Mnemonic::Vmovsd
        | Mnemonic::Vmovd
        | Mnemonic::Vmovq
            if instr.op_mask() == Register::None =>
        {
            let vector = (0..instr.op_count())
                .any(|i| instr.op_kind(i) == OpKind::Register && is_vector_reg(instr.op_register(i)));
            if !vector {
                // The string `movsd` with a prefix or an address size `lift_string` does
                // not state.
                lift_opaque(arch, insn, mn, &mut out);
            } else {
                // Between two registers `movsd xmm0, xmm1` and the VEX `vmovsd xmm0,
                // xmm2, xmm1` replace the low lane alone, `movq xmm0, xmm1` clears what is
                // above it, and none is a copy. From memory each clears the rest, as a load
                // of the lane does.
                let last = instr.op_count() - 1;
                let src = smart_read(&instr, last);
                let between = [0, last].iter().all(|&i| instr.op_kind(i) == OpKind::Register && is_vector_reg(instr.op_register(i)));
                let value = match mn {
                    _ if !between => src,
                    Mnemonic::Movq | Mnemonic::Vmovq => MicroExpr::intrinsic(mnemonic_intrinsic(mn), vec![src]),
                    // The register before the last one: the destination itself, or the VEX
                    // spelling's middle operand.
                    _ => MicroExpr::intrinsic(mnemonic_intrinsic(mn), vec![smart_read(&instr, last - 1), src]),
                };
                smart_write(&instr, 0, value, &mut out);
            }
        }
        // Instructions with no effect this model can observe. `endbr64` is a CET
        // landing pad — architecturally a `nop`. `vzeroupper`/`vzeroall` clear
        // the lanes *above* 128 bits, which this model does not represent at all
        // (a vector register is one SSA name, no lanes), so there is nothing for
        // them to clear here. Together they were 2 101 of 14 268 `// asm:` nodes
        // over 1 460 Qt methods — pure noise in the output, hiding the rest.
        Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Vzeroupper | Mnemonic::Vzeroall => {
            out.push(MicroStmt::Nop);
        }
        // Hints: what they are given is said, and nothing is read, written or changed
        // ([`CallTarget::is_a_hint`]).
        Mnemonic::Pause => out.push(MicroStmt::Call { target: CallTarget::Intrinsic(mnemonic_intrinsic(mn)), args: vec![], ret: None }),
        Mnemonic::Prefetchnta | Mnemonic::Prefetcht0 | Mnemonic::Prefetcht1 | Mnemonic::Prefetcht2 | Mnemonic::Prefetchw if instr.op0_kind() == OpKind::Memory => {
            out.push(MicroStmt::Call { target: CallTarget::Intrinsic(mnemonic_intrinsic(mn)), args: vec![mem_addr_expr(&instr)], ret: None });
        }
        // A trap: it produces no value and does not return. Emit a no-result
        // intrinsic call so it reads as `__ud2();` instead of a raw `// asm:`.
        Mnemonic::Ud2 | Mnemonic::Int3 => {
            out.push(MicroStmt::Call { target: CallTarget::Intrinsic(mnemonic_intrinsic(mn)), args: vec![], ret: None });
        }
        // 1-operand multiply, in every width the manual defines: the accumulator
        // times the source, the product twice the operand's width.
        //
        // * 8 bits: `ax = al * src`. The whole product fits the word this IR
        //   computes in, so it is one product of the two bytes, each read the way
        //   the instruction reads it (zero-extended for `mul`, sign-extended for
        //   `imul`), written to `ax`.
        // * 16, 32 and 64 bits: `dx:ax`, `edx:eax`, `rdx:rax`. The low half is a
        //   plain product, the same for `mul` and `imul`; the high half is the
        //   house's high product, `__umulh` or the signed `__mulh`, whose third
        //   argument is the operand's width, because the high half is the
        //   product's upper `width` bits and the width is not recoverable from the
        //   operands: a 32-bit `mul` leaves `(a*b) >> 32` in `edx`, a 64-bit one
        //   `(a*b) >> 64` in `rdx`. Both halves are written through `reg_write`,
        //   so a 16-bit half keeps the rest of its register and a 32-bit one
        //   clears it, as every other write of that width does.
        //
        // This was lifted at 32 and 64 bits only, and an 8- or 16-bit multiply
        // printed `/*mul bl*/` where a value belongs: 72 `mul` and 58 `imul`
        // placeholders in 600 generated bodies.
        //
        // **Order matters and needs one temporary**, exactly as it does for the
        // divide below. Both halves read the *pre*-multiply `rax` **and** `src`,
        // and `src` is frequently `rdx`: writing the high half first left the low
        // half reading the value it had just written. clang builds the closed form
        // of a summation loop as `mul %edx`, so the wrong answer was the whole
        // loop's result. The high half is parked, the low half written while both
        // inputs are still live, and the high half moved in last.
        //
        // The flags stay opaque, as for every width before: the manual sets CF and
        // OF from whether the high half is significant and leaves the rest
        // undefined, and nothing here reconstructs that.
        Mnemonic::Mul | Mnemonic::Imul if instr.op_count() == 1 && accumulator_halves(op_bits(&instr, 0)).is_some() => {
            let width = op_bits(&instr, 0);
            let signed = mn == Mnemonic::Imul;
            let src = read_operand(&instr, 0);
            let Some((low, high)) = accumulator_halves(width) else { unreachable!("guarded above") };
            if width == 8 {
                let read = |v: MicroExpr| if signed { MicroExpr::Cast { signed: true, bits: 8, expr: Box::new(v) } } else { v };
                let product = MicroExpr::binary(BinOp::Mul, read(reg_read(&instr, Register::AL)), read(src));
                reg_write(&instr, Register::AX, product, &mut out);
            } else {
                // The accumulator is read as the whole container: the low half of a
                // product depends only on the low bits of its operands, the high
                // product reads its operands at the width it is given, and a
                // product of two 16-bit values printed as C would otherwise be
                // computed in `int`, where it overflows.
                let rax = MicroExpr::var("rax");
                let w = MicroExpr::constant(i128::from(width), 8);
                let name = if signed { "__mulh" } else { "__umulh" };
                out.push(MicroStmt::Assign { dst: MUL_TEMP.into(), value: MicroExpr::intrinsic(name, vec![rax.clone(), src.clone(), w]) });
                reg_write(&instr, low, MicroExpr::binary(BinOp::Mul, rax, src), &mut out);
                reg_write(&instr, high, MicroExpr::var(MUL_TEMP), &mut out);
            }
            out.push(opaque_flags(mn));
        }
        // 1-operand divide, in every width the manual defines: the dividend is
        // **twice the operand width** and the quotient and remainder each one
        // width — `al`/`ah` from `ax` at 8 bits, `ax`/`dx` from `dx:ax` at 16,
        // `eax`/`edx` from `edx:eax` at 32, `rax`/`rdx` from `rdx:rax` at 64. This
        // IR has no value 128 bits wide, so both results are intrinsics over the
        // dividend's two halves, the source and the width, sound and exact about
        // *what is read* and vague only about the arithmetic itself.
        //
        // The width travels as the fourth argument, because it is not recoverable
        // from the other three: a 32-bit divide reads `edx:eax`, and reading the
        // whole of `rdx` and `rax` instead made the dividend astronomically
        // larger, so every 32-bit signed division reported a quotient that does
        // not fit. The intrinsic reads each half at that width, so the halves are
        // passed as their containers, except at 8 bits, where the high half is
        // `ah` and not the low bits of anything. It is an argument rather than a
        // name so that everything which walks a call's operands keeps seeing
        // operands.
        //
        // This was lifted at 32 and 64 bits only, and an 8- or 16-bit divide
        // printed `/*div bl*/`: 94 `div` and 10 `idiv` placeholders in 600
        // generated bodies.
        //
        // **Order matters and needs one temporary.** Both results read the
        // *pre*-division dividend, so writing either first would clobber the
        // other's input; the quotient is parked, the remainder written while both
        // inputs are still live, and the quotient moved in last. A zero divisor or
        // a quotient that does not fit faults on the hardware, and nothing is
        // invented here to model that: the intrinsic is the instruction's, and the
        // emulator refuses those operands as the processor does. The flags are
        // left opaque, exactly as the manual leaves them undefined.
        Mnemonic::Div | Mnemonic::Idiv if accumulator_halves(op_bits(&instr, 0)).is_some() => {
            let signed = mn == Mnemonic::Idiv;
            let (quot, rem) = if signed { ("__idiv", "__irem") } else { ("__udiv", "__urem") };
            let src = read_operand(&instr, 0);
            let width = op_bits(&instr, 0);
            let Some((quotient, remainder)) = accumulator_halves(width) else { unreachable!("guarded above") };
            let (dividend_high, dividend_low) = if width == 8 {
                (reg_read(&instr, Register::AH), reg_read(&instr, Register::AL))
            } else {
                (MicroExpr::var("rdx"), MicroExpr::var("rax"))
            };
            let args = || vec![dividend_high.clone(), dividend_low.clone(), src.clone(), MicroExpr::constant(i128::from(width), 8)];
            out.push(MicroStmt::Assign { dst: DIV_TEMP.into(), value: MicroExpr::intrinsic(quot, args()) });
            reg_write(&instr, remainder, MicroExpr::intrinsic(rem, args()), &mut out);
            reg_write(&instr, quotient, MicroExpr::var(DIV_TEMP), &mut out);
            out.push(opaque_flags(mn));
        }
        // `movbe` — a load or store that swaps byte order on the way. Exactly a
        // move through `__bswap`, and the same intrinsic `bswap` itself uses.
        Mnemonic::Movbe => {
            let src = read_operand(&instr, 1);
            write_operand(&instr, 0, MicroExpr::intrinsic("__bswap", vec![src]), &mut out);
        }
        // BMI2 `rorx dst, src, imm8` — rotate right, **no flags**, which is the
        // whole reason the encoding exists. Exact as two shifts and an or.
        Mnemonic::Rorx if instr.op_count() == 3 => {
            let width = op_bits(&instr, 0);
            let n = (instr.immediate8() as u32) & width.saturating_sub(1);
            if n == 0 {
                write_operand(&instr, 0, read_operand(&instr, 1), &mut out);
            } else {
                let shift = |op, amount: u32| MicroExpr::binary(op, read_operand(&instr, 1), MicroExpr::constant(amount as i128, width));
                let value = MicroExpr::binary(BinOp::Or, shift(BinOp::Shr, n), shift(BinOp::Shl, width - n));
                write_operand(&instr, 0, value, &mut out);
            }
        }
        // `bt` reads a bit into CF and writes **nothing else** — so the honest
        // lift is the flag write alone. Going through the opaque path instead
        // would preserve the text and invalidate registers it never touches.
        //
        // On memory the flags would re-read it at the branch, past whatever wrote
        // it since, and a register count can reach outside the operand named. That
        // form stays opaque.
        Mnemonic::Bt if instr.op0_kind() == OpKind::Register => {
            let width = op_bits(&instr, 0);
            let mask = i128::from(width) - 1;
            let count = match instr.op1_kind() {
                OpKind::Immediate8 => MicroExpr::constant(i128::from(instr.immediate8()) & mask, 8),
                _ => MicroExpr::binary(BinOp::And, read_operand(&instr, 1), MicroExpr::constant(mask, 8)),
            };
            out.push(operation_flags(flags::BT_FLAGS, vec![read_operand(&instr, 0), count]));
        }
        Mnemonic::Bt => out.push(opaque_flags(mn)),
        // Sign-extend the accumulator in place (`cbw`/`cwde`/`cdqe`): the low
        // `from` bits, sign-extended into the destination sub-register. Only
        // `cdqe` is a full-`rax` write; `cbw`/`cwde` are partial-register writes
        // (see `sext_acc`), so the destination width is named explicitly.
        Mnemonic::Cbw => sext_acc(&instr, 8, Register::AX, &mut out),
        Mnemonic::Cwde => sext_acc(&instr, 16, Register::EAX, &mut out),
        Mnemonic::Cdqe => sext_acc(&instr, 32, Register::RAX, &mut out),
        // `cwd`, the `dx:ax` dividend setup: `dx` is the sign of `ax`, every bit
        // of it, and the rest of `rdx` is kept, as any 16-bit write keeps it. An
        // exact shift, so it needs no intrinsic. Untranslated, it left a 16-bit
        // signed divide reading `/*cwd*/` as its high half.
        Mnemonic::Cwd => {
            let ax = MicroExpr::Cast { signed: true, bits: 16, expr: Box::new(reg_read(&instr, Register::AX)) };
            reg_write(&instr, Register::DX, MicroExpr::binary(BinOp::Sar, ax, MicroExpr::constant(15, 8)), &mut out);
        }
        // Sign-extend rax into rdx (`cdq`/`cqo`) — the `rdx:rax` dividend setup.
        Mnemonic::Cdq | Mnemonic::Cqo => {
            out.push(MicroStmt::Assign { dst: "rdx".into(), value: MicroExpr::intrinsic(mnemonic_intrinsic(mn), vec![MicroExpr::var("rax")]) });
        }
        // BMI2 flag-less shifts (`shlx`/`shrx`/`sarx`): `dst = src <shift> count`,
        // three operands and — the whole point of the BMI2 forms — no flag write.
        Mnemonic::Shlx => bmi_shift(&instr, BinOp::Shl, &mut out),
        Mnemonic::Shrx => bmi_shift(&instr, BinOp::Shr, &mut out),
        Mnemonic::Sarx => bmi_shift(&instr, BinOp::Sar, &mut out),
        // BMI2 `bzhi dst, src, index` — zero `src`'s bits from `index` up. The
        // mask is index-dependent, so it reads as an intrinsic; sets flags.
        // BMI1 `andn dst, src1, src2` — `dst = ~src1 & src2`, exactly; sets flags.
        Mnemonic::Andn if instr.op_count() == 3 => {
            let value = MicroExpr::binary(BinOp::And, MicroExpr::unary(UnOp::Not, read_operand(&instr, 1)), read_operand(&instr, 2));
            write_operand(&instr, 0, value, &mut out);
            out.push(opaque_flags(mn));
        }
        Mnemonic::Bzhi => {
            let src = read_operand(&instr, 1);
            let index = read_operand(&instr, 2);
            write_operand(&instr, 0, MicroExpr::intrinsic("__bzhi", vec![src, index]), &mut out);
            out.push(opaque_flags(mn));
        }
        // BMI2 `mulx hi, lo, src` — `hi:lo = src * rdx` (implicit `rdx`), no
        // flags. Low half is the product, high half `__umulh`.
        //
        // **Order matters and needs one temporary**, exactly as the legacy `mul`
        // above. Both destinations are arbitrary registers and either may alias
        // the implicit multiplicand `rdx` (or the explicit `src`): `mulx rdx, rax,
        // rbx` names `rdx` as the *high* destination, so writing the high half
        // first — as this used to — clobbered `rdx` before the low half read it,
        // and the low product came out as `__umulh(rdx,rbx) * rbx`. The high half
        // is parked in a temporary and the two destinations are written while the
        // inputs are still live, high moved in last, so both halves read the
        // pre-multiply operands whatever they alias.
        Mnemonic::Mulx => {
            let src = read_operand(&instr, 2);
            let rdx = MicroExpr::var("rdx");
            out.push(MicroStmt::Assign {
                dst: MUL_TEMP.into(),
                value: MicroExpr::intrinsic(
                    "__umulh",
                    vec![rdx.clone(), src.clone(), MicroExpr::constant(i128::from(op_bits(&instr, 0)), 8)],
                ),
            });
            write_operand(&instr, 1, MicroExpr::binary(BinOp::Mul, rdx, src), &mut out);
            write_operand(&instr, 0, MicroExpr::var(MUL_TEMP), &mut out);
        }
        // Bit test-and-reset/set/complement, immediate index: the value change is
        // exact (`dst &= ~(1<<n)` / `|=` / `^=`); the CF it also sets (the old
        // bit) stays opaque. A register index falls through to the opaque path.
        // A **register** bit index, register destination: the index is masked to
        // the operand width by the hardware, so the mask is `1 << (src & (w-1))`
        // — still exact. A *memory* destination is deliberately excluded: there
        // the index is a signed bit offset that also displaces the address, and
        // modelling only the mask would be quietly wrong.
        Mnemonic::Btr | Mnemonic::Bts | Mnemonic::Btc
            if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register =>
        {
            let bits = op_bits(&instr, 0);
            let index = MicroExpr::binary(BinOp::And, read_operand(&instr, 1), MicroExpr::constant((bits.saturating_sub(1)) as i128, bits));
            let mask = MicroExpr::binary(BinOp::Shl, MicroExpr::constant(1, bits), index);
            let dst = read_operand(&instr, 0);
            let value = match mn {
                Mnemonic::Btr => MicroExpr::binary(BinOp::And, dst, MicroExpr::unary(UnOp::Not, mask)),
                Mnemonic::Bts => MicroExpr::binary(BinOp::Or, dst, mask),
                _ => MicroExpr::binary(BinOp::Xor, dst, mask),
            };
            write_operand(&instr, 0, value, &mut out);
            out.push(opaque_flags(mn));
        }
        Mnemonic::Btr | Mnemonic::Bts | Mnemonic::Btc if instr.op1_kind() == OpKind::Immediate8 => {
            let bits = op_bits(&instr, 0);
            let n = (instr.immediate8() as u32) & bits.saturating_sub(1);
            let mask = MicroExpr::constant(1i128 << n, bits);
            let dst = read_operand(&instr, 0);
            let value = match mn {
                Mnemonic::Btr => MicroExpr::binary(BinOp::And, dst, MicroExpr::unary(UnOp::Not, mask)),
                Mnemonic::Bts => MicroExpr::binary(BinOp::Or, dst, mask),
                _ => MicroExpr::binary(BinOp::Xor, dst, mask),
            };
            write_operand(&instr, 0, value, &mut out);
            out.push(opaque_flags(mn));
        }
        Mnemonic::Rol | Mnemonic::Ror => {
            // A rotate by an **immediate** is exact as a shift/shift/or, which is
            // also the shape a reverse-engineer recognizes (hash/PRNG code is
            // full of them — making them visible feeds `const identify`). Only
            // the immediate, 32/64-bit form is lifted: a `CL`-count rotate would
            // need the x86 count-masking modelled to stay sound, so it falls
            // through to the opaque path instead of guessing.
            let width = op_bits(&instr, 0);
            let n = (instr.immediate8() as u32) & width.saturating_sub(1);
            if instr.op1_kind() == OpKind::Immediate8 && (width == 32 || width == 64) && n != 0 {
                // `rol n` = (x << n) | (x >> (w-n)); `ror n` swaps the two shift
                // *directions* — note each direction keeps its own amount, so
                // the two forms are not a mere reordering of the same shifts.
                let shift = |op, amount: u32| MicroExpr::binary(op, read_operand(&instr, 0), MicroExpr::constant(amount as i128, width));
                let value = match mn {
                    Mnemonic::Rol => MicroExpr::binary(BinOp::Or, shift(BinOp::Shl, n), shift(BinOp::Shr, width - n)),
                    _ => MicroExpr::binary(BinOp::Or, shift(BinOp::Shr, n), shift(BinOp::Shl, width - n)),
                };
                write_operand(&instr, 0, value, &mut out);
                out.push(opaque_flags(mn));
            } else if width == 32 || width == 64 {
                // A `CL`-count rotate at a full width. The masking the hardware
                // applies is the same one `shift_rmw` applies, and the value is
                // then exact: `(x << c) | (x >> (w - c))`, which for `c == 0`
                // is `x | 0` because a shift by the full width is zero. The
                // flags are what stay opaque — a rotate by zero leaves them
                // alone — and they are opaque here as they were before.
                let count = MicroExpr::binary(
                    BinOp::And,
                    read_operand(&instr, 1),
                    MicroExpr::constant(i128::from(width) - 1, 8),
                );
                let complement = MicroExpr::binary(
                    BinOp::Sub,
                    MicroExpr::constant(i128::from(width), 8),
                    count.clone(),
                );
                let shift = |op, amount: MicroExpr| {
                    MicroExpr::binary(op, read_operand(&instr, 0), amount)
                };
                let value = match mn {
                    Mnemonic::Rol => MicroExpr::binary(
                        BinOp::Or,
                        shift(BinOp::Shl, count),
                        shift(BinOp::Shr, complement),
                    ),
                    _ => MicroExpr::binary(
                        BinOp::Or,
                        shift(BinOp::Shr, count),
                        shift(BinOp::Shl, complement),
                    ),
                };
                write_operand(&instr, 0, value, &mut out);
                out.push(opaque_flags(mn));
            } else {
                // A narrow rotate (8- or 16-bit) cannot be written as two
                // shifts without modelling x86's count masking — including the
                // masked-to-zero case, where a shift by the full width is not
                // what this IR's `Shr` means. It is a *named operation on two
                // values* rather than an unknown instruction, so it reads as an
                // intrinsic and keeps its dataflow instead of invalidating the
                // register through the opaque path.
                let value = MicroExpr::intrinsic(mnemonic_intrinsic(mn), vec![read_operand(&instr, 0), read_operand(&instr, 1)]);
                write_operand(&instr, 0, value, &mut out);
                out.push(opaque_flags(mn));
            }
        }
        // FMA and the predicate-carrying compares, matched by name — see
        // [`is_fma`] and [`is_vcmp`]. Both are ALU-shaped and both keep every
        // operand they read: an FMA accumulates into its destination, a compare
        // does not, and neither does the older multiply-add of four operands
        // (`vfmaddsd xmm0, xmm1, xmm2, xmm3`, FMA4), which only writes it.
        _ if is_fma(mn) && instr.op_count() == 3 && instr.op_mask() == Register::None => vec_intr_accum(&instr, &mnemonic_intrinsic(mn), &mut out),
        _ if is_fma(mn) && instr.op_mask() == Register::None => vec_intr(&instr, &mnemonic_intrinsic(mn), &mut out),
        _ if is_vcmp(mn) && instr.op_mask() == Register::None => vec_intr(&instr, &mnemonic_intrinsic(mn), &mut out),
        _ => lift_opaque(arch, insn, mn, &mut out),
    }

    out
}

/// `movs`, `stos` and `lods`, with the direction flag clear, as both conventions have it
/// where a function begins and where a call returns; a function that sets it itself is
/// [`crate::Arch::lift_going_either_way`]'s. `None` for any other instruction, and for a form
/// this does not state: `repne`, a source under `fs:` or `gs:`, an address size that is
/// not the mode's.
///
/// One element is a load and a store. `rep` is a statement of its own over the two
/// addresses and the count, which moves element after element upwards, so a destination
/// a little above its source is filled with what was just written there: that is why it is
/// not `memmove`. The registers then stand past the last element, and the count is zero.
fn lift_string(instr: &Instruction) -> Option<Vec<MicroStmt>> {
    let (wide, narrow) = ([OpKind::MemoryESRDI, OpKind::MemorySegRSI], [OpKind::MemoryESEDI, OpKind::MemorySegESI]);
    let ([to, from], [di, si, count]) = match mode_bits(instr) {
        64 => (wide, [Register::RDI, Register::RSI, Register::RCX]),
        32 => (narrow, [Register::EDI, Register::ESI, Register::ECX]),
        _ => return None,
    };
    let bits: Bits = match instr.code() {
        Code::Movsb_m8_m8 | Code::Stosb_m8_AL | Code::Lodsb_AL_m8 => 8,
        Code::Movsw_m16_m16 | Code::Stosw_m16_AX | Code::Lodsw_AX_m16 => 16,
        Code::Movsd_m32_m32 | Code::Stosd_m32_EAX | Code::Lodsd_EAX_m32 => 32,
        Code::Movsq_m64_m64 | Code::Stosq_m64_RAX | Code::Lodsq_RAX_m64 => 64,
        _ => return None,
    };
    let kinds = [instr.op0_kind(), instr.op1_kind()];
    let (writes, reads) = (kinds[0] == to, kinds[1] == from);
    if !(writes || reads) || kinds.iter().any(|k| *k != OpKind::Register && *k != to && *k != from) {
        return None;
    }
    if instr.has_repne_prefix() || matches!(instr.segment_prefix(), Register::FS | Register::GS) {
        return None;
    }
    let size = i128::from(bits / 8);
    let value = || match kinds[1] {
        OpKind::Register => reg_read(instr, instr.op1_register()),
        _ => MicroExpr::Load { addr: Box::new(reg_read(instr, si)), bits, signed: false },
    };
    let mut out = Vec::new();
    let past = |r: Register, by: MicroExpr, out: &mut Vec<MicroStmt>| reg_write(instr, r, MicroExpr::binary(BinOp::Add, reg_read(instr, r), by), out);
    let step = if instr.has_rep_prefix() {
        if !writes {
            return None;
        }
        let second = if reads { reg_read(instr, si) } else { value() };
        let args = vec![reg_read(instr, di), second, reg_read(instr, count)];
        out.push(MicroStmt::Call { target: CallTarget::Intrinsic(Repeated { copies: reads, bits }.name()), args, ret: None });
        match size {
            1 => reg_read(instr, count),
            _ => MicroExpr::binary(BinOp::Mul, reg_read(instr, count), MicroExpr::constant(size, 64)),
        }
    } else {
        match writes {
            true => out.push(MicroStmt::Store { addr: reg_read(instr, di), value: value(), bits }),
            false => reg_write(instr, instr.op0_register(), value(), &mut out),
        }
        MicroExpr::constant(size, 64)
    };
    if writes {
        past(di, step.clone(), &mut out);
    }
    if reads {
        past(si, step, &mut out);
    }
    if instr.has_rep_prefix() {
        reg_write(instr, count, MicroExpr::constant(0, 64), &mut out);
    }
    Some(out)
}

/// A string instruction where the direction flag may be set: as text, with what it reads
/// and writes. Everything else as [`lift`] has it.
pub(crate) fn lift_going_either_way(arch: &crate::X64, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt> {
    let Some(instr) = decode_raw(insn, arch.bitness()).filter(|i| lift_string(i).is_some()) else { return lift(arch, insn, abi) };
    let mut out = Vec::new();
    lift_opaque(arch, insn, instr.mnemonic(), &mut out);
    out
}

/// A `lock`-prefixed read-modify-write. The destination is written from the
/// same operands as the unlocked form, but through `__atomic_<mnemonic>`, so the
/// atomicity is stated rather than silently dropped. The flag effects are the
/// unlocked form's: `lock decq (%rax); jne` is how a reference count is released,
/// and the branch tests what the count held. Other forms' flags stay opaque.
///
/// `xadd`, `xchg` and `cmpxchg` write a register besides and are
/// [`lift_exchange`]'s; `cmpxchg8b` and `cmpxchg16b` compare a pair of registers
/// with a value twice as wide, which nothing here states, and stay as text.
fn lift_locked(arch: &crate::X64, insn: &DecodedInsn, instr: &Instruction, mn: Mnemonic, out: &mut Vec<MicroStmt>) {
    let name = format!("__atomic_{}", format!("{mn:?}").to_lowercase());
    let modelled = matches!(
        mn,
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Add | Mnemonic::Sub | Mnemonic::Adc | Mnemonic::Sbb
            | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Neg | Mnemonic::Not
            | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
    );
    if !modelled || instr.op_count() == 0 {
        match lift_exchange(instr) {
            Some(stmts) => out.extend(stmts),
            None => lift_opaque(arch, insn, mn, out),
        }
        return;
    }
    let kind = match mn {
        Mnemonic::Inc => Some(MemoryFlags::Inc),
        Mnemonic::Dec => Some(MemoryFlags::Dec),
        Mnemonic::Add => Some(MemoryFlags::Add),
        Mnemonic::Sub => Some(MemoryFlags::Sub),
        _ => None,
    };
    if let Some(kind) = kind.filter(|_| instr.op0_kind() != OpKind::Register) {
        let has_operand = instr.op_count() > 1;
        let written = |old: MicroExpr, operand: MicroExpr| MicroExpr::intrinsic(name.clone(), if has_operand { vec![old, operand] } else { vec![old] });
        memory_read_modify_write(instr, kind, &written, out);
        return;
    }
    let mut args = vec![read_operand(instr, 0)];
    if instr.op_count() > 1 {
        args.push(read_operand(instr, 1));
    }
    write_operand(instr, 0, MicroExpr::intrinsic(name, args), out);
    out.push(opaque_flags(mn));
}

/// Unrecognized (or deliberately unmodelled) instruction: preserve it verbatim
/// (never silently drop semantics — CONCEPT §3 rule 6), *and* soundly
/// invalidate everything it might have written, using the arch's own
/// register-access info so a later read can't reuse a stale SSA value across an
/// instruction we don't understand.
///
/// The statement also carries what the instruction **reads** and what it does
/// to **memory**, from the same iced decode ([`crate::X64::access`]): without
/// the reads, `mov r8, r9; crc32 eax, r8b` lost `r8 = r9` as dead and `r9` as a
/// parameter; without the memory effect, `mov [rcx],edx; movnti [rcx],r8d;
/// mov eax,[rcx]` returned `edx`.
fn lift_opaque(arch: &crate::X64, insn: &DecodedInsn, mn: Mnemonic, out: &mut Vec<MicroStmt>) {
    let Some((regs, reads, mem)) = arch.access(insn) else {
        out.push(MicroStmt::unlifted_unknown(insn.va, &insn.text));
        out.push(opaque_flags(mn));
        return;
    };
    out.push(MicroStmt::Unlifted { va: insn.va, text: insn.text.clone(), reads, mem });
    for w in &regs.writes {
        out.push(MicroStmt::Assign { dst: ir_reg_name(w), value: MicroExpr::Unknown(insn.text.clone()) });
    }
    out.push(opaque_flags(mn));
}

/// SSE's eight compare predicates, by immediate, in the same `fcmp` vocabulary
/// `crate::flags`'s float-condition table uses. `NEQ` is true for a NaN and `EQ` is not —
/// the `o`/`u` prefix is what carries that, and dropping it would make the two
/// look like negations of each other.
fn sse_compare_predicate(imm: u8) -> Option<&'static str> {
    Some(match imm {
        0 => "oeq",
        1 => "olt",
        2 => "ole",
        3 => "uno",
        4 => "une",
        5 => "uge",
        6 => "ugt",
        7 => "ord",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::branch_condition;
    use crate::{Arch, X64};
    use n0xis_contracts::Va;

    /// `vfmaddsd xmm0, xmm1, xmm2, xmm3` is `xmm1 * xmm2 + xmm3`, by AMD's manual: what
    /// `xmm0` held is no part of it, and a function of these three was given a fourth
    /// parameter. The form of three operands does read its destination.
    #[test]
    fn a_multiply_add_of_four_operands_does_not_read_its_destination() {
        let arguments = |code: &[u8]| {
            let insn = X64::new().decode(code, Va(0x1000)).expect("a multiply-add");
            match X64::new().lift(&insn, "sysv").as_slice() {
                [MicroStmt::Assign { dst, value: MicroExpr::Call { args, .. } }] => (dst.clone(), args.iter().map(|a| format!("{a:?}")).collect::<Vec<_>>()),
                other => panic!("{}: {other:?}", insn.text),
            }
        };
        let register = |n: u8| format!("{:?}", MicroExpr::Var(format!("xmm{n}")));
        // c4 e3 f1 6b c2 30: the third source is in the last byte; with W clear it changes places with the second.
        assert_eq!(arguments(&[0xc4, 0xe3, 0xf1, 0x6b, 0xc3, 0x20]), ("xmm0".into(), vec![register(1), register(2), register(3)]), "xmm0 is only written");
        assert_eq!(arguments(&[0xc4, 0xe3, 0x71, 0x6b, 0xc2, 0x30]), ("xmm0".into(), vec![register(1), register(2), register(3)]), "xmm0 is only written");
        // vfmadd231sd xmm0, xmm1, xmm2
        assert_eq!(arguments(&[0xc4, 0xe2, 0xf1, 0xb9, 0xc2]), ("xmm0".into(), vec![register(0), register(1), register(2)]));
    }

    /// Every legacy and VEX encoding of the three opcode maps that names a vector
    /// register: each prefix, REX.W, opcode and `/n`, between registers and from memory,
    /// with an immediate where the form takes one. What the encoding space holds, and not
    /// what this file thought to name.
    fn every_encoding() -> Vec<Vec<u8>> {
        let mut starts: Vec<Vec<u8>> = Vec::new();
        for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3]] {
            for wide in [&[][..], &[0x48]] {
                for map in [&[0x0f][..], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                    starts.push([prefix, wide, map].concat());
                }
            }
        }
        for map in 1..=3u8 {
            for last in 0..16u8 {
                // W, the second source `xmm0`, L and the prefix the encoding stands for.
                starts.push(vec![0xc4, 0xe0 | map, (last & 8) << 4 | 0x78 | last & 7]);
            }
        }
        let mut found = Vec::new();
        for start in starts {
            for opcode in 0..=0xffu8 {
                for modrm in (0..8u8).flat_map(|n| [0xc1 | n << 3, 0x06 | n << 3]) {
                    let mut code = start.clone();
                    code.extend([opcode, modrm, 0x01, 0, 0, 0, 0]);
                    let instr = decode_at(&code);
                    if !instr.is_invalid() && (0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Register && is_vector_reg(instr.op_register(i))) {
                        code.truncate(instr.len());
                        found.push(code);
                    }
                }
            }
        }
        found
    }

    fn decode_at(code: &[u8]) -> Instruction {
        Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE).decode()
    }

    /// What is lifted in one spelling is lifted in the other, over every encoding there
    /// is and not over the table: `pmuludq` was left as text for a year beside a lifted
    /// `vpmuludq`, and a list compared with itself would not have said so.
    #[test]
    fn a_vector_instruction_is_lifted_in_both_spellings_or_in_neither() {
        // Every mnemonic met, with an encoding that is lifted and one that is not.
        let mut met: std::collections::BTreeMap<String, [Option<Vec<u8>>; 2]> = Default::default();
        for code in every_encoding() {
            let unlifted = lift_one(&code).iter().any(|s| matches!(s, MicroStmt::Unlifted { .. }));
            let name = format!("{:?}", decode_at(&code).mnemonic()).to_lowercase();
            met.entry(name).or_default()[usize::from(unlifted)].get_or_insert(code);
        }
        let mut pairs = 0;
        let mut apart = Vec::new();
        for (name, [lifted, unlifted]) in &met {
            let Some([vex_lifted, vex_unlifted]) = met.get(&format!("v{name}")) else { continue };
            pairs += 1;
            if (lifted.is_some() || vex_lifted.is_some()) && (unlifted.is_some() || vex_unlifted.is_some()) {
                apart.push(format!("{name}: left as text {unlifted:02x?}, v{name}: {vex_unlifted:02x?}"));
            }
        }
        assert!(apart.is_empty(), "lifted in part: {apart:#?}");
        assert!(pairs > 200, "only {pairs} pairs met: the walk reads less than it did");
    }

    fn lift_one(bytes: &[u8]) -> Vec<MicroStmt> {
        let arch = X64::new();
        let insns = arch.decode_stream(bytes, Va(0x1000), 4);
        arch.lift(&insns[0], "win64")
    }

    /// The one shift in a lifted statement list, as `(op, operand, count)`.
    fn the_shift(stmts: &[MicroStmt]) -> Option<(BinOp, MicroExpr, MicroExpr)> {
        fn find(e: &MicroExpr) -> Option<(BinOp, MicroExpr, MicroExpr)> {
            match e {
                MicroExpr::Binary(op @ (BinOp::Shl | BinOp::Shr | BinOp::Sar), l, r) => Some((*op, l.as_ref().clone(), r.as_ref().clone())),
                MicroExpr::Binary(_, l, r) => find(l).or_else(|| find(r)),
                MicroExpr::Cast { expr, .. } | MicroExpr::Unary(_, expr) => find(expr),
                _ => None,
            }
        }
        stmts.iter().find_map(|s| match s {
            MicroStmt::Assign { value, .. } | MicroStmt::Store { value, .. } => find(value),
            _ => None,
        })
    }

    /// BMI2 shifts mask their count like the legacy shifts (5 bits for a 32-bit
    /// operand, 6 for 64), and `sarx` reads its operand as signed. Encodings
    /// from `llvm-mc -triple=x86_64 -show-encoding`.
    #[test]
    fn bmi2_shifts_mask_the_count_and_sarx_reads_signed() {
        // c4 e2 69 f7 c1   shlx eax, ecx, edx
        let (op, src, count) = the_shift(&lift_one(&[0xc4, 0xe2, 0x69, 0xf7, 0xc1])).expect("shlx lifts to a shift");
        assert_eq!(op, BinOp::Shl);
        assert_eq!(count, MicroExpr::binary(BinOp::And, low(32, "rdx"), MicroExpr::constant(31, 8)), "a 32-bit count is masked to 5 bits");
        assert_eq!(src, low(32, "rcx"));
        // c4 e2 6a f7 c1   sarx eax, ecx, edx
        let (op, src, count) = the_shift(&lift_one(&[0xc4, 0xe2, 0x6a, 0xf7, 0xc1])).expect("sarx lifts to a shift");
        assert_eq!(op, BinOp::Sar);
        assert_eq!(src, low_signed(32, "rcx"), "a 32-bit sarx reads its operand signed");
        assert_eq!(count, MicroExpr::binary(BinOp::And, low(32, "rdx"), MicroExpr::constant(31, 8)));
        // c4 e2 eb f7 c1   shrx rax, rcx, rdx
        let (op, src, count) = the_shift(&lift_one(&[0xc4, 0xe2, 0xeb, 0xf7, 0xc1])).expect("shrx lifts to a shift");
        assert_eq!(op, BinOp::Shr);
        assert_eq!(src, MicroExpr::var("rcx"));
        assert_eq!(count, MicroExpr::binary(BinOp::And, MicroExpr::var("rdx"), MicroExpr::constant(63, 8)), "a 64-bit count is masked to 6 bits");
        // c4 e2 ea f7 c1   sarx rax, rcx, rdx — 64-bit: already signed at full width.
        let (op, src, _) = the_shift(&lift_one(&[0xc4, 0xe2, 0xea, 0xf7, 0xc1])).expect("sarx lifts to a shift");
        assert_eq!((op, src), (BinOp::Sar, MicroExpr::var("rcx")));
    }

    /// The low `bits` of a register, zero-extended — how a **sub-register read**
    /// now reads. `mov eax, ecx` is not a 64-bit copy, and the IR says so here.
    fn low(bits: Bits, name: &str) -> MicroExpr {
        MicroExpr::Cast { signed: false, bits, expr: Box::new(MicroExpr::var(name)) }
    }

    /// The same bits read as **signed** — what a signed branch predicate asks
    /// for, and the difference between `jl` and `jb` on `0xffffffff`.
    fn low_signed(bits: Bits, name: &str) -> MicroExpr {
        MicroExpr::Cast { signed: true, bits, expr: Box::new(MicroExpr::var(name)) }
    }

    /// Wrap a value the way a **32-bit destination write** does: x86-64 clears
    /// the upper half, so the write is a cast, not a plain assign.
    fn write32(v: MicroExpr) -> MicroExpr {
        MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(v) }
    }

    /// The `flags = <expr>` value written by the last statement of a lifted
    /// instruction (every flag-touching instruction writes `FLAGS_VAR` last).
    fn last_flags(stmts: &[MicroStmt]) -> MicroExpr {
        match stmts.last() {
            Some(MicroStmt::Assign { dst, value }) if dst == FLAGS_VAR => value.clone(),
            other => panic!("expected a trailing flags assign, got {other:?}"),
        }
    }

    #[test]
    fn mov_lifts_to_a_plain_assign() {
        // mov rax, rcx
        let stmts = lift_one(&[0x48, 0x89, 0xC8]);
        assert_eq!(stmts, vec![MicroStmt::Assign { dst: "rax".into(), value: MicroExpr::var("rcx") }]);
    }

    #[test]
    fn a_segment_override_is_not_a_flat_address() {
        // mov rax, fs:[0x28]  = 64 48 8B 04 25 28 00 00 00
        // The canonical stack-canary read. Lifting it as a load of absolute
        // 0x28 describes a program that would fault on the null page.
        let stmts = lift_one(&[0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "rax".into(),
                value: MicroExpr::load(
                    MicroExpr::intrinsic("__seg_fs", vec![MicroExpr::constant(0x28, 64)]),
                    64,
                    false,
                ),
            }],
        );
    }

    #[test]
    fn a_gs_override_on_a_store_is_kept() {
        // mov gs:[0x10], rcx  = 65 48 89 0C 25 10 00 00 00
        let stmts = lift_one(&[0x65, 0x48, 0x89, 0x0C, 0x25, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Store {
                addr: MicroExpr::intrinsic("__seg_gs", vec![MicroExpr::constant(0x10, 64)]),
                value: MicroExpr::var("rcx"),
                bits: 64,
            }],
        );
    }

    #[test]
    fn a_segment_override_keeps_the_whole_offset_expression() {
        // mov rax, fs:[rbx+rcx*4+0x10]  = 64 48 8B 44 8B 10
        let stmts = lift_one(&[0x64, 0x48, 0x8B, 0x44, 0x8B, 0x10]);
        let MicroStmt::Assign { value: MicroExpr::Load { addr, .. }, .. } = &stmts[0] else {
            panic!("expected a load, got {stmts:?}");
        };
        let MicroExpr::Call { target: CallTarget::Intrinsic(name), args } = &**addr else {
            panic!("expected a segment intrinsic, got {addr:?}");
        };
        assert_eq!(name, "__seg_fs");
        assert_eq!(args.len(), 1, "the offset goes in whole, base and index included");
        assert!(format!("{:?}", args[0]).contains("rbx"), "the base survives: {:?}", args[0]);
    }

    #[test]
    fn a_zero_base_segment_override_changes_nothing() {
        // mov rax, ds:[0x28]  = 3E 48 8B 04 25 28 00 00 00
        // In 64-bit mode ds has a zero base, so the prefix is decoration.
        let stmts = lift_one(&[0x3E, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "rax".into(),
                value: MicroExpr::load(MicroExpr::constant(0x28, 64), 64, false),
            }],
        );
    }

    #[test]
    fn an_sse_store_moves_128_bits_named_xmm_not_zmm() {
        // movups [rdi], xmm0  = 0F 11 07
        let stmts = lift_one(&[0x0F, 0x11, 0x07]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Store {
                addr: MicroExpr::var("rdi"),
                value: MicroExpr::var("xmm0"),
                bits: 128,
            }],
            "a legacy SSE move is 128-bit data movement, and the register reads as the xmm view",
        );
    }

    #[test]
    fn an_sse_load_reads_128_bits_from_memory() {
        // movaps xmm6, [rsp+0x70]  = 0F 28 74 24 70
        let stmts = lift_one(&[0x0F, 0x28, 0x74, 0x24, 0x70]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "xmm6".into(),
                value: MicroExpr::load(MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(0x70, 64)), 128, false),
            }],
        );
    }

    #[test]
    fn the_vex_spelling_of_a_packed_move_lifts_the_same_as_the_legacy_one() {
        // vmovdqu [rdi], xmm0  = C5 FA 7F 07
        assert_eq!(
            lift_one(&[0xC5, 0xFA, 0x7F, 0x07]),
            vec![MicroStmt::Store { addr: MicroExpr::var("rdi"), value: MicroExpr::var("xmm0"), bits: 128 }]
        );
        // vmovdqa ymm0, [rax]  = C5 FD 6F 00 — 256 bits, taken from the operand.
        assert_eq!(
            lift_one(&[0xC5, 0xFD, 0x6F, 0x00]),
            vec![MicroStmt::Assign { dst: "xmm0".into(), value: MicroExpr::load(MicroExpr::var("rax"), 256, false) }],
            "the width comes from the ymm operand; the name stays the one SSA name this model gives a vector register"
        );
    }

    /// The `Unlifted` statement of a lift, as its reads (sorted, for a
    /// comparison that does not depend on iced's order) and memory effect.
    fn unlifted_of(stmts: &[MicroStmt]) -> (bool, Vec<String>, crate::MemEffect) {
        let Some(MicroStmt::Unlifted { reads, mem, .. }) = stmts.iter().find(|s| matches!(s, MicroStmt::Unlifted { .. })) else {
            panic!("no unlifted statement in {stmts:?}");
        };
        let mut regs = reads.regs().to_vec();
        regs.sort();
        (reads.exact().is_some(), regs, *mem)
    }

    /// An instruction the lift leaves as `asm` states what it reads and what it
    /// does to memory, from iced's own decode. Every encoding is llvm-mc's.
    #[test]
    fn an_unlifted_instruction_states_its_reads_and_its_memory_effect() {
        use crate::{MemEffect, UnliftedReads};
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // f2 45 0f 38 f0 c8  crc32 r9d, r8b — reads its accumulator and its
        // source, and has no memory operand.
        assert_eq!(unlifted_of(&lift_one(&[0xF2, 0x45, 0x0F, 0x38, 0xF0, 0xC8])), (true, s(&["r8", "r9"]), MemEffect::NoAccess));
        // 44 0f c3 01  movnti dword ptr [rcx], r8d — a store: the address
        // register and the stored one.
        assert_eq!(unlifted_of(&lift_one(&[0x44, 0x0F, 0xC3, 0x01])), (true, s(&["r8", "rcx"]), MemEffect::Write));
        // f3 aa  rep stosb, in a function that turns the direction — every operand
        // implicit: `al` stored at `[rdi]`, `rcx` times.
        let turned = |bytes: &[u8]| X64::new().lift_going_either_way(&X64::new().decode(bytes, Va(0x1000)).expect("decodes"), "win64");
        assert_eq!(unlifted_of(&turned(&[0xF3, 0xAA])), (true, s(&["rax", "rcx", "rdi"]), MemEffect::Write));
        // d9 e5  fxam — reads the x87 stack top, which is a position and not a
        // register: after `fld` it is a different value under the same name,
        // and the IR models neither.
        assert_eq!(unlifted_of(&lift_one(&[0xD9, 0xE5])), (true, s(&[]), MemEffect::NoAccess));
        // 0f 05  syscall — what runs next reads the arguments and may write
        // any memory, and iced records neither.
        let stmts = lift_one(&[0x0F, 0x05]);
        assert!(
            stmts.iter().any(|s| matches!(s, MicroStmt::Unlifted { reads: UnliftedReads::Unknown, mem: MemEffect::Unknown, .. })),
            "a system call may read any register and touch any memory: {stmts:?}"
        );
    }

    /// A string instruction is a load, a store and the steps of its registers, and under
    /// `rep` one statement that says the two addresses and the count. A form whose addresses
    /// or end this does not state stays as text, and so does each of them in a function that
    /// turns the direction, where nothing else changes. Encodings are llvm-mc's.
    #[test]
    fn a_string_instruction_is_stated_and_what_is_not_is_text() {
        let arch = X64::new();
        let insn = |bytes: &[u8]| arch.decode(bytes, Va(0x1000)).expect("decodes");
        let text = |stmts: &[MicroStmt]| stmts.iter().any(|s| matches!(s, MicroStmt::Unlifted { .. }));
        // rep movsq, rep stosd
        for (bytes, to_be) in [(&[0xF3, 0x48, 0xA5][..], Repeated { copies: true, bits: 64 }), (&[0xF3, 0xAB], Repeated { copies: false, bits: 32 })] {
            let stmts = arch.lift(&insn(bytes), "sysv");
            let Some(MicroStmt::Call { target, args, ret: None }) = stmts.first() else { panic!("{stmts:?}") };
            assert_eq!((Repeated::of(target), args.len()), (Some(to_be), 3), "{stmts:?}");
            assert!(matches!(stmts.last(), Some(MicroStmt::Assign { dst, value: MicroExpr::Const { value: 0, .. } }) if dst == "rcx"), "the count is spent: {stmts:?}");
        }
        // repne movsb, movsb from gs:, movsb by 32-bit addresses, rep lodsb
        for bytes in [&[0xF2, 0xA4][..], &[0x65, 0xA4], &[0x67, 0xA4], &[0xF3, 0xAC]] {
            assert!(text(&arch.lift(&insn(bytes), "sysv")), "{bytes:02x?}");
        }
        // movsb, stosw, lodsq, rep movsb; then a plain load, as it is elsewhere.
        for bytes in [&[0xA4][..], &[0x66, 0xAB], &[0x48, 0xAD], &[0xF3, 0xA4]] {
            assert!(!text(&arch.lift(&insn(bytes), "sysv")), "{bytes:02x?}");
            assert!(text(&arch.lift_going_either_way(&insn(bytes), "sysv")), "{bytes:02x?}");
        }
        let load = insn(&[0x48, 0x8B, 0x06]);
        assert_eq!(arch.lift_going_either_way(&load, "sysv"), arch.lift(&load, "sysv"));
        // std and cld turn it; only the first one leaves it turned.
        assert!(arch.turns_direction(&insn(&[0xFD]).text) && !arch.turns_direction(&insn(&[0xFC]).text));
    }

    /// `syscall` comes back with the kernel's result in `rax`, the return
    /// address in `rcx` and RFLAGS in `r11`. Iced lists the last two; the lift
    /// stated nothing about `rax`, so a wrapper's `cmp rax, -0x1000` compared
    /// the system-call number. The def-use record and the lift say the same,
    /// because both read [`crate::X64::access`].
    #[test]
    fn a_system_call_replaces_rax_rcx_and_r11() {
        // 0f 05  syscall (llvm-mc)
        let stmts = lift_one(&[0x0F, 0x05]);
        let mut invalidated: Vec<&str> = stmts
            .iter()
            .filter_map(|s| match s {
                MicroStmt::Assign { dst, value: MicroExpr::Unknown(_) } => Some(dst.as_str()),
                _ => None,
            })
            .collect();
        invalidated.sort();
        assert_eq!(invalidated, vec!["r11", "rax", "rcx"], "{stmts:?}");
        let arch = X64::new();
        let insn = arch.decode(&[0x0F, 0x05], Va(0x1000)).expect("decodes");
        let mut writes = arch.reg_access(&insn).writes;
        writes.sort();
        assert_eq!(writes, vec!["r11", "rax", "rcx"]);
    }

    /// `int 0x80` and `int 0x2e` are system calls and come back, with the result in `eax`;
    /// `int3` and `int 0x29` do not. (`cd 80`, `cd 2e`, `cc`, `cd 29`, llvm-mc.)
    #[test]
    fn an_interrupt_that_calls_the_kernel_comes_back_with_its_result() {
        for arch in [X64::x86(), X64::new()] {
            for (bytes, comes_back) in [(&[0xCD, 0x80][..], true), (&[0xCD, 0x2E], true), (&[0xCC], false), (&[0xCD, 0x29], false)] {
                let insn = arch.decode(bytes, Va(0x1000)).expect("decodes");
                assert_eq!(insn.kind != crate::InsnKind::Int, comes_back, "{}", insn.text);
                assert_eq!(arch.reg_access(&insn).writes.iter().any(|r| r == "rax" || r == "eax"), comes_back, "{}", insn.text);
            }
        }
    }

    /// The vector registers an unmodelled instruction touches are the ones the
    /// IR names. `reg_access` spells `xmm0` as `zmm0`, and the fallback used
    /// that spelling for its invalidation — a variable nothing reads — so
    /// `movsd xmm0,[rsi]; aesenc xmm0,xmm1; movsd [rdi],xmm0` stored the value
    /// from before the `aesenc`.
    #[test]
    fn an_unlifted_vector_instruction_invalidates_and_reads_the_xmm_registers() {
        // 66 0f 38 dc c1  aesenc xmm0, xmm1
        let stmts = lift_one(&[0x66, 0x0F, 0x38, 0xDC, 0xC1]);
        assert!(
            stmts.iter().any(|s| matches!(s, MicroStmt::Assign { dst, value: MicroExpr::Unknown(_) } if dst == "xmm0")),
            "the destination is invalidated under the IR's name: {stmts:?}"
        );
        let (_, regs, _) = unlifted_of(&stmts);
        assert_eq!(regs, vec!["xmm0".to_string(), "xmm1".to_string()]);
    }

    #[test]
    fn a_cross_domain_vex_move_is_the_copy_that_joins_the_two_register_files() {
        // vmovq rax, xmm0  = C4 E1 F9 7E C0. Unlifted, this is where a copy
        // chain through a vector register dies — measured in `QAction::toolTip`.
        assert_eq!(
            lift_one(&[0xC4, 0xE1, 0xF9, 0x7E, 0xC0]),
            vec![MicroStmt::Assign { dst: "rax".into(), value: MicroExpr::var("xmm0") }]
        );
        // vmovd xmm3, esi  = C5 F9 6E DE — the other direction. The GPR keeps
        // the one SSA name (`rsi`) *and* its width: the move is 32 bits, and an
        // unqualified `rsi` here would claim the other 32 came along.
        assert_eq!(
            lift_one(&[0xC5, 0xF9, 0x6E, 0xDE]),
            vec![MicroStmt::Assign { dst: "xmm3".into(), value: low(32, "rsi") }]
        );
    }

    #[test]
    fn the_vex_merge_form_states_both_sources_rather_than_claiming_either() {
        // vmovsd xmm0, xmm1, xmm2  = C5 F3 10 C2. The result is xmm2's scalar
        // over xmm1's upper lanes; this model has no lanes, so neither operand
        // alone is the answer.
        assert_eq!(
            lift_one(&[0xC5, 0xF3, 0x10, 0xC2]),
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::intrinsic("__vmovsd", vec![MicroExpr::var("xmm1"), MicroExpr::var("xmm2")]),
            }]
        );
    }

    #[test]
    fn a_masked_evex_move_is_refused_because_it_is_conditional() {
        // vmovdqu32 zmm0{k1}, [rax]  = 62 F1 7E 49 6F 00. Per-element predicated:
        // lifting it as an unconditional move would state which bytes changed
        // when the mask decides that at run time.
        let stmts = lift_one(&[0x62, 0xF1, 0x7E, 0x49, 0x6F, 0x00]);
        assert!(
            matches!(stmts.first(), Some(MicroStmt::Unlifted { .. })),
            "a masked move must stay opaque, got {stmts:?}"
        );
    }

    #[test]
    fn a_vex_alu_op_reads_its_two_source_operands_not_its_destination() {
        // vpxor xmm0, xmm1, xmm2  = C5 F1 EF C2 — non-destructive: xmm0 is
        // written only. Counting it as a source would invent a dependency on
        // whatever it held before.
        assert_eq!(
            lift_one(&[0xC5, 0xF1, 0xEF, 0xC2]),
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::binary(BinOp::Xor, MicroExpr::var("xmm1"), MicroExpr::var("xmm2")),
            }]
        );
        // pxor xmm0, xmm1 = 66 0F EF C1 — the legacy form is read-modify-write
        // and must be unchanged by the shared path.
        assert_eq!(
            lift_one(&[0x66, 0x0F, 0xEF, 0xC1]),
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::binary(BinOp::Xor, MicroExpr::var("xmm0"), MicroExpr::var("xmm1")),
            }]
        );
        // vandnpd xmm1, xmm3, xmm2 = C5 E1 55 CA  →  (~xmm3) & xmm2
        assert_eq!(
            lift_one(&[0xC5, 0xE1, 0x55, 0xCA]),
            vec![MicroStmt::Assign {
                dst: "xmm1".into(),
                value: MicroExpr::binary(
                    BinOp::And,
                    MicroExpr::unary(UnOp::Not, MicroExpr::var("xmm3")),
                    MicroExpr::var("xmm2")
                ),
            }]
        );
    }

    #[test]
    fn vex_arithmetic_and_conversions_read_as_named_intrinsics() {
        // vmulsd xmm0, xmm1, xmm2 = C5 F3 59 C2
        assert_eq!(
            lift_one(&[0xC5, 0xF3, 0x59, 0xC2]),
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::intrinsic("__vmulsd", vec![MicroExpr::var("xmm1"), MicroExpr::var("xmm2")]),
            }]
        );
        // vcvtsi2sd xmm0, xmm2, r13d = C4 C1 6B 2A C5 — the conversion reads the
        // last operand, and reads it **signed**. This asserted the unsigned form
        // until the processor was asked: `cvtsi2sd` converts a signed integer, so a
        // zero-extended `r13d` turns -1 into 4294967295 and the double is out by 2^32.
        // The middle operand is what the upper half is kept from. This asserted the
        // number alone until the processor was asked: with -7 in `r13d` it leaves
        // `xmm2`'s upper half above -7.0, not zeroes and not what `xmm0` held.
        assert_eq!(
            lift_one(&[0xC4, 0xC1, 0x6B, 0x2A, 0xC5]),
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::intrinsic(
                    "__movsd",
                    vec![MicroExpr::var("xmm2"), MicroExpr::intrinsic("__vcvtsi2sd", vec![low_signed(32, "r13")])],
                ),
            }]
        );
        // vpextrb eax, xmm1, 3 = C4 E3 79 14 C8 03 — the lane index is a source.
        assert_eq!(
            lift_one(&[0xC4, 0xE3, 0x79, 0x14, 0xC8, 0x03]),
            vec![MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::intrinsic("__vpextrb", vec![MicroExpr::var("xmm1"), MicroExpr::constant(3, 8)])),
            }]
        );
    }

    #[test]
    fn leave_restores_the_frame_in_the_right_order() {
        // leave = C9. `rsp = rbp; rbp = [rsp]; rsp = rsp + 8` — the last two
        // must read `rsp`, not the `rbp` the middle statement just overwrote.
        assert_eq!(
            lift_one(&[0xC9]),
            vec![
                MicroStmt::Assign { dst: "rsp".into(), value: MicroExpr::var("rbp") },
                MicroStmt::Assign { dst: "rbp".into(), value: MicroExpr::load(MicroExpr::var("rsp"), 64, false) },
                MicroStmt::Assign {
                    dst: "rsp".into(),
                    value: MicroExpr::binary(BinOp::Add, MicroExpr::var("rsp"), MicroExpr::constant(8, 64)),
                },
            ]
        );
    }

    #[test]
    fn a_scalar_fp_compare_writes_only_flags() {
        // vucomisd xmm0, xmm1 = C5 F9 2E C1. The relation is a float one this
        // integer IR cannot state, so nothing is claimed beyond the flag write.
        let stmts = lift_one(&[0xC5, 0xF9, 0x2E, 0xC1]);
        assert_eq!(stmts.len(), 1);
        assert!(matches!(&stmts[0], MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR), "got {stmts:?}");
    }

    #[test]
    fn architectural_no_ops_lift_to_nothing_instead_of_asm_noise() {
        // endbr64 = F3 0F 1E FA — a CET landing pad.
        assert_eq!(lift_one(&[0xF3, 0x0F, 0x1E, 0xFA]), vec![MicroStmt::Nop]);
        // vzeroupper = C5 F8 77 — clears lanes above 128, which this model has
        // no representation for.
        assert_eq!(lift_one(&[0xC5, 0xF8, 0x77]), vec![MicroStmt::Nop]);
    }

    #[test]
    fn an_sse_register_copy_is_a_plain_assign_between_xmm_registers() {
        // movaps xmm1, xmm0  = 0F 28 C8
        let stmts = lift_one(&[0x0F, 0x28, 0xC8]);
        assert_eq!(stmts, vec![MicroStmt::Assign { dst: "xmm1".into(), value: MicroExpr::var("xmm0") }]);
    }

    #[test]
    fn rol_by_an_immediate_lifts_to_the_exact_shift_or_shift() {
        // rol eax, 5  = C1 C0 05  ->  eax = (eax << 5) | (eax >> 27)
        let stmts = lift_one(&[0xC1, 0xC0, 0x05]);
        assert_eq!(
            stmts[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::binary(
                    BinOp::Or,
                    MicroExpr::binary(BinOp::Shl, low(32, "rax"), MicroExpr::constant(5, 32)),
                    MicroExpr::binary(BinOp::Shr, low(32, "rax"), MicroExpr::constant(27, 32)),
                )),
            },
        );
    }

    #[test]
    fn ror_by_an_immediate_mirrors_rol() {
        // ror eax, 5  = C1 C8 05  ->  eax = (eax >> 5) | (eax << 27)
        let stmts = lift_one(&[0xC1, 0xC8, 0x05]);
        assert_eq!(
            stmts[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::binary(
                    BinOp::Or,
                    MicroExpr::binary(BinOp::Shr, low(32, "rax"), MicroExpr::constant(5, 32)),
                    MicroExpr::binary(BinOp::Shl, low(32, "rax"), MicroExpr::constant(27, 32)),
                )),
            },
        );
    }

    #[test]
    fn a_register_count_rotate_is_exact_once_the_count_is_masked() {
        // rol eax, cl = D3 C0. This once asserted the *opposite*: a CL-count
        // rotate stayed the opaque `__rol` intrinsic because lowering it to two
        // shifts "needs x86 count-masking to be sound". The masking is the whole
        // of it — `c = count & (width-1)`, then `(x << c) | (x >> (width - c))`,
        // which for `c == 0` is `x | 0` because a shift by the full width is
        // zero — and `shift_rmw` had been masking counts for a while. So the
        // refusal outlived its reason, and a 32-bit corpus caught it as an
        // unmodelled intrinsic rather than as the recoverable operation it is.
        let stmts = lift_one(&[0xD3, 0xC0]);
        assert!(
            !stmts.iter().any(|s| matches!(s, MicroStmt::Unlifted { .. })),
            "a variable-count rotate is lowered, not unknown: {stmts:?}",
        );
        fn find(e: &MicroExpr, f: &mut impl FnMut(&MicroExpr) -> bool) -> bool {
            if f(e) {
                return true;
            }
            match e {
                MicroExpr::Cast { expr, .. } | MicroExpr::AddrOf(expr) | MicroExpr::Unary(_, expr) => {
                    find(expr, f)
                }
                MicroExpr::Binary(_, l, r) => find(l, f) || find(r, f),
                MicroExpr::Call { args, .. } => args.iter().any(|a| find(a, f)),
                _ => false,
            }
        }
        let value = stmts
            .iter()
            .find_map(|s| match s {
                MicroStmt::Assign { dst, value } if dst == "rax" => Some(value),
                _ => None,
            })
            .expect("the rotate writes rax");
        assert!(
            !find(value, &mut |e| matches!(
                e,
                MicroExpr::Call { target: CallTarget::Intrinsic(n), .. } if n == "__rol"
            )),
            "no intrinsic is needed any more: {value:?}",
        );
        assert!(
            find(value, &mut |e| matches!(e, MicroExpr::Binary(BinOp::Shl, ..)))
                && find(value, &mut |e| matches!(e, MicroExpr::Binary(BinOp::Shr, ..))),
            "a rotate is a pair of shifts: {value:?}",
        );
        // The count is masked to the operand width minus one — the part whose
        // absence made the refusal look necessary.
        assert!(
            find(value, &mut |e| matches!(e,
                MicroExpr::Binary(BinOp::And, _, r) if **r == MicroExpr::constant(31, 8))),
            "the count is masked to 31: {value:?}",
        );
    }

    #[test]
    fn a_divide_reads_the_whole_dividend_before_writing_either_half() {
        // idiv rcx  = 48 F7 F9 — `rax = rdx:rax / rcx`, `rdx = rdx:rax % rcx`.
        // Both halves read the pre-division pair, so the quotient is parked in a
        // temporary and moved in last; writing `rax` first would feed the
        // remainder its own result.
        let stmts = lift_one(&[0x48, 0xF7, 0xF9]);
        let dsts: Vec<&str> = stmts
            .iter()
            .filter_map(|s| match s {
                MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(dsts, vec![DIV_TEMP, "rdx", "rax", "flags"], "{stmts:?}");
        // Four arguments, not three: the fourth is the **operand width**. A
        // 32-bit divide reads `edx:eax`, not `rdx:rax`, and nothing else in the
        // call says which — reading both whole registers for a 32-bit divide
        // made the dividend astronomically larger and every signed division of
        // a negative number reported a quotient that does not fit.
        let reads_pair = |s: &MicroStmt| {
            matches!(s, MicroStmt::Assign { value: MicroExpr::Call { args, .. }, .. }
                if args.len() == 4
                    && args[0] == MicroExpr::var("rdx")
                    && args[1] == MicroExpr::var("rax")
                    && args[3] == MicroExpr::constant(64, 8))
        };
        assert!(reads_pair(&stmts[0]) && reads_pair(&stmts[1]), "both halves read rdx:rax: {stmts:?}");
    }

    /// `cbw` = 66 98 — sign-extend AL into AX, **preserving rax[63:16]**. It was
    /// lifted as a full 64-bit clobber (`rax = (int64)(int8)rax`), which is only
    /// correct for `cdqe`; on a 64-bit consumer (`cbw; add rax,rax`) it computed
    /// on the sign-extension of the byte instead of preserving the high word.
    #[test]
    fn cbw_is_a_partial_write_that_preserves_the_high_word() {
        let stmts = lift_one(&[0x66, 0x98]);
        assert_eq!(stmts.len(), 1, "{stmts:?}");
        let MicroStmt::Assign { dst, value } = &stmts[0] else {
            panic!("cbw writes rax: {stmts:?}");
        };
        assert_eq!(dst, "rax");
        // A partial write is a masked merge, not a bare clobber: rax[63:16] is
        // carried through `rax & 0xFFFF_FFFF_FFFF_0000`.
        let MicroExpr::Binary(BinOp::Or, kept, _placed) = value else {
            panic!("cbw must merge into rax, not clobber it: {value:?}");
        };
        assert_eq!(
            **kept,
            MicroExpr::binary(
                BinOp::And,
                MicroExpr::var("rax"),
                MicroExpr::constant(0xFFFF_FFFF_FFFF_0000u64 as i128, 64),
            ),
            "the high word must be preserved: {value:?}",
        );
    }

    /// `cwde` = 98 — sign-extend AX into EAX. A 32-bit write **zeroes** rax[63:32],
    /// so the value stored to the 64-bit word is the 16→32 sign-extension
    /// zero-extended to 64, **not** sign-extended to 64.
    #[test]
    fn cwde_zero_extends_the_high_half() {
        let stmts = lift_one(&[0x98]);
        assert_eq!(stmts.len(), 1, "{stmts:?}");
        let MicroStmt::Assign { dst, value } = &stmts[0] else {
            panic!("cwde writes rax: {stmts:?}");
        };
        assert_eq!(dst, "rax");
        // The outermost cast is an *unsigned* 32-bit narrow — that is what zeroes
        // rax[63:32]. A `(int64)` outer cast here would sign-extend and be wrong.
        let MicroExpr::Cast { signed: false, bits: 32, expr } = value else {
            panic!("cwde must zero-extend rax[63:32]: {value:?}");
        };
        assert_eq!(
            **expr,
            MicroExpr::Cast { signed: true, bits: 32, expr: Box::new(low_signed(16, "rax")) },
            "the inner value is the 16->32 sign-extension: {value:?}",
        );
    }

    // `cdqe` (the genuine full-64-bit case, unchanged by the partial-write fix)
    // is covered by `cdqe_sign_extends_the_accumulator` below.

    /// `mulx rdx, rax, rbx` = C4 E2 FB F6 D3 — `rdx:rax = rbx * rdx` (implicit
    /// rdx), no flags. The high destination aliases the implicit multiplicand
    /// `rdx`, so writing it before the low half fed the low product the *post*-
    /// multiply rdx. Both halves must read the pre-multiply operands.
    #[test]
    fn mulx_with_a_destination_aliasing_rdx_reads_the_pre_multiply_operands() {
        let stmts = lift_one(&[0xC4, 0xE2, 0xFB, 0xF6, 0xD3]);
        let dsts: Vec<&str> = stmts
            .iter()
            .filter_map(|s| match s {
                MicroStmt::Assign { dst, .. } => Some(dst.as_str()),
                _ => None,
            })
            .collect();
        // The high half is parked in a temporary and the aliasing `rdx`
        // destination is written LAST, so the low half's `rdx` read is the
        // pre-multiply value.
        assert_eq!(dsts, vec![MUL_TEMP, "rax", "rdx"], "{stmts:?}");
        // The low half (written to rax) is `rbx * rdx` reading the untouched rdx.
        let low = stmts
            .iter()
            .find_map(|s| match s {
                MicroStmt::Assign { dst, value } if dst == "rax" => Some(value),
                _ => None,
            })
            .expect("mulx writes the low half to rax");
        assert_eq!(
            *low,
            MicroExpr::binary(BinOp::Mul, MicroExpr::var("rdx"), MicroExpr::var("rbx")),
            "the low product must read the pre-multiply rdx: {stmts:?}",
        );
        // The parked high half is `__umulh(rdx, rbx, 64)` over the same pre-values.
        let hi = stmts
            .iter()
            .find_map(|s| match s {
                MicroStmt::Assign { dst, value } if dst == MUL_TEMP => Some(value),
                _ => None,
            })
            .expect("mulx parks the high half");
        assert!(
            matches!(hi, MicroExpr::Call { target: CallTarget::Intrinsic(n), args }
                if n == "__umulh"
                    && args[0] == MicroExpr::var("rdx")
                    && args[1] == MicroExpr::var("rbx")),
            "the high half is __umulh over the pre-multiply operands: {hi:?}",
        );
    }

    /// `lock incl (%rax)` = F0 FF 00 — an atomic reference-count bump. Lifting
    /// the bare mnemonic rendered it `*rax = *rax + 1`, which is a different
    /// program; the prefix has to reach the output.
    #[test]
    fn a_lock_prefix_is_not_dropped() {
        let stmts = lift_one(&[0xF0, 0xFF, 0x00]);
        assert!(
            stmts.iter().any(|s| matches!(s, MicroStmt::Store { value: MicroExpr::Call { target: CallTarget::Intrinsic(n), .. }, .. }
                if n == "__atomic_inc")),
            "the atomicity must be stated, not silently dropped: {stmts:?}",
        );
        assert!(
            !stmts.iter().any(|s| matches!(s, MicroStmt::Store { value: MicroExpr::Binary(BinOp::Add, ..), .. })),
            "and it must not also read as a plain addition: {stmts:?}",
        );
        // Without the prefix the same bytes stay an ordinary increment.
        let plain = lift_one(&[0xFF, 0x00]);
        assert!(
            plain.iter().any(|s| matches!(s, MicroStmt::Store { value: MicroExpr::Binary(BinOp::Add, ..), .. })),
            "an unlocked inc is still a plain addition: {plain:?}",
        );
    }

    /// What `lift_exchange` does not state stays as text, and is not half stated.
    #[test]
    fn an_exchange_with_the_accumulator_twice_stays_as_text() {
        // lock cmpxchg16b (%rdi); lock cmpxchg8b (%rdi); cmpxchg %edx,%eax; cmpxchg %dl,%ah
        for code in [&[0xf0, 0x48, 0x0f, 0xc7, 0x0f][..], &[0xf0, 0x0f, 0xc7, 0x0f], &[0x0f, 0xb1, 0xd0], &[0x0f, 0xb0, 0xd4]] {
            assert!(matches!(lift_one(code)[0], MicroStmt::Unlifted { .. }), "{code:02x?}: {:?}", lift_one(code));
        }
    }

    #[test]
    fn a_bit_test_writes_only_flags() {
        // bt eax, ecx  = 0F A3 C8 — reads a bit into CF and changes no register,
        // so the honest lift is the flag write alone, with no asm node.
        let stmts = lift_one(&[0x0F, 0xA3, 0xC8]);
        assert_eq!(stmts.len(), 1, "{stmts:?}");
        assert!(matches!(&stmts[0], MicroStmt::Assign { dst, value: MicroExpr::Call { target: CallTarget::Intrinsic(name), .. } } if dst == "flags" && name == flags::BT_FLAGS));
    }

    #[test]
    fn tzcnt_lifts_to_a_named_intrinsic_over_its_source() {
        // tzcnt eax, ecx  = F3 0F BC C1
        let stmts = lift_one(&[0xF3, 0x0F, 0xBC, 0xC1]);
        assert_eq!(
            stmts[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::intrinsic("__tzcnt", vec![low(32, "rcx")])),
            },
        );
    }

    #[test]
    fn pxor_is_an_exact_128_bit_bitwise_xor_not_an_intrinsic() {
        // pxor xmm0, xmm1  = 66 0F EF C1  -> xmm0 = (xmm0 ^ xmm1), named xmm
        let stmts = lift_one(&[0x66, 0x0F, 0xEF, 0xC1]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::binary(BinOp::Xor, MicroExpr::var("xmm0"), MicroExpr::var("xmm1")),
            }],
        );
    }

    /// `pxor xmm0,xmm0` and `vxorps xmm1,xmm2,xmm2` zero the destination and read
    /// nothing. Read as `xmm0 ^ xmm0`, the value at entry was used, and a function
    /// zeroing its accumulator took a `double` parameter it was never passed.
    #[test]
    fn a_vector_xor_of_one_register_with_itself_is_zero() {
        // pxor xmm0, xmm0 = 66 0F EF C0
        assert_eq!(
            lift_one(&[0x66, 0x0F, 0xEF, 0xC0]),
            vec![MicroStmt::Assign { dst: "xmm0".into(), value: MicroExpr::constant(0, 128) }],
        );
        // vxorps xmm1, xmm2, xmm2 = C5 E8 57 CA: the destination is not a source.
        let stmts = lift_one(&[0xC5, 0xE8, 0x57, 0xCA]);
        assert!(
            stmts.iter().any(|s| matches!(s, MicroStmt::Assign { dst, value: MicroExpr::Const { value: 0, .. } } if dst == "xmm1")),
            "{stmts:?}"
        );
        assert!(!format!("{stmts:?}").contains("xmm2"), "{stmts:?}");
    }

    /// The rest of the instructions whose answer over one register is known. Read as
    /// `__pcmpeqd(xmm1, xmm1)`, a register filled with ones was a parameter.
    #[test]
    fn an_operation_on_one_register_that_ignores_it_is_a_constant() {
        let written = |code: &[u8]| match lift_one(code).iter().rev().find(|s| !matches!(s, MicroStmt::Assign { dst, .. } if dst == FLAGS_VAR)) {
            Some(MicroStmt::Assign { value, .. }) => value.clone(),
            other => panic!("{other:?}"),
        };
        let ones = MicroExpr::constant(-1, 128);
        let zero = MicroExpr::constant(0, 128);
        assert_eq!(written(&[0x66, 0x0F, 0x76, 0xC9]), ones, "pcmpeqd xmm1, xmm1");
        assert_eq!(written(&[0x66, 0x0F, 0x38, 0x29, 0xC9]), ones, "pcmpeqq xmm1, xmm1");
        assert_eq!(written(&[0xC5, 0xF1, 0x76, 0xC1]), ones, "vpcmpeqd xmm0, xmm1, xmm1");
        assert_eq!(written(&[0x66, 0x0F, 0xFA, 0xC9]), zero, "psubd xmm1, xmm1");
        assert_eq!(written(&[0x66, 0x0F, 0x66, 0xC9]), zero, "pcmpgtd xmm1, xmm1");
        // Two registers, or an answer that a carry or a NaN decides: not constants.
        for (code, reads) in [
            (&[0x66, 0x0F, 0x76, 0xCA][..], "xmm2"), // pcmpeqd xmm1, xmm2
            (&[0x0F, 0xC2, 0xC9, 0x00][..], "xmm1"), // cmpeqps xmm1, xmm1
            (&[0x0F, 0x5C, 0xC9][..], "xmm1"),       // subps xmm1, xmm1
            (&[0x30, 0xE0][..], "rax"),              // xor al, ah
            (&[0x48, 0x19, 0xC0][..], "setcc"),      // sbb rax, rax
        ] {
            assert!(format!("{:?}", lift_one(code)).contains(reads), "{code:x?}: {:?}", lift_one(code));
        }
        // The whole of the register, or of the part written: `or al,-1` leaves the rest.
        assert_eq!(written(&[0x48, 0x83, 0xCA, 0xFF]), MicroExpr::constant(-1, 64), "or rdx, -1");
        assert!(!format!("{:?}", written(&[0x83, 0xE2, 0x00])).contains("rdx"), "and edx, 0");
        for code in [&[0x0C, 0xFF][..], &[0x48, 0x83, 0xCA, 0x7F], &[0x83, 0xE2, 0xFF]] {
            assert!(format!("{:?}", lift_one(code)).contains(if code[0] == 0x0C { "rax" } else { "rdx" }), "{code:x?}: {:?}", lift_one(code));
        }
        // xor al, ah = 30 E0: `al` is what the two differ in, not zero.
        assert!(format!("{:?}", written(&[0x30, 0xE0])).contains("Xor"), "{:?}", written(&[0x30, 0xE0]));
        // A legacy form that only writes its destination reads only the rest.
        for code in [&[0x66, 0x0F, 0x70, 0xC8, 0x44][..], &[0x66, 0x0F, 0x3A, 0x16, 0xC1, 0x01][..]] {
            // pshufd xmm1, xmm0, 0x44 ; pextrd ecx, xmm0, 1
            let text = format!("{:?}", written(code));
            assert!(text.contains("xmm0") && !text.contains("xmm1") && !text.contains("rcx"), "the destination is only written: {text}");
        }
        assert!(format!("{:?}", written(&[0x0F, 0x16, 0xC8])).contains("xmm1"), "movlhps xmm1, xmm0 keeps the low half");
        // sub ecx, ecx = 29 C9
        assert_eq!(written(&[0x29, 0xC9]), MicroExpr::Cast { signed: false, bits: 32, expr: Box::new(MicroExpr::constant(0, 32)) });
    }

    /// The carry spread over a register, `x ? -1 : 0` with no branch, reads the flags alone.
    /// MSVC takes a scratch register for it, and `r9` was the fourth parameter of a function
    /// of one.
    #[test]
    fn a_register_subtracted_from_itself_with_the_carry_is_the_carry() {
        // sbb r9d, r9d ; sbb rcx, rcx
        for (code, held) in [(&[0x45, 0x1B, 0xC9][..], "r9"), (&[0x48, 0x1B, 0xC9][..], "rcx")] {
            let written = lift_one(code).into_iter().find_map(|s| match s {
                MicroStmt::Assign { dst, value } if dst == held => Some(format!("{value:?}")),
                _ => None,
            });
            assert!(written.as_ref().is_some_and(|v| v.contains("setcc:jb") && !v.contains(held)), "reads what it held: {written:?}");
        }
        // sbb ecx, edx ; adc ecx, ecx: these read their registers.
        for (code, read) in [(&[0x1B, 0xCA][..], "rdx"), (&[0x13, 0xC9][..], "rcx")] {
            assert!(format!("{:?}", lift_one(code)).contains(&format!("Var(\"{read}\")")), "{:?}", lift_one(code));
        }
    }

    /// `(int)d` is `cvttsd2si eax`, whose out-of-range answer is `0x80000000`; the
    /// 64-bit one's is not that. The width is in the name.
    #[test]
    fn a_float_to_int_conversion_is_named_at_its_width() {
        let name = |code: &[u8]| match lift_one(code).first() {
            Some(MicroStmt::Assign { value, .. }) => format!("{value:?}"),
            other => panic!("{other:?}"),
        };
        // cvttsd2si eax, xmm0 = F2 0F 2C C0; cvttsd2si rax, xmm0 = F2 48 0F 2C C0
        assert!(name(&[0xF2, 0x0F, 0x2C, 0xC0]).contains("\"__cvttsd2si32\""), "{}", name(&[0xF2, 0x0F, 0x2C, 0xC0]));
        assert!(name(&[0xF2, 0x48, 0x0F, 0x2C, 0xC0]).contains("\"__cvttsd2si\""));
        // vcvttsd2si eax, xmm0 = C5 FB 2C C0: the same conversion.
        assert!(name(&[0xC5, 0xFB, 0x2C, 0xC0]).contains("\"__cvttsd2si32\""));
    }

    /// `imul rsi` (one operand) is `rdx:rax = rax * rsi`, signed: the high half is
    /// `__mulh`. It was left unlifted, and printed `/*imul rsi*/` as a value.
    #[test]
    fn a_one_operand_imul_has_a_signed_high_half() {
        // imul rsi = 48 F7 EE
        let text = format!("{:?}", lift_one(&[0x48, 0xF7, 0xEE]));
        assert!(text.contains("\"__mulh\""), "{text}");
        assert!(!text.contains("Unlifted"), "{text}");
    }

    #[test]
    fn pmovmskb_extracts_a_gpr_mask_from_an_xmm_source() {
        // pmovmskb eax, xmm1  = 66 0F D7 C1
        let stmts = lift_one(&[0x66, 0x0F, 0xD7, 0xC1]);
        assert_eq!(
            stmts[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::intrinsic("__pmovmskb", vec![MicroExpr::var("xmm1")])),
            },
        );
    }

    #[test]
    fn addsd_reads_as_a_scalar_fp_intrinsic_over_both_xmm_operands() {
        // addsd xmm0, xmm1  = F2 0F 58 C1
        let stmts = lift_one(&[0xF2, 0x0F, 0x58, 0xC1]);
        assert_eq!(
            stmts[0],
            MicroStmt::Assign {
                dst: "xmm0".into(),
                value: MicroExpr::intrinsic("__addsd", vec![MicroExpr::var("xmm0"), MicroExpr::var("xmm1")]),
            },
        );
    }

    #[test]
    fn cdqe_sign_extends_the_accumulator() {
        // cdqe = 48 98  ->  rax = (int64_t)(int32_t)rax
        let stmts = lift_one(&[0x48, 0x98]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "rax".into(),
                value: MicroExpr::Cast {
                    signed: true,
                    bits: 64,
                    expr: Box::new(MicroExpr::Cast { signed: true, bits: 32, expr: Box::new(MicroExpr::var("rax")) }),
                },
            }],
        );
    }

    #[test]
    fn btr_and_bts_with_an_immediate_flip_exactly_one_bit() {
        // btr eax, 5 = 0F BA F0 05  ->  rax = rax & ~0x20
        let btr = lift_one(&[0x0F, 0xBA, 0xF0, 0x05]);
        assert_eq!(
            btr[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::binary(BinOp::And, low(32, "rax"), MicroExpr::unary(UnOp::Not, MicroExpr::constant(0x20, 32)))),
            },
        );
        // bts eax, 5 = 0F BA E8 05  ->  rax = rax | 0x20
        let bts = lift_one(&[0x0F, 0xBA, 0xE8, 0x05]);
        assert_eq!(
            bts[0],
            MicroStmt::Assign {
                dst: "rax".into(),
                value: write32(MicroExpr::binary(BinOp::Or, low(32, "rax"), MicroExpr::constant(0x20, 32))),
            },
        );
    }

    #[test]
    fn cmp_writes_flags_as_a_precise_compare() {
        // cmp rcx, 0
        let stmts = lift_one(&[0x48, 0x83, 0xF9, 0x00]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: FLAGS_VAR.into(),
                value: MicroExpr::compare(CmpKind::Cmp, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)),
            }]
        );
    }

    #[test]
    fn js_after_a_narrow_cmp_reads_the_sign_at_that_width() {
        let cast = |signed, e| MicroExpr::Cast { signed, bits: 32, expr: Box::new(e) };
        let flags = MicroExpr::compare(CmpKind::Cmp, cast(false, MicroExpr::var("rdi")), cast(false, MicroExpr::var("rsi")));
        let difference = cast(true, MicroExpr::binary(BinOp::Sub, cast(true, MicroExpr::var("rdi")), cast(true, MicroExpr::var("rsi"))));
        assert_eq!(branch_condition("js", &flags), MicroExpr::binary(BinOp::Slt, difference.clone(), MicroExpr::constant(0, 64)));
        assert_eq!(branch_condition("jns", &flags), MicroExpr::binary(BinOp::Sge, difference, MicroExpr::constant(0, 64)));
    }

    #[test]
        fn je_after_cmp_resolves_to_an_exact_equality() {
        let flags = MicroExpr::compare(CmpKind::Cmp, MicroExpr::var("rcx"), MicroExpr::constant(4, 8));
        let cond = branch_condition("je", &flags);
        assert_eq!(cond, MicroExpr::binary(BinOp::Eq, MicroExpr::var("rcx"), MicroExpr::constant(4, 8)));
    }

    #[test]
    fn je_after_an_intervening_flag_setter_uses_that_setter_not_a_stale_compare() {
        // The correctness property ROADMAP Phase 3 calls out: a flag-setting
        // instruction between `cmp` and `jcc` must invalidate the compare
        // rather than let a stale one render a wrong condition. `add rcx,rdx`
        // now records its *own* result flags (a `Result` compare), so a
        // following `je` decodes from the add's result (`rcx == 0`) — the
        // stale `cmp` can never be what a subsequent branch reads.
        let add_stmts = lift_one(&[0x48, 0x01, 0xD1]); // add rcx, rdx
        assert_eq!(
            add_stmts.last(),
            Some(&MicroStmt::Assign {
                dst: FLAGS_VAR.into(),
                value: MicroExpr::compare(CmpKind::Result, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)),
            })
        );

        let cond = branch_condition("je", &last_flags(&add_stmts));
        assert_eq!(cond, MicroExpr::binary(BinOp::Eq, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)));
    }

    #[test]
    fn dec_then_jne_reconstructs_the_loop_latch_condition() {
        // `dec ecx ; jne` is the canonical loop-counter latch. `dec` keeps its
        // result in ecx and sets ZF from it, so the branch reads `ecx != 0`
        // instead of the old opaque `/*cond(jne)*/`.
        let dec_stmts = lift_one(&[0xFF, 0xC9]); // dec ecx
        let flags = last_flags(&dec_stmts);
        // The counter is `ecx`, so the flags are set from its low 32 bits —
        // not from `rcx`, whose upper half `dec ecx` cleared and never read.
        assert_eq!(flags, MicroExpr::compare(CmpKind::Result, low(32, "rcx"), MicroExpr::constant(0, 32)));
        assert_eq!(branch_condition("jne", &flags), MicroExpr::binary(BinOp::Ne, low(32, "rcx"), MicroExpr::constant(0, 32)));
    }

    #[test]
    fn a_result_flag_magnitude_branch_stays_opaque() {
        // Only the zero flag is a sound function of a stored result; a signed
        // magnitude branch (`jg`) after `sub` needs overflow the result alone
        // does not carry, so it must stay a placeholder, never a wrong guess.
        let flags = MicroExpr::compare(CmpKind::Result, MicroExpr::var("rax"), MicroExpr::constant(0, 64));
        assert_eq!(branch_condition("jg", &flags), MicroExpr::Unknown("cond(jg) after result".into()));
    }

    /// The literal of a `cmp` is as wide as what it is compared with: `cmp di, -1` holds 0xffff,
    /// and 0xfffffffb of `cmp edi, -5` is a negative number to `jl` and none to `jb`.
    #[test]
    fn a_literal_is_compared_at_the_width_of_the_compare() {
        // cmp di, -1
        let word = last_flags(&lift_one(&[0x66, 0x83, 0xFF, 0xFF]));
        assert_eq!(branch_condition("je", &word), MicroExpr::binary(BinOp::Eq, low(16, "rdi"), MicroExpr::constant(0xffff, 16)));
        assert_eq!(branch_condition("jb", &word), MicroExpr::binary(BinOp::Ult, low(16, "rdi"), MicroExpr::constant(0xffff, 16)));
        assert_eq!(branch_condition("jl", &word), MicroExpr::binary(BinOp::Slt, low_signed(16, "rdi"), MicroExpr::constant(-1, 64)));
        // cmp dil, 0xfb
        let byte = last_flags(&lift_one(&[0x40, 0x80, 0xFF, 0xFB]));
        assert_eq!(branch_condition("jg", &byte), MicroExpr::binary(BinOp::Sgt, low_signed(8, "rdi"), MicroExpr::constant(-5, 64)));
        assert_eq!(branch_condition("je", &byte), MicroExpr::binary(BinOp::Eq, low(8, "rdi"), MicroExpr::constant(0xfb, 8)));
        // cmp edi, -5
        let half = last_flags(&lift_one(&[0x83, 0xFF, 0xFB]));
        assert_eq!(branch_condition("jge", &half), MicroExpr::binary(BinOp::Sge, low_signed(32, "rdi"), MicroExpr::constant(-5, 64)));
    }

    #[test]
    fn test_reg_reg_reconstructs_the_full_signed_and_unsigned_jcc_family() {
        // `test rax,rax` is a logical op (OF=CF=0), so every condition is a
        // sign/zero test on rax — the whole family reconstructs, not just je/jne.
        let flags = last_flags(&lift_one(&[0x48, 0x85, 0xC0])); // test rax, rax
        let z = || MicroExpr::constant(0, 64);
        let rax = || MicroExpr::var("rax");
        assert_eq!(branch_condition("jle", &flags), MicroExpr::binary(BinOp::Sle, rax(), z())); // <= 0
        assert_eq!(branch_condition("jl", &flags), MicroExpr::binary(BinOp::Slt, rax(), z())); // < 0
        assert_eq!(branch_condition("jg", &flags), MicroExpr::binary(BinOp::Sgt, rax(), z())); // > 0
        assert_eq!(branch_condition("jge", &flags), MicroExpr::binary(BinOp::Sge, rax(), z())); // >= 0
        assert_eq!(branch_condition("ja", &flags), MicroExpr::binary(BinOp::Ne, rax(), z())); // != 0
        assert_eq!(branch_condition("jbe", &flags), MicroExpr::binary(BinOp::Eq, rax(), z())); // == 0
        assert_eq!(branch_condition("je", &flags), MicroExpr::binary(BinOp::Eq, rax(), z()));
        // CF is provably 0: jae always, jb never.
        assert_eq!(branch_condition("jae", &flags), MicroExpr::constant(1, 8));
        assert_eq!(branch_condition("jb", &flags), MicroExpr::constant(0, 8));
    }

    #[test]
    fn and_that_keeps_its_result_reconstructs_signed_branches_via_logical_result() {
        // `and edx,edx` keeps edx and clears OF/CF, so `jle` after it is `edx<=0`
        // — a LogicalResult, the full family, not the arithmetic je/jne-only.
        let flags = last_flags(&lift_one(&[0x21, 0xD2])); // and edx, edx
        assert_eq!(flags, MicroExpr::compare(CmpKind::LogicalResult, low(32, "rdx"), MicroExpr::constant(0, 32)));
        // `jle` is a **signed** predicate, so it reads the same 32 bits signed.
        // With the zero-extended view it would answer the unsigned question and
        // never be true for a negative `edx` — measured against the CPU.
        assert_eq!(
            branch_condition("jle", &flags),
            MicroExpr::binary(BinOp::Sle, low_signed(32, "rdx"), MicroExpr::constant(0, 64))
        );
    }

    #[test]
    fn js_jns_reconstruct_after_an_arithmetic_result() {
        // SF is the sign bit of the stored result, so `js`/`jns` recover even
        // after `sub`/`add` (the magnitude branches, needing overflow, do not).
        let flags = last_flags(&lift_one(&[0x48, 0x01, 0xD1])); // add rcx, rdx
        assert_eq!(branch_condition("js", &flags), MicroExpr::binary(BinOp::Slt, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)));
        assert_eq!(branch_condition("jns", &flags), MicroExpr::binary(BinOp::Sge, MicroExpr::var("rcx"), MicroExpr::constant(0, 64)));
        // A magnitude branch still stays opaque (needs the real overflow flag).
        assert_eq!(branch_condition("jl", &flags), MicroExpr::Unknown("cond(jl) after result".into()));
    }

    #[test]
    fn an_eight_bit_result_destination_compares_the_byte_and_not_the_register() {
        // This asserted `OpaqueFlags` while a byte operand was read by widening
        // it to the whole register: `rcx == 0` genuinely did not mean
        // `cl == 0`. `read_operand` returns the byte now, so the flags are a
        // function of exactly the byte the instruction wrote, and refusing had
        // become a lost condition rather than a soundness guard — `and $1, %cl;
        // cmove` is how `-Os` compiles `(a & 1) ? b : c`, and the `cmove` had
        // no condition at all.
        let flags = last_flags(&lift_one(&[0xFE, 0xC9])); // dec cl
        assert_eq!(
            flags,
            MicroExpr::compare(CmpKind::Result, low(8, "rcx"), MicroExpr::constant(0, 8))
        );
        // …and the sign branch reads bit 7 of that byte, not bit 63 of `rcx`.
        assert_eq!(
            branch_condition("js", &flags),
            MicroExpr::binary(BinOp::Slt, low_signed(8, "rcx"), MicroExpr::constant(0, 8))
        );
        // A **memory** destination keeps what it held under a name of its own, and
        // the flags are of that: re-reading the address would be a load of the
        // value just stored.
        let dec_mem = lift_one(&[0xFE, 0x09]); // dec byte ptr [rcx]
        assert!(matches!(&dec_mem[0], MicroStmt::Assign { dst, value: MicroExpr::Load { bits: 8, .. } } if dst == OLD_MEMORY_VAR), "{dec_mem:?}");
        assert_eq!(
            dec_mem[1],
            MicroStmt::Assign {
                dst: FLAGS_VAR.into(),
                value: MicroExpr::intrinsic(flags::DEC_FLAGS, vec![low(8, OLD_MEMORY_VAR)]),
            }
        );
        assert!(matches!(dec_mem.last(), Some(MicroStmt::Store { bits: 8, .. })), "{dec_mem:?}");
    }

    #[test]
    fn lea_takes_the_address_not_the_value() {
        // lea rax, [rcx+8]
        let stmts = lift_one(&[0x48, 0x8D, 0x41, 0x08]);
        assert_eq!(
            stmts,
            vec![MicroStmt::Assign {
                dst: "rax".into(),
                value: MicroExpr::AddrOf(Box::new(MicroExpr::binary(
                    BinOp::Add,
                    MicroExpr::var("rcx"),
                    MicroExpr::constant(8, 64)
                ))),
            }]
        );
        // lea rax, [rcx]: a copy of the register, not where it is kept.
        assert_eq!(lift_one(&[0x48, 0x8D, 0x01]), vec![MicroStmt::Assign { dst: "rax".into(), value: MicroExpr::var("rcx") }]);
    }

    #[test]
    fn ret_returns_rax() {
        let stmts = lift_one(&[0xC3]);
        assert_eq!(stmts, vec![MicroStmt::Return(Some(MicroExpr::var("rax")))]);
    }

    #[test]
    fn call_clobbers_volatile_regs_but_not_rax_which_gets_the_real_result() {
        // call +5 (direct near call)
        let stmts = lift_one(&[0xE8, 0x00, 0x00, 0x00, 0x00]);
        let Some(MicroStmt::Call { ret, .. }) = stmts.first() else { panic!("expected a Call stmt") };
        assert_eq!(ret.as_deref(), Some("rax"));
        // rcx is Win64-volatile and must be invalidated, not left stale.
        assert!(stmts.iter().any(|s| matches!(
            s,
            MicroStmt::Assign { dst, value: MicroExpr::Unknown(_) } if dst == "rcx"
        )));
    }

    /// A call clobbers the vector registers too, and which ones is the ABI's
    /// answer, not one shared list.
    ///
    /// Left out, a value in `xmm0` survived a call in the model that the
    /// hardware had already overwritten with the callee's result — the same
    /// unsoundness the GPR clobber list exists to prevent, in the register file
    /// the list never covered.
    #[test]
    fn a_call_invalidates_the_vector_registers_its_abi_says_it_may_destroy() {
        let clobbered = |abi: &str| -> Vec<String> {
            lift_one_abi(&[0xE8, 0x00, 0x00, 0x00, 0x00], abi)
                .iter()
                .filter_map(|s| match s {
                    MicroStmt::Assign { dst, value: MicroExpr::Unknown(_) } if dst.starts_with("xmm") => Some(dst.clone()),
                    _ => None,
                })
                .collect()
        };
        let win = clobbered("win64");
        assert!(win.contains(&"xmm0".to_string()) && win.contains(&"xmm5".to_string()));
        // xmm6-xmm15 are callee-saved on Win64 — invalidating them would throw
        // away values a call genuinely preserves.
        assert!(!win.contains(&"xmm6".to_string()), "Win64 preserves xmm6: {win:?}");
        // System V saves none of them.
        let sysv = clobbered("sysv");
        assert!(sysv.contains(&"xmm6".to_string()) && sysv.contains(&"xmm15".to_string()), "{sysv:?}");
    }

    fn lift_one_abi(bytes: &[u8], abi: &str) -> Vec<MicroStmt> {
        let arch = X64::new();
        let insns = arch.decode_stream(bytes, Va(0x1000), 4);
        arch.lift(&insns[0], abi)
    }

    fn call_arg_regs(stmts: &[MicroStmt]) -> Vec<String> {
        let Some(MicroStmt::Call { args, .. }) = stmts.iter().find(|s| matches!(s, MicroStmt::Call { .. })) else {
            panic!("expected a Call stmt in {stmts:?}");
        };
        args.iter()
            .map(|a| match a {
                MicroExpr::Var(n) => n.clone(),
                other => panic!("a call arg should be a register var, got {other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_system_v_call_forwards_the_sysv_argument_registers_not_the_win64_ones() {
        // call +5, lowered under the ELF/System V ABI.
        let stmts = lift_one_abi(&[0xE8, 0x00, 0x00, 0x00, 0x00], "sysv");
        assert_eq!(
            call_arg_regs(&stmts),
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "System V passes six integer args starting at rdi, not the Win64 rcx,rdx,r8,r9",
        );
    }

    #[test]
    fn a_system_v_call_invalidates_rsi_and_rdi_which_win64_would_wrongly_preserve() {
        // The soundness half of ABI-aware lifting: rsi/rdi are caller-saved on
        // System V (clobbered by any call) but callee-saved on Win64. Lowering an
        // ELF call with the Win64 clobber set would let a later read reuse a
        // pre-call rsi/rdi value that the callee is free to have destroyed.
        let call = &[0xE8, 0x00, 0x00, 0x00, 0x00];
        let clobbered = |stmts: &[MicroStmt], reg: &str| {
            stmts.iter().any(|s| matches!(
                s,
                MicroStmt::Assign { dst, value: MicroExpr::Unknown(_) } if dst == reg
            ))
        };

        let sysv = lift_one_abi(call, "sysv");
        assert!(clobbered(&sysv, "rsi"), "rsi is caller-saved on System V");
        assert!(clobbered(&sysv, "rdi"), "rdi is caller-saved on System V");

        let win64 = lift_one_abi(call, "win64");
        assert!(!clobbered(&win64, "rsi"), "rsi is callee-saved on Win64 — must survive the call");
        assert!(!clobbered(&win64, "rdi"), "rdi is callee-saved on Win64 — must survive the call");
    }

    #[test]
    fn an_unknown_abi_falls_back_to_the_native_win64_convention() {
        // A source whose abi_name the arch does not recognize must not crash or
        // drop calls — it gets the arch's first/native convention.
        let stmts = lift_one_abi(&[0xE8, 0x00, 0x00, 0x00, 0x00], "made-up");
        assert_eq!(call_arg_regs(&stmts), ["rcx", "rdx", "r8", "r9"]);
    }

    fn lift_tail_one(bytes: &[u8]) -> Vec<MicroStmt> {
        let arch = X64::new();
        let insns = arch.decode_stream(bytes, Va(0x1000), 4);
        arch.lift_tail_call(&insns[0], "win64")
    }

    #[test]
    fn a_plain_jmp_lifts_to_nothing_but_a_tail_jmp_lifts_to_call_plus_return() {
        // jmp +0 — as an intra-function branch it carries no dataflow (the CFG
        // edge is the whole story); as a *tail call* it is `return f(...)`.
        let branch = &[0xE9, 0x00, 0x00, 0x00, 0x00];
        assert!(lift_one(branch).is_empty());

        let stmts = lift_tail_one(branch);
        assert_eq!(stmts.len(), 2, "call + return, nothing else: {stmts:?}");
        let MicroStmt::Call { target, args, ret } = &stmts[0] else {
            panic!("expected a Call stmt, got {stmts:?}")
        };
        assert_eq!(*target, CallTarget::Direct { va: Va(0x1005) });
        assert_eq!(args.len(), 4, "the Win64 integer arg registers, in order");
        assert_eq!(ret.as_deref(), Some("rax"));
        assert_eq!(stmts[1], MicroStmt::Return(Some(MicroExpr::var("rax"))));
    }

    #[test]
    fn an_import_thunk_tail_jmp_calls_through_the_iat_slot() {
        // jmp qword ptr [rip+0] -> the IAT slot at 0x1006 is the callee
        // *pointer*, so the call target is a load from it, not the slot value.
        let stmts = lift_tail_one(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        let MicroStmt::Call { target, .. } = &stmts[0] else {
            panic!("expected a Call stmt, got {stmts:?}")
        };
        assert_eq!(
            *target,
            CallTarget::Indirect(Box::new(MicroExpr::load(MicroExpr::constant(0x1006, 64), 64, false)))
        );
        assert_eq!(stmts[1], MicroStmt::Return(Some(MicroExpr::var("rax"))));
    }

    /// The i386 PIC PC-thunk idiom. `call __x86.get_pc_thunk.bx` loads the
    /// return address (the VA *after* the call) into `ebx`, not into the ABI
    /// return register the generic call lift would assume — so it must lower to
    /// a single `rbx = <next VA>` and emit no `eax`/`rax` def.
    ///
    /// The register is spelled `rbx`, not `ebx`: def-use records every GPR under
    /// its canonical full-width name (`reg_name` -> `full_register`), so a def
    /// spelled `ebx` would not connect to the `add ebx, off` read that follows.
    fn thunk(callee: &str) -> Option<Vec<MicroStmt>> {
        // A one-byte body is enough: `lift_named_call` reads only `va` and `len`.
        let arch = X64::x86();
        let insns = arch.decode_stream(&[0x90], Va(0x1000), 1);
        arch.lift_named_call(&insns[0], "sysv", callee)
    }

    #[test]
    fn a_pic_pc_thunk_defines_its_suffix_register_with_the_return_address() {
        // `nop` at 0x1000, len 1 -> the return address the thunk reads is 0x1001.
        assert_eq!(
            thunk("__x86.get_pc_thunk.bx"),
            Some(vec![MicroStmt::Assign {
                dst: "rbx".into(),
                value: MicroExpr::constant(0x1001, 32),
            }])
        );
        // Every suffix maps to its canonical full-width GPR name, and the older
        // `__i686.` spelling is the same idiom.
        for (callee, reg) in [
            ("__x86.get_pc_thunk.ax", "rax"),
            ("__x86.get_pc_thunk.cx", "rcx"),
            ("__x86.get_pc_thunk.dx", "rdx"),
            ("__x86.get_pc_thunk.si", "rsi"),
            ("__x86.get_pc_thunk.di", "rdi"),
            ("__x86.get_pc_thunk.bp", "rbp"),
            ("__i686.get_pc_thunk.cx", "rcx"),
        ] {
            assert_eq!(
                thunk(callee),
                Some(vec![MicroStmt::Assign { dst: reg.into(), value: MicroExpr::constant(0x1001, 32) }]),
                "{callee} should define {reg}"
            );
        }
    }

    #[test]
    fn a_non_thunk_name_falls_back_to_the_generic_call_lift() {
        // Anything that is not a get_pc_thunk returns `None` so the core uses the
        // ordinary call lowering — including a lookalike with an unknown suffix.
        assert_eq!(thunk("memcpy"), None);
        assert_eq!(thunk("__x86.get_pc_thunk"), None);
        assert_eq!(thunk("__x86.get_pc_thunk.zz"), None);
        assert_eq!(thunk("kernel32!GetProcAddress"), None);
    }
}

