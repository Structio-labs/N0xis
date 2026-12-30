// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! `X64` — the x86-64 implementation of [`Arch`], backed by `iced-x86`.
//!
//! Everything x64-specific lives in this file: the register table, the Win64
//! calling convention, the flow-control mapping. Nothing here touches the OS or
//! a memory source — bytes in, structure out.

use iced_x86::{
    Decoder, DecoderError, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use n0xis_contracts::{Reg, Va};

use crate::frame::FrameInfo;
use crate::insn::{DecodeError, DecodedInsn, InsnKind};
use crate::switch::{IndexBound, IndexTable, Label, Leaves, SwitchDispatch, SwitchKind, Widened};
use crate::{Arch, CallConv, LandingPad, MemEffect, RegAccess, RegDesc, RegisterFile, UnliftedReads};

/// Interned register ids for x86-64. Passes refer to registers *only* through
/// these ids resolved against the [`RegisterFile`] — never by name literal.
pub mod x64reg {
    use n0xis_contracts::Reg;
    pub const RAX: Reg = Reg(0);
    pub const RCX: Reg = Reg(1);
    pub const RDX: Reg = Reg(2);
    pub const RBX: Reg = Reg(3);
    pub const RSP: Reg = Reg(4);
    pub const RBP: Reg = Reg(5);
    pub const RSI: Reg = Reg(6);
    pub const RDI: Reg = Reg(7);
    pub const R8: Reg = Reg(8);
    pub const R9: Reg = Reg(9);
    pub const R10: Reg = Reg(10);
    pub const R11: Reg = Reg(11);
    pub const R12: Reg = Reg(12);
    pub const R13: Reg = Reg(13);
    pub const R14: Reg = Reg(14);
    pub const R15: Reg = Reg(15);
}

static X64_REGS: &[RegDesc] = &[
    RegDesc { id: x64reg::RAX, name: "rax", size_bits: 64 },
    RegDesc { id: x64reg::RCX, name: "rcx", size_bits: 64 },
    RegDesc { id: x64reg::RDX, name: "rdx", size_bits: 64 },
    RegDesc { id: x64reg::RBX, name: "rbx", size_bits: 64 },
    RegDesc { id: x64reg::RSP, name: "rsp", size_bits: 64 },
    RegDesc { id: x64reg::RBP, name: "rbp", size_bits: 64 },
    RegDesc { id: x64reg::RSI, name: "rsi", size_bits: 64 },
    RegDesc { id: x64reg::RDI, name: "rdi", size_bits: 64 },
    RegDesc { id: x64reg::R8, name: "r8", size_bits: 64 },
    RegDesc { id: x64reg::R9, name: "r9", size_bits: 64 },
    RegDesc { id: x64reg::R10, name: "r10", size_bits: 64 },
    RegDesc { id: x64reg::R11, name: "r11", size_bits: 64 },
    RegDesc { id: x64reg::R12, name: "r12", size_bits: 64 },
    RegDesc { id: x64reg::R13, name: "r13", size_bits: 64 },
    RegDesc { id: x64reg::R14, name: "r14", size_bits: 64 },
    RegDesc { id: x64reg::R15, name: "r15", size_bits: 64 },
];

// Win64 argument/return/volatile registers — the ABI fact that must never be
// baked into a pass. Signature recovery (Phase 4) reads it from here.
static WIN64_INT_ARGS: &[Reg] = &[x64reg::RCX, x64reg::RDX, x64reg::R8, x64reg::R9];
static WIN64_VOLATILE: &[Reg] = &[
    x64reg::RAX, x64reg::RCX, x64reg::RDX, x64reg::R8, x64reg::R9, x64reg::R10, x64reg::R11,
];
/// Win64 caller-saved vector registers: `xmm0`–`xmm5`. `xmm6`–`xmm15` are
/// callee-saved on this ABI (and only on this one) — an epilogue that restores
/// them is not a clobber, and listing them here would invalidate values a call
/// genuinely preserves.
static WIN64_VOLATILE_XMM: &[&str] = &["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"];
/// Win64 passes the first **four** arguments in registers, and a floating-point
/// one takes the vector register at its own position: `f(int, double)` uses
/// `rcx` and `xmm1`, leaving `xmm0` untouched.
static WIN64_FLOAT_ARGS: &[&str] = &["xmm0", "xmm1", "xmm2", "xmm3"];
static WIN64_CC: CallConv = CallConv {
    name: "win64",
    int_args: WIN64_INT_ARGS,
    ret: x64reg::RAX,
    volatile: WIN64_VOLATILE,
    ret_float: Some("xmm0"),
    volatile_float: WIN64_VOLATILE_XMM,
    ret_float_second: Some("xmm1"),
    float_args: WIN64_FLOAT_ARGS,
    float_args_share_position: true,
    landing_pad: Some(LandingPad { object: x64reg::RAX, selector: x64reg::RDX }),
};

// System V AMD64 (Linux/macOS ELF) argument/return/volatile registers — the
// *other* x86-64 ABI. Integer args come in a different, six-register order, so
// a pass that assumed Win64 recovered the wrong parameters on an ELF target.
// Signature recovery selects between these by the source's declared ABI.
static SYSV_INT_ARGS: &[Reg] = &[x64reg::RDI, x64reg::RSI, x64reg::RDX, x64reg::RCX, x64reg::R8, x64reg::R9];
static SYSV_VOLATILE: &[Reg] = &[
    x64reg::RAX, x64reg::RCX, x64reg::RDX, x64reg::RSI, x64reg::RDI, x64reg::R8, x64reg::R9, x64reg::R10, x64reg::R11,
];
/// System V has **no** callee-saved vector registers: all sixteen are
/// caller-saved. The set differs from Win64's, which is why it is per-convention
/// data and not one shared list.
static SYSV_VOLATILE_XMM: &[&str] = &[
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12",
    "xmm13", "xmm14", "xmm15",
];
/// System V passes the first **eight** floating-point arguments in `xmm0`–`xmm7`,
/// counted independently of the six integer registers: `f(int, double)` uses
/// `rdi` and `xmm0`.
static SYSV_FLOAT_ARGS: &[&str] = &["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"];
static SYSV_CC: CallConv = CallConv {
    name: "sysv",
    int_args: SYSV_INT_ARGS,
    ret: x64reg::RAX,
    volatile: SYSV_VOLATILE,
    ret_float: Some("xmm0"),
    volatile_float: SYSV_VOLATILE_XMM,
    ret_float_second: Some("xmm1"),
    float_args: SYSV_FLOAT_ARGS,
    float_args_share_position: false,
    landing_pad: Some(LandingPad { object: x64reg::RAX, selector: x64reg::RDX }),
};

/// Both x86-64 calling conventions, Win64 first. `calling_conventions()[0]`
/// stays Win64 (the lift's default), and signature recovery picks the entry
/// whose `name` matches the target's ABI (`MemorySource::abi_name`).
static X64_CCS: &[CallConv] = &[WIN64_CC, SYSV_CC];

/// What an x86-64 `syscall` leaves changed when control comes back: the result
/// (`rax`, under the Linux and the Windows kernel ABI alike), and the two
/// registers the instruction itself overwrites — `rcx` with the return address,
/// `r11` with RFLAGS. See [`X64::access`].
static SYSCALL_WRITES: &[Reg] = &[x64reg::RAX, x64reg::RCX, x64reg::R11];

// 32-bit i386 **cdecl**: all integer arguments are pushed on the stack (no
// argument *registers*), the result comes back in `eax`, and `eax`/`ecx`/`edx`
// are caller-saved. With an empty `int_args`, register-based argument recovery
// correctly finds zero args on a 32-bit target — the real args live in stack
// slots (`[esp+4]`, `[esp+8]`, …), whose recovery is a follow-on; conservative
// and sound, never a wrong register guess. (`stdcall`/`fastcall` differ only in
// who cleans the stack / two register args — added when arg recovery grows a
// stack model.)
static CDECL_INT_ARGS: &[Reg] = &[];
static CDECL_VOLATILE: &[Reg] = &[x64reg::RAX, x64reg::RCX, x64reg::RDX];
/// i386 caller-saved vector registers. The **return** is `None`: 32-bit cdecl
/// hands a `float`/`double` back on the x87 stack (`st0`), which this lift does
/// not model at all — claiming `xmm0` here would be a wrong answer dressed as a
/// right one.
static CDECL_VOLATILE_XMM: &[&str] = &["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"];
static CDECL_CC: CallConv = CallConv {
    name: "cdecl",
    int_args: CDECL_INT_ARGS,
    ret: x64reg::RAX,
    volatile: CDECL_VOLATILE,
    ret_float: None,
    volatile_float: CDECL_VOLATILE_XMM,
    ret_float_second: None,
    // i386 passes every argument on the stack, floating-point included. Not
    // "unmodelled" — the ABI genuinely has no floating-point argument
    // register, and listing one would invent parameters out of scratch use.
    float_args: &[],
    float_args_share_position: false,
    landing_pad: Some(LandingPad { object: x64reg::RAX, selector: x64reg::RDX }),
};
static X86_CCS: &[CallConv] = &[CDECL_CC];

/// The x86 architecture (64-bit by default; 32-bit i386 via [`X64::x86`]). The
/// instruction *semantics* are shared — the same iced mnemonics lift identically
/// — so a single implementation serves both, parameterized by decoder
/// `bitness`. What 32-bit changes: the decoder reads 32-bit forms (e.g. `A1 mov
/// moffs` takes a 4-byte address, not 8, the very desync that made a PE32
/// decoded as x64 produce garbage), pointers are 4 bytes, and the calling
/// convention is stack-based cdecl rather than the Win64 register ABI.
#[derive(Clone, Copy, Debug)]
pub struct X64 {
    regfile: RegisterFile,
    bitness: u32,
}

impl X64 {
    pub const fn new() -> Self {
        X64 {
            regfile: RegisterFile::new(X64_REGS),
            bitness: 64,
        }
    }

    /// The rip-relative address a `lea` puts into `reg`, if that `lea` is the
    /// **most recent writer** of `reg` in `prefix`. Any other writer stops the
    /// search: the value in the register then came from somewhere this does not
    /// model, and a table address is not something to guess at.
    fn table_defined_before(&self, prefix: &[DecodedInsn], reg: &str) -> Option<Va> {
        let (_, ins) = self.last_writer(prefix, reg)?;
        (ins.mnemonic() == Mnemonic::Lea && ins.is_ip_rel_memory_operand()).then(|| Va(ins.ip_rel_memory_address()))
    }

    /// The instruction in `prefix` that last wrote `reg` (a full-width name), and
    /// where it is. Any write counts, the implicit ones too (`cdq` writes `rdx`), as
    /// a register holds what its most recent writer left whichever operand that was.
    fn last_writer(&self, prefix: &[DecodedInsn], reg: &str) -> Option<(usize, Instruction)> {
        let mut factory = InstructionInfoFactory::new();
        prefix.iter().enumerate().rev().find_map(|(i, di)| {
            let ins = decode_raw(di, self.bitness)?;
            writes(&mut factory, &ins, reg).then_some((i, ins))
        })
    }

    /// The dispatch of a `jmp` through `jump` whose entries are offsets from a
    /// label rather than from the table ([`SwitchDispatch::label`]):
    ///
    /// ```text
    /// lea  rT, [rip+table]          ; either order of the two `lea`s
    /// mov  eJ, dword [rT + rI*4]    ; or `movsxd rJ, …`
    /// lea  rB, [rip+label]
    /// add  rJ, rB
    /// jmp  rJ
    /// ```
    ///
    /// or, with the label itself in the register the table is read through, and
    /// the table a displacement past it (MSVC's, the label being the image base):
    ///
    /// ```text
    /// lea  rB, [rip+label]
    /// mov  eJ, dword [rB + rI*4 + table-label]
    /// add  rJ, rB                   ; or `add rB, rJ`, and `jmp rB`
    /// jmp  rJ
    /// ```
    ///
    /// Recognised by the registers, not by position: the last writer of the
    /// jump's register is a full-width `add` of two registers, and the writer of
    /// one of them before it a 32-bit load through a base register. Where that
    /// base is the other register of the `add` and the load has no displacement,
    /// the entries are the table's own offsets, the form [`Arch::detect_switch`]
    /// reads otherwise, and `None` is returned.
    ///
    /// Each address is the `lea` that last wrote its register before the
    /// instruction that reads it, and `None` where that writer is not one: the
    /// dispatch is then recognised and its cases are not known, which is better
    /// than the nearest `lea` of any register. [`Arch::detect_switch_with_context`]
    /// runs this again over all the code it is given, for a `lea` a loop hoisted
    /// out of the block.
    ///
    /// x86-64 only: the `add` must be 64 bits wide, as a 32-bit one clears the
    /// upper half of the sum. The i386 form of this shape is not recognised here.
    fn label_form(&self, before: &[DecodedInsn], at: Va, jump: &str) -> Option<SwitchDispatch> {
        let (add_at, add) = self.last_writer(before, jump)?;
        if add.mnemonic() != Mnemonic::Add || add.op0_kind() != OpKind::Register || add.op1_kind() != OpKind::Register {
            return None;
        }
        // `add edx, r10d` would clear the upper half of the sum: not a label added.
        if add.op0_register().size() != 8 || add.op1_register().size() != 8 || reg_name(add.op0_register()) != jump {
            return None;
        }
        // The entry is in the register added to, or in the one added.
        let other = reg_name(add.op1_register());
        self.label_form_of(before, at, add_at, jump, &other).or_else(|| self.label_form_of(before, at, add_at, &other, jump))
    }

    /// [`Self::label_form`] with the entry in `entry_reg` and the label in
    /// `label_reg` where the `add` at `add_at` adds them.
    fn label_form_of(&self, before: &[DecodedInsn], at: Va, add_at: usize, entry_reg: &str, label_reg: &str) -> Option<SwitchDispatch> {
        let (load_at, load) = self.last_writer(&before[..add_at], entry_reg)?;
        let widened = match (load.mnemonic(), load.op0_register().size()) {
            (Mnemonic::Movsxd, 8) => Widened::Signed,
            (Mnemonic::Mov, 4) => Widened::Unsigned,
            _ => return None,
        };
        if load.op1_kind() != OpKind::Memory
            || load.memory_size().size() != 4
            || load.memory_base() == Register::None
            || load.memory_base() == Register::RIP
            || load.memory_index() == Register::None
            || segment_relative(&load)
        {
            return None;
        }
        let table_reg = reg_name(load.memory_base());
        if table_reg == label_reg && load.memory_displacement64() == 0 {
            return None;
        }
        // An entry is 4 bytes, so a table read with any other step is not one
        // this can read: recognised, and left without a table.
        let scale = load.memory_index_scale();
        let table = (scale == SwitchKind::RegRel32.entry_size(8))
            .then(|| self.table_defined_before(&before[..load_at], &table_reg))
            .flatten()
            .map(|t| Va(t.0.wrapping_add(load.memory_displacement64())));
        let index = reg_name(load.memory_index());
        let (through, index) = match self.index_table_before(&before[..load_at], &index, &table_reg) {
            Some((through, first)) => (Some(through), first),
            None => (None, index),
        };
        Some(SwitchDispatch {
            at,
            kind: SwitchKind::RegRel32,
            table,
            index_reg: Some(index),
            scale,
            bound: None,
            // The hoisted search runs only where nothing here wrote the register:
            // a writer that is not the `lea` is an answer, and it is "not known".
            base_reg: self.last_writer(&before[..load_at], &table_reg).is_none().then_some(table_reg),
            label: Some(Label { at: self.table_defined_before(&before[..add_at], label_reg), reg: label_reg.to_string(), widened }),
            through,
            scaled_at: None,
        })
    }

    /// The register whose value an instruction multiplies by 4 into the offset a table
    /// is read at, and where that instruction is ([`SwitchDispatch::scaled_at`]). One of
    /// `one` and `two`, which the read adds, was last set to `table`'s address and the
    /// other by the multiplication; anything else is no answer.
    fn offset_before(&self, before: &[DecodedInsn], table: Va, one: &str, two: &str) -> Option<(String, Va)> {
        let offset = match (self.table_defined_before(before, one) == Some(table), self.table_defined_before(before, two) == Some(table)) {
            (true, false) => two,
            (false, true) => one,
            _ => return None,
        };
        let (at, ins) = self.last_writer(before, offset)?;
        let index = match ins.mnemonic() {
            Mnemonic::Lea if ins.memory_base() == Register::None && ins.memory_index_scale() == 4 && ins.memory_displacement64() == 0 => ins.memory_index(),
            Mnemonic::Shl if ins.op1_kind() == OpKind::Immediate8 && ins.immediate8() == 2 => ins.op0_register(),
            _ => return None,
        };
        (index.size() == 8).then(|| (reg_name(index), before[at].va))
    }

    /// The table of small indexes `index` was read from, and the register it was
    /// read with, where the code before the load of a table's entry is one
    /// ([`SwitchDispatch::through`]): `movzx eax, byte [rB+rI+bytes-label]`,
    /// through the same `rB` the entry is loaded through, with no jump between
    /// the two.
    ///
    /// The same register, because a byte read through any other is data the
    /// program indexes by (an opcode it fetches), and not a table of the
    /// `switch`; and no jump, because one between them is a guard of the byte
    /// itself, and the byte is then the index. Either operand may be `rB`: with
    /// no scale an encoder is free to swap them, and MSVC does.
    fn index_table_before(&self, before: &[DecodedInsn], index: &str, base: &str) -> Option<(IndexTable, String)> {
        let (at, load) = self.last_writer(before, index)?;
        let entry_size = load.memory_size().size();
        if load.mnemonic() != Mnemonic::Movzx || load.op1_kind() != OpKind::Memory || !matches!(entry_size, 1 | 2) || segment_relative(&load) {
            return None;
        }
        let (one, two) = (load.memory_base(), load.memory_index());
        if one == Register::None || one == Register::RIP || two == Register::None || load.memory_index_scale() as usize != entry_size {
            return None;
        }
        let first = match (reg_name(one) == base, reg_name(two) == base && entry_size == 1) {
            (true, false) => reg_name(two),
            (false, true) => reg_name(one),
            _ => return None,
        };
        if before[at..].iter().any(|i| matches!(i.kind, InsnKind::Jump | InsnKind::CondJump | InsnKind::Ret | InsnKind::Int | InsnKind::Call)) {
            return None;
        }
        let table = Va(self.table_defined_before(&before[..at], base)?.0.wrapping_add(load.memory_displacement64()));
        Some((IndexTable { at: before[at].va, table, entry_size: entry_size as u8 }, first))
    }

    /// 32-bit (i386) mode — same register file and lift, decoder at 32-bit
    /// bitness. Selected by the frontend for a PE32 image.
    pub const fn x86() -> Self {
        X64 {
            regfile: RegisterFile::new(X64_REGS),
            bitness: 32,
        }
    }

    /// Decoder bitness (32 or 64).
    pub fn bitness(&self) -> u32 {
        self.bitness
    }
}

impl Default for X64 {
    fn default() -> Self {
        X64::new()
    }
}

/// Whether `ins` writes any part of `reg` (a full-width name), by an operand or not.
fn writes(factory: &mut InstructionInfoFactory, ins: &Instruction, reg: &str) -> bool {
    factory.info(ins).used_registers().iter().any(|u| {
        matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && reg_name(u.register()) == reg
    })
}

/// Full-width, lowercased register name (`eax`/`al` → `rax`). Empty for
/// `Register::None` so callers can skip it.
fn reg_name(r: Register) -> String {
    if r == Register::None {
        return String::new();
    }
    in_lower_case(&r.full_register())
}

/// The decoder's own name of a register or a mnemonic, as the tool writes them. It is asked
/// for with every instruction, so in the one string it is returned in.
pub(crate) fn in_lower_case(name: &dyn std::fmt::Debug) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(8);
    let _ = write!(out, "{name:?}");
    out.make_ascii_lowercase();
    out
}

/// The **vector** registers under the name the rest of the tool uses.
///
/// [`normalize_reg_x64`] folds `xmm0`/`ymm0`/`zmm0` onto one identity so a
/// write through any view is seen to destroy the others — and it picks the
/// widest spelling, `zmm0`, as that identity. Nothing else in the tool spells
/// it that way: the ABI's volatile lists, `function summary`'s clobbers,
/// `ir value-set`'s keys, the pseudocode and every disassembly line all say
/// `xmm0`, so `ir build` alone answered `"reads":["zmm0"]` next to its own
/// `"text":"addsd xmm0,xmm0"`.
///
/// Naming the whole physical register rather than the width one instruction
/// touched is the established rule here, not a new compromise: `mov al,1`
/// has always recorded a write to `rax`. This only settles *which* of the
/// three names that one register goes by, and the width actually written is
/// on the same object, in `text`.
static X64_DISPLAY_REGS: &[(&str, &str)] = &[
    ("zmm0", "xmm0"),
    ("zmm1", "xmm1"),
    ("zmm2", "xmm2"),
    ("zmm3", "xmm3"),
    ("zmm4", "xmm4"),
    ("zmm5", "xmm5"),
    ("zmm6", "xmm6"),
    ("zmm7", "xmm7"),
    ("zmm8", "xmm8"),
    ("zmm9", "xmm9"),
    ("zmm10", "xmm10"),
    ("zmm11", "xmm11"),
    ("zmm12", "xmm12"),
    ("zmm13", "xmm13"),
    ("zmm14", "xmm14"),
    ("zmm15", "xmm15"),
    ("zmm16", "xmm16"),
    ("zmm17", "xmm17"),
    ("zmm18", "xmm18"),
    ("zmm19", "xmm19"),
    ("zmm20", "xmm20"),
    ("zmm21", "xmm21"),
    ("zmm22", "xmm22"),
    ("zmm23", "xmm23"),
    ("zmm24", "xmm24"),
    ("zmm25", "xmm25"),
    ("zmm26", "xmm26"),
    ("zmm27", "xmm27"),
    ("zmm28", "xmm28"),
    ("zmm29", "xmm29"),
    ("zmm30", "xmm30"),
    ("zmm31", "xmm31"),
];

/// What **i386** calls the registers whose canonical name is a 64-bit
/// spelling — the vector rows above, plus the general-purpose ones.
///
/// The canonical identity is deliberately the 64-bit name — one token for
/// `al`/`ax`/`eax`/`rax` keeps every join honest — but it must not reach the
/// output of a 32-bit analysis, where no such register exists. `r8`–`r15` are
/// absent on purpose: they cannot occur in a 32-bit decode, so there is
/// nothing to translate and nothing to invent.
static X86_DISPLAY_REGS: &[(&str, &str)] = &[
    ("rax", "eax"),
    ("rbx", "ebx"),
    ("rcx", "ecx"),
    ("rdx", "edx"),
    ("rsi", "esi"),
    ("rdi", "edi"),
    ("rbp", "ebp"),
    ("rsp", "esp"),
    ("rip", "eip"),
    ("zmm0", "xmm0"),
    ("zmm1", "xmm1"),
    ("zmm2", "xmm2"),
    ("zmm3", "xmm3"),
    ("zmm4", "xmm4"),
    ("zmm5", "xmm5"),
    ("zmm6", "xmm6"),
    ("zmm7", "xmm7"),
    ("zmm8", "xmm8"),
    ("zmm9", "xmm9"),
    ("zmm10", "xmm10"),
    ("zmm11", "xmm11"),
    ("zmm12", "xmm12"),
    ("zmm13", "xmm13"),
    ("zmm14", "xmm14"),
    ("zmm15", "xmm15"),
    ("zmm16", "xmm16"),
    ("zmm17", "xmm17"),
    ("zmm18", "xmm18"),
    ("zmm19", "xmm19"),
    ("zmm20", "xmm20"),
    ("zmm21", "xmm21"),
    ("zmm22", "xmm22"),
    ("zmm23", "xmm23"),
    ("zmm24", "xmm24"),
    ("zmm25", "xmm25"),
    ("zmm26", "xmm26"),
    ("zmm27", "xmm27"),
    ("zmm28", "xmm28"),
    ("zmm29", "xmm29"),
    ("zmm30", "xmm30"),
    ("zmm31", "xmm31"),
];

/// Fold an x64 sub-register onto its 64-bit parent so callers can query by any
/// width. Mirrors the naming `reg_name` produces (iced's `full_register`), but
/// works from a string since a query register never comes from a decode.
fn normalize_reg_x64(reg: &str) -> String {
    let r = reg.trim();
    // Nearly always lower case already, and asked for with every register of every expression.
    let r = if r.bytes().any(|b| b.is_ascii_uppercase()) { std::borrow::Cow::Owned(r.to_ascii_lowercase()) } else { r.into() };
    match r.as_ref() {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax".into(),
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx".into(),
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx".into(),
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx".into(),
        "rsi" | "esi" | "si" | "sil" => "rsi".into(),
        "rdi" | "edi" | "di" | "dil" => "rdi".into(),
        "rbp" | "ebp" | "bp" | "bpl" => "rbp".into(),
        "rsp" | "esp" | "sp" | "spl" => "rsp".into(),
        "rip" | "eip" | "ip" => "rip".into(),
        _ => {
            // The vector family is one physical register under three names:
            // `xmm0`, `ymm0` and `zmm0` are the 128-, 256- and 512-bit views of
            // the same thing, and writing any of them destroys the others. The
            // def-use records the widest (`zmm0`), while the micro-IR and every
            // disassembly line say `xmm0` — so the two seams had different names
            // for one register and nothing bridged them. `ir slice --reg xmm0`
            // on a function whose only instruction is `addsd xmm0,xmm1`
            // answered `node_count: 0`, and the ABI's clobber set never matched
            // a vector write at all.
            for prefix in ["xmm", "ymm", "zmm"] {
                if let Some(n) = r.strip_prefix(prefix)
                    && !n.is_empty()
                    && n.chars().all(|c| c.is_ascii_digit())
                {
                    return format!("zmm{n}");
                }
            }
            // r8..r15 and their d/w/b sub-registers (r8d, r9w, r10b, …).
            if let Some(n) = r.strip_prefix('r') {
                if n.chars().all(|c| c.is_ascii_digit()) {
                    return format!("r{n}");
                }
                if let Some(stem) = n.strip_suffix(['d', 'w', 'b'])
                    && !stem.is_empty()
                    && stem.chars().all(|c| c.is_ascii_digit())
                {
                    return format!("r{stem}");
                }
            }
            r.into_owned()
        }
    }
}

impl X64 {
    /// What iced says one instruction touches: the registers [`Arch::reg_access`]
    /// reports, what an unlifted instruction states it reads (in the IR's
    /// spelling, [`ir_reg_name`]), and its memory effect. One decode answers
    /// all three, so the halves of an unlifted instruction cannot come from two
    /// readings of it. `None` when the bytes do not decode.
    ///
    /// The memory half is iced's `used_memory`, which lists implicit accesses
    /// as well as operands — the stack slot a `push` writes, both sides of a
    /// `movs` — and marks an operand that names memory without touching it
    /// (`lea`, a prefetch, a multi-byte `nop`) as no access. Iced cannot see
    /// past a transfer of control, though: what a `syscall`, an `int` or an
    /// enclave call does to memory is decided by code that is not here, and a
    /// privileged instruction can invalidate whole caches. Those are
    /// [`MemEffect::Unknown`], never "no access" — and their reads are
    /// [`UnliftedReads::Unknown`]: what the code on the other side consumes (a
    /// system call's arguments) is a convention iced does not record, so an
    /// exact list would let the arguments' definitions be deleted as dead.
    pub(crate) fn access(&self, insn: &DecodedInsn) -> Option<(RegAccess, UnliftedReads, MemEffect)> {
        let mut decoder = Decoder::with_ip(self.bitness, &insn.bytes, insn.va.0, DecoderOptions::NONE);
        if !decoder.can_decode() {
            return None;
        }
        let instr = decoder.decode();
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&instr);

        let mut access = RegAccess::default();
        for u in info.used_registers() {
            let name = reg_name(u.register());
            if name.is_empty() {
                continue;
            }
            match u.access() {
                OpAccess::Read | OpAccess::CondRead => push_unique(&mut access.reads, name),
                OpAccess::Write | OpAccess::CondWrite => push_unique(&mut access.writes, name),
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    push_unique(&mut access.reads, name.clone());
                    push_unique(&mut access.writes, name);
                }
                _ => {}
            }
        }
        // What the kernel hands back. Iced lists what `syscall` does itself —
        // `rcx` takes the return address, `r11` the saved RFLAGS — and not the
        // result, which is a convention of the code on the other side: both the
        // Linux and the Windows x86-64 kernel ABIs return it in `rax`. Without
        // the write, every system-call wrapper (`mov eax, NR; syscall; cmp
        // rax, -0x1000`) tested the call *number* against the error range,
        // since the `mov` was the last definition of `rax` anyone stated.
        // 64-bit only: that is the ABI the decision was made for, and a
        // 32-bit image enters the kernel by other instructions with other
        // conventions.
        if self.bitness == 64 && instr.mnemonic() == Mnemonic::Syscall {
            for r in SYSCALL_WRITES {
                if let Some(name) = self.regfile.name(*r) {
                    push_unique(&mut access.writes, name.to_string());
                }
            }
        }

        // `int 0x80` gives its result in the same register and keeps the others. Windows says
        // no such thing of `int 0x2e`: what a call may change is taken as changed.
        if enters_the_kernel(&instr) {
            let of_windows: &[Register] = if instr.immediate8() == 0x2e { &[Register::ECX, Register::EDX] } else { &[] };
            for r in [Register::EAX].iter().chain(of_windows) {
                push_unique(&mut access.writes, reg_name(if self.bitness == 64 { r.full_register() } else { *r }));
            }
        }

        let (mut read, mut write) = (false, false);
        for m in info.used_memory() {
            match m.access() {
                OpAccess::None | OpAccess::NoMemAccess => {}
                OpAccess::Read | OpAccess::CondRead => read = true,
                OpAccess::Write | OpAccess::CondWrite => write = true,
                // `ReadWrite`, `ReadCondWrite`, and anything a later iced adds:
                // an access kind not named here is not evidence of no access.
                _ => {
                    read = true;
                    write = true;
                }
            }
        }
        let leaves_the_function = matches!(
            instr.flow_control(),
            FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::Return
                | FlowControl::Interrupt
                | FlowControl::XbeginXabortXend
                | FlowControl::Exception
        );
        let enclave = matches!(instr.mnemonic(), Mnemonic::Encls | Mnemonic::Enclu | Mnemonic::Enclv);
        let opaque = leaves_the_function || enclave || instr.is_privileged();
        // The x87 stack registers are left out of what an unlifted instruction
        // states it reads. Their names are positions, not registers: `st0` is
        // whatever the stack top is *now*, and `fld` moves the top without iced
        // reporting a write to anything. So `fld [rsp+8]; fxam` would state
        // that `fxam` reads the entry value of `st0`, which is not the value it
        // reads. Nothing in the IR models the x87 stack, so no definition of
        // one exists for a read to keep alive.
        let named: Vec<String> = access.reads.iter().filter(|r| !is_x87_stack(r)).map(|r| ir_reg_name(r)).collect();
        let (reads, mem) = if opaque {
            (UnliftedReads::Unknown, MemEffect::Unknown)
        } else {
            (UnliftedReads::Exact(named), MemEffect::from_access(read, write))
        };
        Some((access, reads, mem))
    }
}

/// `st0`…`st7`, the x87 register stack, as `reg_access` spells it.
fn is_x87_stack(name: &str) -> bool {
    name.strip_prefix("st").is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
}

/// A register named the way [`Arch::reg_access`] names it (`zmm0`, the widest
/// view, as the identity of the vector register), respelled the way the lift
/// names it in the IR (`xmm0`). The GPR spellings already agree.
///
/// The two seams are entitled to different spellings; what they may not do is
/// meet without this. The lift's `asm` fallback invalidated every vector
/// register an unmodelled instruction wrote under its `zmm` name, which is a
/// variable nothing in the IR reads — so `movsd xmm0,[rsi]; aesenc xmm0,xmm1;
/// movsd [rdi],xmm0` decompiled to `*rdi = *rsi`, the `aesenc` silently
/// skipped.
pub(crate) fn ir_reg_name(name: &str) -> String {
    match name.strip_prefix("zmm") {
        Some(n) => format!("xmm{n}"),
        None => name.to_string(),
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.iter().any(|x| x == &s) {
        v.push(s);
    }
}

/// Re-decode a single `DecodedInsn` back to an iced [`Instruction`] from its
/// captured bytes. Used by structural recognizers (e.g. switch detection) that
/// need operand-level detail the neutral `DecodedInsn` intentionally omits.
fn decode_raw(insn: &DecodedInsn, bitness: u32) -> Option<Instruction> {
    decode_bare(&insn.bare(), bitness)
}

/// [`decode_raw`] of an instruction that carries no text.
fn decode_bare(insn: &crate::BareInsn, bitness: u32) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(bitness, insn.bytes, insn.va.0, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let instr = decoder.decode();
    if instr.is_invalid() {
        return None;
    }
    Some(instr)
}

/// `lea r, [r]`: the destination is the address's base, no index, no
/// displacement, and the register is as wide as an address in this mode
/// (`bitness`), so the instruction writes the value the register holds.
/// [`Arch::is_padding`]'s `lea` case.
fn lea_to_itself(i: &Instruction, bitness: u32) -> bool {
    i.mnemonic() == Mnemonic::Lea
        && i.op_count() == 2
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Memory
        && i.memory_base() == i.op0_register()
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0
        && i.op0_register().size() as u64 * 8 == u64::from(bitness)
}

/// The immediate value of operand 1, if it's an immediate of any encoded
/// width. Shared by switch-bound recovery and frame-size recovery — both are
/// "this instruction's second operand is a constant" checks.
fn imm_op1(instr: &Instruction) -> Option<u64> {
    match instr.op1_kind() {
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(instr.immediate(1)),
        _ => None,
    }
}

/// The immediate value of a `cmp`/`sub idx, imm` guard, if this instruction is
/// one. Powers switch-bound recovery.
impl X64 {
    /// The bound a jump table is guarded by, when it sits *before* the block
    /// that dispatches.
    ///
    /// `cmp $n, idx` / `ja default` is the canonical guard, and the conditional
    /// jump ends the block — so the comparison is never in the dispatch block
    /// itself. Looking only there left the table unbounded, and the walk then
    /// ran on into whatever followed it in memory.
    ///
    /// Deliberately narrow, because a wrong bound is worse than none: only the
    /// canonical shape counts — a `cmp`/`sub` against an immediate whose very
    /// next instruction is a conditional branch — and only within a short
    /// window, so an unrelated comparison further back cannot be mistaken for
    /// a guard.
    fn guard_before(&self, prefix: &[DecodedInsn]) -> Option<u64> {
        /// How far back the guard may sit. It is normally the last two
        /// instructions of the preceding block.
        const WINDOW: usize = 16;
        let from = prefix.len().saturating_sub(WINDOW);
        let window = &prefix[from..];
        window.iter().enumerate().rev().find_map(|(i, di)| {
            if !matches!(window.get(i + 1).map(|n| n.kind), Some(InsnKind::CondJump)) {
                return None;
            }
            guard_bound(&decode_raw(di, self.bitness)?)
        })
    }
}

/// What holds a dispatch's index, walking back from the table load
/// ([`Arch::index_guard`]).
#[derive(Clone, Copy)]
enum HeldIndex {
    Register(Register),
    /// A value the index was loaded from: `movzx eax, byte ptr [rdi]`. The guard of
    /// such an index compares that memory, `cmp byte ptr [rdi], 40`, and no register.
    Memory(Instruction),
    /// A sum the index was worked out as: `lea eax, [rdx-0x20]`. The guard compares a
    /// register the same sum was put in before: MSVC writes the `lea` twice, once for
    /// the `cmp` and once past the `ja`.
    Sum(Instruction),
}

/// Whether two instructions name the same bytes of memory, the registers in the address
/// holding the same.
fn same_memory(a: &Instruction, b: &Instruction) -> bool {
    a.memory_base() == b.memory_base()
        && a.memory_index() == b.memory_index()
        && a.memory_index_scale() == b.memory_index_scale()
        && a.memory_displacement64() == b.memory_displacement64()
        && a.segment_prefix() == b.segment_prefix()
        && a.memory_size().size() == b.memory_size().size()
}

/// What an instruction that writes the register holding the index does to it.
enum WrittenBy {
    /// The index was this before it.
    Copy(HeldIndex),
    /// It masks the register, so the index is at most this.
    Mask(u64),
    /// Anything else, which says nothing of the index.
    Other,
}

impl HeldIndex {
    /// Whether `cmp` compares what holds the index against a constant.
    fn is_compared_by(&self, cmp: &Instruction) -> bool {
        if cmp.op_count() < 2 || imm_op1(cmp).is_none() {
            return false;
        }
        match self {
            HeldIndex::Register(r) => cmp.op0_kind() == OpKind::Register && cmp.op0_register().full_register() == *r,
            HeldIndex::Memory(load) => {
                cmp.op0_kind() == OpKind::Memory && same_memory(cmp, load)
            }
            HeldIndex::Sum(_) => false,
        }
    }

    /// Whether `ins` puts the sum the index was worked out as in a register.
    fn is_worked_out_by(&self, ins: &Instruction) -> bool {
        matches!(self, HeldIndex::Sum(sum) if ins.mnemonic() == Mnemonic::Lea
            && ins.op0_register().size() == sum.op0_register().size()
            && ins.memory_base() == sum.memory_base()
            && ins.memory_index() == sum.memory_index()
            && ins.memory_index_scale() == sum.memory_index_scale()
            && ins.memory_displacement64() == sum.memory_displacement64())
    }

    /// What held the index before `ins`, which writes the register holding it.
    fn before_write(&self, ins: &Instruction) -> WrittenBy {
        let HeldIndex::Register(_) = self else { return WrittenBy::Other };
        match ins.mnemonic() {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => match ins.op1_kind() {
                OpKind::Register => WrittenBy::Copy(HeldIndex::Register(ins.op1_register().full_register())),
                OpKind::Memory => WrittenBy::Copy(HeldIndex::Memory(*ins)),
                _ => WrittenBy::Other,
            },
            // `cdqe` widens `eax` into `rax`: the same index, as `movsxd` leaves it. MSVC
            // puts it between the guard and the table wherever the index is in `eax`.
            Mnemonic::Cdqe => WrittenBy::Copy(*self),
            // Not one that reads the register it writes: what it read is gone.
            Mnemonic::Lea if ![ins.memory_base(), ins.memory_index()].iter().any(|r| r.full_register() == ins.op0_register().full_register()) => WrittenBy::Copy(HeldIndex::Sum(*ins)),
            // A mask of a small constant bounds the index whatever it was. A larger
            // one is not how a table's index is guarded.
            Mnemonic::And => imm_op1(ins).filter(|&m| m < 0x10000).map_or(WrittenBy::Other, WrittenBy::Mask),
            _ => WrittenBy::Other,
        }
    }
}

impl X64 {
    /// [`Arch::index_guard`]'s guard, and in `width` the largest value the index
    /// can hold where a copy that widens it with zeros was walked through
    /// ([`zero_extended_from`]): the bound the dispatch has when no guard is read.
    fn guard_of_index(&self, insns: &[DecodedInsn], dispatch: &SwitchDispatch, width: &mut Option<u64>) -> Option<u64> {
        /// How many instructions back a guard may sit. It is normally the two
        /// before the table load, with the index's own extension between them.
        const WINDOW: usize = 64;
        let index_name = dispatch.index_reg.as_deref()?;
        // A register that holds an offset in bytes: a guard of it counts no entries.
        if dispatch.scale != dispatch.kind.entry_size((self.bitness / 8) as u8) {
            return None;
        }
        let (jump, before) = insns.split_last()?;
        // Where the table is read. A `jmp reg` reads it earlier, and the register it
        // jumps through is often the one the index was in: `movsxd rax, [rdx+rax*4];
        // add rax, rdx; jmp rax`. What the index was is what the load read.
        let jump_raw = decode_raw(jump, self.bitness)?;
        let (upto, index) = if jump_raw.op0_kind() == OpKind::Memory {
            (before.len(), jump_raw.memory_index().full_register())
        } else if let Some(through) = &dispatch.through {
            // The index is what the first table is read with. The second is read with
            // the first's entry, often in the very register the index was in.
            let at = before.iter().position(|di| di.va == through.at)?;
            let load = decode_raw(&before[at], self.bitness)?;
            let index = [load.memory_index(), load.memory_base()].into_iter().find(|r| reg_name(*r) == index_name)?;
            (at, index.full_register())
        } else if let Some(scaled) = dispatch.scaled_at {
            // The index is what the multiplication reads, and is often gone by the read.
            let at = before.iter().position(|di| di.va == scaled)?;
            let ins = decode_raw(&before[at], self.bitness)?;
            (at, if ins.mnemonic() == Mnemonic::Lea { ins.memory_index() } else { ins.op0_register() }.full_register())
        } else {
            let at = before.iter().rposition(|di| decode_raw(di, self.bitness).is_some_and(|i| reg_name(i.memory_index()) == index_name))?;
            (at, decode_raw(&before[at], self.bitness)?.memory_index().full_register())
        };
        let scan = &before[upto.saturating_sub(WINDOW)..upto];
        let mut held = HeldIndex::Register(index);
        // Guards of a register the index is not in yet, walking back: `mov r11d, r9d;
        // ...; cmp r9d, 0xc; ja; ...; movsxd rax, [rcx+r11*4]`. Where the walk reaches
        // the copy, with the compared register not written since, the guard is the
        // index's. Nearest first. Without them the walk went on past the copy to an
        // earlier `cmp r9b, 0xf` and read 16 entries of a table of 13 (fd's ELF).
        let mut pending: Vec<(Instruction, u64)> = Vec::new();
        // The bound of a `sub eax, 9; ja`, which compares what the register held before it
        // as `cmp` would, and is a guard of that once the walk is past the `sub`. clang
        // writes it so at `-O0`, the index kept in the frame meanwhile.
        let mut subtracted: Option<(usize, u64)> = None;
        let mut factory = InstructionInfoFactory::new();
        for (i, di) in scan.iter().enumerate().rev() {
            let ins = decode_raw(di, self.bitness)?;
            // Whether this is a jump, and what follows it here is where it goes and not
            // the code after it: the instructions are then a way through the function
            // ([`Arch::index_guard`]), and the guard is what the jump taken says.
            let taken = before.get(upto - scan.len() + i + 1).is_some_and(|n| di.target == Some(n.va) && n.va.0 != di.va.0 + u64::from(di.len));
            match di.kind {
                InsnKind::CondJump => {
                    let cmp = i.checked_sub(1).and_then(|p| decode_raw(&scan[p], self.bitness))?;
                    if cmp.mnemonic() == Mnemonic::Cmp
                        && let Some(limit) = upper_bound_of(&ins, &cmp, taken)
                    {
                        if held.is_compared_by(&cmp) {
                            return limit;
                        }
                        if cmp.op0_kind() == OpKind::Register {
                            pending.push((cmp, limit?));
                        }
                    }
                    if cmp.mnemonic() == Mnemonic::Sub
                        && cmp.op0_kind() == OpKind::Register
                        && let Some(Some(limit)) = upper_bound_of(&ins, &cmp, taken)
                    {
                        subtracted = Some((i - 1, limit));
                    }
                }
                InsnKind::Jump if taken => {}
                InsnKind::Jump | InsnKind::Ret | InsnKind::Int => return None,
                InsnKind::Call => {
                    // What a call leaves is only what the convention keeps.
                    let kept = |r: Register| matches!(r, Register::RBX | Register::RBP | Register::R12 | Register::R13 | Register::R14 | Register::R15);
                    pending.retain(|(cmp, _)| kept(cmp.op0_register().full_register()));
                    match held {
                        HeldIndex::Register(r) if kept(r) => {}
                        _ => return None,
                    }
                }
                _ => {
                    let info = factory.info(&ins);
                    let writes = |r: Register| info.used_registers().iter().any(|u| u.register().full_register() == r && matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite));
                    // A write before a pending guard's compare: what it compared is not
                    // what the register held before.
                    // Unless what it compared is the sum the index is worked out as, put
                    // here where it was compared.
                    if held.is_worked_out_by(&ins)
                        && let Some((_, limit)) = pending.iter().find(|(cmp, _)| cmp.op0_register() == ins.op0_register())
                    {
                        return Some(*limit);
                    }
                    pending.retain(|(cmp, _)| !writes(cmp.op0_register().full_register()));
                    match held {
                        HeldIndex::Register(r) if writes(r) => match held.before_write(&ins) {
                            WrittenBy::Copy(earlier) => {
                                // The narrowest copy the walk passes through; a guard
                                // read further up still answers first.
                                if let Some(w) = zero_extended_from(&ins) {
                                    *width = Some(width.map_or(w, |was: u64| was.min(w)));
                                }
                                // A guard of the register copied from, read after the
                                // copy with nothing writing it between.
                                if let Some((_, limit)) = pending.iter().find(|(cmp, _)| earlier.is_compared_by(cmp)) {
                                    return Some(*limit);
                                }
                                held = earlier;
                            }
                            WrittenBy::Mask(mask) => return Some(mask),
                            WrittenBy::Other => return None,
                        },
                        HeldIndex::Register(_) => {}
                        HeldIndex::Sum(sum) => {
                            if writes(sum.memory_base().full_register()) || writes(sum.memory_index().full_register()) {
                                return None;
                            }
                        }
                        HeldIndex::Memory(load) => {
                            // Between the guard and the load nothing may move what
                            // the load reads, or be stored over it.
                            // A store of a register where the load reads is what it read.
                            if ins.mnemonic() == Mnemonic::Mov
                                && ins.op0_kind() == OpKind::Memory
                                && ins.op1_kind() == OpKind::Register
                                && same_memory(&ins, &load)
                            {
                                let earlier = HeldIndex::Register(ins.op1_register().full_register());
                                if let Some((_, limit)) = pending.iter().find(|(cmp, _)| earlier.is_compared_by(cmp)) {
                                    return Some(*limit);
                                }
                                held = earlier;
                                continue;
                            }
                            let stored = info.used_memory().iter().any(|m| matches!(m.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite));
                            if stored || writes(load.memory_base().full_register()) || writes(load.memory_index().full_register()) {
                                return None;
                            }
                        }
                    }
                    if let Some((_, limit)) = subtracted.take_if(|(at, _)| *at == i) {
                        pending.push((ins, limit));
                    }
                }
            }
        }
        None
    }
}

/// The largest index `jcc` after `cmp` lets fall through to the table, where it is a
/// jump past it on a value above a constant: `Some(None)` where that is no index at all
/// (`cmp rax, 0; jae`), `None` where `jcc` bounds nothing from above (`cmp rax, 3; je`:
/// the guard is further up). `taken`: the table is where it jumps to, and the bound is
/// what the jump taken says, `cmp rax, 57; jbe`.
fn upper_bound_of(jcc: &Instruction, cmp: &Instruction, taken: bool) -> Option<Option<u64>> {
    let limit = imm_op1(cmp)?;
    match (jcc.mnemonic(), taken) {
        (Mnemonic::Ja | Mnemonic::Jg, false) | (Mnemonic::Jbe | Mnemonic::Jle, true) => Some(Some(limit)),
        (Mnemonic::Jae | Mnemonic::Jge, false) | (Mnemonic::Jb | Mnemonic::Jl, true) => Some(limit.checked_sub(1)),
        _ => None,
    }
}

/// The largest value `ins` can leave in its destination, where it widens a byte or
/// a word with zeros (`movzx r8d, r11b`: 255). `movsx` is not one: a negative byte
/// is an index far past the table's end, so it bounds nothing.
fn zero_extended_from(ins: &Instruction) -> Option<u64> {
    if ins.mnemonic() != Mnemonic::Movzx {
        return None;
    }
    let bytes = match ins.op1_kind() {
        OpKind::Register => ins.op1_register().size(),
        OpKind::Memory => ins.memory_size().size(),
        _ => return None,
    };
    match bytes {
        1 => Some(0xff),
        2 => Some(0xffff),
        _ => None,
    }
}

fn guard_bound(instr: &Instruction) -> Option<u64> {
    if !matches!(instr.mnemonic(), Mnemonic::Cmp | Mnemonic::Sub)
        || instr.op_count() < 2
        || instr.op0_kind() != OpKind::Register
    {
        return None;
    }
    imm_op1(instr)
}

/// Whether an operand is relative to a thread base rather than the image.
///
/// In 64-bit mode `cs`/`ds`/`es`/`ss` have a zero base, so only `fs` and `gs`
/// move the operand out of the flat address space. Any pass that turns a
/// displacement into an address must ask this first.
pub(crate) fn segment_relative(instr: &Instruction) -> bool {
    matches!(instr.segment_prefix(), Register::FS | Register::GS)
}

/// Is this `int` a system call, which comes back to the next instruction: Linux's `int 0x80`,
/// Windows' `int 0x2e`? The others a compiler writes are ends: `int3`, and `int 0x29`, by
/// which a Windows program ends itself.
fn enters_the_kernel(instr: &Instruction) -> bool {
    instr.mnemonic() == Mnemonic::Int && matches!(instr.immediate8(), 0x80 | 0x2e)
}

fn classify(instr: &Instruction) -> InsnKind {
    if instr.is_invalid() {
        return InsnKind::Invalid;
    }
    match instr.flow_control() {
        FlowControl::Next => InsnKind::Seq,
        FlowControl::Call | FlowControl::IndirectCall => InsnKind::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => InsnKind::Jump,
        FlowControl::ConditionalBranch => InsnKind::CondJump,
        FlowControl::Return => InsnKind::Ret,
        FlowControl::Interrupt if enters_the_kernel(instr) => InsnKind::Other,
        FlowControl::Interrupt => InsnKind::Int,
        _ => InsnKind::Other,
    }
}

/// Direct near branch/call target, if the instruction has one.
fn direct_target(instr: &Instruction, kind: InsnKind) -> Option<Va> {
    use iced_x86::OpKind;
    if !matches!(kind, InsnKind::Call | InsnKind::Jump | InsnKind::CondJump) {
        return None;
    }
    match instr.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(Va(instr.near_branch_target()))
        }
        _ => None,
    }
}

/// What the decoder says of an instruction besides its text: the one place it is
/// read, for an instruction with text ([`build_insn`]) and for one without
/// ([`Arch::visit_range`]).
fn bare_insn<'a>(instr: &Instruction, all_bytes: &'a [u8], base_va: Va) -> crate::BareInsn<'a> {
    let len = instr.len();
    let offset = (instr.ip() - base_va.0) as usize;
    let kind = classify(instr);
    // A `fs:`/`gs:` override makes the computed value an offset from a
    // per-thread base, not an address in the image — reporting it as a
    // rip-relative target would invent a data reference. Measured zero times
    // across the verification corpus; guarded because the failure is silent.
    let rip_target = if instr.is_ip_rel_memory_operand() && !segment_relative(instr) {
        Some(Va(instr.ip_rel_memory_address()))
    } else {
        None
    };

    crate::BareInsn {
        va: Va(instr.ip()),
        len: len as u32,
        bytes: all_bytes.get(offset..offset + len).unwrap_or(&[]),
        kind,
        target: direct_target(instr, kind),
        rip_target,
        // `ret imm16` / `retf imm16`: the callee pops that many argument bytes
        // on the way out, which on a stack-argument ABI states the argument
        // size exactly. A plain `ret` has no operand and adjusts nothing.
        stack_adjust: match instr.mnemonic() {
            Mnemonic::Ret | Mnemonic::Retf if instr.op_count() > 0 => Some(instr.immediate16()),
            _ => None,
        },
        target_function: None,
    }
}

// Instructions formatted by this thread, for the test that a visit without text
// makes none.
#[cfg(test)]
thread_local!(static FORMATTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

fn build_insn(
    instr: &Instruction,
    all_bytes: &[u8],
    base_va: Va,
    fmt: &mut IntelFormatter,
) -> DecodedInsn {
    #[cfg(test)]
    FORMATTED.with(|n| n.set(n.get() + 1));
    let mut text = String::with_capacity(32);
    fmt.format(instr, &mut text);
    let bare = bare_insn(instr, all_bytes, base_va);
    DecodedInsn {
        va: bare.va,
        len: bare.len,
        bytes: bare.bytes.to_vec(),
        mnemonic: in_lower_case(&instr.mnemonic()),
        text,
        kind: bare.kind,
        target: bare.target,
        rip_target: bare.rip_target,
        cond: None,
        stack_adjust: bare.stack_adjust,
        target_function: bare.target_function,
    }
}

impl Arch for X64 {
    fn name(&self) -> &'static str {
        "x86-64"
    }

    /// The 32-bit and 64-bit x86 decoders are the same type with a different
    /// `bitness`, so the bitness has to be in the identity — otherwise a cache
    /// cannot tell one from the other.
    fn decoder_id(&self) -> String {
        format!("x86-{}", self.bitness)
    }

    /// Re-encode at a new address, fixing every position-dependent operand.
    ///
    /// `BlockEncoder` is the right tool and does the whole job: RIP-relative
    /// displacements are recomputed against the new instruction pointer, and a
    /// relative branch is re-encoded (widened if it no longer reaches). It
    /// refuses rather than truncating when a target cannot be expressed at all,
    /// which is exactly the contract this needs.
    fn relocate(&self, bytes: &[u8], from: Va, to: Va) -> Result<Vec<u8>, String> {
        if from == to {
            return Ok(bytes.to_vec());
        }
        let mut decoder = Decoder::with_ip(self.bitness, bytes, from.0, DecoderOptions::NONE);
        let mut instrs = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.is_invalid() {
                return Err(format!("byte {:#x} in the region to relocate does not decode", insn.ip()));
            }
            instrs.push(insn);
        }
        if instrs.is_empty() {
            return Err("nothing to relocate".to_string());
        }
        let block = iced_x86::InstructionBlock::new(&instrs, to.0);
        match iced_x86::BlockEncoder::encode(self.bitness, block, iced_x86::BlockEncoderOptions::NONE) {
            Ok(result) => Ok(result.code_buffer),
            Err(e) => Err(format!("cannot re-encode at {to}: {e}")),
        }
    }

    fn decode(&self, bytes: &[u8], va: Va) -> Result<DecodedInsn, DecodeError> {
        let mut decoder = Decoder::with_ip(self.bitness, bytes, va.0, DecoderOptions::NONE);
        if !decoder.can_decode() {
            return Err(DecodeError::Truncated(va));
        }
        let instr = decoder.decode();
        // Bytes that begin an instruction they do not complete are not an
        // invalid one: the instruction is past the end of what was handed, as
        // on every other instruction set here. `disasm` tells the two apart,
        // stepping past an invalid byte and stopping at the end of the bytes.
        if decoder.last_error() == DecoderError::NoMoreBytes {
            return Err(DecodeError::Truncated(va));
        }
        if instr.is_invalid() {
            return Err(DecodeError::Invalid(va));
        }
        let mut fmt = IntelFormatter::new();
        Ok(build_insn(&instr, bytes, va, &mut fmt))
    }

    fn decode_stream(&self, bytes: &[u8], va: Va, max: usize) -> Vec<DecodedInsn> {
        let mut decoder = Decoder::with_ip(self.bitness, bytes, va.0, DecoderOptions::NONE);
        let mut fmt = IntelFormatter::new();
        let mut out = Vec::new();
        let mut instr = Instruction::default();
        while decoder.can_decode() && out.len() < max {
            decoder.decode_out(&mut instr);
            let mut di = build_insn(&instr, bytes, va, &mut fmt);
            let invalid = di.kind == InsnKind::Invalid;
            // Bytes that end inside an instruction keep the length iced read:
            // to the end of the bytes, where a function walk reads its cut.
            if invalid && decoder.last_error() != DecoderError::NoMoreBytes {
                // As long as the instruction set says it is, the step the
                // sweep takes past it ([`Arch::resync_step`]), not the bytes
                // iced read before giving up: `06 b8` was one invalid
                // instruction of two bytes where the processor and objdump
                // fault on, and step over, the `06` alone, and the `mov` the
                // `b8` begins was lost to every listing. The 32-bit A32 and
                // Thumb decoder says the same of its own.
                let at = (instr.ip() - va.0) as usize;
                let step = self.resync_step(&bytes[at..]).get();
                di.len = step as u32;
                di.bytes = bytes[at..].iter().take(step).copied().collect();
            }
            out.push(di);
            if invalid {
                break;
            }
        }
        out
    }

    /// The walk [`Arch::decode_range`] makes, with nothing formatted: past an
    /// instruction that does not decode, or that `bytes` end inside, the next is
    /// tried [`Arch::resync_step`] on.
    fn visit_range(&self, bytes: &[u8], va: Va, visit: &mut dyn FnMut(&crate::BareInsn) -> std::ops::ControlFlow<()>) {
        let mut decoder = Decoder::with_ip(self.bitness, bytes, va.0, DecoderOptions::NONE);
        let mut instr = Instruction::default();
        let mut at = 0usize;
        while at < bytes.len() {
            decoder.decode_out(&mut instr);
            if instr.is_invalid() {
                at += self.resync_step(&bytes[at..]).get();
                if decoder.set_position(at).is_err() {
                    return;
                }
                decoder.set_ip(va.0 + at as u64);
                continue;
            }
            at += instr.len();
            if visit(&bare_insn(&instr, bytes, va)).is_break() {
                return;
            }
        }
    }

    /// `e8` and `e9` with four bytes of distance.
    fn transfers_by_bytes(&self, bytes: &[u8], va: Va, visit: &mut dyn FnMut(crate::Transfer)) -> bool {
        let opcode = |b: u8| b & 0xfe == 0xe8;
        for (n, run) in bytes.chunks(16).enumerate() {
            // Most runs have none, and that is seen for all of one at once.
            if !run.iter().fold(false, |any, b| any | opcode(*b)) {
                continue;
            }
            for i in (n * 16..n * 16 + run.len()).filter(|i| opcode(bytes[*i])) {
                let Some(&[a, b, c, d]) = bytes.get(i + 1..i + 5) else { continue };
                let at = va.0.wrapping_add(i as u64);
                let to = at.wrapping_add(5).wrapping_add_signed(i64::from(i32::from_le_bytes([a, b, c, d])));
                let to = if self.bitness == 64 { to } else { to & 0xffff_ffff };
                visit(crate::Transfer { at: Va(at), to: Va(to), call: bytes[i] == 0xe8 });
            }
        }
        true
    }

    fn recognizes_jump_tables(&self) -> bool {
        true
    }

    /// `add` as well as `pop` and `leave`: `add $n,%rsp` is how a frame comes
    /// off. `add $-128,%rsp` takes stack instead (the one imm8 `sub $128` is
    /// not), and is read as giving it back.
    fn gives_back_stack(&self, insn: &DecodedInsn) -> bool {
        matches!(insn.mnemonic.as_str(), "pop" | "leave" | "add")
    }

    /// One byte, in both bitnesses. An x86 instruction can begin at any byte,
    /// and an encoding that does not decode has no length the architecture
    /// defines: how many bytes a decoder read before giving up is that
    /// decoder's (iced gives `0f 0a 90` a length of three, llvm-objdump two), so the only
    /// step that is not a guess is the smallest.
    fn resync_step(&self, _bytes: &[u8]) -> std::num::NonZeroUsize {
        std::num::NonZeroUsize::MIN
    }

    fn reg_access(&self, insn: &DecodedInsn) -> RegAccess {
        self.access(insn).map(|(regs, ..)| regs).unwrap_or_default()
    }

    fn lift(&self, insn: &DecodedInsn, abi: &str) -> Vec<crate::MicroStmt> {
        crate::x64_lift::lift(self, insn, abi)
    }

    fn turns_direction(&self, text: &str) -> bool {
        text == "std"
    }

    fn lift_going_either_way(&self, insn: &DecodedInsn, abi: &str) -> Vec<crate::MicroStmt> {
        crate::x64_lift::lift_going_either_way(self, insn, abi)
    }

    fn lift_tail_call(&self, insn: &DecodedInsn, abi: &str) -> Vec<crate::MicroStmt> {
        crate::x64_lift::lift_tail_call(self, insn, abi)
    }

    /// Recognizes the i386 PIC PC-thunk (`__x86.get_pc_thunk.<reg>`); every
    /// other callee returns `None` so the core falls back to [`Arch::lift`].
    /// `abi` is unused — the idiom is decoded from the callee name alone, and
    /// x86-64 code never contains these thunks, so no bitness guard is needed.
    fn lift_named_call(&self, insn: &DecodedInsn, _abi: &str, callee: &str) -> Option<Vec<crate::MicroStmt>> {
        crate::x64_lift::lift_named_call(insn, callee)
    }

    /// x86-64's condition codes *are* the vocabulary [`crate::flags`] speaks,
    /// so this forwards unchanged. An architecture that spells them otherwise
    /// translates first — see `Arm64::branch_condition`.
    fn flags_of_operation(&self, mnemonic: &str, flags_value: &crate::MicroExpr, def_of: &dyn Fn(&str) -> Option<crate::MicroExpr>) -> Option<crate::MicroExpr> {
        // `inc` looks the same in the IR and leaves the carry alone, so it is the
        // instruction that says this was a sum with one.
        match mnemonic {
            "add" => crate::flags::flags_of_add(flags_value, def_of),
            _ => crate::flags::flags_of_step(mnemonic, flags_value, def_of),
        }
    }

    fn branch_condition(&self, mnemonic: &str, flags_value: &crate::MicroExpr) -> crate::MicroExpr {
        crate::flags::branch_condition(mnemonic, flags_value)
    }

    fn normalize_reg(&self, reg: &str) -> String {
        normalize_reg_x64(reg)
    }

    /// 32-bit mode spells the canonical names as i386 does; in 64-bit mode the
    /// canonical spelling already *is* the target's, so the table is empty and
    /// the response walk that reads it does nothing.
    fn display_reg_map(&self) -> &'static [(&'static str, &'static str)] {
        if self.bitness == 32 { X86_DISPLAY_REGS } else { X64_DISPLAY_REGS }
    }

    /// Normalized to the full-width name the def-use records, so a 32-bit
    /// image's `esp` matches the `rsp` an access is recorded under.
    fn stack_pointer(&self) -> Option<&'static str> {
        Some("rsp")
    }

    fn prologues(&self, abi: &str) -> &'static [&'static [u8]] {
        // `mov [rsp+x], rbx` saves a callee-saved register into the caller's
        // **home space** — a Win64 concept. System V has no home space, so
        // under it those same bytes are an ordinary store into the callee's own
        // frame, and the commonest one of all: the stack-canary save that
        // follows `mov rbx, fs:[0x28]` in every protected function. Matching it
        // there does not find functions, it finds the middle of them — 3 993
        // false candidates against 3 true ones on one Qt build.
        if abi == "sysv" {
            return &[
                &[0x55, 0x48, 0x8B, 0xEC],
                &[0x55, 0x48, 0x89, 0xE5],
                &[0xF3, 0x0F, 0x1E, 0xFA],
                &[0x40, 0x53],
                &[0x48, 0x83, 0xEC],
                &[0x4C, 0x8B, 0xDC],
            ];
        }
        // Common Win64/MSVC & gnu x64 function entry idioms.
        &[
            &[0x55, 0x48, 0x8B, 0xEC], // push rbp; mov rbp, rsp  (MSVC encoding of the mov)
            // The SAME instruction pair as GCC/Clang encode it: `mov r/m64, r64`
            // (opcode 89) instead of MSVC's `mov r64, r/m64` (opcode 8B). Without
            // this the scan is blind to every frame-pointer function in an ELF —
            // the comment above claimed "gnu x64" while listing only the MSVC form.
            &[0x55, 0x48, 0x89, 0xE5], // push rbp; mov rbp, rsp  (GNU encoding)
            // `endbr64` — the CET landing pad modern GCC/Clang emit at the top of
            // essentially every function (`/usr/bin/gcc`: 4526 of them for 4461
            // functions). It also marks non-entry indirect-branch targets, so it is
            // a candidate hint, not proof; callers that need certainty validate a
            // candidate by building its CFG (see `provenance::find_function_containing`).
            &[0xF3, 0x0F, 0x1E, 0xFA], // endbr64
            &[0x40, 0x53],             // push rbx (REX)
            &[0x48, 0x89, 0x5C, 0x24], // mov [rsp+x], rbx (home-save)
            &[0x48, 0x83, 0xEC],       // sub rsp, imm8
            &[0x4C, 0x8B, 0xDC],       // mov r11, rsp
        ]
    }

    /// `endbr64` is the only x64 prologue byte sequence the *architecture*
    /// requires: with CET enabled, an indirect branch to anything else faults.
    /// Its precision reflects that — on one Qt build it matched 13 632 real
    /// starts against 8 false, where `sub rsp, imm8` matched 183 against 4 167.
    /// So it is trusted inside a declared extent, where the weak patterns are
    /// not: that is what keeps a multi-entry unwind range (glibc's `tlsdesc`
    /// helpers share one) from collapsing to its first entry, and it costs 3
    /// false candidates on the whole of that Qt build.
    fn entry_markers(&self) -> &'static [&'static [u8]] {
        &[&[0xF3, 0x0F, 0x1E, 0xFA]]
    }

    /// `nop` in every encoding the decoder names so (`90`, `66 90`, the
    /// `0f 1f` family with any prefixes, which is all GNU as and LLVM pad
    /// x86-64 with), `int3` (MSVC's and lld's filler between functions), and a
    /// `lea` that moves a register to itself: the i386 filler of GNU as
    /// (`8d 76 00` `lea 0x0(%esi),%esi`, `8d 74 26 00` and `8d b4 26 00 00 00
    /// 00` with `%eiz`, `8d b6 …`, and each with a `cs` prefix). Measured on
    /// the rule-accuracy corpus (docs/VERIFICATION.md): every i686 gcc `-O2`
    /// build pads that way, and each such run after a declared end was listed
    /// as a function, 1 146 wrong starts in a build with its unwind tables.
    ///
    /// The `lea` counts only when it changes nothing: the destination is the
    /// base register itself, with no index and no displacement, and as wide as
    /// an address in this mode. `lea esi, [rsi]` in 64-bit code clears the
    /// upper half of `rsi`, so it is code.
    ///
    /// `mov r, r` is **not** padding, although `mov %esi,%esi` once was in
    /// GNU as's longer i386 patterns: `mov edi, edi` is the first instruction
    /// of every hot-patchable function MSVC compiles for 32-bit Windows, and
    /// reading it as filler would move each such start two bytes in.
    fn is_padding(&self, insn: &DecodedInsn) -> bool {
        match insn.mnemonic.as_str() {
            "nop" | "int3" => true,
            "lea" => decode_raw(insn, self.bitness).is_some_and(|i| lea_to_itself(&i, self.bitness)),
            _ => false,
        }
    }

    /// `ud2`, and `hlt`, which faults outside the kernel: `_start` writes it after
    /// the call to `__libc_start_main`, where control cannot arrive. In code that
    /// runs in ring 0 (a kernel's idle loop, `sti; hlt; ret`) `hlt` comes back,
    /// and that is the case this is wrong for: nothing here knows which ring an
    /// image runs in. Not `int3`,
    /// which is [`Arch::is_padding`]: what a linker fills between functions with,
    /// and no statement of the compiler's.
    ///
    /// And `int 0x29`, the fail-fast a Windows program ends a path with
    /// (`__fastfail`, Rust's `abort` on PE): the process ends there. No other
    /// system gives user code that vector, so elsewhere it faults. Read as an `int`
    /// that may come back, 12 and 14 functions of two Rust PE builds that end in it
    /// were said to return.
    fn is_trap(&self, insn: &DecodedInsn) -> bool {
        matches!(insn.mnemonic.as_str(), "ud2" | "hlt") || (insn.mnemonic == "int" && insn.bytes.ends_with(&[0xcd, 0x29]))
    }

    /// x86-64 toolchains align function entries to 16 bytes by default
    /// (`-falign-functions=16`, and MSVC's equivalent). Measured on one Qt
    /// build: starts confirmed by `.dynsym` or an `.eh_frame` FDE are aligned
    /// 99.3-99.8% of the time; unconfirmed prologue matches, 10.5%.
    fn entry_alignment(&self) -> u64 {
        16
    }

    fn detect_switch_with_context(&self, insns: &[DecodedInsn], block_start: usize) -> Option<SwitchDispatch> {
        let mut d = self.detect_switch(insns.get(block_start..)?)?;
        if d.bound.is_none() {
            d.bound = self.guard_before(&insns[..block_start]);
        }
        // A label-relative table's two addresses, each the `lea` that last wrote
        // its register, read over all the code given rather than the block: the
        // same rule, which finds a `lea` a loop hoisted out of the block where
        // nothing in it wrote the register since.
        if d.label.is_some()
            && let Some((jump, before)) = insns.split_last()
            && let Some(term) = decode_raw(jump, self.bitness)
            && let Some(whole) = self.label_form(before, d.at, &reg_name(term.op0_register()))
        {
            return Some(SwitchDispatch { bound: d.bound, ..whole });
        }
        // The table base, when a loop hoisted its `lea` out of the dispatching
        // block. Searched **by register**, back to that register's most recent
        // definition and no further: if the instruction that last wrote it is
        // the `lea`, that is the table; if it is anything else, there is no
        // answer here and the dispatch stays unresolved. Widening the scan
        // instead would eventually find *some* `lea [rip+…]` and call it a
        // table, which is invented control flow — the one failure a CFG cannot
        // recover from.
        if d.table.is_none()
            && let Some(base) = d.base_reg.as_deref()
        {
            d.table = self.table_defined_before(&insns[..block_start], base);
        }
        Some(d)
    }

    fn pic_relative(&self, state: &mut crate::PicState, insn: &crate::BareInsn, read: &dyn Fn(Va, usize) -> Option<Vec<u8>>) -> Option<Va> {
        use crate::PicPending;
        if self.bitness != 32 {
            return None;
        }
        let ins = decode_bare(insn, 32)?;
        let next = insn.va.0.wrapping_add(u64::from(insn.len));
        // What this instruction reads, by what the registers held before it.
        let mut answer = None;
        if !segment_relative(&ins) && ins.memory_base() != Register::None && (0..ins.op_count()).any(|op| ins.op_kind(op) == OpKind::Memory) {
            let base = reg_name(ins.memory_base());
            if let Some((_, v)) = state.known.iter().find(|(r, _)| *r == base) {
                answer = Some(Va(v.wrapping_add(u64::from(ins.memory_displacement32())) & 0xffff_ffff));
            }
        }
        if insn.kind == InsnKind::Call {
            // `mov <reg>, [esp]; ret`: a thunk returning where it was called from.
            const BY_FIELD: [Register; 8] = [Register::EAX, Register::ECX, Register::EDX, Register::EBX, Register::ESP, Register::EBP, Register::ESI, Register::EDI];
            match insn.target {
                Some(t) if t.0 == next => state.pending = Some(PicPending::PopNext(next)),
                Some(t) => {
                    if let Some(b) = read(t, 4)
                        && let [0x8b, modrm, 0x24, 0xc3] = b.as_slice()
                        && modrm & 0xc7 == 0x04
                    {
                        state.pending = Some(PicPending::Holds(reg_name(BY_FIELD[usize::from((modrm >> 3) & 7)]), next));
                    }
                }
                None => {}
            }
            // The registers a call may change; the callee keeps the others.
            state.known.retain(|(r, _)| !matches!(r.as_str(), "rax" | "rcx" | "rdx"));
            return answer;
        }
        let op0 = (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register).then(|| reg_name(ins.op0_register()));
        match (ins.mnemonic(), &state.pending, &op0) {
            (Mnemonic::Pop, Some(PicPending::PopNext(at)), Some(r)) => {
                state.pending = Some(PicPending::Holds(r.clone(), *at));
                return answer;
            }
            (Mnemonic::Add, Some(PicPending::Holds(held, at)), Some(r)) if held == r && imm_op1(&ins).is_some() => {
                let value = at.wrapping_add(imm_op1(&ins).unwrap_or(0)) & 0xffff_ffff;
                state.known.retain(|(k, _)| k != r);
                state.known.push((r.clone(), value));
                state.pending = None;
                return answer;
            }
            _ => {}
        }
        // A write ends what a register held, except taking the same value back off the
        // stack: an epilogue's `pop ebx`, or a spill reloaded.
        let restores = ins.mnemonic() == Mnemonic::Pop
            || (ins.mnemonic() == Mnemonic::Mov && ins.op1_kind() == OpKind::Memory && matches!(ins.memory_base(), Register::ESP | Register::EBP));
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&ins);
        for u in info.used_registers() {
            if matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) {
                let name = reg_name(u.register());
                if !restores {
                    state.known.retain(|(k, _)| *k != name);
                }
                if matches!(&state.pending, Some(PicPending::Holds(r, _)) if *r == name) {
                    state.pending = None;
                }
            }
        }
        answer
    }

    fn stated_addresses(&self, insn: &crate::BareInsn) -> Vec<Va> {
        let Some(ins) = decode_bare(insn, self.bitness) else { return Vec::new() };
        let mut out = Vec::new();
        for op in 0..ins.op_count() {
            match ins.op_kind(op) {
                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => out.push(Va(ins.immediate(op))),
                OpKind::Memory if ins.memory_base() == Register::None && ins.memory_index() == Register::None && !segment_relative(&ins) => {
                    out.push(Va(ins.memory_displacement64()));
                }
                _ => {}
            }
        }
        out
    }

    fn index_guard(&self, insns: &[DecodedInsn], dispatch: &SwitchDispatch) -> Option<IndexBound> {
        let mut width = None;
        let guard = self.guard_of_index(insns, dispatch, &mut width);
        guard.map(IndexBound::Guard).or(width.map(IndexBound::Width))
    }

    fn leaves_in(&self, insn: &DecodedInsn, reg: &str) -> Leaves {
        let Some(ins) = decode_raw(insn, self.bitness) else { return Leaves::Other };
        if !writes(&mut InstructionInfoFactory::new(), &ins, reg) {
            Leaves::AsItWas
        } else if ins.mnemonic() == Mnemonic::Lea && ins.is_ip_rel_memory_operand() && ins.op0_register().size() == 8 {
            Leaves::Address(Va(ins.ip_rel_memory_address()))
        } else {
            Leaves::Other
        }
    }

    fn detect_switch(&self, block: &[DecodedInsn]) -> Option<SwitchDispatch> {
        let (term_idx, term_di) = block.iter().enumerate().next_back()?;
        let term = decode_raw(term_di, self.bitness)?;
        if term.flow_control() != FlowControl::IndirectBranch {
            return None;
        }

        // The bound comes from the most recent `cmp`/`sub idx, imm` in the block.
        let bound = block[..term_idx]
            .iter()
            .rev()
            .filter_map(|di| decode_raw(di, self.bitness))
            .find_map(|ins| guard_bound(&ins));

        // Form 1: `jmp [table + idx*scale]` — the table holds absolute pointers.
        // The base is a rip-relative address (PIE) or an absolute displacement
        // (non-PIE `jmp [disp32 + idx*8]`). A register base can't be resolved
        // statically, so `table` stays `None` and only the shape is reported.
        if term.op0_kind() == OpKind::Memory && term.memory_index() != Register::None {
            let table = if segment_relative(&term) {
                // Thread-relative: the displacement is not an image address, so
                // no table can be read from it. Reporting one would invent
                // control flow, which is worse than reporting the shape alone.
                None
            } else if term.is_ip_rel_memory_operand() {
                Some(Va(term.ip_rel_memory_address()))
            } else if term.memory_base() == Register::None {
                Some(Va(term.memory_displacement64()))
            } else {
                None
            };
            return Some(SwitchDispatch {
                at: term_di.va,
                kind: SwitchKind::MemIndexed,
                table,
                index_reg: Some(reg_name(term.memory_index())),
                scale: term.memory_index_scale(),
                bound,
                base_reg: (term.memory_base() != Register::None)
                    .then(|| reg_name(term.memory_base())),
                label: None,
                through: None,
                scaled_at: None,
            });
        }

        // Form 2: `jmp <reg>` — back-scan for the MSVC rel32 table pattern.
        if term.op0_kind() == OpKind::Register {
            // Its entries offsets from a label of their own: told apart by the
            // registers before the back-scan below, which takes the nearest `lea`
            // of any register for the table and here took the label's — 80
            // jumps of one image read their cases out of the code at the label.
            if let Some(mut d) = self.label_form(&block[..term_idx], term_di.va, &reg_name(term.op0_register())) {
                d.bound = bound;
                return Some(d);
            }
            let mut table: Option<Va> = None;
            let mut index_reg: Option<String> = None;
            let mut base_reg: Option<String> = None;
            let mut scale: u32 = 0;
            let mut read_at = 0;
            for (i, di) in block[..term_idx].iter().enumerate().rev() {
                let Some(ins) = decode_raw(di, self.bitness) else { continue };
                // `mov`/`movsxd r,[base + idx*scale]` discloses index + scale,
                // and names the register the table base lives in — which is the
                // only way to find that base when a loop hoisted its `lea` out
                // of this block.
                if index_reg.is_none() && ins.memory_index() != Register::None {
                    index_reg = Some(reg_name(ins.memory_index()));
                    scale = ins.memory_index_scale();
                    read_at = i;
                    if ins.memory_base() != Register::None {
                        base_reg = Some(reg_name(ins.memory_base()));
                    }
                }
                // `lea reg,[rip+disp]` sets the table base.
                if table.is_none()
                    && ins.mnemonic() == Mnemonic::Lea
                    && ins.is_ip_rel_memory_operand()
                {
                    table = Some(Va(ins.ip_rel_memory_address()));
                }
                if table.is_some() && index_reg.is_some() {
                    break;
                }
            }
            // One read by an offset worked out before it: the two registers of the read
            // are the table's address and the offset, and an encoder writes either first.
            // Taken as they stand, the "index" was the table's address, no guard of it
            // was found, and the body switched on the address the jump goes to.
            let mut scaled_at = None;
            if let (1, Some(at), Some(one), Some(two)) = (scale, table, &index_reg, &base_reg)
                && let Some((offset, by)) = self.offset_before(&block[..read_at], at, one, two)
            {
                (index_reg, scale, scaled_at) = (Some(offset), SwitchKind::RegRel32.entry_size(8), Some(by));
            }
            if table.is_some() || index_reg.is_some() {
                return Some(SwitchDispatch {
                    at: term_di.va,
                    kind: SwitchKind::RegRel32,
                    table,
                    index_reg,
                    scale,
                    bound,
                    base_reg,
                    label: None,
                    through: None,
                    scaled_at,
                });
            }
        }

        None
    }

    fn analyze_frame(&self, instrs: &[DecodedInsn]) -> FrameInfo {
        let mut out = FrameInfo::default();
        // Cap the scan (v0-proven heuristic): a real prolog finishes in a
        // handful of instructions, so a longer run means we've walked past it
        // into the function body without matching anything else.
        for di in instrs.iter().take(16) {
            let Some(ins) = decode_raw(di, self.bitness) else { continue };
            let recognized = match ins.mnemonic() {
                Mnemonic::Push if ins.op0_kind() == OpKind::Register => {
                    push_unique(&mut out.spilled_regs, reg_name(ins.op0_register()));
                    true
                }
                Mnemonic::Sub if ins.op0_register() == Register::RSP => {
                    if let Some(v) = imm_op1(&ins) {
                        out.frame_size = v;
                    }
                    true
                }
                Mnemonic::Mov
                    if ins.op0_register() == Register::RBP
                        && ins.op1_register() == Register::RSP =>
                {
                    out.uses_rbp = true;
                    true
                }
                // Home-space stores: `mov [rsp+disp], reg`.
                Mnemonic::Mov
                    if ins.op0_kind() == OpKind::Memory && ins.memory_base() == Register::RSP =>
                {
                    true
                }
                _ => false,
            };
            if recognized {
                out.prolog.push(di.va);
            } else if !out.prolog.is_empty() {
                break;
            }
        }
        out
    }

    fn regs(&self) -> &RegisterFile {
        &self.regfile
    }

    fn pointer_size(&self) -> Option<u8> {
        Some((self.bitness / 8) as u8)
    }

    fn lifting(&self) -> crate::Lifting {
        crate::Lifting::Lifts
    }

    fn indexed_function(&self, _va: Va) -> Option<crate::IndexedFunction> {
        None
    }

    fn calling_conventions(&self) -> &[CallConv] {
        if self.bitness == 32 {
            X86_CCS
        } else {
            X64_CCS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encodings GNU as and LLVM pad with are padding, in the mode they
    /// pad it in; a `lea` that changes a register, or one that clears the
    /// upper half of a 64-bit one, is code; and MSVC's hot-patch `mov edi,
    /// edi`, the first instruction of a 32-bit Windows function, is code.
    /// Each byte string's reading is objdump's (`objdump -D -b binary -m i386`
    /// / `-m i386:x86-64`).
    #[test]
    fn padding_is_what_toolchains_pad_with_and_nothing_that_does_work() {
        let is_padding = |arch: &X64, bytes: &[u8]| {
            let insn = arch.decode(bytes, Va(0x1000)).expect("decodes");
            assert_eq!(insn.len as usize, bytes.len(), "one instruction: {bytes:02x?}");
            arch.is_padding(&insn)
        };
        let (x86, x64) = (X64::x86(), X64::new());
        for pad in [
            &[0x8d, 0x76, 0x00][..],                                  // lea 0x0(%esi),%esi
            &[0x8d, 0x74, 0x26, 0x00],                                // lea 0x0(%esi,%eiz,1),%esi
            &[0x8d, 0xb6, 0, 0, 0, 0],                                // lea 0x0(%esi),%esi
            &[0x8d, 0xb4, 0x26, 0, 0, 0, 0],                          // lea 0x0(%esi,%eiz,1),%esi
            &[0x2e, 0x8d, 0xb4, 0x26, 0, 0, 0, 0],                    // lea %cs:0x0(%esi,%eiz,1),%esi
            &[0x8d, 0xbc, 0x27, 0, 0, 0, 0],                          // lea 0x0(%edi,%eiz,1),%edi
            &[0x90],                                                  // nop
            &[0x66, 0x90],                                            // xchg %ax,%ax
            &[0xcc],                                                  // int3
        ] {
            assert!(is_padding(&x86, pad), "i386 padding: {pad:02x?}");
        }
        for pad in [
            &[0x0f, 0x1f, 0x44, 0x00, 0x00][..],                      // nopl 0x0(%rax,%rax,1)
            &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],           // cs nopw 0x0(%rax,%rax,1)
            &[0x48, 0x8d, 0x76, 0x00],                                // lea 0x0(%rsi),%rsi
        ] {
            assert!(is_padding(&x64, pad), "x86-64 padding: {pad:02x?}");
        }
        for code in [
            &[0x8d, 0x76, 0x01][..], // lea 0x1(%esi),%esi: adds one
            &[0x8d, 0x74, 0x24, 0x00], // lea 0x0(%esp),%esi: a copy of esp
            &[0x8d, 0x34, 0x36],       // lea (%esi,%esi,1),%esi: doubles
            &[0x8b, 0xff],             // mov %edi,%edi: MSVC's hot-patch entry
            &[0x89, 0xf6],             // mov %esi,%esi
        ] {
            assert!(!is_padding(&x86, code), "i386 code: {code:02x?}");
        }
        // lea 0x0(%rsi),%esi: in 64-bit code the 32-bit write clears the
        // upper half of rsi.
        assert!(!is_padding(&x64, &[0x8d, 0x76, 0x00]));
    }

    /// Text is most of what a sweep of a whole image costs, and one that reads none
    /// makes none.
    #[test]
    fn a_visit_without_text_formats_nothing() {
        let bytes = [0x48, 0x89, 0xc8, 0x06, 0xc3];
        for arch in [X64::new(), X64::x86()] {
            FORMATTED.with(|n| n.set(0));
            let mut seen = 0;
            arch.visit_range(&bytes, Va(0x1000), &mut |_| {
                seen += 1;
                std::ops::ControlFlow::Continue(())
            });
            let formatted = FORMATTED.with(|n| n.get());
            assert_eq!(formatted, 0, "a visit without text formatted {formatted} instructions to hand out {seen}");
            assert_eq!(seen, arch.decode_range(&bytes, Va(0x1000), bytes.len()).len());
            assert!(FORMATTED.with(|n| n.get()) > 0, "the counter counts");
        }
    }

    #[test]
    fn decodes_mov_and_ret() {
        // 48 89 C8 = mov rax, rcx ; C3 = ret
        let bytes = [0x48u8, 0x89, 0xC8, 0xC3];
        let arch = X64::new();
        let insns = arch.decode_stream(&bytes, Va(0x1000), 16);
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "mov");
        assert!(insns[0].text.contains("rax"));
        assert!(insns[0].text.contains("rcx"));
        assert_eq!(insns[0].va, Va(0x1000));
        assert_eq!(insns[0].len, 3);
        assert_eq!(insns[1].kind, InsnKind::Ret);
    }

    #[test]
    fn a_thread_relative_operand_is_not_a_data_reference() {
        // 64 48 8B 05 10 00 00 00 = mov rax, fs:[rip+0x10]
        // Same bytes without the 64 prefix name an address in the image; with
        // it the displacement is an offset from the thread base, and calling it
        // a rip-relative target would invent a cross-reference.
        let arch = X64::new();
        let seg = arch.decode_stream(&[0x64, 0x48, 0x8B, 0x05, 0x10, 0, 0, 0], Va(0x1000), 1);
        assert_eq!(seg[0].rip_target, None, "fs-relative, so no image address");

        let flat = arch.decode_stream(&[0x48, 0x8B, 0x05, 0x10, 0, 0, 0], Va(0x1000), 1);
        assert_eq!(flat[0].rip_target, Some(Va(0x1017)), "the same operand, flat");
    }

    #[test]
    fn a_thread_relative_jump_reports_no_table() {
        // 64 FF 24 C5 00 10 00 00 = jmp qword ptr fs:[rax*8 + 0x1000]
        // A table address read out of a thread-relative displacement would be
        // read from the wrong place and turn into invented control flow.
        let arch = X64::new();
        let seg = arch.decode_stream(&[0x64, 0xFF, 0x24, 0xC5, 0x00, 0x10, 0, 0], Va(0x1000), 1);
        let d = arch.detect_switch(&seg).expect("the shape is still a switch dispatch");
        assert_eq!(d.table, None, "no table can be read from a thread-relative base");

        let flat = arch.decode_stream(&[0xFF, 0x24, 0xC5, 0x00, 0x10, 0, 0], Va(0x1000), 1);
        let d = arch.detect_switch(&flat).expect("switch dispatch");
        assert_eq!(d.table, Some(Va(0x1000)), "the same dispatch, flat");
    }

    #[test]
    fn resolves_direct_jump_target() {
        // EB 02 = jmp +2 from 0x1000 → next ip 0x1002 + 2 = 0x1004
        let bytes = [0xEBu8, 0x02];
        let arch = X64::new();
        let insns = arch.decode_stream(&bytes, Va(0x1000), 4);
        assert_eq!(insns[0].kind, InsnKind::Jump);
        assert_eq!(insns[0].target, Some(Va(0x1004)));
    }

    #[test]
    fn register_file_maps_ids_and_names() {
        let arch = X64::new();
        assert_eq!(arch.regs().name(x64reg::RCX), Some("rcx"));
        assert_eq!(arch.regs().by_name("R8"), Some(x64reg::R8));
        assert_eq!(arch.calling_conventions()[0].int_args[0], x64reg::RCX);
    }

    #[test]
    fn exposes_both_win64_and_system_v_conventions() {
        // Win64 stays first (the lift's default). System V is selectable by
        // name and puts its integer args in the different rdi/rsi/… order —
        // this is what lets signature recovery get an ELF's parameters right.
        let arch = X64::new();
        let ccs = arch.calling_conventions();
        let win64 = ccs.iter().find(|c| c.name == "win64").expect("win64 cc");
        let sysv = ccs.iter().find(|c| c.name == "sysv").expect("sysv cc");
        assert_eq!(ccs[0].name, "win64", "the lift's default must stay Win64");
        assert_eq!(win64.int_args, &[x64reg::RCX, x64reg::RDX, x64reg::R8, x64reg::R9]);
        assert_eq!(sysv.int_args, &[x64reg::RDI, x64reg::RSI, x64reg::RDX, x64reg::RCX, x64reg::R8, x64reg::R9]);
    }
    /// A register name in an answer is a **claim about the target**. The
    /// canonical name is a 64-bit spelling — right as an identity, false as a
    /// claim on a 32-bit image, where `rax` and `rsp` are not registers of the
    /// machine. One `ir build` object shipped `"text":"sub esp,0Ch"` beside
    /// `"reads":["rsp"]`; `function summary` answered `clobbers:["rax"]`.
    #[test]
    fn a_32_bit_target_is_never_told_about_a_register_it_has_not_got() {
        let x86 = X64::x86();
        assert_eq!(x86.display_reg("rsp"), "esp");
        assert_eq!(x86.display_reg("rax"), "eax");
        assert_eq!(x86.display_reg("rip"), "eip");
        // Not in the table and not invented: `r8` cannot occur in a 32-bit decode.
        assert_eq!(x86.display_reg("r8"), "r8");
        // Not a register at all — a local, a temp, anything else — passes through.
        assert_eq!(x86.display_reg("local_18"), "local_18");
    }

    /// One register, one name. `normalize_reg` folds `xmm0`/`ymm0`/`zmm0` onto
    /// the widest spelling so a write through any view is seen to destroy the
    /// others; nothing else in the tool says `zmm0`, so `ir build` alone
    /// answered `"reads":["zmm0"]` next to its own `"text":"addsd xmm0,xmm0"`
    /// while `function summary`, `ir value-set`, the pseudocode and every
    /// disassembly line said `xmm0`.
    #[test]
    fn the_vector_register_has_the_same_name_in_an_answer_as_in_the_disassembly() {
        assert_eq!(X64::new().display_reg("zmm0"), "xmm0");
        assert_eq!(X64::new().display_reg("zmm15"), "xmm15");
        assert_eq!(X64::x86().display_reg("zmm7"), "xmm7");
        // Identity for a 64-bit target's general-purpose registers: `rax` is
        // what an x86-64 machine calls it.
        assert_eq!(X64::new().display_reg("rax"), "rax");
    }

    /// The response walk that applies the spelling asks the table whether there
    /// is anything to do. An empty table would silently turn the whole thing
    /// into a no-op, which is how this class comes back.
    #[test]
    fn both_modes_declare_something_to_spell_so_the_boundary_walk_runs() {
        assert!(!X64::new().display_reg_map().is_empty());
        assert!(!X64::x86().display_reg_map().is_empty());
    }

}
