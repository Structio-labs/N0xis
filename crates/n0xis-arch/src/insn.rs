// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Decoded-instruction data — the output of [`Arch::decode`](crate::Arch).

use n0xis_contracts::Va;
use serde::{Deserialize, Serialize, Serializer};

/// Control-flow classification of a decoded instruction. Enough for CFG
/// construction without re-deriving flow from the mnemonic in every pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsnKind {
    /// Falls through to the next instruction.
    Seq,
    /// `call` (direct or indirect).
    Call,
    /// Unconditional branch (`jmp`).
    Jump,
    /// Conditional branch (`jcc`, `loop`, etc.).
    CondJump,
    /// `ret` / `retf`.
    Ret,
    /// `int` / `int3` / syscall-like interrupt.
    Int,
    /// Decoder produced no valid instruction here.
    Invalid,
    /// Anything else (privileged, fpu, etc.) that still falls through.
    Other,
}

/// One decoded instruction. Addresses render as hex strings (via [`Va`]); raw
/// bytes render as a spaced hex string (`"48 89 c8"`) for agent/human parity.
#[derive(Clone, Debug, Serialize)]
pub struct DecodedInsn {
    pub va: Va,
    /// Bytes the instruction takes. Not a `u8`: a WebAssembly `br_table` is
    /// as long as its target list, and one in a real module (a parser built
    /// for the editor here, at module offset `0x1f82`) is 525 bytes.
    pub len: u32,
    #[serde(serialize_with = "ser_hex_bytes")]
    pub bytes: Vec<u8>,
    /// Lowercased mnemonic, e.g. `"mov"`.
    pub mnemonic: String,
    /// Fully formatted instruction text, e.g. `"mov rax, rcx"`.
    pub text: String,
    pub kind: InsnKind,
    /// Resolved branch/call target when it is a direct near operand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Va>,
    /// Absolute address of a RIP-relative memory operand, when present
    /// (`lea reg,[rip+d]`, `mov reg,[rip+d]`, `call [rip+d]` IAT slots, …).
    /// The seam that powers data xrefs and IAT resolution without a decoder
    /// leaking into the passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip_target: Option<Va>,
    /// The instruction's condition code, when it executes conditionally — the
    /// AArch32 case (`Some("eq")` for `addeq`). `None` means unconditional. It is
    /// carried on the decoded instruction (not re-derived at lift time) because a
    /// Thumb `IT`-block condition is *stateful* — a post-`IT` instruction decoded
    /// standalone looks unconditional, so the arch's stateful `decode_stream`
    /// stamps the real condition here and the CFG/lift read it instead of
    /// re-decoding. Other arches leave it `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cond: Option<String>,
    /// On a return, the number of argument bytes the **callee** pops —
    /// `ret 8` is `Some(8)`. `None` on everything else, and on a plain `ret`.
    ///
    /// This is the cheapest arity signal any format offers and it was being
    /// discarded: `ret`, `ret imm16`, `retf` and `retf imm16` all lifted to the
    /// same `Return`. On a 32-bit PE, where arguments are passed on the stack
    /// and no register-based recovery can see them, **2 361 of 3 130 returns**
    /// carry one — and without it every one of those functions rendered as
    /// `f(void)`, which is not "unknown", it is a statement that there are no
    /// parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_adjust: Option<u16>,
    /// The function an instruction names by its index (WebAssembly `call n`
    /// and `return_call n`, and `ref.func n`, which takes one as a value),
    /// with its body where it has one (docs/design/WASM.md §5 decision 1). An
    /// imported function has an index and no body, so a call to one carries
    /// this and no `target`, and is still a call to a stated function. On a
    /// call or tail call to a defined function `target` is the same body.
    /// `None` on every architecture whose functions are their addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_function: Option<IndexedTarget>,
}

impl DecodedInsn {
    /// Everything about it but its text.
    pub fn bare(&self) -> BareInsn<'_> {
        BareInsn {
            va: self.va,
            len: self.len,
            bytes: &self.bytes,
            kind: self.kind,
            target: self.target,
            rip_target: self.rip_target,
            stack_adjust: self.stack_adjust,
            target_function: self.target_function,
        }
    }
}

/// A decoded instruction without its text and mnemonic: where it is, its bytes, and
/// what it reaches. For a sweep of a whole image's code that reads only that
/// ([`Arch::visit_range`](crate::Arch::visit_range)): on x86 the text is
/// nearly all a decode costs (12 million instructions: 8.5 s with it, 0.5 s without,
/// 2026-12-23), and the reference index formatted every one to throw it away.
///
/// A type of its own and not a [`DecodedInsn`] with an empty `text`: a reader that
/// matches on the text would find nothing in one and answer from that.
///
/// [`DecodedInsn::cond`] is not here: a Thumb decoder carries it from one
/// instruction to the next, and no sweep reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BareInsn<'a> {
    pub va: Va,
    pub len: u32,
    pub bytes: &'a [u8],
    pub kind: InsnKind,
    pub target: Option<Va>,
    pub rip_target: Option<Va>,
    pub stack_adjust: Option<u16>,
    pub target_function: Option<IndexedTarget>,
}

/// A function named by its index ([`DecodedInsn::target_function`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct IndexedTarget {
    /// Its index in the module's function index space.
    pub index: u32,
    /// Where its body starts; `None` for an imported function, which has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<Va>,
}

/// Bytes as a listing shows them (`"48 89 c8"`), an instruction's or not.
pub fn ser_hex_bytes<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let hex = bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    s.serialize_str(&hex)
}

/// Failure decoding a single instruction.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("invalid instruction at {0}")]
    Invalid(Va),
    #[error("not enough bytes to decode at {0}")]
    Truncated(Va),
}
