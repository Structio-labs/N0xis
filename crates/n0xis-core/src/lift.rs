// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! [`LiftPass`] — turns a built [`CfgArtifact`] into per-block micro-IR.
//!
//! Re-decodes each already-known instruction (`ctx.source.read` +
//! `ctx.arch.decode`, both pure/deterministic given the same bytes) rather
//! than threading raw bytes through [`CfgArtifact`] — keeps that artifact's
//! shape stable and this pass composable on its own (an agent can ask for the
//! lifted IR of a function it already ran `ir build` on, without redoing CFG
//! construction). The extra decode is cheap; caching belongs to the
//! `PassManager` in Phase 6, not here.

use n0xis_arch::MicroStmt;
use n0xis_contracts::Va;
use serde::Serialize;

use crate::ir::CfgArtifact;
use crate::{Ctx, CoreError, Pass};

/// One micro-IR statement anchored to the instruction that produced it (an
/// instruction may produce zero, one, or several statements).
#[derive(Clone, Debug, Serialize)]
pub struct LiftedStmt {
    pub va: Va,
    pub stmt: MicroStmt,
}

#[derive(Clone, Debug, Serialize)]
pub struct LiftedBlock {
    pub id: usize,
    pub stmts: Vec<LiftedStmt>,
}

/// The lifted-but-pre-SSA form of a function — straight-line micro-IR per
/// block, still addressed by raw register/flag names. [`crate::SsaPass`]
/// consumes this.
#[derive(Clone, Debug, Serialize)]
pub struct LiftedFunction {
    pub start: Va,
    pub end: Va,
    pub blocks: Vec<LiftedBlock>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LiftPass;

impl Pass for LiftPass {
    type In = CfgArtifact;
    type Out = LiftedFunction;

    fn name(&self) -> &'static str {
        "ir.lift"
    }

    fn run(&self, ctx: &Ctx, cfg: CfgArtifact) -> Result<LiftedFunction, CoreError> {
        let mut blocks = Vec::with_capacity(cfg.blocks.len());
        let pads = crate::landing_pad::LandingPads::of(ctx, &cfg);
        let either_way = cfg.blocks.iter().flat_map(|b| &b.insns).any(|i| ctx.arch.turns_direction(&i.text));
        for block in &cfg.blocks {
            let mut stmts = pads.head(block.start);
            // A `tail-call` block ends in a branch that leaves the function;
            // its last instruction is lowered as `call + return` rather than
            // as the structural no-op an intra-function `jmp` lifts to
            // (ROADMAP Phase 10, priority 0 — tail-call promotion). Only the
            // *terminating* instruction gets this treatment: an earlier `jmp`
            // in the same block is impossible by construction (a jump ends a
            // block), but the index check keeps that assumption explicit.
            let tail_index =
                (block.terminator == "tail-call").then(|| block.insns.len().saturating_sub(1));
            for (idx, insn) in block.insns.iter().enumerate() {
                // A byte the linear decoder marked invalid (padding, an embedded
                // jump table, data misread as code near a function's tail) must
                // not sink the whole function: re-decoding it here would error.
                // Emit it as an unlifted marker instead — sound (the byte is
                // shown verbatim, never dropped) and lets the rest decompile.
                // Nothing about it is known, so it is stated as reading any
                // register and touching any memory.
                let decoded = match ctx.source.read(insn.va, insn.len as usize) {
                    Ok(bytes) => ctx.arch.decode(&bytes, insn.va).ok(),
                    Err(_) => None,
                };
                match decoded {
                    Some(mut decoded) => {
                        // Carry the CFG's stateful condition (a Thumb `IT`-block
                        // predicate the standalone re-decode above can't recover)
                        // onto the instruction the arch lifts — the seam that lets
                        // a predicated Thumb instruction lift soundly.
                        decoded.cond = insn.cond.clone();
                        let abi = ctx.source.abi_name();
                        // A direct call whose callee name is known first offers
                        // the arch a chance at a named-call idiom (i386 PIC
                        // get_pc_thunk — the suffix register, not `eax`, gets the
                        // return address). The name is the one the CFG already
                        // resolved (`IrInsn::target_name`, via the core's
                        // `resolved_target_name`): reused, never re-derived here,
                        // so name resolution stays single-sourced. `None` falls
                        // back to the generic call lift. A tail call is handled
                        // separately below and get_pc_thunk is never a tail call,
                        // so this only applies to a non-tail instruction.
                        let named = (tail_index != Some(idx))
                            .then_some(insn.target_name.as_deref())
                            .flatten()
                            .and_then(|name| ctx.arch.lift_named_call(&decoded, abi, name));
                        let lowered = match named {
                            Some(stmts) => stmts,
                            None if tail_index == Some(idx) => ctx.arch.lift_tail_call(&decoded, abi),
                            None if either_way => ctx.arch.lift_going_either_way(&decoded, abi),
                            None => ctx.arch.lift(&decoded, abi),
                        };
                        for stmt in lowered {
                            stmts.push(LiftedStmt { va: insn.va, stmt });
                        }
                    }
                    None => stmts.push(LiftedStmt {
                        va: insn.va,
                        stmt: MicroStmt::unlifted_unknown(insn.va, &insn.text),
                    }),
                }
            }
            blocks.push(LiftedBlock { id: block.id, stmts });
        }
        Ok(LiftedFunction { start: cfg.start, end: cfg.end, blocks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    #[test]
    fn lifts_a_cmp_je_inc_ret_function() {
        // 0x1000 cmp rcx,0   48 83 f9 00
        // 0x1004 je 0x1009   74 03
        // 0x1006 inc rcx     48 ff c1
        // 0x1009 ret         c3
        let code = vec![0x48, 0x83, 0xf9, 0x00, 0x74, 0x03, 0x48, 0xff, 0xc1, 0xc3];
        let snap = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        let ctx = Ctx::new(&snap, &arch);
        let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(0x1000), 64)).unwrap();

        let lifted = LiftPass.run(&ctx, cfg).unwrap();
        assert_eq!(lifted.blocks.len(), 3);
        // Entry block: the cmp becomes one "flags" assign.
        assert_eq!(lifted.blocks[0].stmts.len(), 1);
        matches!(
            &lifted.blocks[0].stmts[0].stmt,
            MicroStmt::Assign { dst, .. } if dst == n0xis_arch::FLAGS_VAR
        );
        // The `inc rcx` block: one statement (dst = dst + 1) plus the opaque
        // flags invalidation.
        let inc_block = &lifted.blocks[1];
        assert_eq!(inc_block.stmts.len(), 2);
        // The ret block returns rax.
        let ret_block = lifted.blocks.last().unwrap();
        assert!(matches!(ret_block.stmts.last().unwrap().stmt, MicroStmt::Return(_)));
    }

    /// `std; rep movsb; cld; ret` copies downwards, which no statement here says: the
    /// instruction stays as text. Without the `std` it is stated.
    #[test]
    fn a_copy_in_a_function_that_turns_the_direction_stays_as_text() {
        let copies = |code: &[u8]| {
            let snap = Snapshot::builder().region(Va(0x1000), code.to_vec()).build();
            let arch = X64::new();
            let ctx = Ctx::new(&snap, &arch);
            let cfg = crate::CfgPass.run(&ctx, crate::CfgInput::new(Va(0x1000), code.len())).unwrap();
            let lifted = LiftPass.run(&ctx, cfg).unwrap();
            let stmts: Vec<MicroStmt> = lifted.blocks.into_iter().flat_map(|b| b.stmts).map(|s| s.stmt).collect();
            let said = stmts.iter().any(|s| matches!(s, MicroStmt::Call { target, .. } if n0xis_arch::Repeated::of(target).is_some()));
            let text = stmts.iter().any(|s| matches!(s, MicroStmt::Unlifted { text, .. } if text.starts_with("rep movsb")));
            (said, text)
        };
        assert_eq!(copies(&[0xf3, 0xa4, 0xc3]), (true, false));
        assert_eq!(copies(&[0xfd, 0xf3, 0xa4, 0xfc, 0xc3]), (false, true));
    }
}
