//! An indirect jump with the frame given back is a call through a pointer.
//!
//! `mov rax,[rcx]; mov r9,[rax+0x18]; mov edx,5; add rsp,0x28; pop rbx; jmp r9` hands
//! the callee this function's caller's return address and its arguments in the
//! registers: it is `return (*slot)(this, 5);`. Read as a jump the graph has no
//! targets for, the body said `// indirect jump (unrecovered)`, and every argument
//! written before it was dead and went: a whole band of a method on unfamiliar code
//! printed as nothing (a real task, 2026-11-13).
//!
//! The graph cannot see this by itself: whether the frame is given back is a question
//! about the stack pointer's value, which only the SSA answers. So a body asks here,
//! before it builds its own, and only when the graph has a jump to ask about.
//!
//! Which jumps are such a call is decided in one place,
//! [`CfgArtifact::tail_calls_through_pointers`] (`tail_jump.rs`), which `function summary`'s
//! `returns` reads too. This module only makes the graph say what that rule found.

use n0xis_arch::InsnKind;
use n0xis_contracts::Va;

use crate::ir::{Callsite, Successor};
use crate::{CfgArtifact, CfgBlock, CoreError, Ctx, Pass, SsaPass};

/// `cfg` with each unresolved jump that the one rule
/// ([`CfgArtifact::tail_calls_through_pointers`]) calls a tail call through a pointer made
/// one: terminator `tail-call` and a `tail` call site with no target, so the lift makes
/// the jump `call` + `return` and every pass that knows a tail call knows this one.
///
/// The switch reader's word is not asked: it reports a dispatch on a `jmp rax` whenever
/// any instruction before it in the block has an index, and did on `lea (,%rsi,8)`
/// computing `x * 7` before a call through an object's slot. The rule reads the jump's
/// own address instead.
pub(crate) fn with_tail_calls_through_pointers(ctx: &Ctx, mut cfg: CfgArtifact) -> Result<CfgArtifact, CoreError> {
    for id in cfg.tail_calls_through_pointers(ctx) {
        let block = &mut cfg.blocks[id];
        let Some(from) = block.insns.last().map(|i| i.va) else { continue };
        block.terminator = "tail-call".into();
        cfg.stats.tail_calls += 1;
        cfg.callsites.push(Callsite { from, kind: "tail".into(), target: None, target_name: None, via_slot: None });
    }
    cfg.callsites.sort_by_key(|c| c.from.0);
    Ok(cfg)
}

/// `cfg` with a block for the side of each conditional jump that leaves the function, where
/// the frame is given back at the jump: `test rdi,rdi; je other` is
/// `if (rdi == 0) return other(rdi);`. With no block there the body said neither the
/// condition nor the call.
///
/// Where the frame is still there, whatever the jump goes to runs in it: that is a part of
/// this function nothing shows to be one, and no call. Its jump is left as it was, and said.
///
/// The block holds the jump alone, as an unconditional one. It begins one byte into the
/// jump, an address no instruction of the function has and no other block begins at.
pub(crate) fn with_conditional_tail_calls(ctx: &Ctx, mut cfg: CfgArtifact) -> Result<CfgArtifact, CoreError> {
    let leaves = |b: &&CfgBlock| b.terminator == "cjmp" && b.insns.last().is_some_and(|i| i.target.is_some()) && b.successors.iter().all(|s| s.kind != "cjmp-true");
    let candidates: Vec<usize> = cfg.blocks.iter().filter(leaves).map(|b| b.id).collect();
    let Some(sp) = ctx.arch.stack_pointer().filter(|_| !candidates.is_empty()) else { return Ok(cfg) };
    let ssa = SsaPass.run(ctx, cfg.clone())?;
    let frame = crate::ssa::frame_offsets(&ssa.blocks, sp, ctx.arch.pointer_size());
    let versions = crate::callee::Versions::of(&cfg, &ssa.blocks);
    for id in candidates {
        let Some(end) = ssa.blocks.get(id).filter(|b| b.id == id).map(|b| b.stmts.len()) else { continue };
        if versions.before(id, end, sp).and_then(|v| frame.get(&v)) != Some(0) {
            continue;
        }
        let Some(jump) = cfg.blocks[id].insns.last().cloned() else { continue };
        let (start, end) = (Va(jump.va.0 + 1), Va(jump.va.0 + u64::from(jump.len)));
        cfg.blocks[id].successors.insert(0, Successor { to: start, kind: "cjmp-true".into(), confidence: 1.0 });
        let taken = crate::ir::IrInsn { flow: InsnKind::Jump, reads: Vec::new(), writes: Vec::new(), def_use: Vec::new(), ..jump };
        cfg.blocks.push(CfgBlock { id: cfg.blocks.len(), start, end, terminator: "tail-call".into(), successors: Vec::new(), insns: vec![taken] });
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use n0xis_arch::X64;
    use n0xis_sources::Snapshot;

    use super::*;
    use crate::{CfgInput, CfgPass, DecompInput, DecompPass, DecompStyle};

    fn printed(code: &[u8]) -> String {
        let source = Snapshot::builder().region(Va(0x1000), code.to_vec()).region(Va(0x2000), vec![0x48, 0x89, 0xc8, 0xc3]).build(); // mov rax,rcx; ret
        let arch = X64::new();
        let ctx = Ctx::new(&source, &arch);
        let cfg = CfgPass.run(&ctx, CfgInput::new(Va(0x1000), 64)).expect("a graph");
        let input = DecompInput { cfg, style: DecompStyle::Ssa, explain: false, strip_block_labels: true, var_names: Default::default(), var_types: Default::default(), struct_defs: Default::default() };
        DecompPass.run(&ctx, input).expect("a body").pseudo.join("\n")
    }

    /// `if (rcx == 0) return other(rcx); return 1;`, the call made by the branch itself.
    /// Between `sub rsp,28h` and its `add` the same branch is no call: what it goes to runs
    /// in this function's frame.
    #[test]
    fn a_branch_to_another_function_is_a_call_in_the_tail() {
        // test rcx,rcx; je 0x2000; mov eax,1; ret
        let text = printed(&[0x48, 0x85, 0xc9, 0x0f, 0x84, 0xf7, 0x0f, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3]);
        assert!(text.contains("if ((rcx == 0x0))") && text.contains("return sub_2000(rcx"), "{text}");
        assert!(!text.contains("without resolved"), "{text}");
        // sub rsp,28h; test rcx,rcx; je 0x2000; mov eax,1; add rsp,28h; ret
        let text = printed(&[0x48, 0x83, 0xec, 0x28, 0x48, 0x85, 0xc9, 0x0f, 0x84, 0xf3, 0x0f, 0, 0, 0xb8, 1, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
        assert!(text.contains("without resolved") && !text.contains("sub_2000"), "{text}");
    }
}
