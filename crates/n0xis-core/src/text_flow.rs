// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **The flow the text is laid out by**: a function's blocks as its instructions lead from
//! one to the next, and nothing else.
//!
//! The graph a function's values are read along ([`crate::dom::block_graph`]) has two things
//! no instruction says. The unwinder's edges lead from a call to a landing pad, and a reader
//! would take one for a branch; and a block is cut after each call such an edge leaves
//! from, where a run of statements only goes on. Here the edges are gone, a pad is known by
//! its address, and a block cut in pieces is one again, so a function reads the same whether
//! or not its calls may throw.
//!
//! Only the two printers take this view, after everything has been worked out on the other:
//! a value read in a pad alone is a value read.

use std::collections::BTreeSet;

use n0xis_contracts::Va;

use crate::dom::goes_on_from;
use crate::ir::{CfgArtifact, CfgBlock, Successor, EH_EDGE};
use crate::ssa::SsaBlock;

pub(crate) struct TextFlow {
    /// The graph, with no instructions in its blocks: the printers read none.
    pub(crate) cfg: CfgArtifact,
    /// Aligned by index with the blocks of `cfg`.
    pub(crate) blocks: Vec<SsaBlock>,
    /// Where the unwinder enters.
    pub(crate) pads: BTreeSet<Va>,
}

impl TextFlow {
    pub(crate) fn of(cfg: &CfgArtifact, blocks: &[SsaBlock]) -> TextFlow {
        // A `__try` of Windows: its edges leave no call, and stand with the others.
        let entered_from_calls = cfg.pads_are_entered_from_calls();
        let edges: Vec<(Va, &[Successor])> = cfg.blocks.iter().map(|b| (b.start, b.successors.as_slice())).collect();
        let from = if entered_from_calls { goes_on_from(&edges) } else { vec![None; edges.len()] };
        let mut next: Vec<Option<usize>> = vec![None; from.len()];
        for (t, f) in from.iter().enumerate() {
            if let Some(f) = f {
                next[*f] = Some(t);
            }
        }
        let mut out = TextFlow {
            cfg: without_blocks(cfg),
            blocks: Vec::with_capacity(blocks.len()),
            pads: cfg.blocks.iter().flat_map(|b| &b.successors).filter(|s| s.kind == EH_EDGE).map(|s| s.to).collect(),
        };
        for first in (0..blocks.len()).filter(|&i| from[i].is_none()) {
            // A run cut in pieces is as long as the function: walked, not recursed.
            let mut merged = blocks[first].clone();
            let mut last = first;
            while let Some(piece) = next[last] {
                merged.stmts.extend_from_slice(&blocks[piece].stmts);
                last = piece;
            }
            let id = out.blocks.len();
            let end = &cfg.blocks[last];
            let successors: Vec<Successor> = end.successors.iter().filter(|s| !entered_from_calls || s.kind != EH_EDGE).cloned().collect();
            out.cfg.blocks.push(CfgBlock { id, start: cfg.blocks[first].start, end: end.end, terminator: end.terminator.clone(), successors: successors.clone(), insns: Vec::new() });
            merged.id = id;
            merged.end = end.end;
            merged.terminator.clone_from(&end.terminator);
            merged.condition.clone_from(&blocks[last].condition);
            merged.successors = successors;
            out.blocks.push(merged);
        }
        out
    }
}

/// The graph itself, for the printers: a call's name is `RenderNames`' to give.
fn without_blocks(cfg: &CfgArtifact) -> CfgArtifact {
    CfgArtifact {
        start: cfg.start,
        end: cfg.end,
        end_by: cfg.end_by,
        block_count: cfg.block_count,
        insn_count: cfg.insn_count,
        blocks: Vec::new(),
        callsites: Vec::new(),
        switches: cfg.switches.clone(),
        frame: cfg.frame.clone(),
        stats: cfg.stats.clone(),
    }
}
