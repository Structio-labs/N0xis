# N0xis — Concept & Architecture (v1)

> Status: **alpha**. This document says why N0xis is shaped the way it is, and the shape below is built.
> What works on which format and processor is in [`docs/SUPPORT.md`](docs/SUPPORT.md), what comes next in
> [`ROADMAP.md`](ROADMAP.md), every command in [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md).
> Created 2026-07-08.

---

## 1. What N0xis is

N0xis is a **reverse-engineering and live-memory toolkit** for **Windows and
Linux**, driven through a stable CLI, whose `serve` session keeps one
image loaded for a program that asks many questions. x64 is the most complete processor; x86, ARM32 and
ARM64 are lifted in part, and WebAssembly is read but not decompiled. It analyzes both
**files on disk** (PE, ELF, WebAssembly modules) and **live processes** (runtime memory) through
one and the same analysis pipeline.

**The CLI is the primary frontend, and a person is the primary user** — someone at
a terminal who reads the output, pipes it through `jq`, and writes their own
scripts around it.
That the same versioned JSON is also trivially machine-readable is a *property* of
the contract, not a statement about the audience. Large shipped native application binaries are the best-exercised target, not the definition.
A native window over the same engine is being built in
[its own repository](https://github.com/Structio-labs/n0xis-gui) (see §2).

It is a **synthesis of two worlds that today live apart**:

1. **Static analysis tooling** — disassembly, an optimizing decompiler, types, xrefs.
2. **Live-memory tooling** — full *dynamic* memory work: value scanning,
   pointer-path scanning, AOB scanning, struct dissection, code injection,
   freeze/write, hooks, and a persistent table of watched values.

The two are normally separate programs: a memory scanner finds runtime *values*
without explaining the *code*, and a static analyzer explains code while treating
the running process as a secondary input. N0xis joins them, and does it **contract-first**: the command line
and its JSON come first, and a window is built on top of them (see §2).

> **One deterministic, inspectable analysis engine for a whole binary — on disk or
> running — with every capability reachable from a shell script as directly as
> from a program.** Contract-first, equally at home on a live process and a static
> file, with the static⇄dynamic seam as the capability it is designed around.

## 2. The one-line thesis (and the design choice behind it)

A GUI-first design puts scripting and automation on top of an interactive core,
and an optimizing decompiler normally exposes only its final C, not the
reasoning. N0xis is built the other way round:

- **Contract-first.** Every capability is a CLI verb
  that returns a versioned JSON artifact (`ok/data/meta`). A person reads
  it or pipes it through `jq`; a script parses the same bytes. There is
  no hidden interactive state. The window is a *thin layer over these same `ok/data/meta`
  artifacts*: it asks `n0xis serve` and holds no analysis of its own
  ([`docs/FRONTEND_STRATEGY.md`](docs/FRONTEND_STRATEGY.md)).
- **Explainable decompilation.** Every analysis pass emits an *inspectable*
  artifact: raw IR, SSA form, the propagation/DCE delta, recovered types, the
  structured control tree. You can ask "why is this condition `x > 4`?" or
  "what did DCE remove?" — from a prompt or a script, and impossible to
  ask of a finished C listing.
- **One pipeline, live + static.** Runtime and file analysis differ only in which
  *adapter* supplies bytes/symbols. The SSA→opt→types→render pipeline is byte-for-byte
  the same. (v0 already proved this with `IrSource`; v1 makes it a first-class seam.)
- **Deterministic & reproducible.** Same input → same output, no ML nondeterminism
  in the core. Runs are diffable and anchors are trustworthy.

### 2.1 The north-star — one model, many projections

A sharper way to state all of the above, and the direction the architecture is
converging on: **N0xis is not "a decompiler." It is a deterministic model of a
binary program — of which decompilation, provenance, live-memory analysis,
watchpoints, and scripted workflows are all *projections of one graph*, differing
only in which view you ask for, not in which tool you reach for.**

Be precise about what is true *today* versus where this points, because the
distinction is load-bearing (project law §6 — never overclaim):

- **True now.** The unification is real at the level of **one analysis core + one
  versioned contract + one source-adapter seam.** Runtime vs. static is a choice of
  adapter, not an `if` in the analysis; `provenance` already projects a *live*
  watchpoint hit back onto the *static* decompiler pipeline (`VA → module+RVA →
  function → decompiled block`). Those are genuinely different views of the same
  process.
- **Not yet.** There is no single *materialized* program-model object that every
  capability reads and mutates. Artifacts are **recomputed projections from the
  source bytes**, content-addressed and cached — not slices of a resident graph.
  The persistent truth today (`.n0x/`: names, types, comments, `.n0xt` tables,
  provenance links) is a thin layer, not a full model.

The direction — and why the analysis-depth work (memory SSA, interprocedural
summaries: Phase 10 of [`docs/HISTORY.md`](docs/HISTORY.md)) matters *beyond* decompiler
prettiness — is to **let `.n0x/` accumulate a derived, invalidatable summary layer
that *is* the model**, while keeping every artifact content-addressed and
recomputable. That is a deliberate design choice: a *mutable* analysis database
inherits one signature failure mode — drifting out of sync with the bytes it
describes. N0xis holds **sound over
complete**: the model is a *cache of summaries over a deterministic pipeline*,
never a mutable source of truth that can silently go stale — you can always
recompute and verify.

This is a stronger, more defensible position than "another RE tool" — **on the
explicit condition that it is stated exactly this honestly**: a unified pipeline +
contract + growing summary layer, *materializing toward* a full program model, not
a finished one.

## 3. Non-negotiable principles (project law)

These derive from the global engineering rules and are binding on every module:

1. **Modularity through contracts, not coupling.** Every module is usable and
   swappable on its own. Modules talk through stable contracts (trait / schema /
   API), never through hidden internal state. The core depends on *abstractions*;
   concrete implementations (a specific ISA, a specific data source, a specific
   frontend) are pluggable.
2. **Adapters isolate the outside world.** Anything OS-specific, format-specific,
   or process-specific lives behind an adapter trait. The analysis core never calls
   `ReadProcessMemory` or `goblin` directly.
3. **Single source of truth.** A contract duplicated across two sides (a JSON
   schema, a helper, a constant) is a bug — extract it. All schemas live in one
   crate; all tunables live in config/constants, never inline.
4. **Anti-hardcode.** No magic literals, paths, caps, ABI facts, or register
   names baked into logic. They live in named constants, an ISA descriptor, or
   config. Throwaway scripts are exempt.
5. **A powerful CLI.** One front end over the core API, with a `serve` session for
   many questions against one loaded image. (The MCP server `n0xis-mcp` answers part of
   the commands; it is deprecated and leaves in 0.4.0.)
6. **Never silently lose semantics: the goal, not yet the state.** An instruction
   or pattern the analysis can't raise is to stay in the text verbatim (as an
   `asm` node / comment) with a marker, so that text which is incomplete says so.
   Functions still come out wrong with nothing marking it: the README says how
   often, by size, and [`docs/SUPPORT.md`](docs/SUPPORT.md) lists the known cases.
   One part is held to a standing measurement: `crates/n0xis-arch/examples/prefix_audit`
   reports, per decoder flag, how many instructions carry it and how many the
   lifter models *without acknowledging it*. Last run: 0 over 74.6 M
   instructions.

7. **Reliability is measured, not asserted.** A capability is reliable only when
   a source that is *not this tool* confirms it, ranked by rung (an answer known
   before the question > the producer's own artifact > an independent tool > a
   second implementation > the thing compared against itself). Say **"not
   verified" out loud** — a missing measurement recorded as missing costs nothing;
   presented as a result it costs the product. A **confident wrong answer is the
   worst output** — worse than a crash, which at least announces itself — so one
   that is known is work to do, not a note to keep. A **boast is worse than a wrong number:** the number gets corrected by
   the next measurement, the boast never gets checked. And a claim is not real
   until it is **reproducible** — pinned to the exact target, version and build so
   a later reader can re-run it. [`docs/VERIFICATION.md`](docs/VERIFICATION.md) is
   where this is kept honest.
8. **The measurement is measured too.** Every instrument here has lied at least
   once: a check that took any refusal for the right one, an oracle using a
   definition the project had dropped, a before-and-after that mixed hand
   verdicts with executed ones. So:
   - **No number before calibration.** A check is first run on planted wrong
     answers it must catch, and on the build that has the defect, which it must
     show. Before a number is quoted outside the tree, the instrument is reviewed
     by someone handed the instrument and not the conclusion.
   - **Three numbers, never two:** right, wrong, and not stated. "Not known"
     beats a wrong answer, but it is not free: a move from right to not known is
     a loss and is reported as one, or wrong can fall by unknown rising.
   - **The strongest oracle needs nothing from the target but its bytes:** the
     processor running the image's own code beside what the tool printed. An
     oracle that needs the target's source is second best, because it cannot
     reach the images people actually open.
   - **Regression sets and accuracy sets are different things.** A set the
     project has fixed against says "nothing broke". Accuracy is measured only on
     code nobody on the project has seen: a new set each round, generated where
     it can be.
   - **A status lives where a check holds it.**
     [`docs/verification/ledger.toml`](docs/verification/ledger.toml) names each
     verified statement, its independent source and its test, and the gate fails
     when the test is gone. A ✅ in [`docs/HISTORY.md`](docs/HISTORY.md) means built.
   - **A recorded wrong answer is work, not documentation.** Known defects that
     give a silent wrong answer are triaged by harm after every round, and a
     release has a bar for them.

## 4. Architecture: layers & seams

```
FRONTENDS (output-side adapters)  ──── one stable core API + JSON contracts ────▶
    n0xis-cli    thin clap frontend (binary: n0xis)
    n0xis-mcp    MCP server — deprecated, leaves in 0.4.0
        │
        ▼
n0xis-pipeline
    PassManager — schedules passes, caches artifacts, incremental recompute
        │
        ▼
n0xis-core   (pure analysis — NO I/O, NO OS)
    static:   decode → cfg → ir → ssa → propagate/fold → dce
              → type-infer → control-structure → render(pseudo-C)
    dynamic:  value-scan / pointer-path / AOB / struct-dissect / diff
              / provenance / structural-predicate / ui-locate
    depends only on the seams below (traits, never concrete impls):
        ├── n0xis-arch      trait Arch          (X64 with 32-bit x86, Arm64, Arm32; WebAssembly in n0xis-wasm-arch)
        └── n0xis-sources   MemorySource / SymbolProvider / ModuleProvider
                            impls: ImageSource, LiveProcess, LinuxProcess,
                                   Snapshot, RemoteAgent
        │
        ▼
n0xis-project    .n0x/ analysis DB — names, types, notes, patches, .n0xt tables

n0xis-contracts  all wire schemas + shared types — single source of truth
                 (depended on by every crate above)
```

### The 20 crates (Cargo workspace, `crates/*`)

| Crate | Responsibility | Depends on | Never touches |
|---|---|---|---|
| `n0xis-contracts` | All wire schemas (`n0xis.*.vN`), shared value types (`Va`, `Symbol`, `Reg`). Single source of truth. | serde | everything else |
| `n0xis-arch` | ISA abstraction (`trait Arch`) and its implementations: `X64` (iced-x86, 64-bit and 32-bit), `Arm64` (disarm64), `Arm32` for A32 and T32 (yaxpeax-arm). Decoding, lifting to the micro-IR, the register model, calling conventions. The ARM lifts cover part of the instruction set; the rest stays in the text as `asm`. | contracts, iced-x86, disarm64, yaxpeax-arm | OS, I/O, sources |
| `n0xis-sources` | Input adapters: `MemorySource` / `SymbolProvider` / `ModuleProvider` + `ImageSource` (a file, through the format seam's `Image` trait and its readers for PE, ELF and WebAssembly), `LiveProcess` (Win32), `LinuxProcess`, `Snapshot`, `RemoteAgent` (over SSH or any other command that carries stdio). Also the `debug` (sw/hw breakpoints, cross-process unwind) and `input` (injection probe) adapters. | contracts, windows-sys, goblin | analysis logic |
| `n0xis-core` | Pure analysis passes over `Arch` + source traits: CFG, IR, **SSA, propagation, DCE**, type inference, control structuring, pseudo-C render, xref, slice, plus the dynamic passes (scan/aob/pointer/dissect/valueset/deobfuscate/diff/provenance/concept_grep/constident/bindings/sigvalidate/structural/ui_locate). **No I/O, no OS.** | contracts, arch (trait), sources (traits) | concrete adapters |
| `n0xis-project` | `.n0x/` analysis database: functions, names, types, comments, selections, patches, dumps, `.n0xt` tables, session, ir-cache. Versioned truth. | contracts | analysis logic |
| `n0xis-pipeline` | Wires a source + arch + project into the core; `PassManager` schedules/caches passes (content-addressed artifacts). | all core-side crates | frontend concerns |
| `n0xis-frontend` | The shared frontend seam: source resolution (all five target forms + the `.n0x/` session default), ISA selection, argument parsing, and the **capability registry** — one `Plugin` trait through which built-in analysis and external process plugins both register, with `build_registry()` as the single composition point. Exists because two frontends each used to carry their own copy of the first three, and had already drifted. | core, contracts, arch, sources, project | analysis internals, frontend-specific I/O |
| `n0xis-cli` | Thin clap frontend → pipeline calls → JSON. The living command surface ([`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md)); the ported v0 commands live on inside that same current reference. | frontend, pipeline, contracts | analysis internals |
| `n0xis-mcp` | MCP server: exposes 27 tools with the same `ok/data/meta` envelope. Deprecated: leaves in 0.4.0. | frontend, pipeline, contracts | analysis internals |
| `n0xis-bitsquid` | Bitsquid bundle format adapter (archives, resource types). Pluggable asset-format adapter. | contracts | core (never depended on by it) |
| `n0xis-flirt` | Byte-pattern signatures: makes them from a library, and names an unnamed function that matches one. | nothing | core, OS |
| `n0xis-pdb` | Program databases (PDB): function names and stated lengths, and which image a PDB belongs to. | pdb2 | core, OS |
| `n0xis-il2cpp` | IL2CPP managed layer: imported name indices, the metadata file, runtime types in a live process. | contracts, sources (traits) | core |
| `n0xis-wasm` | WebAssembly modules: sections, index spaces, instructions. No I/O. | nothing | every other crate |
| `n0xis-wasm-arch` | WebAssembly as an `Arch`: decodes bodies and resolves calls by function index. Lifts nothing yet. | arch, wasm, contracts | core, OS |
| `n0xis-update` | Updates, and the only network client in the tree. Fetches and verifies a signed manifest, installs by rename, rolls back, runs the daily check. Linked by the two doors only (docs/design/UPDATE.md). | ureq (rustls), ring | contracts, arch, core, every analysis path |
| `n0xis-feedback` | A feedback report's wire form for both sides: schema, limits, framing, proof of work. No I/O (docs/FEEDBACK.md). | serde, ring | contracts, arch, core, every analysis path |
| `n0xis-feedback-receiver` | The feedback service, loopback only behind a proxy. Never linked by the tool. | tiny_http, ring | every crate of the tool |
| `n0xis-lua` | Offline LuaJIT 2.0 bytecode dump decoder/patcher (header, prototypes, instructions, constants). Pluggable scripting-format adapter. | serde | core, OS |
| `n0xis-luajit` | Live LuaJIT VM introspection: finds/decodes GC objects (starting with `GCstr`) directly in a running process's heap via `MemorySource`, no per-string hand-picked byte pattern. Sibling to `n0xis-lua` (live vs. offline), not a dependency of it. | contracts, sources (traits) | core, concrete OS calls |

**Test of correct boundaries:** you can `cargo test -p n0xis-core` with a mock
in-memory `MemorySource` and a mock `Arch`, with zero Windows APIs linked. If you
can't, a boundary leaked.

## 5. The three key seams (in detail)

### 5.1 Source seam — `n0xis-sources`

Replaces v0's `enum IrSource { Live, Static }` with traits (shortened here):

```rust
pub struct Va(pub u64);            // typed virtual address (contracts)
pub struct Symbol { pub va: Va, pub module: String, pub name: String, pub kind: SymKind }

pub trait MemorySource {
    fn read(&self, va: Va, len: usize) -> Result<Vec<u8>>;
    fn contains(&self, va: Va) -> bool;
}
pub trait SymbolProvider { fn symbol_at(&self, va: Va) -> Option<Symbol>;
                           fn iat_slot(&self, va: Va) -> Option<Symbol>; }
pub trait ModuleProvider  { fn modules(&self) -> &[Module];
                            fn owner_of(&self, va: Va) -> Option<&Module>; }
```

Implementations: `LiveProcess` and `LinuxProcess` (a running process), `ImageSource`
(a file, whichever format it is), `Snapshot` (a memory dump kept for reproducible
offline runs), and `RemoteAgent` (the same reads from another machine, over SSH or any
command that carries stdin and stdout).
**Runtime vs static stops being an `if` in analysis; it's a choice of adapter.**

### 5.2 ISA seam — `n0xis-arch`

```rust
pub trait Arch {                                    // shortened
    fn decode(&self, bytes: &[u8], va: Va) -> Result<DecodedInsn, DecodeError>;
    fn lifting(&self) -> Lifting;                    // how much of the ISA is lifted
    fn lift(&self, insn: &DecodedInsn, abi: &str) -> Vec<MicroStmt>;  // → arch-neutral micro-IR
    fn branch_condition(&self, mnemonic: &str, flags_value: &MicroExpr) -> MicroExpr;
}
```

`X64` is the reference impl, but *all* x64/Win64 knowledge (arg regs, volatile
regs, ABI, flag semantics) lives here — never in the passes. This is the seam that
made **`Arm64`** possible without rewriting analysis. Its decoder and CFG were measured
on a real AArch64 library (2026-09-07): 2 381 of 2 381 function extents exactly equal to
the symbol table, 0 invariant violations across 46 757 CFG edges. Its lift is partial:
base integer arithmetic, flags and branches go through SSA like x64, and what is not
lifted, loads and stores first of all, stays in the text as `asm` and lowers `quality`.

That verification is also what found the seam's own defect: nothing consulted
the *image's* declared machine, so an AArch64 file was decoded as x86-64 by
default — and the IR cache, keyed without the decoder, then served that answer
to a caller who had explicitly asked for arm64. An ISA is a fact the file
states; the seam now takes it from there.

### 5.3 Pass seam — `n0xis-core`

Every analysis step is a pass with a typed input/output contract, as in LLVM:

```rust
pub trait Pass {
    type In;  type Out;
    fn name(&self) -> &'static str;                 // stable id, schema-linked
    fn run(&self, ctx: &Ctx, input: Self::In) -> Result<Self::Out>;
}
```

The canonical pipeline:

```
decode ─▶ cfg ─▶ lift(micro-IR) ─▶ ssa-construct ─▶ propagate/fold ─▶ dce
       ─▶ type-infer ─▶ control-structure ─▶ render(pseudo-C)
```

Each pass emits a schema'd artifact the frontends can request individually.

## 6. The decompiler pipeline

This is where v0 was weakest (a linear instruction transliterator: `mov`→`dst=src`,
registers printed as `rax`/`rcx` verbatim, conditions from a fragile "last cmp"
heuristic). v1 makes the optimizing IR the core, structured as real passes:

1. **micro-IR lift** — each instruction → typed expression/statement tree (via
   `Arch::lift`), not strings. Flags modeled explicitly as values.
2. **SSA construction** — dominance-frontier phi insertion + renaming. Genuine SSA,
   not per-block value numbering. Artifact: `n0xis.ir.ssa.v1`.
3. **Optimization passes** (to fixpoint, budgeted):
   - copy propagation, constant propagation + folding,
   - **expression propagation** — the readability win: `rax=f(); x=*(rax+8)` collapses
     to `x = *(f()+8)`, and field access becomes `state->count`-style;
   - **DCE** — liveness-based removal of dead defs, dead spills, unused flag computations.
   - Artifact: `n0xis.opt.delta.v1` (what each pass changed — the "explainable" bit).
4. **Type inference** — stack-slot coalescing into named locals, size/signedness
   from access + branch context, struct/field recovery, propagation across calls
   and known API signatures. Kills v0's blanket `uint64_t` + `local_XX`.
5. **Signature recovery** — real arity and return type (which of rcx/rdx/r8/r9/stack
   are read before write; whether rax is consumed by callers) instead of the fixed
   `void sub_X(uint64_t rcx, rdx, r8, r9)`.
6. **Control structuring** — port v0's dominator/post-dominator +
   natural-loop + `if/else`/`while`/`for`/`do-while` + `&&`/`||` reconstruction as a
   pass consuming the *optimized* IR (v0 ran it over raw instructions).
7. **Render** — pseudo-C from the optimized, typed, structured IR.

Because the source is an adapter, this whole chain runs identically on a **live
process** and a **static file** — satisfying "works at runtime too" by construction.

## 7. Design choices behind this shape

| Axis | Common alternative design | N0xis |
|---|---|---|
| Primary interface | GUI; scripting bolted on | CLI contract; the GUI is a client of it |
| Decompiler internals | black-box microcode | every pass emits inspectable JSON |
| Live + static | separate tools/flows | one pipeline, adapter-selected |
| Determinism | mostly | strict, reproducible core |
| Automation ergonomics | plugin-in-GUI | stable JSON schemas, the CLI and its `serve` session |
| Extensibility | plugin API | swappable adapters (source/arch/pass) |

Raw decompiler maturity is a decades-long body of work and is not what this
project is built around. Its focus is elsewhere: scriptable, inspectable, unified
live/static, reproducible. The GUI rides on top of these same artifacts and
does not replace the contract.

## 8. Expectations / definition of done (per capability)

- **Sound before pretty.** Never emit wrong pseudo-C; degrade to labeled/asm.
- **Every pass is independently testable** with mock sources/arch, no OS linked.
- **Every output is a versioned schema** in `n0xis-contracts`; breaking a schema
  bumps its `vN`.
- **The CLI surface is documented in [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md)**
  — the current, living command reference (not a frozen v0 snapshot). The ported v0
  commands live on inside that same reference, and new capabilities are additive.
- **Regression gate:** the rewrite is not "done" until `ir build`, `disasm`,
  `function discover`, `xref`, switch resolution and `decomp pseudo` equal or improve on
  v0 output on a fixed corpus of test functions (captured from the archived binary).
- **Quality bar for pseudo-C:** on the motivating example
  (a captured v0 decompiler transcript) no bare
  `rax`/`rcx` in the common path; memory dereferences resolved to named
  fields/locals; conditions provably correct under intervening flag writes.

### Maturity gate (alpha → beta → 1.0)

Status is a claim like any other — earned, not chosen.

- **alpha** (now): parts of the x64 static core are verified against external sources
  ([`docs/verification/ledger.toml`](docs/verification/ledger.toml) names which);
  breadth — ARM decompilation, IL2CPP, live-memory depth — is partial or
  self-tested only, and the JSON contract may still move.
- **beta** requires, all at once: **zero known confident-wrong-answers**; **every
  headline claim reproducible from the repo** (target + version + build-id pinned,
  not "measured somewhere"); the **verification harness itself trustworthy** (no
  starved contexts, no un-run axes); **robustness proven** (malformed input never
  panics or OOMs); **defect-class hunting a standing, repeatable instrument** with
  the open list published; and **real targets beyond the developer's own corpus**
  (a fix measured on one input is not a fix).
- **1.0** requires outside users who have exercised the contract without it moving
  under them.

"Kill every bug" is not the bar — no non-trivial program reaches it, and as a
goal it is itself an unmeasurable claim. The bar above is stronger: bounded
unknowns, reproducible knowns.

---

## 9. Dynamic memory layer — a first-class peer

Dynamic memory work is **not a side feature** — it is a peer of static analysis and
shares the same adapter + pass + contract model. It lives mostly in `n0xis-core`
(scan/diff algorithms are pure) over the `MemorySource` adapter, with the live
Win32 bits in `n0xis-sources`.

The capability set this layer is built to cover:

- **Value scanning** — exact / unknown-initial / increased / decreased / changed /
  unchanged / range, over typed views (i8..i64, f32/f64, string, AOB). Iterative
  filtering of a result set across snapshots.
- **Pointer-path scanning** — find stable multi-level pointer chains
  (`[[base+a]+b]+c`) that survive restarts/ASLR; rescan/validate them.
- **AOB (array-of-bytes) scanning** — signature scan with wildcards; used for
  code-cave/anchor discovery and version-resilient hooking.
- **Struct dissection** — walk a region as a struct, infer field sizes/types
  (fused with static type recovery).
- **Write / freeze** — one-shot write, continuous freeze, and script-driven writes.
- **Code injection / patching** — the existing `patch` surface + code caves +
  detour/trampoline hooks, all with persisted undo.
- **Hooks / timers** — value-change watchpoints (HW breakpoints, incl. conditional
  `--when reg=value`), periodic re-scan; a time-scaling hook is a later stretch.

Every one of these is a CLI verb returning a schema'd artifact — so a
shell script can drive a full scan→filter→freeze loop headlessly.

## 10. Own table format — `.n0xt`

The persistent artifact of a session, stored in `.n0x/tables/`. It is a
watched-value entry list — address, pointer path, AOB, type, description,
hotkeys, groups — plus everything the static side knows:

- Entries: address / typed pointer-path / AOB signature, value type, description,
  hotkeys, groups.
- Scripts (enable/disable) — but sandboxed and declarative where possible.
- **The N0xis superset:** each entry can link to its **recovered function**,
  **recovered struct + field**, and **value provenance** (what code writes/reads it),
  plus a **verification state** (last confirmed live, on which module version/hash).
- Deterministic, diffable, hand- and machine-authorable text format (TOML/JSON core, not opaque
  binary), versioned like every other contract in `n0xis-contracts`.

## 11. Capability registry + a standing review loop

Rather than one summary claim, the project keeps a **registry of the things that
sit on the static⇄dynamic seam**, and a **standing review process** that keeps that
registry honest as both sides change:

> **The review loop:** for each capability area, (a) map what the established
> static and live-memory workflows already cover, (b) map what we do, (c) find the
> gap that is not well covered anywhere — usually on the static⇄dynamic seam,
> (d) decide whether it is worth filling, and (e) record it, its rationale, and
> its status. Re-run it as the field and the project change.

The registry itself is kept outside the public repository.

### #1: Provenance-Driven Memory Intelligence

The capability that requires spanning both worlds:

> **Any runtime value auto-resolves to its meaning, and any intent auto-resolves to
> a verified change — by fusing dynamic scanning with the SSA decompiler.**

- **Value → meaning (provenance).** Scan for a value; N0xis runs *find-what-accesses*
  (HW breakpoints), resolves each `VA → module+RVA → recovered function`, decompiles
  it, and returns a **provenance graph**: *"this is `balance`, field `+0x68` of `Account`,
  written by `sub_X` as `balance - amount`, from the transfer handler."* The output is the
explained, typed causal chain — as JSON — not an address on its own and not code
on its own.

Why it matters: it collapses the manual static⇄dynamic bridge into one automated,
explainable, scriptable operation — the reason the two worlds must share one core.
Other candidates in the portfolio (version-resilient anchors, typed pointer-path
fusion, snapshot-diff causal attribution, cross-version binary diffing, UI-layer
localization, …) live in the registry.

## 12. Naming & compatibility policy

The project is named **N0xis** (pronounced "Noxis") — chosen 2026-07-08 (candidates
considered: N0xRE, N0xZ, BinaryZ, BinaryX; `n0xis` verified free on crates.io / npm /
PyPI and on the `.io` / `.dev` / `.app` domains). The name reads as a real,
brandable token, keeps the `n0x` visual lineage, and carries fitting connotations
("noxious" + phonetically near "nexus" — the static⇄dynamic *fusion* thesis).

Token policy (to keep brand consistent without breaking existing installs):

- **Brand / prose / crates:** `N0xis`, crates `n0xis-*`.
- **CLI binary:** `n0xis`, and no other name in a document or a message. `n0x` is left where a
  program reads it: the `.n0x/` directory, the `[n0x]` lines on stderr, the older schema names.
- **New v1 wire schemas:** `n0xis.*.vN`. The ported v0 schemas remain `n0x.*`
  (back-compat, reserved in [`n0xis-contracts` `schema.rs`](crates/n0xis-contracts/src/schema.rs);
  a few are still **live** — e.g. `n0x.decomp.pseudo.v1`, used by `decomp pseudo`).
  The current command reference is [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md).
- **Kept as-is for back-compat:** the project dir `.n0x/`, the `n0x.cmd` shim, and
  the `.n0xt` table extension (reads as "n0xis table").
- **License:** **PolyForm Noncommercial 1.0.0** — source-available, noncommercial
  use only (not OSI open source); the repo is public (a commercial license is
  available on request).
- **GitHub:** [`github.com/Structio-labs/N0xis`](https://github.com/Structio-labs/N0xis).
