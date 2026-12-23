---
tags: [moc, index, project/n0xis]
aliases: [Index, Project Map, Hub, MOC]
---

# N0xis — Project Map

Central navigation hub (map-of-content) for **N0xis** — a CLI-driven reverse-engineering + live-memory toolkit. Open this folder as an **Obsidian vault** for backlinks, the graph view, and bidirectional navigation across every document below.

N0xis (pronounced "Noxis") ships one binary invocable as either **`n0xis`** or **`n0x`**. It is an RE / dynamic-analysis toolkit — static analysis + first-class live memory + provenance — not a maker of packaged memory-editing tools. Status: **alpha**, PolyForm Noncommercial 1.0.0, public at `github.com/Structio-labs/N0xis`.

> Navigation: [[README]] · [[CONCEPT]] · [[ROADMAP]] · [[CLI_COMMANDS|CLI reference]] · [[PRODUCT_POLICY]] · [[COMMUNITY_ROADMAP]] · [[CONTRIBUTING]]

---

## High-level architecture

Two frontends drive **one** analysis engine. Everything goes in and comes back as the same JSON envelope, so a human at a terminal and an MCP client speak to identical code paths.

### Frontends (2)
- **`n0xis` (alias `n0x`)** — the CLI. Thin clap frontend. See [[CLI_COMMANDS]].
- **`n0xis-mcp`** — MCP server over stdio; same `{ok,data,meta}` envelope, tool names mirror CLI verbs; plus `capability_list` / `capability_run`, through which every registered capability is reachable without a per-command tool.

### The pass pipeline (source → arch → core → project)
```
source adapter  →  arch decode  →  core analysis passes  →  project (.n0x/) persistence
  (I/O + OS)       (ISA trait)      (pure, no I/O, no OS)      names/types/patches/tables
                         └──────── n0xis-pipeline wires all three + content-addressed caching ────────┘
```
`cargo test -p n0xis-core` links **zero** Windows/OS crates — the boundary law that keeps analysis pure and portable.

### The source-adapter seam
Analysis commands take **exactly one** target source, or fall back to the `.n0x/` session default:
`--pid` (live process) · `--file` (an image file: PE or ELF, opened by whichever reader of the format registry recognizes it) · `--snapshot <name>` (reloaded capture) · `--remote-cmd "<argv>"` (SSH/Tailscale remote agent) · `--bytes "<hex>"` (inline, some commands). Same passes run against any of them.

### The 20 crates (Cargo workspace, members = `crates/*`)
| Crate | Role | Depended on by core? |
|---|---|---|
| `n0xis-contracts` | All wire schemas (`n0xis.*.vN`) + shared value types (`Va`, `Symbol`, `Reg`). Single source of truth. | — |
| `n0xis-arch` | ISA abstraction (`trait Arch`) + **X64** (iced-x86, full pipeline) + **Arm64** (disarm64; CFG/discover/xref/goto+structured decomp). SSA-opt & flag-precise conditions are x64-only. | — |
| `n0xis-sources` | Input adapters: `ImageSource`, one adapter over the format seam's `Image` trait and its one registry of readers (PE and ELF, over goblin), `LiveProcess` (Win32) and `LinuxProcess`, `Snapshot`, `RemoteAgent`, plus `debug` (sw/hw breakpoints, unwind) and `input` (injection probe). | — |
| `n0xis-core` | Pure analysis passes — CFG/SSA/opt/DCE/typeinfer/structure/render/xref/slice/scan/aob/pointer/dissect/valueset/deobfuscate/diff/provenance/concept_grep/constident/bindings/sigvalidate/structural/ui_locate. **No I/O, no OS.** | — |
| `n0xis-project` | `.n0x/` analysis DB: names/types/comments (annotate), selections, patches, dumps, `.n0xt` tables, session, ir-cache. | — |
| `n0xis-pipeline` | Wires source + arch + project into core; content-addressed artifact caching. | — |
| `n0xis-frontend` | The shared frontend seam every frontend goes through: source resolution (`--pid`/`--file`/`--snapshot`/`--remote-cmd`/`--bytes` + the `.n0x/` session default), ISA selection, argument parsing, and the **capability registry** (built-in analysis and external plugins register through one `Plugin` trait; `build_registry()` is the single composition point). | — |
| `n0xis-cli` | Clap frontend (binary `n0xis`, alias `n0x`). | — |
| `n0xis-mcp` | MCP server frontend (binary `n0xis-mcp`). | — |
| `n0xis-flirt` | Clean-room byte-pattern signature matcher: fingerprint an unnamed function and recover its library name from a pattern database. | **No** |
| `n0xis-bitsquid` | Bitsquid bundle format adapter. | **No** |
| `n0xis-lua` | Offline LuaJIT 2.0 bytecode disassembler/patcher. | **No** |
| `n0xis-luajit` | Live LuaJIT VM introspection (GCstr discovery in a running process). | **No** |
| `n0xis-pdb` | Program databases (PDB): what a PE's debug information says about its functions (names, stated lengths) and which image it belongs to (GUID and the debug-information stream's age), behind its own types with the reader (`pdb2`) inside. Untrusted input: fuzzed from its first commit. | **No** |
| `n0xis-wasm` | WebAssembly modules: every section, index space and instruction of the WebAssembly 3.0 binary format (typed references, garbage-collected types, tail calls, exception handling, relaxed SIMD, memory64, multiple memories) with threads and legacy exception handling, read into its own types with no I/O. Untrusted input: thousands of corrupted copies per fixture and a byte-exhaustive sweep of the module-level decision points. The third `Image` reads a module through it (`n0xis-sources`, feature `static-wasm`). | **No** |
| `n0xis-update` | Updates: the only network client in the tree, on `ureq` and rustls. Fetches and verifies a signed manifest, installs by rename, rolls back, runs the daily check. Linked by the two doors only, and `scripts/check_boundary.sh` holds that (docs/design/UPDATE.md). Also posts a feedback report the user asked to send. | **No** |
| `n0xis-feedback` | A feedback report's wire form, for both sides: the schema (no field for anything about what is analysed), its limits, the framing, the proof of work. No I/O (docs/FEEDBACK.md). | **No** |
| `n0xis-feedback-receiver` | The service that receives feedback: loopback only behind a proxy, checks before it stores, a spool with a quota, `export` and `delete` by digest. Never linked by the tool. | **No** |
| `n0xis-wasm-arch` | WebAssembly as an architecture: decodes a module's bodies at their module offsets and resolves calls by function index; lifts nothing yet (stage 3). An adapter joining the ISA seam to the module reader, so the pure crates name neither. | **No** |
| `n0xis-il2cpp` | IL2CPP managed layer (Phase 12): imported managed symbol indices served through `SymbolProvider`, plus a native `global-metadata.dat` reader and live runtime-type discovery (`il2cpp metadata` / `icalls` / `classes` / `obj`). Address spaces are explicit, so an IL2CPP WebGL dump can never bind to a native PE. | **No** |

One layer is deliberately **not** in this table: the WARP interoperability
layer (structural function-identity GUIDs and a `.warp` reader) is a plugin in a
separate repository. It is not built here, and `crates/n0xis-warp/` is
git-ignored so a local checkout cannot re-enter this repo. Nothing in this build
reads a `.warp` file.

### Status at a glance (verify against [[ROADMAP]] before quoting)
- **Phases 1–7: done.** Phase 3 optimizing SSA decompiler; 4b live memory (value/pointer/AOB scanning, freeze, patching); 4c provenance; 5 MCP; 6 persistence/caching/snapshot/remote/perf; 7 ARM64 + value-set + deobfuscation + diffing.
- **ARM64 (measured 2026-09-07):** the **decoder and CFG are verified to x64's standard** on a real AArch64 library — 2 381/2 381 function extents exactly equal to the symbol table, 0 invariant violations across 46 757 CFG edges. ⚠️ The **decompiler is not**: the AArch64 lift/SSA is not built, so `decomp pseudo` reports `quality: 0.0` and falls back to `asm:` nodes. Say "decoder and CFG verified, decompiler x64-only" — never "ARM64 works."
- **Phase 8 (spec-first method tooling):** 6/7 named commands landed + hex-everywhere audit closed (merged into `main`). ⬜ **Region caching as a built-in scan option is the single open item.**
- **Phase 9 (UI-layer localization): marked INVALID (2026-10-04).** The deliverable, screen region → memory on a real target, is **not implemented**: `ui locate` only hit-tests one hardcoded AABB layout and was exercised on synthetic buffers and a planted element. Do not cite it as a capability. See the ROADMAP Phase 9 status and [[docs/PHASE9_UI_LOCATE_BRIEF|Phase 9 brief]].
- **Phase 11 (machine-readable output): done and committed.**
- **Phase 12 (IL2CPP managed layer): ⏳ items 0–2 + live discovery.** `il2cpp import` / `il2cpp symbols` import an external dump (Il2CppDumper `script.json`) as a named index under `.n0x/il2cpp/`, with the address convention *measured* against the target rather than assumed, and IL2CPP WebGL indices structurally barred from binding to a native image. `il2cpp metadata` reads `global-metadata.dat` natively (no external dumper for the version-independent half); `il2cpp icalls` / `classes` / `obj` discover engine natives and the runtime type system on a live process; and the imported index now chains through the `SymbolProvider` seam so `decomp pseudo` / `xref` / `function trace` render managed names automatically. ⬜ Devirtualization (item 3) is still open.

The command count is auto-generated by `n0x guide` from the clap tree, so it never drifts; rebuild to see the current total (the WARP interoperability layer has been split out into a separate plugin repository and is no longer part of this tree). It currently reports **125 leaf commands**, and `crates/n0xis-cli/tests/docs_match_binary.rs` fails the build if a document says otherwise.

Of the 68 capabilities registered, **67 are dispatched by the CLI**; `function.discover` is reached only from MCP and `capability run`, and the CLI keeps its own handler for the same work. Counted from the names `main.rs` passes to `run_capability` — including the three (`ir.cfg`, `ir.dot`, `ir.explain`) it passes through a variable, which a first count of this missed and reported as unreachable. See the ROADMAP's "Engineering hardening" section for the migration state.

---

## Document index

| Document | Role | Audience |
|---|---|---|
| [MAP.md](MAP.md) — [[MAP]] | This hub — map of content, architecture summary, navigation | everyone |
| [README.md](README.md) — [[README]] | Project front door: what it is, install/build, quick start | everyone |
| [CONCEPT.md](CONCEPT.md) — [[CONCEPT]] | Vision & design philosophy (positioning, contract-first stance, GUI stance) | dev, reviewer, agent |
| [ROADMAP.md](ROADMAP.md) — [[ROADMAP]] | Phase-by-phase plan + live status (legend 🎯✅⏳⬜⚠️) | dev, agent |
| [docs/CLI_COMMANDS.md](docs/CLI_COMMANDS.md) — [[CLI_COMMANDS]] | **Current** command reference — every leaf command, args, schemas | agent, dev, user |
| [docs/SUPPORT.md](docs/SUPPORT.md) | Formats and processors: what works on each, and what is known to be wrong | everyone |
| [docs/UPDATES.md](docs/UPDATES.md) | How a newer release is found and installed, and what a feedback report holds | user |
| [docs/PRODUCT_POLICY.md](docs/PRODUCT_POLICY.md) — [[PRODUCT_POLICY]] | Positioning, scope, and ethics — RE/dynamic-analysis | contributor, user |
| [docs/COMMUNITY_ROADMAP.md](docs/COMMUNITY_ROADMAP.md) — [[COMMUNITY_ROADMAP]] | Community/backlog items and how contributions slot in | contributor |
| [docs/PHASE9_UI_LOCATE_BRIEF.md](docs/PHASE9_UI_LOCATE_BRIEF.md) — [[docs/PHASE9_UI_LOCATE_BRIEF\|Phase 9 brief]] | Phase 9 design + definition-of-done (incl. the live §9.3 test still owed) | dev, agent |
| [CONTRIBUTING.md](CONTRIBUTING.md) — [[CONTRIBUTING]] | How to build, test, and contribute; CLA note for outside PRs | contributor |

> The current command reference is [[CLI_COMMANDS]] (`docs/CLI_COMMANDS.md`) — the live reference, not a frozen snapshot.

---

## By topic

### Static analysis & the decompiler
The Phase 3 optimizing SSA decompiler is the largest subsystem here. Build IR, decompile to pseudo-C, slice, xref, discover/trace functions, diff.
- Commands: `ir {build,explain,dot,slice,manifest,value-set,deobfuscate}`, `decomp pseudo --style goto|structured|ssa`, `function {discover,trace}`, `xref {to,from,string}`, `diff functions`. Full detail in [[CLI_COMMANDS]].
- ISA support: x64 (full) and ARM64 (⚠️ implemented and self-tested; SSA-opt & flag-precise conditions x64-only) — [[ROADMAP]] Phase 7.
- Where it lives: `n0xis-arch` (decode) + `n0xis-core` (passes).

### Dynamic memory / live analysis
Value scanning with true snapshot-backed narrowing, AOB, pointer paths, region dissect, patches with an undo journal, tables, breakpoints/watchpoints.
- Commands: `scan {value,filter,aob,pointer-path,dissect}`, `mem {read,write,map}`, `patch {dry-run,apply,list,show,undo,detour}`, `table {add,list,show,rm,pin}`, `debug {await-hit,watch,attach}`. See [[CLI_COMMANDS]].
- ⬜ Region caching as a built-in scan option is the one open Phase 8 item ([[ROADMAP]]).

### Provenance (Phase 4c)
Watchpoint × decompiler: arm a hardware watchpoint on a value, wait for one real hit, and explain the exact decompiled statement responsible — with a true cross-process x64 caller chain from `.pdata`/`.xdata`.
- Command: `provenance trace` (also exposed over MCP). See [[CLI_COMMANDS]].

### Asset bundles & LuaJIT
Bitsquid bundles + offline and live LuaJIT introspection.
- Commands: `bundle {list,extract,repack}`, `lua {disasm,patch,strings,table,combo,seedscan}`. See [[CLI_COMMANDS]].
- Crates: `n0xis-bitsquid`, `n0xis-lua` (offline), `n0xis-luajit` (live GCstr discovery) — none depended on by core.

### Spec-first method tooling (Phase 8)
Turning a repeatable RE methodology's recipes into commands: `concept grep`, `locate by-transition`, `input probe`, `const identify`, `bindings list`, `sig validate`. 6/7 landed and merged into `main`. See [[CLI_COMMANDS]].

### UI-layer localization (Phase 9 — marked invalid)
Hit-test a live target's own retained scene-graph AABBs from outside — no graphics-API hooking, no frame capture. `ui locate --rect` (CLI + MCP), built on the internal `scan structural` primitive (`n0xis.scan.structural.v1` — a core primitive, **not** a runnable CLI subcommand), plus the conditional HW watchpoint `debug watch --when`. ❌ **Phase 9 is marked invalid:** screen region → memory is not implemented on real targets; the commands exist but are labelled not validated. See [[docs/PHASE9_UI_LOCATE_BRIEF|Phase 9 brief]].

### The JSON contract — `{ok,data,meta}`
Every command emits exactly one JSON object: `{"ok":true,"data":{…},"meta":{"schema":"n0xis.*.vN",…}}` on success, `{"ok":false,"error":{…}}` on failure; the two session servers are the exception, `serve` printing one envelope per line, a ready envelope and then one for each request of its session, and `remote-serve` speaking its own line-by-line JSON protocol (not the envelope) to the `--remote-cmd` side. `--pretty` indents; non-zero exit on `ok:false`; stderr progress is prefixed `[n0x]` (safe to ignore in scripts). New v1 schemas are `n0xis.*.vN`; a few ported shapes keep the archived `n0x.*.v1` id for back-compat. `meta.schema` names the payload shape and is defined once in `n0xis-contracts`. The same envelope is what the MCP server returns as a string. See [[CLI_COMMANDS]] (envelope + schema map) and [[CONCEPT]].

---

## Working modes

| Goal | Read first | Then |
|---|---|---|
| First run — understand & try it | [[README]] | [[CLI_COMMANDS]] → run `n0x guide` |
| Continue implementation | [[ROADMAP]] | [[CLI_COMMANDS]] → the relevant crate under `crates/` |
| Drive it from a script (CLI or MCP) | [[CLI_COMMANDS]] (envelope + schemas) | `n0x guide` (auto-generated catalog) |
| Onboard into the project | [[MAP]] (this file) | [[CONCEPT]] → [[ROADMAP]] → [[CONTRIBUTING]] |
| Contribute / open a PR | [[CONTRIBUTING]] | [[PRODUCT_POLICY]] → [[COMMUNITY_ROADMAP]] |

---

## Conventions for this vault

- The auto-generated `n0x guide` (from the live clap tree) is the source of truth for the command catalog — [[CLI_COMMANDS]] mirrors it in prose but the binary never drifts.
- Keep **"implemented and self-tested"** strictly distinct from **"verified."** ARM64 is the standing example: self-tested, not live-verified. Phase 9 `ui locate` is below even that: marked invalid, not a capability.
- Roadmap legend everywhere: 🎯 milestone · ✅ done · ⏳ in progress · ⬜ todo · ⚠️ caveat.
- This hub only references — it never duplicates content. If a fact lives in two places, one of them is wrong.
