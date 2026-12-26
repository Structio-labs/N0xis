# N0xis: project map

Where everything is: the parts of the program, the commands by subject, and every document. This page only points. If a
fact stands here and somewhere else and the two differ, believe the other place and tell us.

One binary answers to two names, **`n0xis`** and **`n0x`**. Status: **alpha**, under
[PolyForm Noncommercial 1.0.0](LICENSE), at [github.com/Structio-labs/N0xis](https://github.com/Structio-labs/N0xis).

## How it is put together

```
source adapter  →  arch decode  →  core analysis passes  →  project (.n0x/) persistence
  (I/O + OS)       (ISA trait)      (pure, no I/O, no OS)      names/types/patches/tables
                         └──────── n0xis-pipeline wires all three + content-addressed caching ────────┘
```

`cargo test -p n0xis-core` links no operating-system crate. That is the rule that keeps analysis separate from where the
bytes come from, and `scripts/check_boundary.sh` holds it.

**Where the bytes come from.** An analysis command takes one target, or uses the one the session in `.n0x/` remembers:
`--file` (PE, ELF, a WebAssembly module), `--pid` (a running process), `--snapshot <name>` (a capture taken earlier),
`--remote-cmd "<argv>"` (an agent on another machine, over SSH or anything that carries stdin and stdout), and for some
commands `--bytes "<hex>"`. The same passes run on all of them.

**What comes back.** One JSON object: `{"ok":true,"data":{…},"meta":{"schema":"n0xis.*.vN",…}}`, or
`{"ok":false,"error":{…}}` and a non-zero exit. Two commands differ: `serve` prints one such line when it is ready and one
for each request, and `remote-serve` speaks its own protocol to the `--remote-cmd` side. The shapes are defined once, in
`n0xis-contracts`; [docs/CLI_COMMANDS.md](docs/CLI_COMMANDS.md) has the envelope and the schemas.

**Front ends.** The command line, with `n0xis serve` for a program that asks many questions of one image. The window is
[n0xis-gui](https://github.com/Structio-labs/n0xis-gui), a client of `serve` in its own repository. `n0xis-mcp` answers part of
the commands over MCP; it is deprecated and leaves in 0.4.0.

## The 20 crates (Cargo workspace, `crates/*`)

| Crate | Role | Depended on by core? |
|---|---|---|
| `n0xis-contracts` | All wire schemas (`n0xis.*.vN`) + shared value types (`Va`, `Symbol`, `Reg`). Single source of truth. | — |
| `n0xis-arch` | ISA abstraction (`trait Arch`) and its implementations: **X64** (iced-x86, 64-bit and 32-bit), **Arm64** (disarm64) and **Arm32** for A32 and T32 (yaxpeax-arm). x64 is lifted fullest; the ARM lifts cover part of the instruction set. | — |
| `n0xis-sources` | Input adapters: `ImageSource`, one adapter over the format seam's `Image` trait and its one registry of readers (PE, ELF and WebAssembly), `LiveProcess` (Win32) and `LinuxProcess`, `Snapshot`, `RemoteAgent`, plus `debug` (sw/hw breakpoints, unwind) and `input` (injection probe). | — |
| `n0xis-core` | Pure analysis passes — CFG/SSA/opt/DCE/typeinfer/structure/render/xref/slice/scan/aob/pointer/dissect/valueset/deobfuscate/diff/provenance/concept_grep/constident/bindings/sigvalidate/structural/ui_locate. **No I/O, no OS.** | — |
| `n0xis-project` | `.n0x/` analysis DB: names/types/comments (annotate), selections, patches, dumps, `.n0xt` tables, session, ir-cache. | — |
| `n0xis-pipeline` | Wires source + arch + project into core; content-addressed artifact caching. | — |
| `n0xis-frontend` | The shared frontend seam every frontend goes through: source resolution (`--pid`/`--file`/`--snapshot`/`--remote-cmd`/`--bytes` + the `.n0x/` session default), ISA selection, argument parsing, and the **capability registry** (built-in analysis and external plugins register through one `Plugin` trait; `build_registry()` is the single composition point). | — |
| `n0xis-cli` | Clap frontend (binary `n0xis`, alias `n0x`). | — |
| `n0xis-mcp` | MCP server frontend (binary `n0xis-mcp`). Deprecated: leaves in 0.4.0. | — |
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
| `n0xis-il2cpp` | IL2CPP managed layer: imported managed symbol indices served through `SymbolProvider`, plus a native `global-metadata.dat` reader and live runtime-type discovery (`il2cpp metadata` / `icalls` / `classes` / `obj`). Address spaces are explicit, so an IL2CPP WebGL dump can never bind to a native PE. | **No** |

## The commands by subject

`n0x guide` prints the catalogue from the program itself, 126 commands with their arguments.
`crates/n0xis-cli/tests/docs_match_binary.rs` fails the build when a document states another number.

| Subject | Commands |
|---|---|
| What a file is, and what is in it | `profile`, `imports`, `strings`, `symbols`, `find`, `analyze` |
| Functions and code | `function`, `disasm`, `xref`, `ir`, `diff` |
| Decompiling, names and types | `decomp pseudo`, `annotate`, `type`, `sig` |
| Where a fact came from | `why`, `contradictions` |
| A running process | `process`, `module`, `scan`, `mem`, `patch`, `table`, `dump`, `snapshot` |
| Watching it | `debug`, `stack`, `provenance trace` |
| Languages and formats | `rtti`, `il2cpp`, `aot`, `lua`, `bundle` |
| Finding where a behaviour lives | `concept grep`, `locate by-transition`, `input probe`, `const identify`, `bindings list` |
| The project and the tool itself | `init`, `project`, `selection`, `serve`, `plugin`, `capability`, `doctor`, `guide`, `config`, `update`, `feedback`, `licenses` |

`ui locate`, which should lead from a place on the screen to the memory behind it, is **not validated**: it was
checked on synthetic buffers and one planted element only.

## Every document

| Document | What it is for |
|---|---|
| [README.md](README.md) | what N0xis is, how right it is, how to install it |
| [docs/CLI_COMMANDS.md](docs/CLI_COMMANDS.md) | every command, its arguments and the shape of its answer |
| [docs/SUPPORT.md](docs/SUPPORT.md) | formats and processors: what works on each, what is known to come out wrong |
| [docs/VERIFICATION.md](docs/VERIFICATION.md) | every measurement: what was compared with what, and the counts |
| [docs/verification/ledger.toml](docs/verification/ledger.toml) | every statement marked verified, with the test that holds it |
| [ROADMAP.md](ROADMAP.md) | what is being worked on, what comes next, what is open |
| [docs/HISTORY.md](docs/HISTORY.md) | how it was built, phase by phase: a record, not the plan |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each version |
| [CONCEPT.md](CONCEPT.md) | why it has this shape, and the rules it keeps |
| [docs/PRODUCT_POLICY.md](docs/PRODUCT_POLICY.md) | the design rules a change is reviewed against |
| [docs/FRONTEND_STRATEGY.md](docs/FRONTEND_STRATEGY.md) | the design of the window |
| [docs/UPDATES.md](docs/UPDATES.md) | how a newer release is found and installed, and how to turn the check off |
| [docs/FEEDBACK.md](docs/FEEDBACK.md) | what a feedback report holds, where it goes, how to have it deleted |
| [CONTRIBUTING.md](CONTRIBUTING.md) | building, testing, and how a change gets in |
| [docs/COMMUNITY_ROADMAP.md](docs/COMMUNITY_ROADMAP.md) | tasks anyone can take |
| [COMMERCIAL.md](COMMERCIAL.md) | commercial use |

Design documents, each with its status at the top:

| Document | Subject |
|---|---|
| [docs/design/IMAGE_FORMATS.md](docs/design/IMAGE_FORMATS.md) | one seam for every image format |
| [docs/design/ISA_AND_LIFT.md](docs/design/ISA_AND_LIFT.md) | instruction sets, and how the lift is checked |
| [docs/design/WASM.md](docs/design/WASM.md) | WebAssembly |
| [docs/design/RUST.md](docs/design/RUST.md) | Rust binaries |
| [docs/design/OBFUSCATED.md](docs/design/OBFUSCATED.md) | what can be believed in obfuscated code |
| [docs/design/WHY.md](docs/design/WHY.md) | `why`: where a fact came from |
| [docs/design/RECOMPILER.md](docs/design/RECOMPILER.md) | a program translated into C that runs |
| [docs/design/UPDATE.md](docs/design/UPDATE.md) | updates: the tool offers, the user decides |

## Beside the code

| Folder | What it holds |
|---|---|
| [`oracle/`](oracle/README.md) | programs whose answer is known beforehand, and the instruments that compare |
| [`plants/`](plants) | mistakes to put back on purpose, each with the test that has to catch it |
| [`examples/`](examples/config-demo/README.md) | the program behind the animation in the README |
| [`signatures/`](signatures/README.md) | signatures of open-source libraries, and how to make your own |
| [`scripts/`](scripts) | the gate, the release, and the measurements |
