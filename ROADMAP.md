# N0xis: roadmap

What is being worked on, what comes next, and what is open. It has no dates: a step ships when its condition holds.

- How it was built, with the decisions and their reasons: [docs/HISTORY.md](docs/HISTORY.md).
- What works on which format and processor, and what is known to come out wrong: [docs/SUPPORT.md](docs/SUPPORT.md).
- What was measured, against what: [docs/VERIFICATION.md](docs/VERIFICATION.md) and
  [`docs/verification/ledger.toml`](docs/verification/ledger.toml). A statement is verified only where it carries
  `[ledger: <id>]`, and the gate fails when the test behind it is gone or fails.
- What an outside contributor can take today: [docs/COMMUNITY_ROADMAP.md](docs/COMMUNITY_ROADMAP.md).

A phase number in the code's comments ("ROADMAP Phase 10, priority 0") names a section of [docs/HISTORY.md](docs/HISTORY.md).

## Now

**The printed function has to do what the machine code does.** An answer that is wrong and does not say so is the worst
one this tool can give, so known wrong answers come before new abilities ([CONCEPT.md](CONCEPT.md) §3, principles 7 and 8).

- **Close the known wrong answers.** They are the `false` entries of the ledger, the Open table and the October 2026 list
  of [docs/VERIFICATION.md](docs/VERIFICATION.md). The most harmful go first. The audit of 2026-11-06 found 74 of 220
  statements false at 0.3.9, and 34 were left on 2026-11-14.
- **An oracle for bodies that needs only the image.** Map the image, stub its imports, and run the function's own bytes on
  the processor beside the printed body. The first question is what share of one MSVC DLL's functions can be driven this way.
- **Fresh code every round.** A generator of pure C functions with defined behaviour, a new seed each round, so that every
  release is measured on functions nobody has seen.
- **Ground truth for MSVC from open-source releases that publish their PDBs.** The address and hash go in the ledger;
  nothing is redistributed.
- **One harness for bodies in the repository,** reviewed once, in place of several. Every report gives three numbers: right,
  wrong, not stated.
- **A sampled comparison of bodies in the gate:** old against new on a few hundred functions, listed, not failing.
- **Every open row of the ledger's document measured again,** and moved into `ledger.toml`.
- **The status of an answer shown where a reader meets it:** the category of its source, without confidence numbers. The
  design comes first.

## 0.4.0: accuracy, and MCP leaves

It ships when:

1. the ledger holds no `false` entry that gives a silent wrong answer in the core: function discovery and extents,
   cross-references, strings, x86 decompilation, value scan;
2. the accuracy of decompiled bodies is measured and written down, whatever it is: on a freshly generated set nobody has
   fixed against, and on one set of real MSVC-built images;
3. every command has run on real Windows.

`n0xis-mcp` leaves in this version. The command line and its JSON are the interface, and `n0xis serve` keeps one image
loaded for a program that asks many questions ([docs/PRODUCT_POLICY.md](docs/PRODUCT_POLICY.md) §3).

## 0.5.0: the full native window

A window a person can do the whole work in: open a file or a process, read and rename, follow references, search, scan and
patch memory, with every answer coming from the engine through `n0xis serve`. It is a native program in its own repository,
[n0xis-gui](https://github.com/Structio-labs/n0xis-gui), where the list of what is still missing is kept. The design is in
[docs/FRONTEND_STRATEGY.md](docs/FRONTEND_STRATEGY.md). Nothing in the engine depends on it.

## WebAssembly, stage 3

Stage 2 is done: a module is read, listed, disassembled and searched. Stage 3 lifts the stack machine into the IR, so that a
module decompiles. **Done when** a module built here from C decompiles through the pipeline and its functions return what
they return under an independent runtime on random inputs. The design is [docs/design/WASM.md](docs/design/WASM.md). Stage 4,
a module read live from a browser page through a bridge outside the engine, follows it.

## Open

Not scheduled. Each line is work somebody has found to be missing, with the reason or the condition where one is known.
Wrong answers are not here: they are under "Now".

**The decompiler**

- Points-to across calls: a store forwarded to a load through a memory cell that a call sits between. Done when a field
  filled that way is typed and the number of resolved virtual calls moves with it.
- Values held at once by several paths: memory versions and phis as part of the SSA form, not only entry values.
- `expr_prop` folds an expression only into the next statement (`crates/n0xis-core/src/optimize.rs`, the comment that
  starts `KNOWN BUG`). Fixing it changes the text of many functions, so it needs its own measurement.
- Calling conventions other than the platform's own: `thiscall`, `vectorcall`, custom registers, variadic functions.
- A frame model that shows arrays and spilled values as typed locals, also where the frame pointer is omitted.
- Compiler idioms and readability: the backlog of patterns left as raw arithmetic, the remaining `goto`s at shared code, the
  `default` of a switch whose table was read in part, stack-protector code dropped once it is recognised.
- Width and signedness of values kept in registers; enums; what a parameter's pointer points at.
- The result of `lea` shown as an address instead of a number.
- `ir slice` starts from the nearest write by address and stays inside a block. It needs reaching definitions.
- Type propagation (`function typeflow`) passed nothing on four small targets. Whether that is right is not known.
- Bounded symbolic execution over a slice: flattened control flow, computed targets, which inputs drive a branch. Control-flow
  flattening and virtual-machine protectors are not recognised today.
- A base class recovered from RTTI is not used to type `this`.

**Types and names**

- PDB types (names and extents are read today), fetching a PDB from a symbol server on request, and prototypes from public
  API metadata.
- DWARF types and names.
- `__CxxFrameHandler4` tables: the format is confirmed, and what it would add is small.
- Catch types of an exception table: where control goes is read, what is caught is not.
- Several names on one address (identical functions folded by the linker): the decompiler still picks one.
- More libraries in `signatures/`. The generator exists; what may be shipped is limited by licence.
- Itanium RTTI where the image names no vtable.
- `profile` shows the long section names of a GCC-built PE as `/4`: they are in a table the loader does not map.

**Processors**

- AArch64: loads and stores, the bitfield family, extending-register arithmetic, SIMD and floating point in the lift; jump
  tables; a system call, which ends the function in the text today; the reserved encodings the decoder accepts, held by a bound in
  `tests/arm64_encoding_space.rs`; decimal offsets where other operands are in hex.
- ARM32 and Thumb: floating point and NEON; jump tables and calls made through `pc`; predicated stores; `rsb`, `mla`,
  `smull`; results held at 32 bits in emulation; telling the decoder the architecture version; following the switch between
  the two instruction sets; function discovery by masked prologue patterns. Nothing on it is checked against a physical
  processor.
- MIPS, PowerPC, RISC-V, and a backend that reads SLEIGH instruction-set specifications for the rest.
- Calls on Win64 are not in the emulator's corpus.

**Formats and languages**

- Mach-O, old images and Objective-C metadata included. Refused today.
- Firmware without a container: raw dumps, Intel HEX, S-records, with a memory map and the vector table.
- .NET assemblies; Java class files and JARs, then DEX.
- Go: the function table for names and starts, and its register calling convention. Swift waits for Mach-O.
- Rust: crates and versions from panic locations, the standard library by signature, output in the language's own terms.
- LuaJIT 2.1 bytecode (`lua disasm` and `lua patch` read 2.0 only), and the string layout of a live LuaJIT as a named profile
  that the answer states.
- NativeAOT: methods reached through virtual calls, and the recovered names in `decomp` and `function discover`.
- IL2CPP: methods, types and generics from the metadata itself; names in watchpoint answers; a type by name; literals tied
  to the code that loads them; virtual calls by the metadata's tables; hook skeletons and offset tables as output; a
  comparison of two versions; metadata recovered from a running process.
- Memory-mapped images still have their container checked in several places instead of in the format seam
  ([docs/design/IMAGE_FORMATS.md](docs/design/IMAGE_FORMATS.md)).

**Live processes**

- A cached list of regions as a `scan` option, so that a chain of filters does not list them again.
- `provenance trace` explains the instruction that wrote, not its caller. `--addr-rva` there, and in `debug`, counts from the
  main module only.
- Detaching from and attaching to a process again and again could hang on Windows. The cause was not found.
- Writes traced without changing the target or stopping it (`perf_event_open`, uprobes); job-control stops kept as they were.
- `snapshot dump` from a `--remote-cmd` target. `--remote-cmd` over a real SSH connection has not been measured.
- Unwinding ARM64 on Windows.
- Names in a live Linux process on other C libraries and stripped systems.
- macOS processes. A client for the GDB remote protocol, which would reach emulators and devices.
- `ui locate`: from a place on the screen to the memory behind it. What exists is **not validated**; its module says what
  would validate it. Windows drawn by the graphics card come out blank in `ui screenshot`, and it says so.
- Sending input and capturing windows on Linux.

**Packed and protected programs**

- `profile` saying that an image looks packed, so that nobody reads the unpacking stub as the program.
- An emulator as a source of its own, in its own crate: the program unpacks itself without being run, and the image it leaves
  goes through the normal pipeline. For simple packers, the same through the debugger.
- Help with a protector's own virtual machine, for a person who works on it.

**Whole programs**

- A program translated into C that compiles and runs: [docs/design/RECOMPILER.md](docs/design/RECOMPILER.md).
- Functions matched between two versions of a binary without being named one by one.
- A database for a whole program that grows past files under `.n0x/`, and one log of changes across it.

**Input that lies**

- A fuzz target checked in for every reader, with a recorded run. Several readers have been run over corrupted copies.
- A damaged file read here and by an independent parser, and every silent difference listed.
- More checks of a file against itself: unwind codes against the prologue, debug information against the unwind table.
- A mechanical guard on memory reserved by a size read from the input.

**The program itself**

- Plugins run after a pass, a schema for what a plugin receives and answers, and a deadline of its own for each. Today a
  plugin is run by name, with ten seconds for all.
- One plugin shape for script engines. Three crates share nothing today, and a second engine is the time to extract it.
- Commands that still resolve their own target instead of going through the capability registry.
- An opt-in, local record of which commands are used and which fail, for one's own review.
- Emulator tests of the oracle corpus that a clone can run: the October 2026 instruments are not in the repository.
- The JSON shapes used by somebody outside the project. Until then, expect them to change.
