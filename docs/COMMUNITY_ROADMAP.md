# Work anyone can take

Tasks for somebody who is not a maintainer. Each one is open in the code today and can be done without knowing the whole
project. What the maintainers work on, and the longer list of what is missing, is in [ROADMAP.md](../ROADMAP.md).

Read [CONTRIBUTING.md](../CONTRIBUTING.md) first. To take a task, open an issue that says which one, so that two people do
not build the same thing. If the task changes a JSON shape, a trait or a protocol, talk about the shape there before writing
the code.

## A new processor

`trait Arch` ([`n0xis-arch/src/lib.rs`](../crates/n0xis-arch/src/lib.rs)) is the seam: a new instruction set is one
implementation of it, and the analysis passes do not change.

Open: **RISC-V**, **MIPS**, **PowerPC**, **AVR**, **6502**, **Z80**. RISC-V has the most regular encoding of the first three;
6502 and Z80 are small and a good first port.

- **What is enough to merge.** Decoding, and which registers each instruction reads and writes. Lifting into the IR, branch
  conditions and jump tables have defaults that answer "not known". Leave them there until you can do them properly.
- **The decoder.** A crate in pure Rust, with no C dependency and no link to an operating system. If there is none for your
  processor, say so before you start.
- **Checking it.** Run it over code a real compiler produced, not only over instructions picked by hand. The AArch64 backend
  passed all of its hand-picked tests while it confused `sp` with `xzr`; the first program built by a compiler showed it.
  Compare the text with an independent disassembler.

## AArch64

The lift covers base integer arithmetic and branches. It has no loads and stores. An instruction it does not lift stays in
the pseudo-C as `asm`, and the quality number goes down.

- **Loads and stores** ([`arm64_lift.rs`](../crates/n0xis-arch/src/arm64_lift.rs)). This is the piece that would change the
  most output.
- **The bitfield family and arithmetic with an extended register.**
- **SIMD and floating point:** first the registers each instruction reads and writes, then the lift.
- **Jump tables:** `Arch::detect_switch` in [`arm64.rs`](../crates/n0xis-arch/src/arm64.rs) answers "none".
- **Unwinding on Windows.** The unwinder ([`n0xis-sources/src/unwind.rs`](../crates/n0xis-sources/src/unwind.rs)) reads the
  x64 codes; ARM64 Windows encodes them another way.

## Plugin system

A plugin is a separate program that receives one artifact as JSON and answers with what it found. It is a process and not a
library because Rust has no stable binary interface: a library would have to be built with the compiler that built the host.

**What a plugin sees.** It is started once for each request, reads one line of JSON from its standard input, writes one line
of JSON to its standard output, and exits. The rules, as built in
[`n0xis-sources/src/plugin.rs`](../crates/n0xis-sources/src/plugin.rs):

- The request is the arguments of the call: `n0xis capability run plugin.<name> --args '{…}'` sends that object as it is.
  Where the host has an artifact to show, the request is `{"kind": …, "artifact": …}`.
- The reply is data: any JSON value but `null`. It is not an envelope. A reply of `{"ok":false,…}` is taken as findings that
  happen to have those keys.
- A failure is an exit with a non-zero status and no reply line. The host's error names the plugin and the status.
- The reply is at most 4 MiB. A longer one is refused, not cut.
- Everything has to be done within ten seconds of the start. After that the plugin is stopped.
- What the plugin writes to its standard error is passed to the host's.

`n0xis plugin add --name … --command … --handles …` registers one in `.n0x/plugins.json`; `plugin list` and `plugin rm` are
the rest. `--handles` takes the kinds `cfg`, `pseudo` and `discover`.

**Open:**

- **Nothing runs a plugin after a pass.** `run_plugins_for` in
  [`n0xis-pipeline/src/lib.rs`](../crates/n0xis-pipeline/src/lib.rs) does it, and only its tests call it. The findings
  should go beside the answer under a key of their own and never replace a field of it.
- **No schema** states what a request or a reply looks like.
- **One deadline for all.** A plugin cannot ask for more or less than ten seconds.
- **A process the plugin starts outlives it.** Only the plugin itself is stopped at the deadline. Stopping the whole tree
  needs a process group on Unix and a Job Object on Windows.
- **Memory.** A 4 MiB reply made of deeply nested objects took about half a gigabyte once parsed.

## Comparing two binaries

`diff functions` compares one pair you name. Finding the pairs by itself, by name where there are symbols and by structure
where there are not, is open.

## Obfuscated code

`ir deobfuscate` finds junk instructions and branches whose condition is provably constant. Flattened control flow (a
dispatcher loop and a state variable in place of the original branches) is not recognised.
[docs/design/OBFUSCATED.md](design/OBFUSCATED.md) says what is measured there today.

## Live processes

- **Keep the list of memory regions between scans.** `scan value` followed by several `scan filter` calls lists every
  writable region again each time. The kept list must be thrown away when a module is loaded or unloaded.
- **`snapshot dump` from a remote target.** It takes a process or a file, not `--remote-cmd`. A small task.
- **The caller in `provenance trace`.** The answer explains the instruction that wrote the value. The hit already carries the
  unwound callers; decompiling the nearest one as well is missing. It matters when the write is in a shared setter.
- **An offset from another module.** `--addr-rva` counts from the main module in `provenance trace` and in `debug`; they have
  no `--addr-module`.

## Anything you see that is wrong

A function that comes out wrong is worth more than a feature. Open an issue with the command, its JSON, and the binary or the
way to build it. If you can say what the right answer is and how you know, that is most of the work.
[docs/VERIFICATION.md](VERIFICATION.md) lists the wrong answers that are already known.
