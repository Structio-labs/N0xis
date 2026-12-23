# N0xis

A decompiler for native code. N0xis takes a compiled program, on disk or running, and prints its functions as
C-like code, with the calls, strings, types and `switch` tables it recovers. It reads PE and ELF, runs on Linux and
Windows, and answers every command in JSON, so a script can use what a person reads.

It comes as a command-line tool, and as a desktop GUI in its own repository,
**[n0xis-gui](https://github.com/Structio-labs/n0xis-gui)**.

## What it prints

A small hash function:

```c
uint32_t checksum(const uint8_t *data, size_t len) {
    uint32_t h = 0x811c9dc5;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x01000193;
    }
    return h;
}
```

built with `gcc -O2 -shared -fPIC -o libchecksum.so checksum.c`, comes back from the machine code as:

```c
uint32_t checksum(void *rdi, uint64_t rsi) {
    if ((rsi == 0x0)) {
        return 0x811c9dc5;
    } else {
        rsi.1 = (rsi + rdi);
        v1 = 0x811c9dc5;
        do {
            rdx.2 = (uint32_t)*(uint8_t*)rdi;
            rdi = (rdi + 0x1);
            v1 = (uint32_t)((uint32_t)(uint32_t)((uint32_t)v1 ^ (uint32_t)rdx.2) * 0x1000193);
        } while ((rsi.1 != rdi));
        return v1;
    }
}
```

This is the output as it is. The loop, the constants and the result are recovered; the names of variables are not in
the file, so they are the registers the values came from until you rename them.

## How right it is

**Short functions are nearly always right, long ones often are not.** Seven C programs of
[an open set](https://github.com/codefuse-ai/CodeFuse-DeBench), x86-64, December 2026: each printed function is compiled
and run beside the original machine code on the same inputs, and the results, the memory and the printed output are
compared.

| Function size | gcc and clang at `-O0`, `-O2`, `-O3` | at `-O1`, `-Os`: nobody looked at these while fixing defects |
| --- | --- | --- |
| up to 20 instructions | 1 287 of 1 335 (96 %) | 960 of 999 (96 %) |
| 21 to 40 | 248 of 259 (96 %) | 99 of 113 (88 %) |
| 41 to 80 | 86 of 104 (83 %) | 37 of 45 (82 %) |
| over 80 | 59 of 83 (71 %) | 17 of 33 (52 %) |

These are upper bounds: where the text leaves a width unsaid, the check tries the possible ones. Taken to the letter,
1 598 of the 1 781 in the first column hold, not 1 680.

On one large optimised C++ program, 65 of 150 functions (a third of them small, a third medium, a third large) hold at
least one mistake that nothing in the text marks, most often in the arguments of calls, floating-point and stack ones
above all. That is checked against its symbols and machine code, by reading and not by running.

**The goal is that nothing is wrong in silence.** Where N0xis cannot recover something, the text should say so at that
place (`(unrecovered)`, `// asm:`, `/*unknown*/`). In the open set (first column) it does for 68 of the 101 functions that
came out wrong; the other 33 are the work in progress. Known wrong answers are listed in [docs/SUPPORT.md](docs/SUPPORT.md),
and every measurement, with its source, in [docs/VERIFICATION.md](docs/VERIFICATION.md).

## What it does

**Decompile**
- Structured output (`if`, loops, `switch`) from an SSA form; `--explain` lists each rewrite and the pass that made it.
- `switch` tables as GCC, Clang and MSVC write them for x86-64. A table whose size it cannot establish is not guessed.
- Names from symbols, PDBs, imports and exports, C++ RTTI (MSVC and Itanium), .NET NativeAOT metadata, and signature
  files you make from a library you have (`sig gen`, `--flirt`).
- Your own names, types and comments: describe a `struct` once and its field names appear in the code.

**Find your way in a file**
- Disassembly, function discovery, cross-references, strings, imports and exports, and a `profile` that says what kind
  of file it is and which commands will not help on it.
- `n0xis why`: where each fact about a function came from. `n0xis contradictions`: where two sources in the file disagree.
- Differences between two versions of a function, and results kept in a project folder.

**Work on a running process**
- Read, search and map memory; patch it through a journal that can undo each change.
- Breakpoints, hardware watchpoints, and call stacks on Linux.
- `provenance trace`: from an address in memory to the decompiled statement that wrote it, as below.

![A live run: find a program's decrypted settings in its memory, watch them with a hardware watchpoint, and get the decompiled loop that wrote them](docs/assets/live-loop.gif)

<sub>[`examples/config-demo`](examples/config-demo), on Linux: a program decrypts its settings into memory; N0xis finds the
text, watches it, and prints the code that wrote it. Run it yourself with `demo.sh`.</sub>

There is no machine-learned component in the core.

## What it reads

| Processor | Disassembly | Function list | Decompiler |
| --- | --- | --- | --- |
| x86-64 | yes | yes with unwind tables, partial without | the main target: the numbers above |
| x86 (32-bit) | yes | partial | partial, loses some stack arguments |
| AArch64 | yes | yes with `.eh_frame`, partial without | partial; big-endian refused |
| ARMv7 (A32, Thumb-2) | partial; some Thumb-2 branch targets wrong | partial | early, with known wrong answers |
| WebAssembly | yes | yes | not yet |

Files: PE, ELF and WebAssembly; Mach-O is refused. Running processes: Linux and Windows, measured mostly on Linux. Each
cell in detail, with its gaps: [docs/SUPPORT.md](docs/SUPPORT.md).

## Install

Prebuilt binaries for Linux and Windows, with `sha256sums.txt`: **[latest release](https://github.com/Structio-labs/N0xis/releases/latest)**.

```sh
curl -LO https://github.com/Structio-labs/N0xis/releases/latest/download/n0xis-linux-x86_64
curl -LO https://github.com/Structio-labs/N0xis/releases/latest/download/sha256sums.txt
sha256sum -c --ignore-missing sha256sums.txt
chmod +x n0xis-linux-x86_64 && mv n0xis-linux-x86_64 n0xis && ./n0xis --version
```

Or build it with stable Rust: `cargo build --workspace --release` (`rust-toolchain.toml` says how to do it on Windows
without the MSVC Build Tools). The numbers above are for the current source, which is ahead of the latest release.

In a terminal, once a day at most, N0xis asks whether there is a newer version and prints one line if there is. That is
the only request it makes on its own, and it carries nothing about what you analyse. It installs nothing unasked:
[docs/UPDATES.md](docs/UPDATES.md) has `n0x update`, and how to turn the check off.

## Quickstart

```sh
n0xis profile --file app.exe                          # what is this file, and what will work on it
n0xis function discover --file app.exe --pdata        # its functions, from the unwind table
n0xis decomp pseudo --file app.exe --addr 0x140012a00 | jq -r '.data.pseudo[]'    # one of them, as C
n0xis xref to --file app.exe --addr 0x140012a00       # who calls it
n0xis provenance trace --pid 4821 --addr 0x1a2b3c40 --kind write                  # what wrote this address
```

A command prints one JSON object, `{"ok":true,"data":…}` or `{"ok":false,"error":…}`, and exits non-zero on failure;
`--pretty` makes it readable. `n0xis serve` keeps one file loaded and answers many questions. `n0xis guide` lists all 125
commands with their arguments. The other documents call the binary `n0x` (`ln -s n0xis n0x`).

On Linux, with Yama `ptrace_scope=1`, reading another process needs root or `CAP_SYS_PTRACE` unless that process allows it.

## Docs

- **[docs/CLI_COMMANDS.md](docs/CLI_COMMANDS.md)**: every command and the schema it answers with.
- **[docs/SUPPORT.md](docs/SUPPORT.md)**: formats and processors, and what is known to be wrong on each.
- **[docs/VERIFICATION.md](docs/VERIFICATION.md)**: every check, its source and its counts.
- **[oracle/README.md](oracle/README.md)**: test programs whose answer is known beforehand, and how to add one.
- **[CONCEPT.md](CONCEPT.md)** (architecture) · **[MAP.md](MAP.md)** (the 20-crate layout) · **[ROADMAP.md](ROADMAP.md)** ·
  **[CHANGELOG.md](CHANGELOG.md)** · **[docs/COMMUNITY_ROADMAP.md](docs/COMMUNITY_ROADMAP.md)** ·
  **[docs/PRODUCT_POLICY.md](docs/PRODUCT_POLICY.md)** · **[CONTRIBUTING.md](CONTRIBUTING.md)**

Releases before 0.4.0 also carry `n0xis-mcp` — 27 tools over MCP: it is deprecated and leaves in 0.4.0, since the CLI
answers every command with the same JSON.

## License

N0xis is **source-available** software, developed under the Structio name.

- **Free for noncommercial use** — personal projects, research, education, CTFs, hobby reverse
  engineering, and use by noncommercial organizations, under the
  [PolyForm Noncommercial License 1.0.0](LICENSE).
- **Commercial use requires a paid license** — see [COMMERCIAL.md](COMMERCIAL.md).

Versions up to and including 0.2.1 were released under AGPL-3.0 and remain available under
those terms. This license applies to 0.3.0 and later.

Not sure whether your use case is commercial? Open an issue or email <structio.dev@gmail.com> —
I'd rather answer a question than chase a violation.
