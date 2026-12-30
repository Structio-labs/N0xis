# What runs where

Every image format and instruction set N0xis reads, what works on each, and what is known to come out wrong.
The counts and methods behind each cell are in the [ledger](VERIFICATION.md).

**yes**: every check agreed · **partial**: usable, with the gaps below · **wrong**: `ok:true` with wrong
results on measured inputs · **refused**: a typed error · **not yet**: no code path. Measured in October
2026 on programs built from known source, against the processor and independent tools.

| Format | Static file | Live process |
| --- | --- | --- |
| PE32+, PE32 (x86-64, x86, ARM64) | partial: the gaps and wrong answers below | Windows: not measured for this table |
| ELF64, ELF32 (x86-64, x86, AArch64, ARMv7) | partial: the gaps and wrong answers below; big-endian: decompile and RTTI refused | Linux x86-64: partial: the live entries below; other ISAs not measured |
| Mach-O, thin and universal | refused (`load-failed`) | not yet |
| WebAssembly | partial: the function list, disassembly, calls to and from a function, imports, exports, `profile` and `strings` (with each string's place in linear memory) agreed with `wasm-objdump` on every module measured; decompile, IR and the other commands that need the lift refused (`not-lifted`: the lift is stage 3) | not yet |
| Raw bytes (`--bytes`) | disassemble, cross-references, strings with a range; discover and decompile partial; `profile` and `rtti scan` refused | — |

| ISA | Disassemble | Discover functions | Decompile |
| --- | --- | --- | --- |
| x86-64 | yes | yes with unwind tables; partial without | partial |
| x86 (i386) | yes | partial: even with `.eh_frame`, GCC's padding and `.plt` listed as functions, dots in names rewritten, an end missing | partial |
| AArch64, little- and big-endian | yes | yes with `.eh_frame`, little- and big-endian; partial without; on PE `--pdata` is wrong | partial; big-endian refused |
| ARMv7 A32 | partial: no NEON, data in code decoded as code | partial | wrong: jump tables, tail calls |
| ARMv7 Thumb-2 (`--arch thumb`) | wrong: branch targets, IT conditions | partial: no names or ends | wrong: an IT-predicated return ends the function |
| WebAssembly | yes; a branch's target is a label depth, not given until stage 3 | yes: every body, its extent, index and name | refused (stage 3) |

- **Wrong with `ok:true`**: `--pdata` on ARM64 PE, long
  MinGW section names in `profile` (`/4`), the export list of an ELF shared object and the
  `.localalias` names it gives that object's functions, GCC's i386 padding and `.plt` block listed as
  functions, and dots in symbol names printed as underscores (`__x86_get_pc_thunk_bx` for
  `__x86.get_pc_thunk.bx`).
  The decompiler drops pass-through arguments, can read a register it never assigns, on AArch64 can
  name the wrong string, and on 32-bit x86 loses stack arguments and the high half of 64-bit results.
  The countdown loop on A32 and AArch64 is printed in full now, which was checked on bytes and not yet on a processor.
  Its `quality` field counts what a body leaves unsaid; 1.0 is not a statement that the body is right.
  The full list, with counts, is in the [ledger](VERIFICATION.md).
- **Also wrong with `ok:true` on x86-64, and nothing in the text marks it** (December 2026): a function that returns a
  structure in two registers prints the first half; a structure whose address goes to another function, and of which the
  function itself reads or writes several fields, is several variables; a structure passed by value on the stack is
  printed as its words, one argument each; a floating number whose bits are added to or shifted as an integer's prints as
  the number (`xmm0.3 + -0x1`); a parameter only a system call reads is missing; some functions that return nothing are
  said to return what they last worked out (245 of 2 837 measured); a function that gives back the floating number it was
  given, and does nothing to it, is `void`, for one that returns nothing is the same bytes.
- **Missed, answered `ok` with less**: without unwind tables, functions reached only through vtables,
  the MSVC-ABI entry point and most of an ELF shared object; references held in absolute immediates,
  AArch64 `adrp`+`add` or `adr`, or the i386 GOT; Itanium secondary vtables, and every Itanium class
  of a stripped image, and of a MinGW PE (`rtti scan` answers 0 and says they are not read). A PDB
  beside an x64 PE gave every start, name and end on the two lld-link images measured (35 of 35, 18 of 18).
- **Live** (Linux): `provenance trace` prints a written address as a string literal when the bytes
  there happen to be printable, and gives the function's address without its name;
  `scan dissect` guesses field types; Windows-only commands refuse elsewhere.
